#pragma clang diagnostic ignored "-Wdeprecated-declarations"

// Raw svc interception: inline `svc` syscalls never pass through libc
// wrappers, so the syscall(2)/__syscall(2) hooks in syscall.x cannot see
// them. This file scans loaded images' instruction sections and redirects
// each site to a trampoline applying the same path policy as the syscall(2)
// dispatch. Install also snapshots executable anonymous regions that predate
// this dylib (JIT ranges) and private or read-only file-backed executable
// mappings outside the dyld image list and shared cache; later publications
// rescan on write-protect toggles and external instruction-cache
// invalidations. System images are never patched (re-entrancy);
// Shadow's own images are skipped too. Arm64 only: the !__arm64__ (armv7,
// rootful-legacy)
// lane is an intentionally empty stub — inline svc sites on 32-bit are NOT
// intercepted, only the syscall(2)/__syscall(2) rebind lane in syscall.x
// covers them. No functional change to hooking lanes here.
//
// A kernel-side sysent hook was considered (catch every svc, JIT or not)
// but is not implementable on modern iOS: sy_call must point at
// kernel-resident code, and arm64e's PPL forbids executing injected kernel
// memory — modern jailbreaks patch kernel data only.

#import "UniversalHooks.h"
#import "../../policy/PathPolicy.h"
#import "../../policy/ProcessPolicy.h"
#import "path_rewrite.h"

#import <libkern/OSCacheControl.h>
#import <crt_externs.h>
#import <mach-o/loader.h>
#import <pthread.h>
#import <sys/event.h>
#import <sys/syscall.h>
#import <fcntl.h>
#import <string.h>
#import <unistd.h>
#import <errno.h>
#import <sys/mman.h>
#import <limits.h>


#if defined(__arm64__)

#if defined(__APPLE__)
// iOS 11+; weak-imported so rootful-legacy (iOS 9/10) still loads.
extern const void* _dyld_get_shared_cache_range(size_t*)
    __attribute__((weak_import));
// iOS 9/10 fallback classifier for mappings outside the dyld image list.
extern int proc_regionfilename(int pid, uint64_t address, void* buffer,
                               uint32_t buffersize)
    __attribute__((weak_import));
#endif

#ifndef VM_MAP_READ_NULL
typedef vm_map_t vm_map_read_t;
#endif

// The SDK ships mach_vm.h as an error stub, so the mach_vm_* ABI used by the
// JIT range scan/island helpers is declared here (same reason mem.x declares
// mach_vm_region itself).
extern kern_return_t mach_vm_read_overwrite(vm_map_read_t target_task,
                                            mach_vm_address_t address,
                                            mach_vm_size_t size,
                                            mach_vm_address_t data,
                                            mach_vm_size_t *outsize);
extern kern_return_t mach_vm_allocate(vm_map_t target_task,
                                      mach_vm_address_t *address,
                                      mach_vm_size_t size,
                                      int flags);
extern kern_return_t mach_vm_deallocate(vm_map_t target_task,
                                        mach_vm_address_t address,
                                        mach_vm_size_t size);
extern kern_return_t mach_vm_map(
    vm_map_t target_task, mach_vm_address_t *address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, mem_entry_name_port_t object,
    memory_object_offset_t offset, boolean_t copy, vm_prot_t cur_protection,
    vm_prot_t max_protection, vm_inherit_t inheritance);
extern kern_return_t mach_vm_protect(vm_map_t target_task,
                                     mach_vm_address_t address,
                                     mach_vm_size_t size, boolean_t set_maximum,
                                     vm_prot_t protection);

// --- Natural-ENOENT rewrite (call-time path munging) ------------------------
// Prototype: for read-only path syscalls denied by the policy, rewrite the
// caller's path buffer in place (same length, middle of the final component
// → 0x01, see path_rewrite.c) and return "allow": the original svc then
// executes against the munged path and the kernel produces a REAL ENOENT.
// The rewritten buffer stays munged in the app's memory, so every later
// lookup of the same buffer — libc, NSFileManager, a helper process via
// argv — fails naturally, even through code Shadow does not hook. Falls back
// to the synthetic ENOENT when the buffer is not writable (e.g. a __TEXT
// string constant), the syscall is not in the rewrite set, or the
// Universal_PathRewrite is off. open-family with O_CREAT keeps the synthetic deny
// — the munged path would otherwise be CREATED as a side effect.
static BOOL shdw_svc_rewriteable(int sysno, uint64_t flags) {
    switch(sysno) {
#define SHADW_RAWSYSCALL(NUM, CAT, FWD, REWRITE, FD) \
        case NUM: return REWRITE == 2 ? (((int)flags & O_CREAT) == 0) : (REWRITE == 1);
#include "RawSyscalls.def"
#undef SHADW_RAWSYSCALL
        default:
            return NO;
    }
}

static BOOL shdw_svc_try_rewrite(const char* path, size_t moff, int sysno, uint64_t flags) {
    if(shdw_path_rewrite_enabled()
       && shdw_svc_rewriteable(sysno, flags)
       && moff != (size_t)-1
       && shdw_path_buf_writable(path + moff)
       && (unsigned char)path[moff] != 0x01   // marked-offset eligibility check
       && shdw_path_munge_path((char*)path)) {
        return YES;
    }

    return NO;
}

// --- Trampoline helper ------------------------------------------------------
// Runs with the app's registers saved on the stack (see the trampoline
// asm). A normal C function: may clobber x0-x18/lr freely, must preserve
// x19-x28 (the compiler does). The precheck returns zero = allow, positive
// errno = synthesize an error, or -2 = return the result stored in saved x0.
// Plain C linkage (Logos emits ObjC .m, no mangling), so the inline-asm
// `bl` symbols resolve.
// Run ACCESSX through syscall(2) from ShadowCore itself: the syscall hook
// sees this as an internal call and forwards the private buffers unchanged.
static int shdw_svc_accessx_snapshot_error(
    shdw_accessx_snapshot_status_t status, size_t size) {
    switch(status) {
        case SHDW_ACCESSX_SNAPSHOT_READY:
            return 0;
        case SHDW_ACCESSX_SNAPSHOT_MALFORMED:
            return size > (16 * 1024) ? ENOMEM : EINVAL;
        case SHDW_ACCESSX_SNAPSHOT_SOURCE_FAULT:
            return EFAULT;
        case SHDW_ACCESSX_SNAPSHOT_UNAVAILABLE:
            return ENOENT;
    }
    return ENOENT;
}

static int shdw_svc_accessx(const void *entries, size_t size, int *results,
                            uid_t uid) {
    int caller_errno = errno;
    int private_results[128] = {0};
    void *snapshot = NULL;
    shdw_accessx_snapshot_status_t status =
        shdw_accessx_snapshot(entries, size, &snapshot);
    int snapshot_error = shdw_svc_accessx_snapshot_error(status, size);
    if(snapshot_error != 0) {
        errno = caller_errno;
        return snapshot_error;
    }


    int result = (int)syscall(SYS_access_extended, snapshot, size,
                              private_results, uid);
    int final_errno = errno;
    if(result == 0) {
        size_t count = shdw_accessx_filter(snapshot, size, private_results);
        if(count == 0) {
            result = -1;
            final_errno = ENOENT;
        } else if(!shdw_accessx_write_results(results, private_results, count)) {
            result = -1;
            final_errno = EFAULT;
        }
    }

    munmap(snapshot, size);
    if(result == 0) {
        errno = caller_errno;
        return 0;
    }
    errno = caller_errno;
    return final_errno;
}


static vm_prot_t shdw_svc_raw_vm_prot(int prot) {
    vm_prot_t protection = 0;
    if(prot & PROT_READ) {
        protection |= VM_PROT_READ;
    }
    if(prot & PROT_WRITE) {
        protection |= VM_PROT_WRITE;
    }
    if(prot & PROT_EXEC) {
        protection |= VM_PROT_EXECUTE;
    }
    return protection;
}

static size_t shdw_svc_raw_page_round(size_t size) {
    size_t page = (size_t)vm_page_size;
    if(page < 4096) {
        page = 0x4000;
    }
    if(!size || size > SIZE_MAX - (page - 1)) {
        return 0;
    }
    return (size + page - 1) & ~(page - 1);
}

static int shdw_svc_raw_mprotect(uint64_t a0, uint64_t a1, uint64_t a2,
                                 uint64_t *out_result) {
    int prot = (int)a2;

    if(prot & PROT_WRITE) {
        vm_prot_t write_prot = shdw_svc_raw_vm_prot(prot);
        if(shdw_import_slot_guard(YES, mach_task_self(), a0, a1, FALSE,
                                  write_prot) != KERN_SUCCESS) {
            return EACCES;
        }
    }

    if(!(prot & PROT_EXEC)) {
        return 0;
    }

    vm_prot_t protection = shdw_svc_raw_vm_prot(prot);
    int caller_errno = errno;
    shdw_svc_jit_transition_t transition =
        shdw_svc_jit_protect_before((void *)(uintptr_t)a0, (size_t)a1,
                                    protection);

    int result = mprotect((void *)(uintptr_t)a0, (size_t)a1, prot);
    int operation_errno = errno;

    if(result != 0) {
        errno = caller_errno;
        return operation_errno ? operation_errno : EINVAL;
    }

    if(transition == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER) {
        shdw_svc_jit_protect_after((void *)(uintptr_t)a0, (size_t)a1,
                                   protection);
    }

    *out_result = 0;
    errno = caller_errno;
    return -2;
}

static int shdw_svc_raw_mmap(const uint64_t *args, uint64_t *out_result) {
    int prot = (int)args[2];

    if(!(prot & PROT_EXEC)) {
        return 0;
    }

    int flags = (int)args[3];
    int fd = (int)args[4];
    off_t offset = (off_t)args[5];
    size_t length = (size_t)args[1];
    int caller_errno = errno;
    vm_prot_t protection = shdw_svc_raw_vm_prot(prot);

    void *mapped = mmap((void *)(uintptr_t)args[0], length, prot, flags, fd,
                        offset);
    int operation_errno = errno;

    if(mapped == MAP_FAILED) {
        errno = caller_errno;
        return operation_errno ? operation_errno : EINVAL;
    }

    size_t span = shdw_svc_raw_page_round(length);
    if(span) {
#ifdef MAP_JIT
        if(flags & MAP_JIT) {
            shdw_svc_jit_track_range(mapped, span);
        }
#endif
        shdw_svc_jit_protect_after(mapped, span, protection);
    }

    *out_result = (uint64_t)(uintptr_t)mapped;
    errno = caller_errno;
    return -2;
}

// Raw Mach VM traps (x16 = negative trap number, svc #0x80) bypass the
// syscall(2) and libc VM wrappers entirely. Emulate the three traps that can
// publish or remove executable memory through the same guard/transition lanes
// as the wrapper hooks, returning the kern_return_t in x0 via -2.
static int shdw_svc_raw_mach_vm_map(uint64_t *saved) {
    mach_port_name_t target = (mach_port_name_t)saved[0];
    mach_vm_address_t *address = (mach_vm_address_t *)(uintptr_t)saved[1];
    mach_vm_size_t size = (mach_vm_size_t)saved[2];
    mach_vm_offset_t mask = (mach_vm_offset_t)saved[3];
    int flags = (int)saved[4];
    vm_prot_t protection = (vm_prot_t)saved[5];
    int caller_errno = errno;

    kern_return_t result = mach_vm_map(
        (vm_map_t)target, address, size, mask, flags, MACH_PORT_NULL, 0, FALSE,
        protection, VM_PROT_ALL, VM_INHERIT_DEFAULT);

    if(result == KERN_SUCCESS && target == mach_task_self() && address &&
       *address && (protection & VM_PROT_EXECUTE)) {
        size_t span = shdw_svc_raw_page_round((size_t)size);
        if(span) {
            shdw_svc_jit_protect_after((void *)(uintptr_t)*address, span,
                                       protection);
        }
    }

    errno = caller_errno;
    saved[0] = (uint64_t)result;
    return -2;
}

static int shdw_svc_raw_mach_vm_protect(uint64_t *saved) {
    mach_port_name_t target = (mach_port_name_t)saved[0];
    mach_vm_address_t address = (mach_vm_address_t)saved[1];
    mach_vm_size_t size = (mach_vm_size_t)saved[2];
    boolean_t set_maximum = (boolean_t)saved[3];
    vm_prot_t protection = (vm_prot_t)saved[4];
    int caller_errno = errno;
    BOOL outer = shdw_svc_jit_dispatch_enter();

    if(!outer) {
        kern_return_t result = mach_vm_protect((vm_map_t)target, address, size,
                                               set_maximum, protection);
        shdw_svc_jit_dispatch_leave();
        errno = caller_errno;
        saved[0] = (uint64_t)result;
        return -2;
    }

    kern_return_t result = shdw_import_slot_guard(
        YES, (task_t)target, (uint64_t)address, (uint64_t)size, set_maximum,
        protection);
    shdw_svc_jit_transition_t transition = SHDW_SVC_JIT_TRANSITION_NONE;

    if(result == KERN_SUCCESS && target == mach_task_self() && !set_maximum) {
        transition = shdw_svc_jit_protect_before(
            (void *)(uintptr_t)address, (size_t)size, protection);
        result = mach_vm_protect((vm_map_t)target, address, size, set_maximum,
                                 protection);
    } else if(result == KERN_SUCCESS) {
        result = mach_vm_protect((vm_map_t)target, address, size, set_maximum,
                                 protection);
    }

    if(result == KERN_SUCCESS &&
       transition == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER) {
        shdw_svc_jit_protect_after((void *)(uintptr_t)address, (size_t)size,
                                   protection);
    }

    shdw_svc_jit_dispatch_leave();
    errno = caller_errno;
    saved[0] = (uint64_t)result;
    return -2;
}

static int shdw_svc_raw_mach_vm_deallocate(uint64_t *saved) {
    mach_port_name_t target = (mach_port_name_t)saved[0];
    mach_vm_address_t address = (mach_vm_address_t)saved[1];
    mach_vm_size_t size = (mach_vm_size_t)saved[2];
    int caller_errno = errno;

    kern_return_t result = mach_vm_deallocate((vm_map_t)target, address, size);

    if(result == KERN_SUCCESS && target == mach_task_self() && address && size) {
        shdw_svc_jit_untrack_range((void *)(uintptr_t)address, (size_t)size);
    }

    errno = caller_errno;
    saved[0] = (uint64_t)result;
    return -2;
}

static int shdw_svc_apply_policy(int sysno, uint64_t *args,
                                 uint64_t *out_result) {
    uint64_t a0 = args[0], a1 = args[1], a2 = args[2];
    shdw_raw_syscall_category_t cat = shdw_raw_syscall_category(sysno);

    if(cat == SHADW_RAW_CAT_MPROTECT) {
        return shdw_svc_raw_mprotect(a0, a1, a2, out_result);
    }
    if(cat == SHADW_RAW_CAT_MMAP) {
        return shdw_svc_raw_mmap(args, out_result);
    }

    if(cat == SHADW_RAW_CAT_ACCESSX) {
        int error = shdw_svc_accessx((const void*)a0, (size_t)a1, (int*)a2,
                                      (uid_t)args[3]);
        if(error) {
            return error;
        }
        *out_result = 0;
        return -2;
    }

    if(cat == SHADW_RAW_CAT_GUARDEDOPEN) {
        // Inline svc guarded_open_np/dprotected: same external-hidden,
        // ruleset and O_CREAT write policy as the syscall(2) forwarders.
        // Submit "" through the first argument so the kernel's guard argument
        // validation still runs first and the absent-path error shape holds.
        const char* path = (const char*)a0;
        if(!path || !path[0]) {
            return 0;
        }
        int flags = (int)args[3];
        int length = (flags & O_CREAT) ? shdw_at_create_path_length(AT_FDCWD, path) : 0;
        if(length > 0) return 0;
        if(length < 0 || ((flags & O_CREAT) && shdw_detector_c_write_path_denied(path)) ||
           shdw_path_is_external_hidden(path) ||
           [_shadow isCPathRestricted:path]) {
            args[0] = (uint64_t)(uintptr_t)"";
            return 0;
        }
        return 0;
    }

    if(cat == SHADW_RAW_CAT_DIRENT) {
        // Inline getdirentries(64) bypasses the syscall(2) and libc filters.
        // Emulate it from ShadowCore (the internal caller gate forwards) and
        // compact restricted entries with the shared dirent filter, retrying
        // whole-filtered batches, then return the kernel-shaped result through
        // the trampoline's raw-result slot (carry clear, x0 = result).
        int fd = (int)a0;
        char* buf = (char*)a1;
        size_t nbytes = (size_t)a2;
        off_t* basep = (off_t*)(uintptr_t)args[3];
        int caller_errno = errno;
        long result = syscall((int)sysno, fd, buf, nbytes, basep);
        int result_errno = errno;

        if(result > 0 && buf) {
            char dir[PATH_MAX];
            if(fcntl(fd, F_GETPATH, dir) != -1) {
                for(;;) {
                    long filtered = shdw_dirents_filtered(buf, result, dir,
                                                          sysno == SYS_getdirentries);
                    if(filtered > 0) {
                        result = filtered;
                        break;
                    }
                    if(result <= 0) {
                        break;
                    }
                    result = syscall((int)sysno, fd, buf, nbytes, basep);
                    result_errno = errno;
                    if(result <= 0) {
                        break;
                    }
                }
            }
        }

        errno = caller_errno;
        if(result < 0) {
            return result_errno ? result_errno : EIO;
        }
        *out_result = (uint64_t)result;
        return -2;
    }


    // Attrlist classification must validate dirfd and copyin before touching
    // the pathname, and interprets FSOPT_NOFOLLOW_ANY in the shared dispatcher.
    if((int)sysno == SYS_getattrlist || (int)sysno == SYS_setattrlist ||
       (int)sysno == SYS_getattrlistat || (int)sysno == SYS_setattrlistat) {
        BOOL at = (int)sysno == SYS_getattrlistat || (int)sysno == SYS_setattrlistat;
        char path[PATH_MAX];
        if(!shdw_copy_path((const char*)(uintptr_t)(at ? a1 : a0), path) &&
           shdw_is_jb_probe(path)) {
            shdw_detector_detected("svc");
        }
        goto forward;
    }

    if(cat == SHADW_RAW_CAT_PATH || cat == SHADW_RAW_CAT_PATH3I ||
       cat == SHADW_RAW_CAT_PATHOFF) {
        const char* path = (const char*)a0;

        // Invalid access mode is rejected before namei and cannot open the
        // object; preserve that kernel error on inline svc as on syscall(2).
        if((int)sysno == SYS_open_extended && ((int)a1 & O_ACCMODE) == O_ACCMODE)
            return 0;

        if(!path || !path[0]) {
            return 0;
        }

        // Same behavioral tripwire as the libc hooks (SHADOW_TRIP): touching
        // a JB-indicator path via raw svc is detector evidence — escalate.
        if(shdw_is_jb_probe(path)) {
            shdw_detector_detected("svc");
        }

        if((int)sysno == SYS_mkfifo) {
            return shdw_at_path_create_denied(AT_FDCWD, path)
                ? shdw_at_path_mkdir_denied_errno(AT_FDCWD, path) : 0;
        }
        if((int)sysno == SYS_chflags) {
            return shdw_at_path_create_denied(AT_FDCWD, path) ? ENOENT : 0;
        }

        BOOL creates = NO;
        if((int)sysno == SYS_open || (int)sysno == SYS_open_nocancel ||
           (int)sysno == SYS_open_extended || (int)sysno == SYS_open_dprotected_np)
            creates = ((int)a1 & O_CREAT) != 0;
        int length = creates ? shdw_at_create_path_length(AT_FDCWD, path) : 0;
        // Absent operand: the kernel still validates arguments before lookup.
        if(length < 0) {
            args[0] = (uint64_t)(uintptr_t)"";
            return 0;
        }
        if(length > 0) return 0;

        // Same predicate PAIR as the libc/syscall(2) path hooks: the ruleset
        // AND the external-hidden set. A raw svc lookup must not expose an
        // object the wrappers report absent.
        if((int)sysno == SYS_mkdir_extended || (int)sysno == SYS_mkfifo_extended) {
            // A denial takes the shared dispatch: it keeps the kernel's
            // argument validation and maps the absent errno (EROFS).
            if(shdw_at_path_create_denied(AT_FDCWD, path))
                goto forward;
            return 0;
        }

        // Metadata/xattr readers: the shared dispatch resubmits a denial as an
        // absent operand; everything else (overlong names too) runs as issued.
        if((int)sysno == SYS_chmod || (int)sysno == SYS_chown ||
           (int)sysno == SYS_lchown || (int)sysno == SYS_truncate ||
           (int)sysno == SYS_utimes || (int)sysno == SYS_getxattr ||
           (int)sysno == SYS_listxattr || (int)sysno == SYS_setxattr ||
           (int)sysno == SYS_removexattr || (int)sysno == SYS_chmod_extended) {
            if(!shdw_at_path_create_denied(AT_FDCWD, path)) return 0;
            goto forward;
        }

        // Plain mkdir uses the shared create check, including its length gate.
        if((int)sysno == SYS_mkdir) {
            return shdw_at_path_create_denied(AT_FDCWD, path)
                ? shdw_at_path_mkdir_denied_errno(AT_FDCWD, path) : 0;
        }

        BOOL hidden = shdw_path_is_external_hidden(path);

        if(!hidden && ![_shadow isCPathRestricted:path]) {
            return 0;
        }

        if((int)sysno == SYS_open_dprotected_np) {
            args[0] = (uint64_t)(uintptr_t)"";
            return 0;
        }

        // External-hidden objects always answer synthetic ENOENT (the
        // path-rewrite munge would let the real svc resolve the still-present
        // file). Only the ruleset case takes the natural-ENOENT rewrite.
        if(hidden) {
            return ENOENT;
        }

        // Natural-ENOENT rewrite: munge the buffer and let the real svc run.
        size_t moff = shdw_path_munge_offset(path);

        if(shdw_svc_try_rewrite(path, moff, (int)sysno, a1)) {
            return 0;
        }

        return ENOENT;
    }

    if(cat == SHADW_RAW_CAT_AT) {
        const char* path = (const char*)a1;

        if(!path || !path[0]) {
            return 0;
        }

        if(shdw_is_jb_probe(path)) {
            shdw_detector_detected("svc");
        }

        // Same forward as the plain-path metadata lane above.
        if((int)sysno == SYS_fchmodat || (int)sysno == SYS_fchownat) {
            int flags = (int)sysno == SYS_fchmodat ? (int)args[3] : 0;
            if(!shdw_at_metadata_path_denied((int)a0, path, flags)) return 0;
            goto forward;
        }

        BOOL creates = NO;
#ifdef SYS_mkfifoat
        creates |= (int)sysno == SYS_mkfifoat;
#endif
#ifdef SYS_mknodat
        creates |= (int)sysno == SYS_mknodat;
#endif
        if((int)sysno == SYS_openat || (int)sysno == SYS_openat_nocancel)
            creates = ((int)a2 & O_CREAT) != 0;
        int length = creates ? shdw_at_create_path_length((int)a0, path) : 0;
        if(length < 0) {
            if(path[0] == '/') args[0] = (uint64_t)(int64_t)AT_FDCWD;
            args[1] = (uint64_t)(uintptr_t)"";
            return 0;
        }
        if(length > 0) return 0;

        // Same dirfd-aware policy as the syscall(2) dispatch (sets errno on
        // denial; the trampoline ignores errno and synthesizes the raw
        // return instead). mkdirat keeps the kernel's read-only-parent
        // validation error (EROFS) through the shared non-mutating helper.
        if(!((int)sysno == SYS_mkdirat
                 ? shdw_at_path_create_denied((int)a0, path)
                 : (int)sysno == SYS_unlinkat
                     ? shdw_at_path_denied_nofollow_positive((int)a0, path)
                     : shdw_at_path_denied((int)a0, path))) {
            return 0;
        }
        if((int)sysno == SYS_mkdirat ||
           ((int)sysno == SYS_unlinkat && SHDW_IS_DIR_REMOVAL((int)a2))) {
            return shdw_at_path_mkdir_denied_errno((int)a0, path);
        }

        // Natural-ENOENT rewrite (openat flags live in a2, now passed by the
        // trampoline; fstatat/fstatat64 are read-only and safe).
        size_t moff = shdw_path_munge_offset(path);

        if(shdw_path_is_absolute(path)
           && shdw_svc_try_rewrite(path, moff, (int)sysno, a2)) {
            return 0;
        }

        return ENOENT;
    }

    if(cat == SHADW_RAW_CAT_SYMLINKAT) {
        int dirfd = (int)sysno == SYS_symlink ? AT_FDCWD : (int)a1;
        const char* path = (const char*)((int)sysno == SYS_symlink ? a1 : a2);
        if(shdw_at_path_create_denied_nofollow(dirfd, path)) {
            int error = shdw_symlink_target_error((const char*)a0);
            return error ? error : shdw_at_path_mkdir_denied_errno(dirfd, path);
        }
        return 0;
    }

#ifdef SYS_freadlink
    if(cat == SHADW_RAW_CAT_FREADLINK) {
        // Raw freadlink(fd): same fd policy as the syscall(2) dispatch —
        // fresh F_GETPATH, fail open when the fd has no nameable path. The
        // trampoline ignores errno and synthesizes the raw return.
        if(shdw_fd_path_restricted((int)a0)) {
            return ENOENT;
        }
        return 0;
    }
#endif

    if(cat == SHADW_RAW_CAT_KEVENT || cat == SHADW_RAW_CAT_KEVENT64) {
        // Inline-svc kevent(363)/kevent64(369): same EVFILT_PROC-only ESRCH
        // as the libc + syscall(2) hooks. The policy keys on the changelist
        // head. The 64-bit changelist is scanned with
        // its own type (struct kevent64_s layout verified against the SDK
        // sys/event.h: ident u64 @0, filter s16 @8 — 48-byte elements), never
        // as struct kevent. Self-pid and non-PROC filters pass through;
        // unclassifiable pids fail open. The trampoline synthesizes the
        // returned ESRCH with carry set (stock-dead shape).
        const void* changelist = (const void*)a1;
        long nchanges = (long)a2;

        if(changelist && nchanges > 0) {
            pid_t self = getpid();
            long limit = nchanges > SHDW_KEVENT_SCAN_MAX ? SHDW_KEVENT_SCAN_MAX : nchanges;
            BOOL restricted = cat == SHADW_RAW_CAT_KEVENT64
                ? shdw_kevent64_proc_restricted((const struct kevent64_s*)changelist,
                                                (int)limit, self)
                : shdw_kevent_proc_restricted((const struct kevent*)changelist,
                                              (int)limit, self);

            if(restricted) {
                return ESRCH;
            }
        }

        return 0;
    }

    // Every other RawSyscalls.def category (kill, csops, sysctl, proc_info,
    // getattrlistbulk, getfsstat/statfs, rename/link/xattr/fd families, ...)
    // shares the raw syscall dispatch's policy and after-success filters.
    // Route the external inline call through it so no category falls through
    // to an unchecked original svc.
    if(cat == SHADW_RAW_CAT_NONE) {
        return 0;
    }
forward:;
    int forward_errno = 0;
    long forwarded = shdw_svc_raw_forward(sysno, a0, a1, a2, args[3], args[4],
                                          args[5], args[6], args[7], &forward_errno);
    if(forwarded == -1 && forward_errno) {
        return forward_errno;
    }
    *out_result = (uint64_t)forwarded;
    return -2;
}

__attribute__((used, noinline)) static int
shdw_svc_should_deny(uint64_t *saved, uintptr_t caller) {
    uint64_t selector = saved[16];
    // XNU dispatches negative trap selectors separately from BSD syscalls.
    if(!shdw_caller_is_external((const void*)caller)) {
        return 0;
    }
    if((int32_t)selector < 0) {
        switch((int32_t)selector) {
            case -15:
                return shdw_svc_raw_mach_vm_map(saved);
            case -14:
                return shdw_svc_raw_mach_vm_protect(saved);
            case -12:
                return shdw_svc_raw_mach_vm_deallocate(saved);
            default:
                return 0;
        }
    }

    // XNU takes the low 16 bits of the BSD number. With x16 == 0 the number
    // is in x0 and up to eight arguments follow in x1..x8. Keep x0 separate
    // from the argument window: rewrites must not change the selector.
    BOOL indirect = selector == 0;
    return shdw_svc_apply_policy((uint16_t)(indirect ? saved[0] : selector),
                                 saved + indirect, saved);
}

// --- Naked trampolines ------------------------------------------------------
// Save registers in order so the C helper can use a view of the argument
// registers and update the original frame without copying it.
#define SHADW_SVC_RESTORE_REGS \
    "ldp x0, x1, [sp], #16\n" \
    "ldp x2, x3, [sp], #16\n" \
    "ldp x4, x5, [sp], #16\n" \
    "ldp x6, x7, [sp], #16\n" \
    "ldp x8, x9, [sp], #16\n" \
    "ldp x10, x11, [sp], #16\n" \
    "ldp x12, x13, [sp], #16\n" \
    "ldp x14, x15, [sp], #16\n" \
    "ldp x16, x17, [sp], #16\n" \
    "ldp x18, lr, [sp], #16\n"

#define SHADW_SVC_TRAMPOLINE_BODY(CALLER_SLOT) \
    __asm__ volatile( \
        "stp x18, lr, [sp, #-16]!\n" \
        "stp x16, x17, [sp, #-16]!\n" \
        "stp x14, x15, [sp, #-16]!\n" \
        "stp x12, x13, [sp, #-16]!\n" \
        "stp x10, x11, [sp, #-16]!\n" \
        "stp x8, x9, [sp, #-16]!\n" \
        "stp x6, x7, [sp, #-16]!\n" \
        "stp x4, x5, [sp, #-16]!\n" \
        "stp x2, x3, [sp, #-16]!\n" \
        "stp x0, x1, [sp, #-16]!\n" \
        "mov x0, sp\n" \
        "ldr x1, [sp, #" CALLER_SLOT "]\n" \
        "bl _shdw_svc_should_deny\n" \
        "cbz w0, 1f\n" \
        "cmn w0, #2\n" \
        "b.eq 2f\n" \
        /* Synthetic error: x0 = errno, x1 = 0, carry set. */ \
        "uxtw x0, w0\n" \
        "str x0, [sp]\n" \
        "mov x1, #0x20000000\n" \
        "b 3f\n" \
        /* Emulated success: x0 already holds the result, carry clear. */ \
        "2:\n" \
        "mov x1, xzr\n" \
        "3:\n" \
        "msr nzcv, x1\n" \
        "str xzr, [sp, #8]\n" \
        SHADW_SVC_RESTORE_REGS \
        "ret\n" \
        "1:\n" \
        SHADW_SVC_RESTORE_REGS \
        "svc #0x80\n" \
        "ret\n" \
    )

__attribute__((naked, used, noinline)) static void shdw_svc_trampoline_80(void) {
    SHADW_SVC_TRAMPOLINE_BODY("152"); // saved lr
}

// Entry used by the per-site stubs below. Hidden rather than static because
// the stub template is a file-scope asm block and cannot reference a local
// symbol; -fvisibility=hidden keeps it image-local.
__attribute__((naked, used, noinline, visibility("hidden"))) void
shdw_svc_trampoline_stub_entry(void) {
    SHADW_SVC_TRAMPOLINE_BODY("136"); // saved x17, the site address
}

// `ret` (x30). The trampoline has no other return encoding to handle: it only
// ever restores x30 and returns, so a site whose fallthrough is this returns
// through exactly the same register.
#define SHDW_SVC_RET 0xD65F03C0U
#define SHDW_SVC_B 0x14000000U
#define SHDW_SVC_BL 0x94000000U
#define SHDW_SVC_BRANCH_BACK 0x8000000ULL
#define SHDW_SVC_BRANCH_FWD 0x7FFFFFCULL

// One page of far stubs sits within +/-128 MB of the code it serves. Islands
// are hidden from external VM queries like any other patched range.
typedef struct {
    uint8_t *base;
    size_t size;
    size_t used;
    _Atomic BOOL active;
    BOOL map_jit;
    BOOL mach_allocated;
} shdw_svc_jit_island_t;

#define SHDW_SVC_JIT_ISLAND_MAX 64U

static shdw_svc_jit_island_t shdw_svc_jit_islands[SHDW_SVC_JIT_ISLAND_MAX];

typedef void (*shdw_svc_jit_write_protect_fn)(int);
static shdw_svc_jit_write_protect_fn shdw_svc_jit_write_protect;

static shdw_svc_jit_island_t *shdw_svc_island_prepare_near(uintptr_t start,
                                                            uintptr_t end);
static uintptr_t shdw_svc_island_add_stub(shdw_svc_jit_island_t *island,
                                          uintptr_t site, uint32_t insn);
static BOOL shdw_svc_region_executable(uintptr_t addr, size_t size);
static void shdw_svc_island_discard(shdw_svc_jit_island_t *island);
static void shdw_svc_resolve_jit_write_protect(void);
static BOOL shdw_svc_patch_site_to_island(uintptr_t site, uintptr_t stub,
                                          uint32_t original_insn);

static inline BOOL shdw_svc_branch_reaches(uintptr_t from, uintptr_t to) {
    int64_t delta = (int64_t)to - (int64_t)from;
    return delta >= -(int64_t)SHDW_SVC_BRANCH_BACK &&
           delta <= (int64_t)SHDW_SVC_BRANCH_FWD;
}

static BOOL shdw_svc_island_publish(shdw_svc_jit_island_t *island) {
    if(!island ||
       !atomic_load_explicit(&island->active, memory_order_acquire) ||
       !island->base) {
        return NO;
    }

    if(island->map_jit) {
        return shdw_svc_region_executable((uintptr_t)island->base, island->size);
    }

    if(vm_protect(mach_task_self(), (vm_address_t)island->base, island->size,
                  FALSE, VM_PROT_READ | VM_PROT_EXECUTE) != KERN_SUCCESS) {
        return NO;
    }

    return shdw_svc_region_executable((uintptr_t)island->base, island->size);
}

// --- Per-site continuation stubs --------------------------------------------
// A patched site whose fallthrough is not `svc; ret` must resume at site+4,
// and the shared trampoline returns through the address it was entered with.
// BL supplies site+4 but destroys x30 — which is still the enclosing
// function's return address whenever that function is a leaf, and the
// compiler emits exactly that shape for a constant-sysno wrapper:
//
//     svc #0x80 ; cset w8, hs ; csinv x0, x0, xzr, eq ; ret
//
// The enclosing `ret` then uses the clobbered x30 and re-enters the patched
// site, spinning forever inside the caller (measured on device: 100% of a
// core from the syscall, the syscall itself succeeding, no further statement
// in the caller, killed 19.1 s later by the scene-create watchdog).
//
// So those sites are routed with B into a small per-site stub that:
//   * saves the enclosing function's live x30 (and x17, its scratch arg),
//   * sets x17 = the site, so the policy gate still sees app code as the
//     caller (its own bl overwrites lr),
//   * calls the trampoline, which emulates or permits the syscall, preserving
//     every register and the carry flag the caller expects,
//   * restores x30/x17 and branches to site+4 with the result intact.
// The stub body is a template; only the bl displacement and the two literal
// words (site, site+4) differ per site.
// The literal loads use local labels: a pc-relative ldr cannot carry a
// global-symbol fixup (arm64e rejects it outright). The slot symbols exist
// only so the C side can compute template-relative offsets, so they are
// private_extern — nothing leaks into the exported surface.
__asm__(
    ".text\n"
    ".p2align 2\n"
    ".private_extern _shdw_svc_stub_template\n"
    ".private_extern _shdw_svc_stub_template_bl\n"
    ".private_extern _shdw_svc_stub_template_site\n"
    ".private_extern _shdw_svc_stub_template_ret\n"
    ".private_extern _shdw_svc_stub_template_end\n"
    "_shdw_svc_stub_template:\n"
    "stp x30, x17, [sp, #-16]!\n"
    "ldr x17, 1f\n"
    "_shdw_svc_stub_template_bl:\n"
    "bl _shdw_svc_trampoline_stub_entry\n"
    "ldp x30, x17, [sp], #16\n"
    "_shdw_svc_stub_template_ret:\n"
    "b 2f\n"
    "_shdw_svc_stub_template_site:\n"
    "1:\n"
    ".quad 0\n"
    "2:\n"
    "_shdw_svc_stub_template_end:\n"
);

extern const uint8_t shdw_svc_stub_template[]
    __attribute__((visibility("hidden")));
extern const uint8_t shdw_svc_stub_template_bl[]
    __attribute__((visibility("hidden")));
extern const uint8_t shdw_svc_stub_template_site[]
    __attribute__((visibility("hidden")));
extern const uint8_t shdw_svc_stub_template_ret[]
    __attribute__((visibility("hidden")));
extern const uint8_t shdw_svc_stub_template_end[]
    __attribute__((visibility("hidden")));
extern void shdw_svc_trampoline_stub_entry(void);

// --- JIT stub islands -------------------------------------------------------
// JIT ranges usually sit outside the +/-128 MB reach of the static stub pool
// and the shared trampoline. A page mapped near the range holds one small
// veneer per svc site: save the caller's x30/x17, pass the site as x17 for the
// policy gate, call the shared trampoline indirectly, restore, and branch to
// site+4. No code is restored on return; the site's fallthrough executes
// normally. The literals let the same template serve any far site.
__asm__(
    ".text\n"
    ".p2align 2\n"
    ".private_extern _shdw_svc_far_stub_template\n"
    ".private_extern _shdw_svc_far_stub_template_branch\n"
    ".private_extern _shdw_svc_far_stub_template_site\n"
    ".private_extern _shdw_svc_far_stub_template_target\n"
    ".private_extern _shdw_svc_far_stub_template_insn\n"
    ".private_extern _shdw_svc_far_stub_template_end\n"
    "_shdw_svc_far_stub_template:\n"
    "stp x30, x17, [sp, #-16]!\n"
    "ldr x17, 1f\n"
    "ldr x30, 2f\n"
    "blr x30\n"
    "ldp x30, x17, [sp], #16\n"
    "_shdw_svc_far_stub_template_branch:\n"
    "b 3f\n"
    "1:\n"
    "_shdw_svc_far_stub_template_site:\n"
    ".quad 0\n"
    "2:\n"
    "_shdw_svc_far_stub_template_target:\n"
    ".quad 0\n"
    "3:\n"
    "_shdw_svc_far_stub_template_insn:\n"
    ".quad 0\n"
    "_shdw_svc_far_stub_template_end:\n"
);

extern const uint8_t shdw_svc_far_stub_template[]
    __attribute__((visibility("hidden")));
extern const uint8_t shdw_svc_far_stub_template_branch[]
    __attribute__((visibility("hidden")));
extern const uint8_t shdw_svc_far_stub_template_site[]
    __attribute__((visibility("hidden")));
extern const uint8_t shdw_svc_far_stub_template_target[]
    __attribute__((visibility("hidden")));
extern const uint8_t shdw_svc_far_stub_template_insn[]
    __attribute__((visibility("hidden")));
extern const uint8_t shdw_svc_far_stub_template_end[]
    __attribute__((visibility("hidden")));

// arm64e function pointers are authenticated on load; the island literal is
// executed with a plain blr, so store the stripped address.
static inline uintptr_t shdw_svc_stripped_code_pointer(const void *pointer) {
#if __has_feature(ptrauth_calls)
    return (uintptr_t)__builtin_ptrauth_strip(pointer, 0);
#else
    return (uintptr_t)pointer;
#endif
}

// The stub pool is a static, all-zero array in this image's own __TEXT, not a
// fresh mapping. Placement is then deterministic (no address hunting under
// ASLR), the stub's bl to the trampoline is always in range, and no
// executable-anonymous mapping is required — a refused RWX/RX transition on
// anonymous memory was an explicit way to lose interception. Its pages are
// made writable with the same VM_PROT_COPY dance the site patch uses, which
// also means the whole pool is written under the scan's stop-the-world cover
// (see shdw_svc_patch_memory), never by reopening a page other threads may be
// executing stubs from.
#define SHDW_SVC_STUB_ARENA_BYTES (64U * 1024U)

__attribute__((section("__TEXT,__svcstub"), used, aligned(8)))
static uint8_t shdw_svc_stub_arena[SHDW_SVC_STUB_ARENA_BYTES];

static size_t shdw_svc_stub_used;
static _Atomic uint32_t shdw_svc_stub_placed;
static _Atomic uint32_t shdw_svc_stub_skipped;
static _Atomic uint32_t shdw_svc_jit_skipped;
static _Atomic BOOL shdw_svc_jit_transitions_enabled;

// Observable from outside for exactly one reason: when a stub cannot be handed
// out the site is left a native svc, i.e. interception is silently lost unless
// somebody can see it. NSLog is a no-op in release builds, so a run that loses
// raw-svc coverage used to look identical to a healthy one.
uint32_t SHDWSVCPatchStubPlacements(void) {
    return atomic_load_explicit(&shdw_svc_stub_placed, memory_order_relaxed);
}

uint32_t SHDWSVCPatchStubSkips(void) {
    return atomic_load_explicit(&shdw_svc_stub_skipped, memory_order_relaxed);
}

uint32_t SHDWSVCPatchJitSkips(void) {
    return atomic_load_explicit(&shdw_svc_jit_skipped, memory_order_relaxed);
}

static BOOL shdw_svc_stub_arena_protect(BOOL writable) {
    vm_prot_t prot = writable
                         ? (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)
                         : (VM_PROT_READ | VM_PROT_EXECUTE);
    kern_return_t kr = vm_protect(mach_task_self(),
                                  (vm_address_t)shdw_svc_stub_arena,
                                  (vm_size_t)SHDW_SVC_STUB_ARENA_BYTES, FALSE, prot);

    if(kr != KERN_SUCCESS && writable) {
        kr = vm_protect(mach_task_self(), (vm_address_t)shdw_svc_stub_arena,
                        (vm_size_t)SHDW_SVC_STUB_ARENA_BYTES, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE);
    }

    return kr == KERN_SUCCESS;
}

// Called with the other threads suspended (see shdw_svc_patch_memory).
static BOOL shdw_svc_stub_arena_open(void) {
    return shdw_svc_stub_arena_protect(YES);
}

static void shdw_svc_stub_arena_close(void) {
    if(!shdw_svc_stub_arena_protect(NO)) {
        // Existing branches may already point into this arena. Do not
        // resume suspended threads with their code pages non-executable.
        __builtin_trap();
    }
}

// Build (or reuse semantics aside, one stub per site) the continuation stub
// for one site. Returns 0 when the pool cannot be placed.
static uintptr_t shdw_svc_stub_for_site(uintptr_t site) {
    size_t size = (size_t)(shdw_svc_stub_template_end - shdw_svc_stub_template);
    size = (size + 7U) & ~(size_t)7U;

    if(shdw_svc_stub_used > SHDW_SVC_STUB_ARENA_BYTES ||
       size > SHDW_SVC_STUB_ARENA_BYTES - shdw_svc_stub_used) {
        return 0;
    }

    uintptr_t slot = (uintptr_t)&shdw_svc_stub_arena[shdw_svc_stub_used];
    size_t off_bl = (size_t)(shdw_svc_stub_template_bl - shdw_svc_stub_template);
    size_t off_site = (size_t)(shdw_svc_stub_template_site - shdw_svc_stub_template);
    size_t off_ret = (size_t)(shdw_svc_stub_template_ret - shdw_svc_stub_template);

    uintptr_t bl_site = slot + off_bl;
    uintptr_t ret_site = slot + off_ret;

    // The tail branches straight to site+4 with its displacement fixed up per
    // copy. Reaching the continuation through a hardcoded word plus
    // `ldr x16; br x16` also worked, but it left x16 — the syscall-number
    // register the site just loaded, the one register a site always sets —
    // holding an address after the site, where a native svc leaves it alone.
    if(!shdw_svc_branch_reaches(site, slot) ||
       !shdw_svc_branch_reaches(bl_site,
                                (uintptr_t)shdw_svc_trampoline_stub_entry) ||
       !shdw_svc_branch_reaches(ret_site, site + 4)) {
        return 0;
    }

    int64_t bl_delta = (int64_t)(uintptr_t)shdw_svc_trampoline_stub_entry - (int64_t)bl_site;
    int64_t ret_delta = (int64_t)(site + 4) - (int64_t)ret_site;

    shdw_svc_stub_used += size;
    memcpy((void*)slot, shdw_svc_stub_template,
           (size_t)(shdw_svc_stub_template_end - shdw_svc_stub_template));
    *(uint64_t*)((uint8_t*)slot + off_site) = (uint64_t)site;
    *(uint32_t*)bl_site = SHDW_SVC_BL | ((uint32_t)(bl_delta >> 2) & 0x3FFFFFFu);
    *(uint32_t*)ret_site = SHDW_SVC_B | ((uint32_t)(ret_delta >> 2) & 0x3FFFFFFu);
    sys_icache_invalidate((void*)slot, size);
    atomic_fetch_add_explicit(&shdw_svc_stub_placed, 1, memory_order_relaxed);

    return slot;
}

// --- Scanner ----------------------------------------------------------------

#define SHDW_SVC_OPCODE_MASK 0xFFE0001FU
#define SHDW_SVC_OPCODE      0xD4000001U

static inline BOOL shdw_svc_is_instruction(uint32_t insn) {
    return (insn & SHDW_SVC_OPCODE_MASK) == SHDW_SVC_OPCODE;
}

// Constant-x16 recovery for one svc site: scans back at most 6 instructions
// for the movz w16/x16,#imm that establishes the syscall number (the
// compiler idiom for a constant-sysno wrapper: mov plastered just above the
// svc, verified across the harness + detector images). Returns the number,
// or -1 when x16 is dynamic (mov x16,xN, ldr, movk-first, ...) or not found
// within the window. Reads only inside [words, words+nwords).
static long shdw_svc_site_const_sysno(const uint32_t* words, size_t nwords, size_t w) {
    for(int back = 1; back <= 6; back++) {
        if((size_t)back > w) {
            return -1;
        }

        uint32_t insn = words[w - back];

        // movz w16,#imm16 / movz x16,#imm16 (any hw shift): the value is the
        // full shifted immediate — a shifted 26 stays 26 only when the
        // upper chunks are zero, which the shift math below captures.
        if((insn & 0xFFE0001F) == 0x52800010 || (insn & 0xFFE0001F) == 0xD2800010) {
            uint32_t hw = (insn >> 21) & 0x3;
            uint64_t val = (uint64_t)((insn >> 5) & 0xFFFF) << (hw * 16);
            return (long)val;
        }

        // movk w16/x16 first: the low chunk came from elsewhere (or a movz
        // outside the window) — value unknown at patch time.
        if((insn & 0xFFE0001F) == 0x72800010 || (insn & 0xFFE0001F) == 0xF2800010) {
            return -1;
        }
    }

    return -1;
}

// Images that must never be patched (see the file header: recursion safety
// and trampoline self-protection).
static BOOL shdw_svc_path_is_shared_cache(const char* path) {
    if(!path || !path[0]) {
        return YES;
    }
    if(strstr(path, "dyld_shared_cache") != NULL) {
        return YES;
    }
    return strncmp(path, "/System/", 8) == 0 ||
           strncmp(path, "/usr/", 5) == 0;
}

static BOOL shdw_svc_range_in_shared_cache(uintptr_t addr, size_t size) {
    if(!size || addr > UINTPTR_MAX - size) {
        return YES;
    }

#if defined(__APPLE__)
    if(_dyld_get_shared_cache_range) {
        size_t length = 0;
        const void* base = _dyld_get_shared_cache_range(&length);

        if(!base || !length) {
            return NO;
        }

        uintptr_t start = (uintptr_t)base;
        if(start > UINTPTR_MAX - length) {
            return YES;
        }

        uintptr_t end = start + length;
        return addr < end && addr + size > start;
    }

    if(proc_regionfilename) {
        char path[PATH_MAX];
        int length = proc_regionfilename(getpid(), (uint64_t)addr, path,
                                         sizeof(path));

        if(length <= 0) {
            return YES;
        }
        path[sizeof(path) - 1] = '\0';
        return shdw_svc_path_is_shared_cache(path);
    }
#endif
    // No cache-range API and no region-path fallback: refuse file-backed
    // admission rather than risk patching a shared-cache mapping.
    return YES;
}

static BOOL shdw_svc_shared_cache_range_known(void) {
#if defined(__APPLE__)
    if(_dyld_get_shared_cache_range) {
        size_t length = 0;
        return _dyld_get_shared_cache_range(&length) != NULL && length != 0;
    }
    return proc_regionfilename != NULL;
#else
    return NO;
#endif
}

static void shdw_svc_dispose_object(mach_port_t* object_name);

static BOOL shdw_svc_file_backed_is_private(uintptr_t region_start,
                                            size_t region_size) {
    vm_address_t query = (vm_address_t)region_start;
    vm_size_t query_size = 0;
    vm_region_extended_info_data_t info;
    mach_msg_type_number_t info_count = VM_REGION_EXTENDED_INFO_COUNT;
    mach_port_t object_name = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(
        mach_task_self(), &query, &query_size, VM_REGION_EXTENDED_INFO,
        (vm_region_info_t)&info, &info_count, &object_name);

    shdw_svc_dispose_object(&object_name);

    if(kr != KERN_SUCCESS || (uintptr_t)query != region_start ||
       (size_t)query_size != region_size) {
        return NO;
    }

    return info.share_mode == SM_PRIVATE || info.share_mode == SM_COW;
}

static BOOL shdw_svc_image_in_shared_cache(const struct mach_header* mh) {
    if(!mh) {
        return YES;
    }

    size_t length = 0;
    const void* base = NULL;
#if defined(__APPLE__)
    if(_dyld_get_shared_cache_range) {
        base = _dyld_get_shared_cache_range(&length);
    } else {
        // iOS 9/10 fallback: no range API. Shared-cache images live under
        // the canonical system roots on those releases; jailbreak/app paths
        // remain admitted by the dynamic checks in the caller.
        for(uint32_t i = 0; i < _dyld_image_count(); i++) {
            if(_dyld_get_image_header(i) == mh) {
                const char* path = _dyld_get_image_name(i);
                return path && (strncmp(path, "/System/", 8) == 0 ||
                                strncmp(path, "/usr/", 5) == 0);
            }
        }
        return NO;
    }
#else
    base = _dyld_get_shared_cache_range(&length);
#endif
    if(!base || !length) {
        return NO;
    }

    uintptr_t start = (uintptr_t)base;
    if(start > UINTPTR_MAX - length) {
        return NO;
    }

    uintptr_t address = (uintptr_t)mh;
    return address >= start && address < start + length;
}

// The main executable's image name is the canonical app location on every
// jailbreak layout (rootful, rootless, roothide). Deriving the bundle root
// from dyld also avoids NSBundle's /var/jb alias and any vendor path lists.
// Image 0 is not necessarily the app under systemhook injection, so resolve
// the main executable header through dyld rather than assuming index 0.
static const struct mach_header* shdw_svc_prog_header(void) {
#if defined(__APPLE__)
    return (const struct mach_header*)_NSGetMachExecuteHeader();
#else
    return _dyld_get_image_header(0);
#endif
}

static const char* shdw_svc_prog_path(const struct mach_header* header) {
    if(header) {
        for(uint32_t i = 0; i < _dyld_image_count(); i++) {
            if(_dyld_get_image_header(i) == header) {
                return _dyld_get_image_name(i);
            }
        }
    }
    return _dyld_get_image_name(0);
}

static BOOL shdw_svc_path_in_main_bundle(const char* path) {
    static char root[1024];
    static size_t root_length;
    static BOOL initialized = NO;

    if(!initialized) {
        const char* main_path = shdw_svc_prog_path(shdw_svc_prog_header());
        if(main_path && main_path[0] == '/' &&
           strlen(main_path) < sizeof(root)) {
            strcpy(root, main_path);
            char* slash = strrchr(root, '/');
            if(slash && slash != root) {
                *slash = '\0';
                size_t bundle_end = 0;
                char* component = root + 1;
                while(*component) {
                    char* next = strchr(component, '/');
                    size_t component_length = next
                        ? (size_t)(next - component) : strlen(component);
                    if(component_length >= 4 &&
                       strncmp(component + component_length - 4, ".app", 4) == 0) {
                        bundle_end = (size_t)(component + component_length - root);
                    }
                    if(!next) {
                        break;
                    }
                    component = next + 1;
                }
                if(bundle_end) {
                    root[bundle_end] = '\0';
                }
                root_length = strlen(root);
            }
        }
        initialized = YES;
    }

    if(!path || !root_length) {
        return NO;
    }

    return strncmp(path, root, root_length) == 0 &&
           (path[root_length] == '\0' || path[root_length] == '/');
}

static const char* shdw_svc_path_basename(const char* path) {
    if(!path) {
        return NULL;
    }
    const char* slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static BOOL shdw_svc_dependency_matches_path(const char* dependency,
                                             const char* path) {
    if(!dependency || !path || !dependency[0] || !path[0]) {
        return NO;
    }
    if(strcmp(dependency, path) == 0) {
        return YES;
    }

    const char* relative = dependency;
    if(strncmp(relative, "@rpath/", 7) == 0) {
        relative += 7;
    } else if(strncmp(relative, "@loader_path/", 13) == 0) {
        relative += 13;
    } else if(strncmp(relative, "@executable_path/", 17) == 0) {
        relative += 17;
    }

    size_t relative_length = strlen(relative);
    size_t path_length = strlen(path);
    if(relative_length && path_length > relative_length &&
       path[path_length - relative_length - 1] == '/' &&
       strcmp(path + path_length - relative_length, relative) == 0) {
        return YES;
    }

    const char* dependency_base = shdw_svc_path_basename(dependency);
    const char* path_base = shdw_svc_path_basename(path);
    return dependency_base && path_base && dependency_base[0] &&
           path_base[0] && strcmp(dependency_base, path_base) == 0;
}

static BOOL shdw_svc_image_declared_by_main(const char* path) {
    if(!path || !path[0]) {
        return NO;
    }

    const struct mach_header* main_header = shdw_svc_prog_header();
    if(!main_header || main_header->magic != MH_MAGIC_64) {
        return NO;
    }

    const uint8_t* cursor =
        (const uint8_t*)main_header + sizeof(struct mach_header_64);
    for(uint32_t i = 0; i < main_header->ncmds; i++) {
        const struct load_command* command = (const struct load_command*)cursor;
        if(command->cmdsize < sizeof(struct load_command)) {
            break;
        }

        switch(command->cmd) {
        case 0x0cU:  // LC_LOAD_DYLIB
        case 0x20U:  // LC_LAZY_LOAD_DYLIB
        case 0x80000018U:  // LC_LOAD_WEAK_DYLIB
        case 0x8000001fU:  // LC_REEXPORT_DYLIB
        case 0x80000023U:  // LC_LOAD_UPWARD_DYLIB
            if(command->cmdsize >= 12) {
                uint32_t name_offset = 0;
                memcpy(&name_offset, cursor + 8, sizeof(name_offset));
                if(name_offset >= 12 && name_offset < command->cmdsize) {
                    const char* name = (const char*)(cursor + name_offset);
                    size_t max_length = command->cmdsize - name_offset;
                    if(memchr(name, '\0', max_length) &&
                       shdw_svc_dependency_matches_path(name, path)) {
                        return YES;
                    }
                }
            }
            break;
        default:
            break;
        }

        cursor += command->cmdsize;
    }

    return NO;
}

static BOOL shdw_svc_skip_image(const struct mach_header* mh, const char* path,
                                BOOL replaying) {
    if(!mh || shdw_svc_image_in_shared_cache(mh)) {
        return YES;
    }

    if(path && path[0]) {
        if(shdw_is_shadow_runtime_image(path)) {
            return YES;
        }

        if(shdw_svc_path_in_main_bundle(path)) {
            return NO;
        }

        if(replaying && shdw_svc_image_declared_by_main(path)) {
            return NO;
        }
    }

    // Images already loaded when Shadow starts are platform or launch-chain
    // code. Later images are app/detector code, wherever the jailbreak keeps
    // them; only shared-cache and Shadow images remain excluded above.
    return replaying;
}

// Redirects one image svc site to the canonical trampoline. Idempotent: a
// patched site is a b/bl instruction, so a re-scan never matches it.
static _Atomic BOOL shdw_svc_far_site_seen = NO;


// Sites whose fallthrough is `ret` are entered with B: x30 survives into the
// trampoline, whose own `ret` lands where the app's `ret` would have gone.
// Every other site needs to resume at site+4, which BL would buy by
// destroying x30 — live whenever the enclosing function is a leaf (see the
// stub block above). Those sites go through a per-site stub instead, also
// reached with B, so no patched site ever clobbers x30.
typedef enum {
    SHDW_SVC_TRY_PATCHED = 0,
    SHDW_SVC_TRY_ISLAND,
    SHDW_SVC_TRY_FAILED
} shdw_svc_try_result_t;

static BOOL shdw_svc_site_needs_stub(uint32_t fallthrough) {
    return fallthrough != SHDW_SVC_RET;
}

static shdw_svc_try_result_t shdw_svc_try_patch_site(uintptr_t site,
                                                     uint32_t insn,
                                                     uint32_t fallthrough) {
    uintptr_t target = 0;

    if(!shdw_svc_is_instruction(insn)) {
        return SHDW_SVC_TRY_FAILED;
    }

    target = (uintptr_t)shdw_svc_trampoline_80;

    if(shdw_svc_site_needs_stub(fallthrough)) {
        // Never BL: see shdw_svc_site_needs_stub. A site whose stub cannot be
        // placed stays a native svc rather than risking a clobbered x30.
        target = shdw_svc_stub_for_site(site);

        if(!target) {
            return SHDW_SVC_TRY_ISLAND;
        }
    }

    if(!shdw_svc_branch_reaches(site, target)) {
        return SHDW_SVC_TRY_ISLAND;
    }

    int64_t delta = (int64_t)target - (int64_t)site;
    *(uint32_t*)site = SHDW_SVC_B | ((uint32_t)(delta >> 2) & 0x3FFFFFFu);
    sys_icache_invalidate((void*)site, 4);
    return SHDW_SVC_TRY_PATCHED;
}

// All image callbacks converge here. The recursive lock handles an unusual
// same-thread callback without deadlocking; nested stop/resume pairs preserve
// the outer suspension counts.
static pthread_mutex_t shdw_svc_patch_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER;

static BOOL shdw_svc_addr_in_data(uintptr_t address,
                                  const struct data_in_code_entry *entries,
                                  size_t count, uintptr_t origin) {
    if(!entries || !count) {
        return NO;
    }

    for(size_t i = 0; i < count; i++) {
        uint64_t start = (uint64_t)origin + entries[i].offset;
        uint64_t end = start + entries[i].length;

        if(start < origin || end < start) {
            continue;
        }
        if((uint64_t)address >= start && (uint64_t)address < end) {
            return YES;
        }
    }

    return NO;
}

static size_t shdw_svc_range_site_count(uintptr_t addr, size_t size,
                                        const struct data_in_code_entry *data,
                                        size_t data_count, uintptr_t data_origin) {
    if(size < 4 || addr > UINTPTR_MAX - size) {
        return 0;
    }

    const uint32_t* words = (const uint32_t*)addr;
    size_t nwords = size / 4;
    size_t count = 0;

    for(size_t w = 0; w < nwords; w++) {
        if(shdw_svc_is_instruction(words[w]) &&
           !shdw_svc_addr_in_data(addr + w * sizeof(uint32_t), data, data_count,
                                  data_origin)) {
            count++;
        }
    }

    return count;
}

static BOOL shdw_svc_section_reaches_static(uintptr_t addr, size_t size) {
    if(size < 4 || addr > UINTPTR_MAX - size) {
        return NO;
    }

    uintptr_t first = addr;
    uintptr_t last = addr + size - 4;
    const uintptr_t targets[] = {
        (uintptr_t)shdw_svc_stub_arena,
        (uintptr_t)shdw_svc_stub_arena + SHDW_SVC_STUB_ARENA_BYTES - 4,
        (uintptr_t)shdw_svc_trampoline_80,
    };

    for(size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        if(!shdw_svc_branch_reaches(first, targets[i]) ||
           !shdw_svc_branch_reaches(last, targets[i])) {
            return NO;
        }
    }

    return YES;
}

static size_t shdw_svc_static_stub_stride(void) {
    size_t bytes = (size_t)(shdw_svc_stub_template_end - shdw_svc_stub_template);
    return (bytes + 7U) & ~(size_t)7U;
}

static void shdw_svc_dispose_thread_list(thread_act_array_t threads,
                                         mach_msg_type_number_t count,
                                         mach_port_t current) {
    for(mach_msg_type_number_t i = 0; i < count; i++) {
        mach_port_deallocate(mach_task_self(), threads[i]);
    }

    vm_deallocate(mach_task_self(), (vm_address_t)threads,
                  (vm_size_t)count * sizeof(thread_t));

    if(current != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), current);
    }
}

static void shdw_svc_dispose_object(mach_port_t* object_name) {
    if(object_name && *object_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), *object_name);
        *object_name = MACH_PORT_NULL;
    }
}

// Suspend exactly the threads whose thread_suspend call succeeded. This
// avoids accidentally decrementing a pre-existing suspend count if a thread
// exits between task_threads() and the loop.
static BOOL shdw_svc_suspend_others(thread_act_array_t* threads_out,
                                    mach_msg_type_number_t* count_out,
                                    mach_port_t* current_out) {
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    mach_port_t current = mach_thread_self();

    if(current == MACH_PORT_NULL) {
        return NO;
    }

    kern_return_t kr = task_threads(mach_task_self(), &threads, &count);

    if(kr != KERN_SUCCESS || !threads) {
        if(threads) {
            shdw_svc_dispose_thread_list(threads, count, current);
        } else {
            mach_port_deallocate(mach_task_self(), current);
        }

        return NO;
    }

    mach_msg_type_number_t suspended_through = 0;

    for(; suspended_through < count; suspended_through++) {
        if(threads[suspended_through] == current) {
            continue;
        }

        if(thread_suspend(threads[suspended_through]) != KERN_SUCCESS) {
            for(mach_msg_type_number_t i = 0; i < suspended_through; i++) {
                if(threads[i] != current) {
                    thread_resume(threads[i]);
                }
            }

            shdw_svc_dispose_thread_list(threads, count, current);
            return NO;
        }
    }

    *threads_out = threads;
    *count_out = count;
    *current_out = current;
    return YES;
}

static void shdw_svc_resume_others(thread_act_array_t threads,
                                   mach_msg_type_number_t count,
                                   mach_port_t current) {
    for(mach_msg_type_number_t i = 0; i < count; i++) {
        if(threads[i] != current) {
            thread_resume(threads[i]);
        }
    }
}

// Patch one instruction section. VM protections operate on the enclosing
// pages, but only instructions within the section are examined or rewritten.
static void shdw_svc_patch_memory(uintptr_t addr, size_t scan_size,
                                  const struct data_in_code_entry *data,
                                  size_t data_count, uintptr_t data_origin,
                                  const char* where) {
    size_t site_count = shdw_svc_range_site_count(addr, scan_size, data,
                                                   data_count, data_origin);

    if(!site_count) {
        return;
    }

    pthread_mutex_lock(&shdw_svc_patch_lock);

    // Another scanner may have patched the site while this caller waited.
    site_count = shdw_svc_range_site_count(addr, scan_size, data,
                                           data_count, data_origin);

    if(!site_count) {
        pthread_mutex_unlock(&shdw_svc_patch_lock);
        return;
    }

    enum { SHDW_SVC_SECTION_ISLANDS = 32 };
    shdw_svc_jit_island_t *islands[SHDW_SVC_SECTION_ISLANDS] = {0};
    size_t island_count = 0;
    size_t stride = shdw_svc_static_stub_stride();
    size_t available = (shdw_svc_stub_used <= SHDW_SVC_STUB_ARENA_BYTES)
        ? (SHDW_SVC_STUB_ARENA_BYTES - shdw_svc_stub_used) / stride : 0;
    BOOL needs_island = !shdw_svc_section_reaches_static(addr, scan_size) ||
                        site_count > available;

    if(needs_island && addr <= UINTPTR_MAX - scan_size) {
        shdw_svc_jit_island_t *island = shdw_svc_island_prepare_near(addr, addr + scan_size);

        if(island && island->map_jit) {
            shdw_svc_resolve_jit_write_protect();

            if(!shdw_svc_jit_write_protect) {
                shdw_svc_island_discard(island);
                island = NULL;
            }
        }

        if(island) {
            islands[island_count++] = island;
        }
    }

    thread_act_array_t threads = NULL;
    mach_msg_type_number_t thread_count = 0;
    mach_port_t current = MACH_PORT_NULL;

    if(!shdw_svc_suspend_others(&threads, &thread_count, &current)) {
        for(size_t i = 0; i < island_count; i++) {
            shdw_svc_island_discard(islands[i]);
        }
        pthread_mutex_unlock(&shdw_svc_patch_lock);
        return;
    }

    vm_region_basic_info_data_64_t current_info;
    mach_msg_type_number_t current_info_count = VM_REGION_BASIC_INFO_COUNT_64;
    vm_address_t current_region = addr;
    vm_size_t current_region_size = 0;
    mach_port_t current_object = MACH_PORT_NULL;

    kern_return_t current_kr = vm_region_64(mach_task_self(), &current_region,
                                            &current_region_size,
                                            VM_REGION_BASIC_INFO_64,
                                            (vm_region_info_t)&current_info,
                                            &current_info_count, &current_object);

    if(current_object != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), current_object);
    }

    const vm_prot_t rx = VM_PROT_READ | VM_PROT_EXECUTE;
    if(current_kr != KERN_SUCCESS || current_region > addr ||
       (current_info.protection & rx) != rx) {
        for(size_t i = 0; i < island_count; i++) {
            shdw_svc_island_discard(islands[i]);
        }
        shdw_svc_resume_others(threads, thread_count, current);
        shdw_svc_dispose_thread_list(threads, thread_count, current);
        pthread_mutex_unlock(&shdw_svc_patch_lock);
        return;
    }

    // Code-signed text's max_protection is r-x, so a plain vm_protect
    // READ|WRITE is denied (KERN_PROTECTION_FAILURE) — the same wall dyld.x's
    // load-command rewrite hits. Request VM_PROT_COPY, which forces a private
    // copy-on-write mapping and raises max_protection to include WRITE; only
    // the written site pages materialize, the rest stay shared. Falls back
    // to plain RW on kernels that reject COPY here; fail-soft either way.
    BOOL protected_for_write = vm_protect(mach_task_self(), addr, scan_size,
                                          FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS;

    if(!protected_for_write) {
        protected_for_write = vm_protect(mach_task_self(), addr, scan_size,
                                         FALSE, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS;
    }

    BOOL restore_failed = NO;
    BOOL arena_open = NO;
    BOOL write_protect_toggled = NO;
    uint32_t island_patched = 0;
    uint32_t local_skips = 0;
    uint32_t island_stubs = 0;

    if(protected_for_write) {
        uint32_t* words = (uint32_t*)addr;
        size_t nwords = scan_size / 4;

        if(island_count && islands[0]->map_jit) {
            shdw_svc_jit_write_protect(0);
            write_protect_toggled = YES;
        }
        shdw_svc_jit_island_t *island = island_count ? islands[island_count - 1] : NULL;

        // Stubs are written while every other thread is stopped, and the pool
        // goes back to RX before they resume: a thread already executing a
        // stub can never see its page turn writable.
        arena_open = shdw_svc_stub_arena_open();

        for(size_t w = 0; w < nwords; w++) {
            uint32_t insn = words[w];

            if(!shdw_svc_is_instruction(insn)) {
                continue;
            }

            uintptr_t site = addr + w * sizeof(uint32_t);

            if(shdw_svc_addr_in_data(site, data, data_count, data_origin)) {
                continue;
            }

            // Never redirect a constant-x16 ptrace site. The svc helper
            // can only allow a ptrace call or synthesize an errno — it
            // cannot neutralize PT_DENY_ATTACH the way the syscall(2)
            // dispatch does — and redirecting an early anti-debug
            // initializer's deny_attach through the trampoline hangs
            // process init (measured iPhone7/iOS 15.8.3: init stalls
            // with the main binary's deny_attach site redirected,
            // completes with it left alone). Leaving the site also
            // matches every prior build's behavior (the helper never
            // policed PTRACE). Register-x16 sites always patch: their
            // number is unknowable statically and the kevent probe path
            // is one of them.
            if(shdw_svc_site_const_sysno(words, nwords, w) == SYS_ptrace) {
                continue;
            }

            // The instruction after the site decides the route: a
            // following `ret` returns through the x30 the site saw, so the
            // shared trampoline can be entered with B. Anything else has to
            // resume at site+4 and goes through a per-site stub, because BL
            // would destroy an x30 that a leaf enclosing function still
            // needs (svc_patch_try_patch_site documents the spin that
            // caused on device).
            uint32_t fallthrough = (w + 1 < nwords) ? words[w + 1] : 0;
            shdw_svc_try_result_t result = SHDW_SVC_TRY_ISLAND;

            if(arena_open) {
                result = shdw_svc_try_patch_site(site, insn, fallthrough);
            }

            if(result == SHDW_SVC_TRY_PATCHED) {
                continue;
            }
            if(result == SHDW_SVC_TRY_FAILED) {
                local_skips++;
                continue;
            }
            if(island && shdw_svc_island_add_stub(island, site, insn)) {
                island_stubs++;
                continue;
            }

            if(island_count < SHDW_SVC_SECTION_ISLANDS &&
               addr <= UINTPTR_MAX - scan_size) {
                shdw_svc_jit_island_t *next =
                    shdw_svc_island_prepare_near(addr, addr + scan_size);
                if(next && next->map_jit) {
                    shdw_svc_resolve_jit_write_protect();
                    if(!shdw_svc_jit_write_protect) {
                        shdw_svc_island_discard(next);
                        next = NULL;
                    } else if(!write_protect_toggled) {
                        shdw_svc_jit_write_protect(0);
                        write_protect_toggled = YES;
                    }
                }
                if(next && shdw_svc_island_add_stub(next, site, insn)) {
                    islands[island_count++] = next;
                    island = next;
                    island_stubs++;
                    continue;
                }
                if(next) {
                    shdw_svc_island_discard(next);
                }
            }

            local_skips++;
            atomic_store_explicit(&shdw_svc_far_site_seen, YES,
                                  memory_order_relaxed);
        }

        if(arena_open) {
            shdw_svc_stub_arena_close();
        }

        if(write_protect_toggled) {
            shdw_svc_jit_write_protect(1);
            write_protect_toggled = NO;
        }

        if(island_count && island_stubs) {
            BOOL published = YES;
            for(size_t i = 0; i < island_count; i++) {
                if(!shdw_svc_island_publish(islands[i])) {
                    published = NO;
                    break;
                }
            }
            if(published) {
                size_t stub_size = (size_t)(shdw_svc_far_stub_template_end -
                                            shdw_svc_far_stub_template);
                size_t island_stride = (stub_size + 7U) & ~(size_t)7U;
                size_t site_offset = (size_t)(shdw_svc_far_stub_template_site -
                                              shdw_svc_far_stub_template);
                size_t insn_offset = (size_t)(shdw_svc_far_stub_template_insn -
                                              shdw_svc_far_stub_template);

                for(size_t i = 0; i < island_count; i++) {
                    shdw_svc_jit_island_t *target = islands[i];
                    for(size_t offset = 0;
                        offset + stub_size <= target->used;
                        offset += island_stride) {
                        uintptr_t slot = (uintptr_t)target->base + offset;
                        uintptr_t site = (uintptr_t)*(uint64_t *)(slot + site_offset);
                        uint32_t original_insn =
                            (uint32_t)*(uint64_t *)(slot + insn_offset);

                        if(shdw_svc_patch_site_to_island(site, slot, original_insn)) {
                            island_patched++;
                        } else {
                            local_skips++;
                        }
                    }
                }
            } else {
                local_skips += island_stubs;
                atomic_store_explicit(&shdw_svc_far_site_seen, YES,
                                      memory_order_relaxed);
            }
        }

        // Restore execute permission before any other thread can run again.
        if(vm_protect(mach_task_self(), addr, scan_size, FALSE, current_info.protection) != KERN_SUCCESS) {
            restore_failed = YES;
            // Keep a failed exact restore from leaving an executable page
            // permanently non-executable. The fallback intentionally favors
            // liveness over preserving an unusual extra protection bit.
            if(vm_protect(mach_task_self(), addr, scan_size, FALSE, rx) != KERN_SUCCESS) {
                __builtin_trap();
            }
        }
    }

    if(write_protect_toggled) {
        shdw_svc_jit_write_protect(1);
    }
    if(island_patched) {
        atomic_fetch_add_explicit(&shdw_svc_stub_placed, island_patched,
                                  memory_order_relaxed);
        for(size_t i = 0; i < island_count; i++) {
            if(!islands[i]->used) {
                shdw_svc_island_discard(islands[i]);
            }
        }
    } else {
        for(size_t i = 0; i < island_count; i++) {
            shdw_svc_island_discard(islands[i]);
        }
    }
    if(local_skips) {
        atomic_fetch_add_explicit(&shdw_svc_stub_skipped, local_skips,
                                  memory_order_relaxed);
    }

    shdw_svc_resume_others(threads, thread_count, current);
    shdw_svc_dispose_thread_list(threads, thread_count, current);
    pthread_mutex_unlock(&shdw_svc_patch_lock);

    if(protected_for_write && !arena_open) {
        NSLog(@"[Shadow][svc] stub arena unavailable in %s; using nearby islands", where);
    }
    if(restore_failed) {
        NSLog(@"[Shadow][svc] protection restore failed in %s (fallback RX)", where);
    }

    if(atomic_exchange_explicit(&shdw_svc_far_site_seen, NO, memory_order_relaxed)) {
        NSLog(@"[Shadow][svc] svc site out of reach, left native, in %s", where);
    }

    // Silent coverage loss is the failure mode worth naming: a skipped stub
    // leaves that site a native svc, so the raw-syscall lane stops being
    // policed while every filtered API still looks right.
    if(SHDWSVCPatchStubSkips()) {
        NSLog(@"[Shadow][svc] %u stubs placed, %u stub sites left native in %s",
              SHDWSVCPatchStubPlacements(), SHDWSVCPatchStubSkips(), where);
    }
}

// --- Pre-existing JIT ranges -------------------------------------------------
// The add-image callback only covers Mach-O images. Executable anonymous
// mappings created before this dylib installed (JIT allocators, emulators,
// etc.) have no path and never reach it, so install takes one passive
// snapshot: enumerate executable readable regions, read them through
// mach_vm_read_overwrite, then revalidate under stop-the-world before writing.
// Private or read-only file-backed executable mappings outside dyld's image
// list and the shared cache are included too; stop-the-world patching detaches
// read-only pages with VM_PROT_COPY instead of writing through to the file,
// while writable MAP_SHARED mappings stay excluded.
// The anonymous execute write path avoids VM_PROT_COPY (a COW break would
// detach a dual-mapped JIT page) and uses the same write-protect toggle as
// MAP_JIT when one is present. Sites outside the static pool's reach get a
// per-range stub island mapped within the B displacement window.
#define SHDW_SVC_JIT_CHUNK_BYTES (32UL * 1024UL * 1024UL)
#define SHDW_SVC_PREFLIGHT_CHUNK (16UL * 1024UL)

static size_t shdw_svc_page_size(void) {
    size_t page = (size_t)vm_page_size;
    return page >= 4096 ? page : 0x4000;
}

#define SHDW_SVC_JIT_RANGE_MAX 64U

typedef struct {
    uintptr_t base;
    uintptr_t end;
} shdw_svc_jit_range_t;

static shdw_svc_jit_range_t shdw_svc_jit_ranges[SHDW_SVC_JIT_RANGE_MAX];
static size_t shdw_svc_jit_range_count;
static BOOL shdw_svc_jit_range_overflow;
static pthread_mutex_t shdw_svc_jit_range_lock = PTHREAD_MUTEX_INITIALIZER;

// pthread_jit_write_protect_np has no address argument, so remember the
// MAP_JIT mappings we created (and pre-existing anonymous executable ranges
// from the install snapshot) for the write-protect publication rescan.
void shdw_svc_jit_track_range(void *address, size_t size) {
    if(!address || !size) {
        return;
    }

    uintptr_t base = (uintptr_t)address;

    if(base > UINTPTR_MAX - size) {
        return;
    }

    uintptr_t end = base + size;
    size_t page = shdw_svc_page_size();
    base &= ~(uintptr_t)(page - 1);

    if(end > UINTPTR_MAX - (page - 1)) {
        return;
    }

    end = (end + (page - 1)) & ~(uintptr_t)(page - 1);

    if(end <= base) {
        return;
    }

    pthread_mutex_lock(&shdw_svc_jit_range_lock);

    if(!shdw_svc_jit_range_overflow) {
        BOOL covered = NO;

        for(size_t i = 0; i < shdw_svc_jit_range_count; i++) {
            if(base >= shdw_svc_jit_ranges[i].base &&
               end <= shdw_svc_jit_ranges[i].end) {
                covered = YES;
                break;
            }
        }

        if(!covered) {
            if(shdw_svc_jit_range_count < SHDW_SVC_JIT_RANGE_MAX) {
                shdw_svc_jit_ranges[shdw_svc_jit_range_count].base = base;
                shdw_svc_jit_ranges[shdw_svc_jit_range_count].end = end;
                shdw_svc_jit_range_count++;
            } else {
                shdw_svc_jit_range_overflow = YES;
            }
        }
    }

    pthread_mutex_unlock(&shdw_svc_jit_range_lock);
}

void shdw_svc_jit_untrack_range(void *address, size_t size) {
    if(!address || !size) {
        return;
    }

    uintptr_t base = (uintptr_t)address;

    if(base > UINTPTR_MAX - size) {
        return;
    }

    uintptr_t end = base + size;
    size_t page = shdw_svc_page_size();
    base &= ~(uintptr_t)(page - 1);

    if(end > UINTPTR_MAX - (page - 1)) {
        return;
    }

    end = (end + (page - 1)) & ~(uintptr_t)(page - 1);

    if(end <= base) {
        return;
    }

    pthread_mutex_lock(&shdw_svc_jit_range_lock);
    size_t out = 0;

    for(size_t i = 0; i < shdw_svc_jit_range_count; i++) {
        shdw_svc_jit_range_t range = shdw_svc_jit_ranges[i];

        if(range.end <= base || range.base >= end) {
            shdw_svc_jit_ranges[out++] = range;
            continue;
        }
        if(range.base >= base && range.end <= end) {
            continue;
        }
        if(range.base < base && range.end > base && range.end <= end) {
            range.end = base;
            shdw_svc_jit_ranges[out++] = range;
            continue;
        }
        if(range.base >= base && range.base < end && range.end > end) {
            range.base = end;
            shdw_svc_jit_ranges[out++] = range;
            continue;
        }
        // The freed range sits strictly inside this tracked range; keep the
        // outer entry (conservative stale coverage is safe, unlike dropping
        // the still-live edges).
        shdw_svc_jit_ranges[out++] = range;
    }

    shdw_svc_jit_range_count = out;
    pthread_mutex_unlock(&shdw_svc_jit_range_lock);
}

static BOOL shdw_svc_range_overlaps_image(uintptr_t addr, size_t size) {
    if(!size || addr > UINTPTR_MAX - size) {
        return YES;
    }

    uintptr_t end = addr + size;
    uint32_t count = _dyld_image_count();

    for(uint32_t i = 0; i < count; i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);

        if(!mh || mh->magic != MH_MAGIC_64) {
            continue;
        }

        const uint8_t *commands = (const uint8_t *)mh + sizeof(struct mach_header_64);
        const uint8_t *commands_end = commands + mh->sizeofcmds;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);

        for(uint32_t c = 0; c < mh->ncmds; c++) {
            if(commands > commands_end ||
               (size_t)(commands_end - commands) < sizeof(struct load_command)) {
                break;
            }

            const struct load_command *lc = (const struct load_command *)commands;

            if(lc->cmdsize < sizeof(struct load_command) ||
               (size_t)(commands_end - commands) < lc->cmdsize) {
                break;
            }

            if(lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                const struct segment_command_64 *seg =
                    (const struct segment_command_64 *)commands;

                if(strcmp(seg->segname, "__PAGEZERO") != 0 && seg->vmsize) {
                    uintptr_t start = (uintptr_t)seg->vmaddr + (uintptr_t)slide;

                    if(start <= UINTPTR_MAX - (uintptr_t)seg->vmsize) {
                        uintptr_t segment_end = start + (uintptr_t)seg->vmsize;

                        if(segment_end > start && addr < segment_end && end > start) {
                            return YES;
                        }
                    } else {
                        return YES;
                    }
                }
            }

            commands += lc->cmdsize;
        }
    }

    return NO;
}

BOOL shdw_svc_addr_in_island(const void *address) {
    uintptr_t addr = (uintptr_t)address;

    for(uint32_t i = 0; i < SHDW_SVC_JIT_ISLAND_MAX; i++) {
        const shdw_svc_jit_island_t *island = &shdw_svc_jit_islands[i];

        if(!atomic_load_explicit(&island->active, memory_order_acquire)) {
            continue;
        }

        uint8_t *base = island->base;
        size_t size = island->size;

        if(base && size && (uintptr_t)base <= UINTPTR_MAX - size &&
           addr >= (uintptr_t)base && addr - (uintptr_t)base < size) {
            return YES;
        }
    }

    return NO;
}

static BOOL shdw_svc_range_overlaps_island(uintptr_t addr, size_t size) {
    if(!size || addr > UINTPTR_MAX - size) {
        return YES;
    }

    uintptr_t end = addr + size;

    for(uint32_t i = 0; i < SHDW_SVC_JIT_ISLAND_MAX; i++) {
        const shdw_svc_jit_island_t *island = &shdw_svc_jit_islands[i];

        if(!atomic_load_explicit(&island->active, memory_order_acquire)) {
            continue;
        }

        uint8_t *base = island->base;
        size_t island_size = island->size;

        if(!base || !island_size || (uintptr_t)base > UINTPTR_MAX - island_size) {
            continue;
        }

        if(addr < (uintptr_t)base + island_size && end > (uintptr_t)base) {
            return YES;
        }
    }

    return NO;
}

static BOOL shdw_svc_region_executable(uintptr_t addr, size_t size) {
    vm_address_t region = (vm_address_t)addr;
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;

    kern_return_t kr = vm_region_64(mach_task_self(), &region, &region_size,
                                    VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &info_count,
                                    &object_name);
    shdw_svc_dispose_object(&object_name);

    if(kr != KERN_SUCCESS || !region_size ||
       (uintptr_t)region > UINTPTR_MAX - (uintptr_t)region_size ||
       addr < (uintptr_t)region || addr > UINTPTR_MAX - size ||
       addr + size > (uintptr_t)region + (uintptr_t)region_size) {
        return NO;
    }

    return (info.protection & VM_PROT_EXECUTE) != 0;
}

static uintptr_t shdw_svc_find_gap(uintptr_t lo, uintptr_t hi, size_t need,
                                   uintptr_t *out_end) {
    size_t page = shdw_svc_page_size();

    if(!out_end || hi <= lo || need > page || lo > UINTPTR_MAX - (page - 1)) {
        return 0;
    }

    uintptr_t cursor = (lo + page - 1) & ~(uintptr_t)(page - 1);
    uintptr_t limit = hi & ~(uintptr_t)(page - 1);

    while(cursor <= limit && limit - cursor >= need) {
        vm_address_t region = (vm_address_t)cursor;
        vm_size_t region_size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object_name = MACH_PORT_NULL;

        kern_return_t kr = vm_region_64(mach_task_self(), &region, &region_size,
                                        VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &info_count,
                                        &object_name);
        shdw_svc_dispose_object(&object_name);

        if(kr != KERN_SUCCESS || !region_size) {
            *out_end = limit;
            return cursor;
        }

        uintptr_t region_start = (uintptr_t)region;

        if(region_start > UINTPTR_MAX - (uintptr_t)region_size) {
            return 0;
        }

        uintptr_t region_end = region_start + (uintptr_t)region_size;

        if(region_end <= region_start) {
            return 0;
        }

        if(region_start > cursor) {
            uintptr_t gap_end = region_start < limit ? region_start : limit;

            if(gap_end > cursor && gap_end - cursor >= need) {
                *out_end = gap_end;
                return cursor;
            }
        }

        if(region_end >= limit) {
            break;
        }

        uintptr_t next = (region_end + page - 1) & ~(uintptr_t)(page - 1);

        if(next <= cursor) {
            if(cursor > UINTPTR_MAX - page) {
                break;
            }
            next = cursor + page;
        }

        cursor = next;
    }

    return 0;
}

static void *shdw_svc_map_island_gap(uintptr_t gap_start, uintptr_t gap_end,
                                     size_t need, BOOL map_jit,
                                     BOOL *out_mach_allocated) {
    *out_mach_allocated = NO;

    if(gap_end <= gap_start || gap_end - gap_start < need) {
        return NULL;
    }

    if(map_jit) {
#ifdef MAP_JIT
        void *p = mmap((void *)gap_start, need,
                       PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);

        if(p == MAP_FAILED) {
            return NULL;
        }

        if((uintptr_t)p < gap_start || (uintptr_t)p > gap_end - need) {
            munmap(p, need);
            return NULL;
        }

        return p;
#else
        return NULL;
#endif
    }

    void *p = mmap((void *)gap_start, need, PROT_READ | PROT_WRITE,
                   MAP_ANON | MAP_PRIVATE, -1, 0);

    if(p != MAP_FAILED) {
        if((uintptr_t)p >= gap_start && (uintptr_t)p <= gap_end - need) {
            return p;
        }
        munmap(p, need);
    }

    mach_vm_address_t address = (mach_vm_address_t)gap_start;
    kern_return_t kr = mach_vm_allocate(mach_task_self(), &address, need,
                                        VM_FLAGS_FIXED);

    if(kr == KERN_SUCCESS) {
        if(address == (mach_vm_address_t)gap_start) {
            *out_mach_allocated = YES;
            return (void *)gap_start;
        }
        mach_vm_deallocate(mach_task_self(), address, need);
    }

    return NULL;
}

static void shdw_svc_island_discard(shdw_svc_jit_island_t *island) {
    if(!island ||
       !atomic_load_explicit(&island->active, memory_order_acquire)) {
        return;
    }

    uint8_t *base = island->base;
    size_t size = island->size;
    BOOL mach_allocated = island->mach_allocated;

    atomic_store_explicit(&island->active, NO, memory_order_release);
    island->base = NULL;
    island->size = 0;
    island->used = 0;
    island->map_jit = NO;
    island->mach_allocated = NO;

    if(mach_allocated) {
        mach_vm_deallocate(mach_task_self(), (mach_vm_address_t)base,
                           (mach_vm_size_t)size);
    } else {
        munmap(base, size);
    }
}

static shdw_svc_jit_island_t *shdw_svc_island_prepare_near(uintptr_t start,
                                                            uintptr_t end) {
    size_t page = shdw_svc_page_size();

    if(end <= start || end - start < 4) {
        return NULL;
    }

    uint64_t min_base = 0;
    if((uint64_t)end > SHDW_SVC_BRANCH_BACK + 4) {
        min_base = (uint64_t)end - SHDW_SVC_BRANCH_BACK - 4;
    }

    uint64_t max_end = UINTPTR_MAX;
    if((uint64_t)start <= (uint64_t)UINTPTR_MAX - SHDW_SVC_BRANCH_FWD) {
        max_end = (uint64_t)start + SHDW_SVC_BRANCH_FWD;
    }

    if(max_end < page) {
        return NULL;
    }

    uintptr_t lo = (uintptr_t)((min_base + page - 1) & ~(uint64_t)(page - 1));
    if(lo < page) {
        lo = page;
    }
    uintptr_t hi = (uintptr_t)(max_end & ~(uint64_t)(page - 1));

    if(hi <= lo || hi - lo < page) {
        return NULL;
    }

    shdw_svc_jit_island_t *island = NULL;
    for(uint32_t i = 0; i < SHDW_SVC_JIT_ISLAND_MAX; i++) {
        if(!atomic_load_explicit(&shdw_svc_jit_islands[i].active,
                                 memory_order_acquire)) {
            island = &shdw_svc_jit_islands[i];
            break;
        }
    }

    if(!island) {
        return NULL;
    }

    for(int mode = 0; mode < 2; mode++) {
        BOOL map_jit = mode != 0;
#ifndef MAP_JIT
        if(map_jit) {
            break;
        }
#endif
        uintptr_t cursor = lo;

        for(int tries = 0; tries < 64 && cursor <= hi && hi - cursor >= page; tries++) {
            uintptr_t gap_end = 0;
            uintptr_t gap_start = shdw_svc_find_gap(cursor, hi, page, &gap_end);

            if(!gap_start) {
                break;
            }

            BOOL mach_allocated = NO;
            void *base = shdw_svc_map_island_gap(gap_start, gap_end, page,
                                                 map_jit, &mach_allocated);

            if(base) {
                BOOL ok = NO;

                if(map_jit) {
                    ok = shdw_svc_region_executable((uintptr_t)base, page);
                } else if(vm_protect(mach_task_self(), (vm_address_t)base, page,
                                     FALSE, VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS &&
                          shdw_svc_region_executable((uintptr_t)base, page) &&
                          vm_protect(mach_task_self(), (vm_address_t)base, page,
                                     FALSE, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                    ok = YES;
                }

                if(ok) {
                    island->base = (uint8_t *)base;
                    island->size = page;
                    island->used = 0;
                    island->map_jit = map_jit;
                    island->mach_allocated = mach_allocated;
                    atomic_store_explicit(&island->active, YES,
                                          memory_order_release);
                    return island;
                }

                if(mach_allocated) {
                    mach_vm_deallocate(mach_task_self(),
                                       (mach_vm_address_t)base,
                                       (mach_vm_size_t)page);
                } else {
                    munmap(base, page);
                }
            }

            if(gap_end <= cursor) {
                break;
            }
            cursor = gap_end;
        }
    }

    return NULL;
}

static uintptr_t shdw_svc_island_add_stub(shdw_svc_jit_island_t *island,
                                          uintptr_t site, uint32_t insn) {
    if(!island ||
       !atomic_load_explicit(&island->active, memory_order_acquire) ||
       !island->base) {
        return 0;
    }

    size_t size = (size_t)(shdw_svc_far_stub_template_end -
                           shdw_svc_far_stub_template);
    size_t stride = (size + 7U) & ~(size_t)7U;
    size_t offset = (island->used + 7U) & ~(size_t)7U;

    if(offset > island->size || stride > island->size - offset) {
        return 0;
    }

    uintptr_t slot = (uintptr_t)island->base + offset;
    int64_t site_delta = (int64_t)slot - (int64_t)site;

    if(site_delta < -(int64_t)SHDW_SVC_BRANCH_BACK ||
       site_delta > (int64_t)SHDW_SVC_BRANCH_FWD) {
        return 0;
    }

    size_t branch_offset = (size_t)(shdw_svc_far_stub_template_branch -
                                    shdw_svc_far_stub_template);
    uintptr_t branch_site = slot + branch_offset;
    int64_t resume_delta = (int64_t)(site + 4) - (int64_t)branch_site;

    if(resume_delta < -(int64_t)SHDW_SVC_BRANCH_BACK ||
       resume_delta > (int64_t)SHDW_SVC_BRANCH_FWD) {
        return 0;
    }

    size_t site_offset = (size_t)(shdw_svc_far_stub_template_site -
                                  shdw_svc_far_stub_template);
    size_t target_offset = (size_t)(shdw_svc_far_stub_template_target -
                                    shdw_svc_far_stub_template);
    size_t insn_offset = (size_t)(shdw_svc_far_stub_template_insn -
                                  shdw_svc_far_stub_template);

    memcpy((void *)slot, shdw_svc_far_stub_template, size);
    *(uint64_t *)(slot + site_offset) = (uint64_t)site;
    *(uint64_t *)(slot + target_offset) =
        (uint64_t)shdw_svc_stripped_code_pointer((const void *)shdw_svc_trampoline_stub_entry);
    *(uint64_t *)(slot + insn_offset) = (uint64_t)insn;
    *(uint32_t *)branch_site = SHDW_SVC_B |
                               ((uint32_t)(resume_delta >> 2) & 0x3FFFFFFu);
    island->used = offset + stride;
    sys_icache_invalidate((void *)slot, size);
    return slot;
}

static BOOL shdw_svc_patch_site_to_island(uintptr_t site, uintptr_t stub,
                                          uint32_t original_insn) {
    int64_t delta = (int64_t)stub - (int64_t)site;

    if(delta < -(int64_t)SHDW_SVC_BRANCH_BACK ||
       delta > (int64_t)SHDW_SVC_BRANCH_FWD ||
       *(volatile uint32_t *)site != original_insn) {
        return NO;
    }

    uint32_t patched = SHDW_SVC_B | ((uint32_t)(delta >> 2) & 0x3FFFFFFu);
    *(volatile uint32_t *)site = patched;
    sys_icache_invalidate((void *)site, 4);

    if(*(volatile uint32_t *)site == patched) {
        return YES;
    }

    *(volatile uint32_t *)site = original_insn;
    sys_icache_invalidate((void *)site, 4);
    return NO;
}

typedef enum {
    SHDW_SVC_PREFLIGHT_NONE = 0,
    SHDW_SVC_PREFLIGHT_HIT,
    SHDW_SVC_PREFLIGHT_FAULT
} shdw_svc_preflight_result_t;

static shdw_svc_preflight_result_t shdw_svc_preflight_has_site(uintptr_t addr,
                                                                size_t size) {
    uint8_t buffer[SHDW_SVC_PREFLIGHT_CHUNK];

    if(size < 4 || addr > UINTPTR_MAX - size) {
        return SHDW_SVC_PREFLIGHT_FAULT;
    }

    size_t offset = 0;

    while(offset < size) {
        size_t chunk = size - offset;

        if(chunk > sizeof(buffer)) {
            chunk = sizeof(buffer);
        }

        mach_vm_size_t out = 0;
        kern_return_t kr = mach_vm_read_overwrite(
            mach_task_self(), (mach_vm_address_t)(addr + offset),
            (mach_vm_size_t)chunk,
            (mach_vm_address_t)(uintptr_t)buffer, &out);

        if(kr != KERN_SUCCESS || out != (mach_vm_size_t)chunk) {
            return SHDW_SVC_PREFLIGHT_FAULT;
        }

        size_t words = chunk / sizeof(uint32_t);
        for(size_t w = 0; w < words; w++) {
            uint32_t insn;
            memcpy(&insn, buffer + w * sizeof(uint32_t), sizeof(insn));
            if(shdw_svc_is_instruction(insn)) {
                return SHDW_SVC_PREFLIGHT_HIT;
            }
        }

        offset += chunk;
    }

    return SHDW_SVC_PREFLIGHT_NONE;
}

static void shdw_svc_resolve_jit_write_protect(void) {
    if(shdw_svc_jit_write_protect) {
        return;
    }

    shdw_svc_jit_write_protect =
        (shdw_svc_jit_write_protect_fn)(void *)dlsym(RTLD_DEFAULT,
                                                     "pthread_jit_write_protect_np");

    if(shdw_svc_jit_write_protect) {
        int (*supported)(void) =
            (int (*)(void))(void *)dlsym(RTLD_DEFAULT,
                                         "pthread_jit_write_protect_supported_np");
        if(supported && !supported()) {
            shdw_svc_jit_write_protect = NULL;
        }
    }
}

static void shdw_svc_patch_jit_chunk_internal(uintptr_t addr, size_t size,
                                              uintptr_t expected_base,
                                              size_t expected_size,
                                              vm_prot_t expected_prot,
                                              BOOL pre_publish) {
    if(size < 4 || addr > UINTPTR_MAX - size) {
        return;
    }

    pthread_mutex_lock(&shdw_svc_patch_lock);

    shdw_svc_jit_island_t *island = shdw_svc_island_prepare_near(addr, addr + size);

    if(!island) {
        atomic_fetch_add_explicit(&shdw_svc_jit_skipped, 1, memory_order_relaxed);
        pthread_mutex_unlock(&shdw_svc_patch_lock);
        return;
    }

    thread_act_array_t threads = NULL;
    mach_msg_type_number_t thread_count = 0;
    mach_port_t current = MACH_PORT_NULL;

    if(!shdw_svc_suspend_others(&threads, &thread_count, &current)) {
        shdw_svc_island_discard(island);
        pthread_mutex_unlock(&shdw_svc_patch_lock);
        return;
    }

    vm_address_t region = (vm_address_t)addr;
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    kern_return_t region_kr = vm_region_64(mach_task_self(), &region,
                                            &region_size,
                                            VM_REGION_BASIC_INFO_64,
                                            (vm_region_info_t)&info,
                                            &info_count, &object_name);
    BOOL anonymous = object_name == MACH_PORT_NULL;
    shdw_svc_dispose_object(&object_name);

    BOOL region_ok = NO;
    uintptr_t scan_start = 0;
    uintptr_t scan_end = 0;
    vm_prot_t original_prot = 0;
    uintptr_t region_start = 0;
    uintptr_t region_end = 0;
    BOOL file_backed_admitted = NO;

    if(region_kr == KERN_SUCCESS && region_size && !pre_publish &&
       !anonymous &&
       !shdw_svc_range_overlaps_image((uintptr_t)region, (size_t)region_size) &&
       !shdw_svc_range_in_shared_cache((uintptr_t)region,
                                       (size_t)region_size) &&
       !shdw_svc_range_overlaps_island((uintptr_t)region, (size_t)region_size)) {
        file_backed_admitted =
            !(info.protection & VM_PROT_WRITE) ||
            shdw_svc_file_backed_is_private((uintptr_t)region,
                                            (size_t)region_size);
    }

    if(region_kr == KERN_SUCCESS && region_size &&
       (anonymous || file_backed_admitted) &&
       (uintptr_t)region == expected_base &&
       (size_t)region_size == expected_size &&
       info.protection == expected_prot &&
       !shdw_svc_range_overlaps_island((uintptr_t)region, (size_t)region_size)) {
        BOOL mode_ok = pre_publish
            ? ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) ==
                   (VM_PROT_READ | VM_PROT_WRITE) &&
               !(info.protection & VM_PROT_EXECUTE))
            : ((info.protection & (VM_PROT_READ | VM_PROT_EXECUTE)) ==
               (VM_PROT_READ | VM_PROT_EXECUTE));

        if(mode_ok) {
            region_start = (uintptr_t)region;

            if(region_start <= UINTPTR_MAX - (uintptr_t)region_size) {
                region_end = region_start + (uintptr_t)region_size;
                uintptr_t overlap_start = addr > region_start ? addr : region_start;
                uintptr_t overlap_end = (addr + size < region_end) ? (addr + size) : region_end;

                if(region_end > region_start && overlap_end > overlap_start) {
                    scan_start = overlap_start;
                    scan_end = overlap_end;
                    original_prot = info.protection;
                    region_ok = YES;
                }
            }
        }
    }

    if(!region_ok) {
        atomic_fetch_add_explicit(&shdw_svc_jit_skipped, 1, memory_order_relaxed);
        shdw_svc_island_discard(island);
        shdw_svc_resume_others(threads, thread_count, current);
        shdw_svc_dispose_thread_list(threads, thread_count, current);
        pthread_mutex_unlock(&shdw_svc_patch_lock);
        return;
    }

    BOOL changed_prot = NO;
    BOOL write_ok = YES;
    uintptr_t protect_start = 0;
    uintptr_t protect_end = 0;

    if(!pre_publish) {
        size_t page = shdw_svc_page_size();
        protect_start = scan_start & ~(uintptr_t)(page - 1);
        protect_end = scan_end;

        if(protect_end <= UINTPTR_MAX - (page - 1)) {
            protect_end = (protect_end + page - 1) & ~(uintptr_t)(page - 1);
        }

        if(protect_start < region_start) {
            protect_start = region_start;
        }
        if(protect_end > region_end) {
            protect_end = region_end;
        }
        if(protect_end <= protect_start) {
            write_ok = NO;
        }

        if(write_ok && !(original_prot & VM_PROT_WRITE)) {
            vm_prot_t writable = (original_prot | VM_PROT_WRITE) & ~VM_PROT_EXECUTE;
            if(!anonymous) {
                // File-backed pages are read-only in the file; COPY forces a
                // private COW page so the patch never writes the backing file
                // and sticks across later faults. Already-writable private
                // mappings already detach on the first store, so they need no
                // protection change here.
                writable |= VM_PROT_COPY;
            }

            kern_return_t write_kr = vm_protect(
                mach_task_self(), (vm_address_t)protect_start,
                (vm_size_t)(protect_end - protect_start), FALSE, writable);
            if(write_kr != KERN_SUCCESS && anonymous) {
                write_kr = vm_protect(
                    mach_task_self(), (vm_address_t)protect_start,
                    (vm_size_t)(protect_end - protect_start), FALSE,
                    VM_PROT_READ | VM_PROT_WRITE);
            }
            if(write_kr != KERN_SUCCESS) {
                write_ok = NO;
            }

            if(write_ok) {
                changed_prot = YES;
            }
        }
    }

    uint32_t local_skips = 0;
    uint32_t stub_count = 0;
    uint32_t patched = 0;
    BOOL publish_ok = NO;
    BOOL publish_failed = NO;
    BOOL restore_failed = NO;

    if(write_ok) {
        BOOL write_protect_toggled = NO;

        if(shdw_svc_jit_write_protect) {
            shdw_svc_jit_write_protect(0);
            write_protect_toggled = YES;
        }

        size_t nwords = (scan_end - scan_start) / sizeof(uint32_t);
        const uint32_t *words = (const uint32_t *)scan_start;

        for(size_t w = 0; w < nwords; w++) {
            uint32_t insn = words[w];

            if(!shdw_svc_is_instruction(insn)) {
                continue;
            }
            if(shdw_svc_site_const_sysno(words, nwords, w) == SYS_ptrace) {
                continue;
            }

            if(shdw_svc_island_add_stub(island, scan_start + w * sizeof(uint32_t), insn)) {
                stub_count++;
            } else {
                local_skips++;
            }
        }

        if(stub_count) {
            publish_ok = shdw_svc_island_publish(island);

            if(publish_ok) {
                size_t stub_size = (size_t)(shdw_svc_far_stub_template_end -
                                            shdw_svc_far_stub_template);
                size_t stride = (stub_size + 7U) & ~(size_t)7U;
                size_t site_offset = (size_t)(shdw_svc_far_stub_template_site -
                                              shdw_svc_far_stub_template);
                size_t insn_offset = (size_t)(shdw_svc_far_stub_template_insn -
                                              shdw_svc_far_stub_template);

                for(size_t offset = 0; offset + stub_size <= island->used;
                    offset += stride) {
                    uintptr_t slot = (uintptr_t)island->base + offset;
                    uintptr_t site = (uintptr_t)*(uint64_t *)(slot + site_offset);
                    uint32_t original_insn =
                        (uint32_t)*(uint64_t *)(slot + insn_offset);

                    if(shdw_svc_patch_site_to_island(site, slot, original_insn)) {
                        patched++;
                    } else {
                        local_skips++;
                    }
                }
            } else {
                publish_failed = YES;
                local_skips += stub_count;
            }
        }

        if(write_protect_toggled) {
            shdw_svc_jit_write_protect(1);
        }

        if(changed_prot) {
            if(vm_protect(mach_task_self(), (vm_address_t)protect_start,
                          (vm_size_t)(protect_end - protect_start), FALSE,
                          original_prot) != KERN_SUCCESS) {
                restore_failed = YES;
                vm_protect(mach_task_self(), (vm_address_t)protect_start,
                           (vm_size_t)(protect_end - protect_start), FALSE,
                           VM_PROT_READ | VM_PROT_EXECUTE);
            }
        }
    } else {
        local_skips++;
    }

    if(patched) {
        atomic_fetch_add_explicit(&shdw_svc_stub_placed, patched, memory_order_relaxed);
    }
    if(local_skips) {
        atomic_fetch_add_explicit(&shdw_svc_stub_skipped, local_skips,
                                  memory_order_relaxed);
    }
    if(!write_ok) {
        atomic_fetch_add_explicit(&shdw_svc_jit_skipped, 1, memory_order_relaxed);
    }

    if(!patched) {
        shdw_svc_island_discard(island);
    }

    shdw_svc_resume_others(threads, thread_count, current);
    shdw_svc_dispose_thread_list(threads, thread_count, current);
    pthread_mutex_unlock(&shdw_svc_patch_lock);

    if(restore_failed) {
        NSLog(@"[Shadow][svc] jit protection restore failed (fallback RX)");
    }
    if(!write_ok || publish_failed || local_skips) {
        NSLog(@"[Shadow][svc] jit chunk %p+%zu: %u patched, %u skipped",
              (void *)addr, size, patched, local_skips);
    }
}

static void shdw_svc_patch_jit_chunk(uintptr_t addr, size_t size,
                                     uintptr_t expected_base,
                                     size_t expected_size,
                                     vm_prot_t expected_prot,
                                     BOOL pre_publish) {
    // The patcher must see the real VM map, including its own stub island.
    // Enter before suspending threads so scope setup runs outside that window.
    SHADOW_INTERNAL_SCOPE {
        shdw_svc_patch_jit_chunk_internal(addr, size, expected_base, expected_size,
                                          expected_prot, pre_publish);
    }
}

typedef enum {
    SHDW_SVC_JIT_DECISION_NONE = 0,
    SHDW_SVC_JIT_DECISION_PREPATCH,
    SHDW_SVC_JIT_DECISION_SCAN_AFTER
} shdw_svc_jit_decision_t;

static shdw_svc_jit_decision_t shdw_svc_jit_protect_decision(vm_prot_t current,
                                                             vm_prot_t requested) {
    if(!(requested & VM_PROT_EXECUTE)) {
        return SHDW_SVC_JIT_DECISION_NONE;
    }

    if(current & VM_PROT_EXECUTE) {
        if((current & VM_PROT_WRITE) && !(requested & VM_PROT_WRITE)) {
            return SHDW_SVC_JIT_DECISION_SCAN_AFTER;
        }
        return SHDW_SVC_JIT_DECISION_NONE;
    }

    if((current & (VM_PROT_READ | VM_PROT_WRITE)) ==
       (VM_PROT_READ | VM_PROT_WRITE)) {
        return SHDW_SVC_JIT_DECISION_PREPATCH;
    }

    return SHDW_SVC_JIT_DECISION_SCAN_AFTER;
}

typedef struct {
    uintptr_t start;
    size_t length;
    uintptr_t base;
    size_t region_size;
    vm_prot_t protection;
    BOOL anonymous;
    BOOL admitted;
} shdw_svc_jit_region_t;

static BOOL shdw_svc_jit_normalize_range(void *address, size_t size,
                                         uintptr_t *out_start,
                                         uintptr_t *out_end) {
    size_t page = shdw_svc_page_size();
    uintptr_t start = (uintptr_t)address;

    if(!address || !size || start > UINTPTR_MAX - size) {
        return NO;
    }
    if((start & (page - 1)) != 0) {
        return NO;
    }

    uintptr_t end = start + size;

    if(end > UINTPTR_MAX - (page - 1)) {
        return NO;
    }

    end = (end + (page - 1)) & ~(uintptr_t)(page - 1);

    if(end <= start) {
        return NO;
    }

    *out_start = start;
    *out_end = end;
    return YES;
}

static BOOL shdw_svc_jit_probe_region(uintptr_t start, uintptr_t limit,
                                      shdw_svc_jit_region_t *out) {
    vm_address_t region = (vm_address_t)start;
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;

    kern_return_t kr = vm_region_64(mach_task_self(), &region, &region_size,
                                    VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &info_count,
                                    &object_name);
    BOOL anonymous = object_name == MACH_PORT_NULL;
    shdw_svc_dispose_object(&object_name);

    if(kr != KERN_SUCCESS || !region_size ||
       (uintptr_t)region > UINTPTR_MAX - (uintptr_t)region_size) {
        return NO;
    }

    uintptr_t region_start = (uintptr_t)region;
    uintptr_t region_end = region_start + (uintptr_t)region_size;

    if(start < region_start || start >= region_end || limit <= start) {
        return NO;
    }

    uintptr_t chunk_end = limit < region_end ? limit : region_end;
    if(chunk_end <= start) {
        return NO;
    }

    BOOL admitted = YES;

    if(shdw_svc_range_overlaps_image(region_start, (size_t)region_size) ||
       shdw_svc_range_overlaps_island(region_start, (size_t)region_size)) {
        admitted = NO;
    }

    if(admitted && !anonymous &&
       shdw_svc_range_in_shared_cache(region_start, (size_t)region_size)) {
        admitted = NO;
    }

    // Writable file-backed mappings are admitted here so a transition that
    // clears WRITE still triggers the post-transition COW scan; the chunk
    // revalidation decides whether the current mapping is safe to patch.
    // Executable transitions (mprotect/vm_protect/mach_vm_protect/raw
    // syscalls) are another publication path for mappings that predate
    // install or came from an untracked raw mapping call; remember executable
    // ranges for later JIT toggles. Non-executable ranges are retried once a
    // protection transition makes them executable (or were already tracked
    // when mapped with MAP_JIT). File-backed mappings are not MAP_JIT, so they
    // do not consume tracked-range slots.
    if(admitted && anonymous && (info.protection & VM_PROT_EXECUTE)) {
        shdw_svc_jit_track_range((void *)region_start, (size_t)region_size);
    }

    out->start = start;
    out->length = (size_t)(chunk_end - start);
    out->base = region_start;
    out->region_size = (size_t)region_size;
    out->protection = info.protection;
    out->anonymous = anonymous;
    out->admitted = admitted;
    return YES;
}

static BOOL shdw_svc_jit_transitions_ready(void) {
    return atomic_load_explicit(&shdw_svc_jit_transitions_enabled,
                                memory_order_acquire);
}

static _Thread_local unsigned int shdw_svc_jit_dispatch_depth;

BOOL shdw_svc_jit_dispatch_enter(void) {
    if(shdw_svc_jit_dispatch_depth) {
        shdw_svc_jit_dispatch_depth++;
        return NO;
    }
    shdw_svc_jit_dispatch_depth = 1;
    return YES;
}

void shdw_svc_jit_dispatch_leave(void) {
    if(shdw_svc_jit_dispatch_depth) {
        shdw_svc_jit_dispatch_depth--;
    }
}

shdw_svc_jit_transition_t shdw_svc_jit_protect_before(void *address, size_t size,
                                                      vm_prot_t protection) {
    if(!shdw_svc_jit_transitions_ready() || !(protection & VM_PROT_EXECUTE)) {
        return SHDW_SVC_JIT_TRANSITION_NONE;
    }

    uintptr_t range_start = 0;
    uintptr_t range_end = 0;
    if(!shdw_svc_jit_normalize_range(address, size, &range_start,
                                     &range_end)) {
        return SHDW_SVC_JIT_TRANSITION_NONE;
    }

    shdw_svc_jit_transition_t transition = SHDW_SVC_JIT_TRANSITION_NONE;
    uintptr_t cursor = range_start;

    while(cursor < range_end) {
        shdw_svc_jit_region_t region;
        if(!shdw_svc_jit_probe_region(cursor, range_end, &region)) {
            break;
        }

        uintptr_t next = region.start + region.length;
        if(next <= cursor) {
            break;
        }

        if(region.admitted) {
            uintptr_t start = region.start;
            size_t length = region.length;
            uintptr_t base = region.base;
            size_t region_size = region.region_size;
            vm_prot_t current = region.protection;
            BOOL anonymous = region.anonymous;
            shdw_svc_jit_decision_t decision =
                shdw_svc_jit_protect_decision(current, protection);

            if(decision == SHDW_SVC_JIT_DECISION_PREPATCH) {
                if(!anonymous) {
                    // File-backed writable mappings may be MAP_SHARED; never
                    // patch the backing file before publication. Rescan after
                    // the caller makes the mapping RX (the COW patch path
                    // handles it there).
                    transition = SHDW_SVC_JIT_TRANSITION_SCAN_AFTER;
                } else {
                    shdw_svc_preflight_result_t pre =
                        shdw_svc_preflight_has_site(start, length);

                    if(pre == SHDW_SVC_PREFLIGHT_HIT) {
                        shdw_svc_patch_jit_chunk(start, length, base,
                                                 region_size, current, YES);
                        transition = SHDW_SVC_JIT_TRANSITION_SCAN_AFTER;
                    } else if(pre == SHDW_SVC_PREFLIGHT_FAULT) {
                        atomic_fetch_add_explicit(&shdw_svc_jit_skipped, 1,
                                                  memory_order_relaxed);
                        transition = SHDW_SVC_JIT_TRANSITION_SCAN_AFTER;
                    }
                }
            } else if(decision == SHDW_SVC_JIT_DECISION_SCAN_AFTER) {
                transition = SHDW_SVC_JIT_TRANSITION_SCAN_AFTER;
            }
        }

        cursor = next;
    }

    return transition;
}

void shdw_svc_jit_protect_after(void *address, size_t size,
                                vm_prot_t protection) {
    if(!shdw_svc_jit_transitions_ready() || !(protection & VM_PROT_EXECUTE)) {
        return;
    }

    uintptr_t range_start = 0;
    uintptr_t range_end = 0;
    if(!shdw_svc_jit_normalize_range(address, size, &range_start,
                                     &range_end)) {
        return;
    }

    uintptr_t cursor = range_start;

    while(cursor < range_end) {
        shdw_svc_jit_region_t region;
        if(!shdw_svc_jit_probe_region(cursor, range_end, &region)) {
            break;
        }

        uintptr_t next = region.start + region.length;
        if(next <= cursor) {
            break;
        }

        if(region.admitted && (region.protection & VM_PROT_EXECUTE)) {
            shdw_svc_preflight_result_t pre =
                shdw_svc_preflight_has_site(region.start, region.length);

            if(pre == SHDW_SVC_PREFLIGHT_HIT) {
                shdw_svc_patch_jit_chunk(region.start, region.length,
                                         region.base, region.region_size,
                                         region.protection, NO);
            } else if(pre == SHDW_SVC_PREFLIGHT_FAULT) {
                atomic_fetch_add_explicit(&shdw_svc_jit_skipped, 1,
                                          memory_order_relaxed);
            }
        }

        cursor = next;
    }
}

// External instruction-cache invalidation is the publication point for plain
// RWX JIT pages (MAP_JIT pages also publish through the write-protect toggle).
// Round the caller's range to whole pages so the JIT transition path can
// validate the containing executable mapping.
void shdw_svc_scan_icache_range(void *address, size_t length) {
    uintptr_t start = (uintptr_t)address;

    if(!start || !length || start > UINTPTR_MAX - length) {
        return;
    }

    uintptr_t end = start + length;
    size_t page = shdw_svc_page_size();
    start &= ~(uintptr_t)(page - 1);

    if(end > UINTPTR_MAX - (page - 1)) {
        return;
    }

    end = (end + (page - 1)) & ~(uintptr_t)(page - 1);

    if(end <= start) {
        return;
    }

    shdw_svc_jit_protect_after((void *)start, (size_t)(end - start),
                               VM_PROT_READ | VM_PROT_EXECUTE);
}

static BOOL shdw_svc_snapshot_region_admitted(BOOL anonymous,
                                              vm_prot_t protection,
                                              BOOL shared_cache_known,
                                              BOOL private_file_backed) {
    if((protection & (VM_PROT_READ | VM_PROT_EXECUTE)) !=
       (VM_PROT_READ | VM_PROT_EXECUTE)) {
        return NO;
    }
    if(anonymous) {
        return YES;
    }
    if(!shared_cache_known) {
        return NO;
    }
    return !(protection & VM_PROT_WRITE) || private_file_backed;
}

static void shdw_svc_scan_preexisting(void) {
    shdw_svc_resolve_jit_write_protect();

    vm_address_t cursor = 0;
    size_t page = shdw_svc_page_size();
    BOOL file_backed_snapshot = shdw_svc_shared_cache_range_known();

    for(;;) {
        vm_address_t region = cursor;
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object_name = MACH_PORT_NULL;

        kern_return_t kr = vm_region_64(mach_task_self(), &region, &size,
                                        VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &info_count,
                                        &object_name);
        BOOL anonymous = object_name == MACH_PORT_NULL;
        shdw_svc_dispose_object(&object_name);

        if(kr != KERN_SUCCESS || !size) {
            break;
        }

        uintptr_t start = (uintptr_t)region;

        if(start > UINTPTR_MAX - (uintptr_t)size) {
            break;
        }

        uintptr_t end = start + (uintptr_t)size;

        if(end <= start) {
            break;
        }

        if(end <= cursor) {
            if(cursor > UINTPTR_MAX - page) {
                break;
            }
            cursor += page;
            continue;
        }

        size_t span = (size_t)(end - start);
        BOOL executable =
            (info.protection & (VM_PROT_READ | VM_PROT_EXECUTE)) ==
                (VM_PROT_READ | VM_PROT_EXECUTE);
        BOOL overlaps_image = executable &&
            shdw_svc_range_overlaps_image(start, span);
        BOOL in_shared_cache = executable && !anonymous &&
            shdw_svc_range_in_shared_cache(start, span);
        BOOL private_file = executable && !anonymous &&
            (info.protection & VM_PROT_WRITE) &&
            !overlaps_image && !in_shared_cache &&
            shdw_svc_file_backed_is_private(start, span);

        if(shdw_svc_snapshot_region_admitted(anonymous, info.protection,
                                             file_backed_snapshot,
                                             private_file) &&
           !overlaps_image &&
           !shdw_svc_range_overlaps_island(start, span) &&
           (anonymous || !in_shared_cache)) {
            if(anonymous) {
                shdw_svc_jit_track_range((void *)start,
                                         (size_t)(end - start));
            }
            uintptr_t chunk = start;

            while(chunk < end) {
                size_t chunk_size = end - chunk;

                if(chunk_size > SHDW_SVC_JIT_CHUNK_BYTES) {
                    chunk_size = SHDW_SVC_JIT_CHUNK_BYTES;
                }

                shdw_svc_preflight_result_t pre =
                    shdw_svc_preflight_has_site(chunk, chunk_size);

                if(pre == SHDW_SVC_PREFLIGHT_HIT) {
                    shdw_svc_patch_jit_chunk(chunk, chunk_size, start,
                                             (size_t)(end - start),
                                             info.protection, NO);
                } else if(pre == SHDW_SVC_PREFLIGHT_FAULT) {
                    atomic_fetch_add_explicit(&shdw_svc_jit_skipped, 1,
                                              memory_order_relaxed);
                    break;
                }

                chunk += chunk_size;
            }
        }

        if(end <= cursor) {
            break;
        }
        cursor = (vm_address_t)end;
    }

    if(SHDWSVCPatchJitSkips()) {
        NSLog(@"[Shadow][svc] %u jit chunks left native",
              SHDWSVCPatchJitSkips());
    }
}

// pthread_jit_write_protect_np(1) re-enables execution of MAP_JIT pages after
// the app wrote new code into them. There is no address argument, so walk the
// tracked MAP_JIT/anonymous executable ranges and run the same preflight +
// stop-the-world patch path used by the install snapshot.
void shdw_svc_scan_map_jit_pages(void) {
    if(!shdw_svc_jit_transitions_ready()) {
        return;
    }

    shdw_svc_jit_range_t ranges[SHDW_SVC_JIT_RANGE_MAX];
    size_t range_count = 0;
    BOOL scan_all = NO;

    pthread_mutex_lock(&shdw_svc_jit_range_lock);
    scan_all = shdw_svc_jit_range_overflow;
    if(!scan_all) {
        range_count = shdw_svc_jit_range_count;
        if(range_count) {
            memcpy(ranges, shdw_svc_jit_ranges,
                   range_count * sizeof(ranges[0]));
        }
    }
    pthread_mutex_unlock(&shdw_svc_jit_range_lock);

    if(!scan_all && !range_count) {
        scan_all = YES;
    }

    vm_address_t cursor = 0;
    size_t page = shdw_svc_page_size();

    for(;;) {
        vm_address_t region = cursor;
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object_name = MACH_PORT_NULL;

        kern_return_t kr = vm_region_64(mach_task_self(), &region, &size,
                                        VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &info_count,
                                        &object_name);
        BOOL anonymous = object_name == MACH_PORT_NULL;
        shdw_svc_dispose_object(&object_name);

        if(kr != KERN_SUCCESS || !size) {
            break;
        }

        uintptr_t start = (uintptr_t)region;

        if(start > UINTPTR_MAX - (uintptr_t)size) {
            break;
        }

        uintptr_t end = start + (uintptr_t)size;

        if(end <= start) {
            break;
        }

        if(end <= cursor) {
            if(cursor > UINTPTR_MAX - page) {
                break;
            }
            cursor += page;
            continue;
        }

        if(anonymous &&
           (info.protection & (VM_PROT_READ | VM_PROT_EXECUTE)) ==
               (VM_PROT_READ | VM_PROT_EXECUTE) &&
           !shdw_svc_range_overlaps_image(start, (size_t)(end - start)) &&
           !shdw_svc_range_overlaps_island(start, (size_t)(end - start))) {
            BOOL tracked = scan_all ||
                (info.protection & VM_PROT_WRITE) != 0;

            if(!tracked) {
                for(size_t i = 0; i < range_count; i++) {
                    if(start < ranges[i].end && end > ranges[i].base) {
                        tracked = YES;
                        break;
                    }
                }
            }

            if(tracked) {
                uintptr_t chunk = start;

                while(chunk < end) {
                    size_t chunk_size = end - chunk;

                    if(chunk_size > SHDW_SVC_JIT_CHUNK_BYTES) {
                        chunk_size = SHDW_SVC_JIT_CHUNK_BYTES;
                    }

                    shdw_svc_preflight_result_t pre =
                        shdw_svc_preflight_has_site(chunk, chunk_size);

                    if(pre == SHDW_SVC_PREFLIGHT_HIT) {
                        shdw_svc_patch_jit_chunk(chunk, chunk_size, start,
                                                 (size_t)(end - start),
                                                 info.protection, NO);
                    } else if(pre == SHDW_SVC_PREFLIGHT_FAULT) {
                        atomic_fetch_add_explicit(&shdw_svc_jit_skipped, 1,
                                                  memory_order_relaxed);
                        break;
                    }

                    chunk += chunk_size;
                }
            }
        }

        if(end <= cursor) {
            break;
        }
        cursor = (vm_address_t)end;
    }
}

static BOOL shdw_svc_image_data_in_code(const struct mach_header* mh, intptr_t slide,
                                        const struct data_in_code_entry **entries,
                                        size_t *count) {
    if(entries) {
        *entries = NULL;
    }
    if(count) {
        *count = 0;
    }

    uint32_t dataoff = 0;
    uint32_t datasize = 0;
    BOOL found = NO;
    const uint8_t *command = (const uint8_t*)mh + sizeof(struct mach_header_64);
    size_t remaining = mh->sizeofcmds;

    for(uint32_t i = 0; i < mh->ncmds && remaining >= sizeof(struct load_command); i++) {
        const struct load_command *lc = (const struct load_command*)command;
        size_t size = lc->cmdsize;

        if(size < sizeof(*lc) || size > remaining || size % 8) {
            return NO;
        }
        if(lc->cmd == LC_DATA_IN_CODE &&
           size >= sizeof(struct linkedit_data_command) && !found) {
            const struct linkedit_data_command *linkedit =
                (const struct linkedit_data_command*)lc;
            dataoff = linkedit->dataoff;
            datasize = linkedit->datasize;
            found = YES;
        }
        command += size;
        remaining -= size;
    }

    if(!found || !datasize) {
        return NO;
    }
    if(datasize % sizeof(struct data_in_code_entry) != 0) {
        return NO;
    }

    command = (const uint8_t*)mh + sizeof(struct mach_header_64);
    remaining = mh->sizeofcmds;

    for(uint32_t i = 0; i < mh->ncmds && remaining >= sizeof(struct load_command); i++) {
        const struct load_command *lc = (const struct load_command*)command;
        size_t size = lc->cmdsize;

        if(size < sizeof(*lc) || size > remaining || size % 8) {
            return NO;
        }
        if(lc->cmd == LC_SEGMENT_64 && size >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg =
                (const struct segment_command_64*)lc;

            if(seg->fileoff <= dataoff &&
               (uint64_t)dataoff - seg->fileoff <= seg->filesize &&
               (uint64_t)datasize <= seg->filesize -
                                     ((uint64_t)dataoff - seg->fileoff) &&
               (uint64_t)dataoff - seg->fileoff <= seg->vmsize &&
               (uint64_t)datasize <= seg->vmsize -
                                     ((uint64_t)dataoff - seg->fileoff)) {
                uint64_t offset = (uint64_t)dataoff - seg->fileoff;
                uintptr_t base = (uintptr_t)seg->vmaddr + (uintptr_t)slide;

                if(base <= UINTPTR_MAX - (uintptr_t)offset) {
                    uintptr_t address = base + (uintptr_t)offset;

                    if(address && address % sizeof(uint32_t) == 0) {
                        if(entries) {
                            *entries = (const struct data_in_code_entry*)address;
                        }
                        if(count) {
                            *count = datasize / sizeof(struct data_in_code_entry);
                        }
                        return YES;
                    }
                }
            }
        }
        command += size;
        remaining -= size;
    }

    return NO;
}

static void shdw_svc_patch_image(const struct mach_header* mh, intptr_t slide, const char* path) {
    if(mh->magic != MH_MAGIC_64 || mh->cputype != CPU_TYPE_ARM64) {
        return;
    }

    const struct data_in_code_entry *data_entries = NULL;
    size_t data_count = 0;
    BOOL has_data_metadata = shdw_svc_image_data_in_code(mh, slide, &data_entries,
                                                         &data_count);
    const uint8_t *command = (const uint8_t*)mh + sizeof(struct mach_header_64);
    size_t remaining = mh->sizeofcmds;

    for(uint32_t i = 0; i < mh->ncmds && remaining >= sizeof(struct load_command); i++) {
        const struct load_command *lc = (const struct load_command*)command;
        size_t size = lc->cmdsize;
        if(size < sizeof(*lc) || size > remaining || size % 8) {
            return;
        }

        if(lc->cmd == LC_SEGMENT_64 && size >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64*)lc;
            const struct section_64 *sections = (const struct section_64*)(seg + 1);
            const vm_prot_t rx = VM_PROT_READ | VM_PROT_EXECUTE;

            if((seg->initprot & rx) == rx &&
               seg->nsects <= (size - sizeof(*seg)) / sizeof(*sections)) {
                uint64_t span = seg->filesize < seg->vmsize ? seg->filesize : seg->vmsize;
                for(uint32_t j = 0; j < seg->nsects; j++) {
                    const struct section_64 *sec = &sections[j];
                    BOOL pure = (sec->flags & S_ATTR_PURE_INSTRUCTIONS) != 0;
                    BOOL mixed = (sec->flags & S_ATTR_SOME_INSTRUCTIONS) != 0;

                    // Mixed sections are only safe with linker data-in-code
                    // ranges; without metadata leave them untouched.
                    if((!pure && !(mixed && has_data_metadata)) ||
                       sec->addr < seg->vmaddr || sec->size < sizeof(uint32_t)) {
                        continue;
                    }

                    uint64_t offset = sec->addr - seg->vmaddr;
                    uintptr_t addr = (uintptr_t)sec->addr + (uintptr_t)slide;
                    if(offset < span && sec->size <= span - offset &&
                       addr && addr % sizeof(uint32_t) == 0) {
                        shdw_svc_patch_memory(addr, (size_t)sec->size,
                                              data_entries, data_count,
                                              (uintptr_t)mh, path);
                    }
                }
            }
        }

        command += size;
        remaining -= size;
    }
}

// Add-image callback: resolve the image path when dyld exposes one, apply the
// dynamic admission rule, scan. Registered through the REAL dyld registration
// (the dyld.x hook passes Shadow-internal callers through), so the replay
// covers every already-loaded image — including the app binary — before the
// app runs.
static const struct mach_header* shdw_svc_own_image = NULL;
static BOOL shdw_svc_replaying_images = NO;

static void shdw_svc_image_add(const struct mach_header* mh, intptr_t slide) {
    if(!mh || !shdw_svc_own_image || mh == shdw_svc_own_image) {
        return;
    }

    const char* path = NULL;
    for(uint32_t i = 0; i < _dyld_image_count(); i++) {
        if(_dyld_get_image_header(i) == mh) {
            path = _dyld_get_image_name(i);
            break;
        }
    }

    if(shdw_svc_skip_image(mh, path, shdw_svc_replaying_images)) {
        return;
    }

    shdw_svc_patch_image(mh, slide, (path && path[0]) ? path : "<unnamed>");
}

// Installed from the universal syscall installer, so its preference gates it (the
// unit only installs when the pref is on). Idempotent.
void shdw_svc_patch_install(void) {
    static BOOL installed = NO;

    if(installed) {
        return;
    }

    Dl_info info = {0};
    if(!dladdr((const void*)shdw_svc_patch_install, &info) || !info.dli_fbase) {
        return;
    }

    shdw_svc_own_image = (const struct mach_header*)info.dli_fbase;
    shdw_svc_replaying_images = YES;
    installed = YES;
    _dyld_register_func_for_add_image(shdw_svc_image_add);
    shdw_svc_replaying_images = NO;
    shdw_svc_scan_preexisting();
    atomic_store_explicit(&shdw_svc_jit_transitions_enabled, YES,
                          memory_order_release);
}

#else   // !__arm64__

// Rootful-legacy armv7 lane: no ARM64 svc interception (arm64-only
// encoding scan; see the file header). The stubs keep syscall.x/mem.x
// linkable.
void shdw_svc_patch_install(void) {
}

BOOL shdw_svc_addr_in_island(const void *address) {
    (void)address;
    return NO;
}

void shdw_svc_jit_track_range(void *address, size_t size) {
    (void)address;
    (void)size;
}

void shdw_svc_jit_untrack_range(void *address, size_t size) {
    (void)address;
    (void)size;
}

void shdw_svc_scan_map_jit_pages(void) {
}

shdw_svc_jit_transition_t shdw_svc_jit_protect_before(void *address,
                                                      size_t size,
                                                      vm_prot_t protection) {
    (void)address;
    (void)size;
    (void)protection;
    return SHDW_SVC_JIT_TRANSITION_NONE;
}

void shdw_svc_jit_protect_after(void *address, size_t size,
                                vm_prot_t protection) {
    (void)address;
    (void)size;
    (void)protection;
}

void shdw_svc_scan_icache_range(void *address, size_t length) {
    (void)address;
    (void)length;
}

static _Thread_local unsigned int shdw_svc_jit_dispatch_depth;

BOOL shdw_svc_jit_dispatch_enter(void) {
    if(shdw_svc_jit_dispatch_depth) {
        shdw_svc_jit_dispatch_depth++;
        return NO;
    }
    shdw_svc_jit_dispatch_depth = 1;
    return YES;
}

void shdw_svc_jit_dispatch_leave(void) {
    if(shdw_svc_jit_dispatch_depth) {
        shdw_svc_jit_dispatch_depth--;
    }
}

#endif  // __arm64__
