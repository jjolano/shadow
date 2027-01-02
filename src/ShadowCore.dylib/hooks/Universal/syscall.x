#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#import "UniversalHooks.h"
#import "../../policy/EnvironmentPolicy.h"
#import "../../policy/PathPolicy.h"
#import "../../policy/ProcessPolicy.h"

#import <unistd.h>
#import <stdlib.h>
#import <string.h>
#import <limits.h>
#import <sys/mount.h>
#import <sys/event.h>
#import <sys/mman.h>
#import <sys/socket.h>
#import <sys/uio.h>
#import <libkern/OSCacheControl.h>

// Shared restricted-loopback socket policy implemented in sandbox.x (the
// libc hooks and this raw dispatch must agree on endpoint ownership).
extern BOOL shdw_socket_connect_denied(int sockfd,
                                       const struct sockaddr *addr,
                                       socklen_t addrlen);
extern BOOL shdw_socket_connectx_denied(int sockfd,
                                        const sa_endpoints_t *endpoints);
extern void shdw_socket_note_accept(int sockfd);
extern void shdw_socket_note_bind(int sockfd);
extern void shdw_socket_note_listen(int sockfd);
extern void shdw_socket_note_disconnect(int sockfd);
extern void shdw_socket_note_close(int sockfd);
extern void shdw_socket_note_setsockopt(int sockfd, int level,
                                        int option_name,
                                        const void *option_value,
                                        socklen_t option_len);
extern void shdw_socket_note_remote(int sockfd);

// Forward declaration: shared post-success csops policy, defined in the
// csops section below (used by the raw SYS_csops dispatch case).
static BOOL shdw_csops_apply_after_success(unsigned int ops, void* useraddr, size_t usersize, const void* caller);

// Forwards an intercepted syscall() call with exact arguments. There is no
// v-syscall, so a va_list can't be forwarded through a variadic `...`: the
// trampoline re-reads the argument list and re-passes it with explicit
// parameters. Only the intercepted numbers reach this function (all of
// them take pointers and/or ints — reading pointer-width slots preserves
// every value); unknown numbers pass through replaced_syscall without any
// vararg read.
//
// The number→shape mapping comes from hooks/RawSyscalls.def (single source
// of truth); each SHADW_RAW_CAT/FWD token has one body below, shared by
// every syscall of that shape (the open-family bodies read the mode arg
// only when O_CREAT is set).
static long (*original_syscall)(int number, ...);
static int (*original___sysctl)(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
static int (*original_sysctlbyname)(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
static int (*original___sysctlbyname)(const char* name, size_t namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
static int (*original_csops)(pid_t pid, unsigned int ops, void* useraddr, size_t usersize);
static int replaced_csops(pid_t pid, unsigned int ops, void* useraddr, size_t usersize);
static int (*original_csops_audittoken)(pid_t pid, unsigned int ops, void* useraddr, size_t usersize, audit_token_t* token);
static int replaced_csops_audittoken(pid_t pid, unsigned int ops, void* useraddr, size_t usersize, audit_token_t* token);
static char*** (*original_NSGetEnviron)(void);
static char*** replaced_NSGetEnviron(void);

#if defined(__arm64__)
static int (*original_mprotect)(void *, size_t, int);
static int replaced_mprotect(void *, size_t, int);
static int (*original___mprotect)(void *, size_t, int);
static int replaced___mprotect(void *, size_t, int);
static int (*original_munmap)(void *, size_t);
static int replaced_munmap(void *, size_t);

extern kern_return_t mach_vm_map(
    vm_map_t target_task, mach_vm_address_t *address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, mem_entry_name_port_t object,
    memory_object_offset_t offset, boolean_t copy, vm_prot_t cur_protection,
    vm_prot_t max_protection, vm_inherit_t inheritance);
extern kern_return_t _kernelrpc_mach_vm_map_trap(
    mach_port_name_t target, mach_vm_offset_t *address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, vm_prot_t cur_protection);
extern kern_return_t _kernelrpc_mach_vm_allocate_trap(
    mach_port_name_t target, mach_vm_offset_t *address, mach_vm_size_t size,
    int flags);
extern kern_return_t _kernelrpc_mach_vm_deallocate_trap(
    mach_port_name_t target, mach_vm_address_t address, mach_vm_size_t size);
extern kern_return_t mach_vm_allocate(vm_map_t target_task,
                                      mach_vm_address_t *address,
                                      mach_vm_size_t size, int flags);
extern kern_return_t mach_vm_deallocate(vm_map_t target_task,
                                        mach_vm_address_t address,
                                        mach_vm_size_t size);
extern kern_return_t vm_map(vm_map_t target_task, vm_address_t *address,
                            vm_size_t size, vm_address_t mask, int flags,
                            mem_entry_name_port_t object, vm_offset_t offset,
                            boolean_t copy, vm_prot_t cur_protection,
                            vm_prot_t max_protection,
                            vm_inherit_t inheritance);
extern kern_return_t _kernelrpc_vm_map(
    vm_map_t target_task, vm_address_t *address, vm_size_t size,
    vm_address_t mask, int flags, mem_entry_name_port_t object,
    vm_offset_t offset, boolean_t copy, vm_prot_t cur_protection,
    vm_prot_t max_protection, vm_inherit_t inheritance);
extern kern_return_t _kernelrpc_mach_vm_map(
    vm_map_t target_task, mach_vm_address_t *address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, mem_entry_name_port_t object,
    memory_object_offset_t offset, boolean_t copy, vm_prot_t cur_protection,
    vm_prot_t max_protection, vm_inherit_t inheritance);
extern kern_return_t _kernelrpc_vm_remap(
    mach_port_name_t target, vm_address_t *target_address, vm_size_t size,
    vm_offset_t mask, int flags, mach_port_name_t src_task,
    vm_address_t src_address, boolean_t copy, vm_prot_t *cur_protection,
    vm_prot_t *max_protection, vm_inherit_t inheritance);
extern kern_return_t _kernelrpc_mach_vm_allocate(
    mach_port_name_t target, mach_vm_offset_t *address, mach_vm_size_t size,
    int flags);
extern kern_return_t _kernelrpc_mach_vm_deallocate(
    mach_port_name_t target, mach_vm_address_t address, mach_vm_size_t size);
extern kern_return_t vm_remap(vm_map_t target_task,
                              vm_address_t *target_address, vm_size_t size,
                              vm_address_t mask, int flags, vm_map_t src_task,
                              vm_address_t src_address, boolean_t copy,
                              vm_prot_t *cur_protection,
                              vm_prot_t *max_protection,
                              vm_inherit_t inheritance);
extern kern_return_t vm_remap_new(
    vm_map_t target_task, vm_address_t *target_address, vm_size_t size,
    vm_address_t mask, int flags, vm_map_t src_task,
    vm_address_t src_address, boolean_t copy, vm_prot_t *cur_protection,
    vm_prot_t *max_protection, vm_inherit_t inheritance);
extern kern_return_t _kernelrpc_vm_remap_new(
    vm_map_t target_task, vm_address_t *target_address, vm_size_t size,
    vm_address_t mask, int flags, vm_map_t src_task,
    vm_address_t src_address, boolean_t copy, vm_prot_t *cur_protection,
    vm_prot_t *max_protection, vm_inherit_t inheritance);
extern kern_return_t vm_copy(vm_map_t target_task, vm_address_t source_address,
                             vm_size_t size, vm_address_t dest_address);
extern kern_return_t vm_allocate(vm_map_t target_task, vm_address_t *address,
                                 vm_size_t size, int flags);
extern kern_return_t vm_deallocate(vm_map_t target_task, vm_address_t address,
                                   vm_size_t size);

static void *(*original_mmap)(void *, size_t, int, int, int, off_t);
static void *replaced_mmap(void *, size_t, int, int, int, off_t);
static void *(*original___mmap)(void *, size_t, int, int, int, off_t);
static void *replaced___mmap(void *, size_t, int, int, int, off_t);
static kern_return_t (*original_mach_vm_map)(
    vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
    mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t,
    vm_prot_t, vm_inherit_t);
static kern_return_t replaced_mach_vm_map(
    vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
    mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t,
    vm_prot_t, vm_inherit_t);
static kern_return_t (*original_kernelrpc_mach_vm_map_trap)(
    mach_port_name_t, mach_vm_offset_t *, mach_vm_size_t, mach_vm_offset_t,
    int, vm_prot_t);
static kern_return_t replaced_kernelrpc_mach_vm_map_trap(
    mach_port_name_t, mach_vm_offset_t *, mach_vm_size_t, mach_vm_offset_t,
    int, vm_prot_t);
extern kern_return_t mach_vm_remap(
    vm_map_t target_task, mach_vm_address_t *target_address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, vm_map_t src_task,
    mach_vm_address_t src_address, boolean_t copy, vm_prot_t *cur_protection,
    vm_prot_t *max_protection, vm_inherit_t inheritance);
extern kern_return_t mach_vm_remap_new(
    mach_port_name_t target, mach_vm_address_t *target_address,
    mach_vm_size_t size, mach_vm_offset_t mask, int flags,
    mach_port_name_t src_task, mach_vm_address_t src_address, boolean_t copy,
    vm_prot_t *cur_protection, vm_prot_t *max_protection,
    vm_inherit_t inheritance);
extern kern_return_t _kernelrpc_mach_vm_remap_new(
    mach_port_name_t target, mach_vm_address_t *target_address,
    mach_vm_size_t size, mach_vm_offset_t mask, int flags,
    mach_port_name_t src_task, mach_vm_address_t src_address, boolean_t copy,
    vm_prot_t *cur_protection, vm_prot_t *max_protection,
    vm_inherit_t inheritance);
extern kern_return_t _kernelrpc_mach_vm_remap(
    mach_port_name_t target, mach_vm_address_t *target_address,
    mach_vm_size_t size, mach_vm_offset_t mask, int flags,
    mach_port_name_t src_task, mach_vm_address_t src_address, boolean_t copy,
    vm_prot_t *cur_protection, vm_prot_t *max_protection,
    vm_inherit_t inheritance);
extern kern_return_t mach_vm_copy(
    vm_map_t target_task, mach_vm_address_t source_address, mach_vm_size_t size,
    mach_vm_address_t dest_address);
extern kern_return_t mach_vm_write(vm_map_t target_task,
                                   mach_vm_address_t address, vm_offset_t data,
                                   mach_msg_type_number_t dataCnt);
extern kern_return_t vm_write(vm_map_t target_task, vm_address_t address,
                              vm_offset_t data, mach_msg_type_number_t dataCnt);
static kern_return_t (*original_mach_vm_remap)(
    vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
    vm_map_t, mach_vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *,
    vm_inherit_t);
static kern_return_t replaced_mach_vm_remap(
    vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
    vm_map_t, mach_vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *,
    vm_inherit_t);
static kern_return_t (*original_kernelrpc_mach_vm_remap)(
    mach_port_name_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
    int, mach_port_name_t, mach_vm_address_t, boolean_t, vm_prot_t *,
    vm_prot_t *, vm_inherit_t);
static kern_return_t replaced_kernelrpc_mach_vm_remap(
    mach_port_name_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
    int, mach_port_name_t, mach_vm_address_t, boolean_t, vm_prot_t *,
    vm_prot_t *, vm_inherit_t);
static kern_return_t (*original_mach_vm_remap_new)(
    mach_port_name_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
    int, mach_port_name_t, mach_vm_address_t, boolean_t, vm_prot_t *,
    vm_prot_t *, vm_inherit_t);
static kern_return_t replaced_mach_vm_remap_new(
    mach_port_name_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
    int, mach_port_name_t, mach_vm_address_t, boolean_t, vm_prot_t *,
    vm_prot_t *, vm_inherit_t);
static kern_return_t (*original_kernelrpc_mach_vm_remap_new)(
    mach_port_name_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
    int, mach_port_name_t, mach_vm_address_t, boolean_t, vm_prot_t *,
    vm_prot_t *, vm_inherit_t);
static kern_return_t replaced_kernelrpc_mach_vm_remap_new(
    mach_port_name_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
    int, mach_port_name_t, mach_vm_address_t, boolean_t, vm_prot_t *,
    vm_prot_t *, vm_inherit_t);
static kern_return_t (*original_mach_vm_copy)(
    vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t);
static kern_return_t replaced_mach_vm_copy(
    vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t);
static kern_return_t (*original_mach_vm_write)(
    vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);
static kern_return_t replaced_mach_vm_write(
    vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);
static kern_return_t (*original_vm_write)(
    vm_map_t, vm_address_t, vm_offset_t, mach_msg_type_number_t);
static kern_return_t replaced_vm_write(
    vm_map_t, vm_address_t, vm_offset_t, mach_msg_type_number_t);
static kern_return_t (*original_kernelrpc_mach_vm_allocate)(
    mach_port_name_t, mach_vm_offset_t *, mach_vm_size_t, int);
static kern_return_t replaced_kernelrpc_mach_vm_allocate(
    mach_port_name_t, mach_vm_offset_t *, mach_vm_size_t, int);
static kern_return_t (*original_kernelrpc_mach_vm_deallocate)(
    mach_port_name_t, mach_vm_address_t, mach_vm_size_t);
static kern_return_t replaced_kernelrpc_mach_vm_deallocate(
    mach_port_name_t, mach_vm_address_t, mach_vm_size_t);
static kern_return_t (*original_kernelrpc_mach_vm_allocate_trap)(
    mach_port_name_t, mach_vm_offset_t *, mach_vm_size_t, int);
static kern_return_t replaced_kernelrpc_mach_vm_allocate_trap(
    mach_port_name_t, mach_vm_offset_t *, mach_vm_size_t, int);
static kern_return_t (*original_kernelrpc_mach_vm_deallocate_trap)(
    mach_port_name_t, mach_vm_address_t, mach_vm_size_t);
static kern_return_t replaced_kernelrpc_mach_vm_deallocate_trap(
    mach_port_name_t, mach_vm_address_t, mach_vm_size_t);
static kern_return_t (*original_mach_vm_allocate)(
    vm_map_t, mach_vm_address_t *, mach_vm_size_t, int);
static kern_return_t replaced_mach_vm_allocate(vm_map_t, mach_vm_address_t *,
                                               mach_vm_size_t, int);
static kern_return_t (*original_mach_vm_deallocate)(vm_map_t,
                                                    mach_vm_address_t,
                                                    mach_vm_size_t);
static kern_return_t replaced_mach_vm_deallocate(vm_map_t, mach_vm_address_t,
                                                 mach_vm_size_t);
static kern_return_t (*original_vm_map)(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int,
    mem_entry_name_port_t, vm_offset_t, boolean_t, vm_prot_t, vm_prot_t,
    vm_inherit_t);
static kern_return_t replaced_vm_map(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int,
    mem_entry_name_port_t, vm_offset_t, boolean_t, vm_prot_t, vm_prot_t,
    vm_inherit_t);
static kern_return_t (*original_kernelrpc_vm_map)(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int,
    mem_entry_name_port_t, vm_offset_t, boolean_t, vm_prot_t, vm_prot_t,
    vm_inherit_t);
static kern_return_t replaced_kernelrpc_vm_map(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int,
    mem_entry_name_port_t, vm_offset_t, boolean_t, vm_prot_t, vm_prot_t,
    vm_inherit_t);
static kern_return_t (*original_kernelrpc_mach_vm_map)(
    vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
    mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t,
    vm_prot_t, vm_inherit_t);
static kern_return_t replaced_kernelrpc_mach_vm_map(
    vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
    mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t,
    vm_prot_t, vm_inherit_t);
static kern_return_t (*original_vm_remap)(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int, vm_map_t,
    vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
static kern_return_t (*original_kernelrpc_vm_remap)(
    vm_map_t, vm_address_t *, vm_size_t, vm_offset_t, int, vm_map_t,
    vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
static kern_return_t replaced_kernelrpc_vm_remap(
    vm_map_t, vm_address_t *, vm_size_t, vm_offset_t, int, vm_map_t,
    vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
static kern_return_t replaced_vm_remap(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int, vm_map_t,
    vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
static kern_return_t (*original_vm_remap_new)(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int, vm_map_t,
    vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
static kern_return_t replaced_vm_remap_new(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int, vm_map_t,
    vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
static kern_return_t (*original_kernelrpc_vm_remap_new)(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int, vm_map_t,
    vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
static kern_return_t replaced_kernelrpc_vm_remap_new(
    vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int, vm_map_t,
    vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
static kern_return_t (*original_vm_copy)(vm_map_t, vm_address_t, vm_size_t,
                                         vm_address_t);
static kern_return_t replaced_vm_copy(vm_map_t, vm_address_t, vm_size_t,
                                      vm_address_t);
static kern_return_t (*original_vm_allocate)(vm_map_t, vm_address_t *,
                                             vm_size_t, int);
static kern_return_t replaced_vm_allocate(vm_map_t, vm_address_t *, vm_size_t,
                                          int);
static kern_return_t (*original_vm_deallocate)(vm_map_t, vm_address_t,
                                               vm_size_t);
static kern_return_t replaced_vm_deallocate(vm_map_t, vm_address_t, vm_size_t);
static void (*original_pthread_jit_write_protect_np)(int);
static void replaced_pthread_jit_write_protect_np(int enabled);
typedef int (*shdw_jit_write_callback_fn)(void *);
static int (*original_pthread_jit_write_with_callback_np)(
    shdw_jit_write_callback_fn, void *);
static int replaced_pthread_jit_write_with_callback_np(
    shdw_jit_write_callback_fn, void *);
static void (*original_sys_icache_invalidate)(void *, size_t);
static void replaced_sys_icache_invalidate(void *, size_t);
#endif

static vm_prot_t shdw_vm_prot_from_posix(int prot) {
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

static size_t shdw_jit_page_round_size(size_t size) {
    size_t page = (size_t)vm_page_size;
    if(page < 4096) {
        page = 0x4000;
    }
    if(!size || size > SIZE_MAX - (page - 1)) {
        return 0;
    }
    return (size + page - 1) & ~(page - 1);
}

static int shdw_raw_root_statfs(struct statfs* root) {
    return (int)original_syscall(SYS_statfs64, "/", root);
}
// Guarded open raw family: a hidden/ruleset-restricted path is forwarded as
// "" so the kernel's guard validation (O_CLOEXEC/guardflags/guard copyin)
// runs first and the absent-path result stays identical. Set by the external
// dispatch case and consumed by the two forwarders below.
static __thread const char* shdw_raw_guarded_path_override = NULL;

static long shdw_fwd_P1(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);

    return original_syscall(number, (const char *) a1);
}

#define SHDW_FWD_2(NAME, T1, T2) \
    static long shdw_fwd_##NAME(int number, va_list args) { \
        intptr_t a1 = va_arg(args, intptr_t); \
        intptr_t a2 = va_arg(args, intptr_t); \
        return original_syscall(number, (T1) a1, (T2) a2); \
    }

#define SHDW_FWD_3(NAME, T1, T2, T3) \
    static long shdw_fwd_##NAME(int number, va_list args) { \
        intptr_t a1 = va_arg(args, intptr_t); \
        intptr_t a2 = va_arg(args, intptr_t); \
        intptr_t a3 = va_arg(args, intptr_t); \
        return original_syscall(number, (T1) a1, (T2) a2, (T3) a3); \
    }

#define SHDW_FWD_4(NAME, T1, T2, T3, T4) \
    static long shdw_fwd_##NAME(int number, va_list args) { \
        intptr_t a1 = va_arg(args, intptr_t); \
        intptr_t a2 = va_arg(args, intptr_t); \
        intptr_t a3 = va_arg(args, intptr_t); \
        intptr_t a4 = va_arg(args, intptr_t); \
        return original_syscall(number, (T1) a1, (T2) a2, (T3) a3, (T4) a4); \
    }

#define SHDW_FWD_5(NAME, T1, T2, T3, T4, T5) \
    static long shdw_fwd_##NAME(int number, va_list args) { \
        intptr_t a1 = va_arg(args, intptr_t); \
        intptr_t a2 = va_arg(args, intptr_t); \
        intptr_t a3 = va_arg(args, intptr_t); \
        intptr_t a4 = va_arg(args, intptr_t); \
        intptr_t a5 = va_arg(args, intptr_t); \
        return original_syscall(number, (T1) a1, (T2) a2, (T3) a3, (T4) a4, (T5) a5); \
    }

#define SHDW_FWD_6(NAME, T1, T2, T3, T4, T5, T6) \
    static long shdw_fwd_##NAME(int number, va_list args) { \
        intptr_t a1 = va_arg(args, intptr_t); \
        intptr_t a2 = va_arg(args, intptr_t); \
        intptr_t a3 = va_arg(args, intptr_t); \
        intptr_t a4 = va_arg(args, intptr_t); \
        intptr_t a5 = va_arg(args, intptr_t); \
        intptr_t a6 = va_arg(args, intptr_t); \
        return original_syscall(number, (T1) a1, (T2) a2, (T3) a3, (T4) a4, (T5) a5, (T6) a6); \
    }

#define SHDW_FWD_7(NAME, T1, T2, T3, T4, T5, T6, T7) \
    static long shdw_fwd_##NAME(int number, va_list args) { \
        intptr_t a1 = va_arg(args, intptr_t); \
        intptr_t a2 = va_arg(args, intptr_t); \
        intptr_t a3 = va_arg(args, intptr_t); \
        intptr_t a4 = va_arg(args, intptr_t); \
        intptr_t a5 = va_arg(args, intptr_t); \
        intptr_t a6 = va_arg(args, intptr_t); \
        intptr_t a7 = va_arg(args, intptr_t); \
        return original_syscall(number, (T1) a1, (T2) a2, (T3) a3, (T4) a4, (T5) a5, (T6) a6, (T7) a7); \
    }

SHDW_FWD_2(P2I, const char *, int)

static long shdw_fwd_EXECVE(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);

    return original_syscall(number, (const char *) a1, (char *const *) a2, (char *const *) a3);
}

SHDW_FWD_3(READLINK, const char *, char *, size_t)

static long shdw_fwd_OPEN(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);

    // open only takes a mode when O_CREAT is set.
    if(((int) a2) & O_CREAT) {
        intptr_t a3 = va_arg(args, intptr_t);

        return original_syscall(number, (const char *) a1, (int) a2, (mode_t) a3);
    }

    return original_syscall(number, (const char *) a1, (int) a2);
}

static long shdw_fwd_OPENAT(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);

    // openat only takes a mode when O_CREAT is set.
    if(((int) a3) & O_CREAT) {
        intptr_t a4 = va_arg(args, intptr_t);

        return original_syscall(number, (int) a1, (const char *) a2, (int) a3, (mode_t) a4);
    }

    return original_syscall(number, (int) a1, (const char *) a2, (int) a3);
}

static long shdw_fwd_OPENDP(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);
    intptr_t a4 = va_arg(args, intptr_t);

    if(((int) a2) & O_CREAT) {
        intptr_t a5 = va_arg(args, intptr_t);

        return original_syscall(number, (const char *) a1, (int) a2, (int) a3, (int) a4, (mode_t) a5);
    }

    return original_syscall(number, (const char *) a1, (int) a2, (int) a3, (int) a4);
}

// guarded_open_np(path, guard, guardflags, flags, mode?)
static long shdw_fwd_GUARDEDOPEN(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);
    intptr_t a4 = va_arg(args, intptr_t);
    const char* path = (const char *) a1;
    const char* override = shdw_raw_guarded_path_override;
    shdw_raw_guarded_path_override = NULL;
    if(override) {
        path = override;
    }

    if(((int) a4) & O_CREAT) {
        intptr_t a5 = va_arg(args, intptr_t);
        return original_syscall(number, path, (const void *) a2, (unsigned int) a3, (int) a4, (mode_t) a5);
    }

    return original_syscall(number, path, (const void *) a2, (unsigned int) a3, (int) a4);
}

// guarded_open_dprotected_np(path, guard, guardflags, flags, dpclass, dpflags, mode?)
static long shdw_fwd_GUARDEDOPENDP(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);
    intptr_t a4 = va_arg(args, intptr_t);
    intptr_t a5 = va_arg(args, intptr_t);
    intptr_t a6 = va_arg(args, intptr_t);
    const char* path = (const char *) a1;
    const char* override = shdw_raw_guarded_path_override;
    shdw_raw_guarded_path_override = NULL;
    if(override) {
        path = override;
    }

    if(((int) a4) & O_CREAT) {
        intptr_t a7 = va_arg(args, intptr_t);
        return original_syscall(number, path, (const void *) a2, (unsigned int) a3, (int) a4, (int) a5, (int) a6, (mode_t) a7);
    }

    return original_syscall(number, path, (const void *) a2, (unsigned int) a3, (int) a4, (int) a5, (int) a6);
}

static long shdw_fwd_GETATTRLISTAT(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);
    intptr_t a4 = va_arg(args, intptr_t);
    intptr_t a5 = va_arg(args, intptr_t);
    intptr_t a6 = va_arg(args, intptr_t);

    return original_syscall(number, (int) a1, (const char *) a2, (void *) a3, (void *) a4, (size_t) a5, (unsigned long) a6);
}

SHDW_FWD_4(FSTATAT, int, const char *, struct stat *, int)

// Gated to match its RawSyscalls.def entry: SYS_mknodat is absent on the
// legacy SDK (iOS 13.7), where the def skips the case and the forwarder
// would otherwise be an unused-function error under -Werror. ATMODE is
// unconditional: linkat-family entries (unlinkat/mkdirat, present since iOS
// 8) use it on every SDK, so it always has callers.
SHDW_FWD_3(ATMODE, int, const char *, mode_t)

#ifdef SYS_mknodat
SHDW_FWD_4(ATMODEDEV, int, const char *, mode_t, dev_t)
#endif

// Phase 1 mutator shapes: plain (path, int/ids) and fd (fd, value...).
// All unconditional — the SYS_ numbers exist since the 15.6 floor.
SHDW_FWD_3(PATH3I, const char *, uid_t, gid_t)

SHDW_FWD_3(PATHMD, const char *, mode_t, dev_t)

static long shdw_fwd_PATHOFF(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);

    return original_syscall(number, (const char *) a1, (off_t) a2);
}

static long shdw_fwd_FDOFF(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);

    return original_syscall(number, (int) a1, (off_t) a2);
}

SHDW_FWD_2(FDMODE, int, mode_t)

SHDW_FWD_3(FDUIDGID, int, uid_t, gid_t)

// Phase 2 copy/clone shapes: (path, path, ...) and (dirfd, path, dirfd,
// path, ...) / (fd, dirfd, path, ...). Trailing slots (state/flags) are
// read and forwarded untouched — never inspected.
SHDW_FWD_4(PATHPATH, const char *, const char *, void *, uint32_t)

SHDW_FWD_5(CLONEAT, int, const char *, int, const char *, uint32_t)

SHDW_FWD_4(FDPATH, int, int, const char *, uint32_t)

// linkat-family shapes (present since iOS 8, unconditional): renameat is the
// 4-arg two-pair form (fd, path, fd, path); symlinkat is (target, fd, linkpath).
SHDW_FWD_4(RENAMEAT, int, const char *, int, const char *)

// mount(type, dir, flags, data): neither two-pair shape fits. Slot 1 is the
// filesystem-TYPE string (not a dirfd, so the RENAMEAT reuse narrowed a
// pointer through a 32-bit slot) and slot 3 is the flags word. The policy
// category still judges the mount point, which is slot 2.
SHDW_FWD_4(MOUNT, const char *, const char *, int, const char *)

SHDW_FWD_3(SYMLINKAT, const char *, int, const char *)

static long shdw_fwd_MPROTECT(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);

    return original_syscall(number, (void *)a1, (size_t)a2, (int)a3);
}

static long shdw_fwd_MUNMAP(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);

    return original_syscall(number, (void *)a1, (size_t)a2);
}

static long shdw_fwd_MMAP(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);
    intptr_t a4 = va_arg(args, intptr_t);
    intptr_t a5 = va_arg(args, intptr_t);
    intptr_t a6 = va_arg(args, intptr_t);

    return original_syscall(number, (void *)a1, (size_t)a2, (int)a3,
                            (int)a4, (int)a5, (off_t)a6);
}

SHDW_FWD_4(CSOPS, pid_t, unsigned int, void *, size_t)

// Raw socket syscall shapes (hooks/sandbox.x owns the policy).
SHDW_FWD_3(SOCKADDR, int, const struct sockaddr *, socklen_t)
SHDW_FWD_2(SOCKLISTEN, int, int)
SHDW_FWD_3(DISCONNECTX, int, sae_associd_t, sae_connid_t)
SHDW_FWD_3(ACCEPT, int, struct sockaddr *, socklen_t *)
SHDW_FWD_5(SETSOCKOPT, int, int, int, const void *, socklen_t)
SHDW_FWD_6(SENDTO, int, const void *, size_t, int, const struct sockaddr *, socklen_t)
SHDW_FWD_6(RECVFROM, int, void *, size_t, int, struct sockaddr *, socklen_t *)
SHDW_FWD_3(SENDMSG, int, const struct msghdr *, int)
SHDW_FWD_3(RECVMSG, int, struct msghdr *, int)

static long shdw_fwd_CLOSE(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    return original_syscall(number, (int) a1);
}

// connectx(fd, endpoints, associd, flags, iov, iovcnt, lenp, connidp).
static long shdw_fwd_CONNECTX(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);
    intptr_t a4 = va_arg(args, intptr_t);
    intptr_t a5 = va_arg(args, intptr_t);
    intptr_t a6 = va_arg(args, intptr_t);
    intptr_t a7 = va_arg(args, intptr_t);
    intptr_t a8 = va_arg(args, intptr_t);
    return original_syscall(number, (int) a1,
                            (const sa_endpoints_t *) a2,
                            (sae_associd_t) a3, (unsigned int) a4,
                            (const struct iovec *) a5,
                            (unsigned int) a6, (size_t *) a7,
                            (sae_connid_t *) a8);
}

static long shdw_fwd_SYSCTL(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);
    intptr_t a4 = va_arg(args, intptr_t);
    intptr_t a5 = va_arg(args, intptr_t);
    intptr_t a6 = va_arg(args, intptr_t);

    return original_syscall(number, (int *) a1, (u_int) a2, (void *) a3, (size_t *) a4, (void *) a5, (size_t) a6);
}

SHDW_FWD_4(XATTR4, const char *, void *, void *, size_t)
SHDW_FWD_5(XATTR5, const char *, uid_t, gid_t, int, void *)

// access_extended: (entries, size_t, results, uid_t) — a binary buffer,
// NOT a path string. Forward the slots untouched; the dispatch walks the
// buffer after success (CAT_ACCESSX).
SHDW_FWD_4(ACCESSEXT, void *, size_t, void *, uid_t)

SHDW_FWD_4(PTRACE, int, pid_t, caddr_t, int)

// Phase 4: kill(pid, sig) — same (pid) inspection as the libc hook.
SHDW_FWD_2(KILL, pid_t, int)

// kevent(kq, changelist, nchanges, eventlist, nevents, timeout): same slot
// shape as the SYSCTL forwarder (6 pointer-width slots), exact kevent types.
SHDW_FWD_6(KEVENT, int, const struct kevent *, int, struct kevent *, int, const struct timespec *)

// kevent64(kq, changelist, nchanges, eventlist, nevents, flags, timeout):
// 7 slots; the changelist/eventlist elements are struct kevent64_s (SDK
// sys/event.h), never struct kevent. Flags + timeout forward untouched.
SHDW_FWD_7(KEVENT64, int, const struct kevent64_s *, int, struct kevent64_s *, int, unsigned int, const struct timespec *)

SHDW_FWD_5(GETATTRLIST, const char *, void *, void *, size_t, unsigned long)
static long shdw_fwd_GETATTRLISTBULK(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);
    intptr_t a4 = va_arg(args, intptr_t);
    intptr_t a5 = va_arg(args, intptr_t);
    return original_syscall(number, (int) a1, (void *) a2, (void *) a3, (size_t) a4, (uint64_t) a5);
}

SHDW_FWD_6(GETXATTR, const char *, const char *, void *, size_t, u_int32_t, int)

SHDW_FWD_6(FGETXATTR, int, const char *, void *, size_t, u_int32_t, int)

SHDW_FWD_4(LISTXATTR, const char *, char *, size_t, int)

SHDW_FWD_4(FLISTXATTR, int, char *, size_t, int)

SHDW_FWD_3(REMOVEXATTR, const char *, const char *, int)

SHDW_FWD_3(FREMOVEXATTR, int, const char *, int)

SHDW_FWD_2(UTIMES, const char *, const struct timeval *)

SHDW_FWD_2(FUTIMES, int, const struct timeval *)

SHDW_FWD_2(LINK, const char *, const char *)

// rename(from, to): the 2-slot pair shape (link's twin without the link
// policy). The dispatch reads the same two endpoints for the entry-identity
// verdict the libc rename hooks apply.
SHDW_FWD_2(RENAME, const char *, const char *)

// exchangedata(path1, path2, options): the pair shape with a trailing
// options word (no existing 3-slot path/path forwarder covers it).
SHDW_FWD_3(EXCHANGEDATA, const char *, const char *, unsigned int)

SHDW_FWD_6(OPENEXT, const char *, int, uid_t, gid_t, int, void *)

SHDW_FWD_4(GETDIRENTRIES, int, void *, size_t, off_t *)

SHDW_FWD_3(GETFSSTAT, struct statfs *, int, int)

SHDW_FWD_4(FSGETPATH, char *, size_t, fsid_t *, uint64_t)
SHDW_FWD_5(FSGETPATHEXT, char *, size_t, fsid_t *, uint64_t, uint32_t)

// fstatfs64(fd, buf): two slots, fd first then the caller's record pointer.
// Guarded with its RawSyscalls.def row (same #ifdef): an SDK without the
// number has no dispatch case to reference this body from.
#ifdef SYS_fstatfs64
SHDW_FWD_2(FSTATFS, int, struct statfs *)
#endif

// proc_info(callnum, pid, flavor, arg, buffer, buffersize).
static long shdw_fwd_PROCINFO(int number, va_list args) {
    intptr_t a1 = va_arg(args, intptr_t);
    intptr_t a2 = va_arg(args, intptr_t);
    intptr_t a3 = va_arg(args, intptr_t);
    intptr_t a4 = va_arg(args, intptr_t);
    intptr_t a5 = va_arg(args, intptr_t);
    intptr_t a6 = va_arg(args, intptr_t);

    return original_syscall(number, (int) a1, (int) a2, (int) a3, (uint64_t) a4, (void *) a5, (int) a6);
}

static long shdw_syscall_forward(int number, va_list args) {
    switch(number) {
#define SHADW_RAWSYSCALL(NUM, CAT, FWD, REWRITE, FD) case NUM: return shdw_fwd_##FWD(NUM, args);
#include "RawSyscalls.def"
#undef SHADW_RAWSYSCALL
        default:
            // Unreachable: replaced_syscall only forwards the intercepted
            // set (the def-generated chain at its top). Keep this default
            // as the register passthrough rather than reading unknown
            // arities.
            return original_syscall(number);
    }
}

// Path/process classification shared with libc.x lives in
// policy/PathPolicy.m and policy/ProcessPolicy.m (dirfd-aware *at
// classification, uncached per-pid classification, the kinfo cache and the
// filtered KERN_PROC list enumeration). The raw surface's original calls
// re-enter the (possibly __syscall-delegating) dispatch, so the enumeration
// adapter below runs with the reentrancy guard (reentrant = YES).

// Adapter: the shared KERN_PROC list filter calls the original through a
// sysctl-shaped function pointer; here that is the raw syscall with the
// sysctl MIB arguments (the filter's snapshot of the supplied MIB).
static int shdw_raw_sysctl_original(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    return (int) original_syscall(SYS_sysctl, name, namelen, oldp, oldlenp, newp, newlen);
}

// Policy categories for the intercepted set (from hooks/RawSyscalls.def):
// each category maps to one inspection branch in the dispatch below. The
// enum lives in hooks.h (shared with the svc-patch trampoline in
// svc_patch.x).
shdw_raw_syscall_category_t shdw_raw_syscall_category(int number) {
    switch(number) {
#define SHADW_RAWSYSCALL(NUM, CAT, FWD, REWRITE, FD) case NUM: return SHADW_RAW_CAT_##CAT;
#include "RawSyscalls.def"
#undef SHADW_RAWSYSCALL
        default:
            return SHADW_RAW_CAT_NONE;
    }
}

// Rows that return a live fd on success. Generated from the registry so a new
// open-family syscall cannot miss the after-success alias verification.
static BOOL shdw_raw_returns_fd(int number) {
    switch(number) {
#define SHADW_RAWSYSCALL(NUM, CAT, FWD, REWRITE, FD) case NUM: return FD != 0;
#include "RawSyscalls.def"
#undef SHADW_RAWSYSCALL
        default:
            return NO;
    }
}

// getdirentries(2) (SYS_getdirentries) packs this 32-bit-inode record, not
// the struct dirent layout getdirentries64 returns.
struct shdw_dirent32 {
    uint32_t d_ino;
    uint16_t d_reclen;
    uint8_t d_type;
    uint8_t d_namlen;
    char d_name[];
};

// Raw getdirentries/getdirentries64 result filter: compacts restricted
// entries out of the caller's buffer. The kernel packs records
// d_reclen-aligned (`legacy` selects the getdirentries layout; struct dirent
// is the dirent64 one), so removing an entry memmoves the tail down by its
// d_reclen — record alignment and each survivor's d_seekoff stay intact.
// Returns the adjusted byte count; a
// fully-filtered batch reports 0, and both callers retry the next kernel
// batch rather than treating that removable subset as end-of-directory. The
// caller's *basep is left untouched: it records the offset where the batch
// STARTED, and the next batch resumes where the kernel advanced to, so
// removed entries are simply never revisited. Reachable only from the
// external-caller-gated after-success path in shdw_syscall_dispatch — the
// classification is decided there, never re-read here.
long shdw_dirents_filtered(char* buf, long count, const char* dir, BOOL legacy) {
    char joined[PATH_MAX * 2];
    long in = 0;
    long out = 0;

    while(in < count) {
        const struct dirent* de = (const struct dirent *) (buf + in);
        const struct shdw_dirent32* de32 = (const struct shdw_dirent32 *) (buf + in);
        uint16_t reclen = legacy ? de32->d_reclen : de->d_reclen;
        const char* name = legacy ? de32->d_name : de->d_name;

        if(reclen == 0 || in + reclen > count) {
            break;  // malformed tail: keep it rather than mis-walk
        }

        int n = snprintf(joined, sizeof(joined), "%s/%s", dir, name);
        BOOL restricted = shdw_dir_leaf_external_hidden(dir, name)
            || (n > 0 && n < (int) sizeof(joined)
                && ([_shadow isCPathRestricted:joined] || shdw_path_is_external_hidden(joined)));

        if(!restricted) {
            if(out != in) {
                memmove(buf + out, buf + in, reclen);
            }

            out += reclen;
        }

        in += reclen;
    }

    return out;
}

// Raw getfsstat(64) count-only probe: getfsstat(NULL, 0, flags) reports the
// TOTAL mount count. A libc getfsstat/getmntinfo caller sees the FILTERED
// count, so the raw count-only answer must match — else the two APIs
// contradict (raw sees N mounts, libc sees N-k). Snapshot the full array
// through the raw original, filter with the SAME shared predicate the buffer
// case and the libc wrappers use, return the filtered count. On OOM, fall
// back to the unfiltered count (never crashes; only degrades to the pre-fix
// behavior for that one call).
static long shdw_raw_getfsstat_filtered_count(int number, int flags, long rawCount) {
    if(rawCount <= 0 || rawCount > INT_MAX / (long) sizeof(struct statfs)) {
        return rawCount;
    }

    size_t bytes = (size_t) rawCount * sizeof(struct statfs);
    struct statfs* snapshot = malloc(bytes);

    if(!snapshot) {
        return rawCount;
    }

    long written = original_syscall(number, snapshot, (int) bytes, flags);
    long filtered = rawCount;

    if(written > 0) {
        int cap = (int) (bytes / sizeof(struct statfs));

        if(written > cap) {
            written = cap;
        }

        filtered = shdw_filter_mounts(snapshot, (int) written, YES);
    }

    free(snapshot);
    return filtered;
}

// Metadata mutators and xattr readers: argument words after the path operand,
// 0 for every other number.
static int shdw_raw_metadata_words(int number) {
    switch(number) {
        case SYS_chmod: case SYS_utimes: case SYS_truncate: return 1;
        case SYS_chown: case SYS_lchown: case SYS_fchmodat: return 2;
        case SYS_listxattr: case SYS_fchownat: return 3;
        case SYS_removexattr: return 2;
        case SYS_chmod_extended: case SYS_getattrlist: case SYS_setattrlist:
        case SYS_getattrlistat: case SYS_setattrlistat: return 4;
        case SYS_getxattr: case SYS_setxattr: return 5;
        default: return 0;
    }
}

// A hidden object (or anything below a hidden non-directory) is resubmitted as
// an absent operand, so the kernel keeps its argument and length validation
// order; overlong names forward. No after-success policy applies to these.
static long shdw_raw_metadata(int number, int words, va_list args) {
    BOOL at = number == SYS_fchmodat || number == SYS_fchownat ||
              number == SYS_getattrlistat || number == SYS_setattrlistat;
    int dirfd = at ? (int)va_arg(args, intptr_t) : AT_FDCWD;
    const char* path = va_arg(args, const char*);
    intptr_t word[5] = {0};
    for(int i = 0; i < words; i++) word[i] = va_arg(args, intptr_t);

    int flags = number == SYS_fchmodat ? (int)word[1] : 0;
    BOOL attrlist = number == SYS_getattrlist || number == SYS_getattrlistat ||
                    number == SYS_setattrlist || number == SYS_setattrlistat;
    BOOL denied = attrlist
        ? shdw_at_attrlist_path_denied(dirfd, path, (unsigned long)word[3],
              number == SYS_getattrlist || number == SYS_getattrlistat)
        : shdw_at_metadata_path_denied(dirfd, path, flags);
    const char* submit = denied ? "" : path;
    if(at) {
        return original_syscall(number, shdw_submit_dirfd(dirfd, path, submit), submit,
                                word[0], word[1], word[2], word[3]);
    }
    return original_syscall(number, submit, word[0], word[1], word[2], word[3], word[4]);
}

// Post-passthrough dispatch: inspection, policy, forwarding, and
// after-success sanitization for the intercepted set. Shared by the syscall
// and __syscall hooks; called only after the hook's own OR-chain passthrough
// has run.
static long shdw_syscall_dispatch(int number, BOOL ext, va_list args) {
    int metadata_words = ext ? shdw_raw_metadata_words(number) : 0;
    if(metadata_words) {
        return shdw_raw_metadata(number, metadata_words, args);
    }

    // Read the decision args from a COPY so the forward trampoline below
    // still sees the full, unadvanced argument list.
    va_list inspect;
    va_copy(inspect, args);

    // Policy args hoisted here, re-used after the forward for after-success
    // sanitization.
    pid_t csops_pid = 0;
    unsigned int csops_ops = 0;
    void* csops_useraddr = NULL;
    size_t csops_usersize = 0;

    int* sysctl_mib = NULL;
    u_int sysctl_miblen = 0;
    void* sysctl_oldp = NULL;
    size_t* sysctl_oldlenp = NULL;
    void* sysctl_newp = NULL;

    // Raw getdirentries64 policy args (hoisted; used after the forward).
    int gd_fd = -1;
    char* gd_buf = NULL;
    size_t gd_nbytes = 0;
    off_t* gd_basep = NULL;

    // Raw getfsstat(64) policy args (hoisted; used after the forward).
    struct statfs* fs_buf = NULL;
    int fs_capacity = 0;
    int fs_flags = 0;

    // Raw fsgetpath(ext) policy args (hoisted; used after the forward).
    char* fsget_buf = NULL;
    size_t fsget_size = 0;

    // Raw proc_info(2) region-path policy args (hoisted; used after the forward).
    int pi_pid = 0;
    int pi_flavor = 0;
    uint64_t pi_arg = 0;
    void* pi_buffer = NULL;
    int pi_buffersize = 0;
    BOOL pi_region_path = NO;
    BOOL pi_vnodepath = NO;
    BOOL pi_fdinfo_path = NO;

    // Raw guarded open policy args (hoisted; the guard id closes a
    // VERIFY-after-use denied guarded descriptor).
    const void* go_guard = NULL;

    // Raw statfs64 single-mount policy args.
    const char* sfs_path = NULL;
    struct statfs* sfs_buf = NULL;
    // Raw getattrlistbulk policy args (hoisted; used after the forward).
    int gb_fd = -1;
    void* gb_attrlist = NULL;
    void* gb_buf = NULL;
    size_t gb_size = 0;
    uint64_t gb_flags = 0;

    // Raw access_extended policy args (hoisted; used after the forward).
    void* ax_entries = NULL;
    size_t ax_size = 0;
    int* ax_results = NULL;
    uid_t ax_uid = 0;
    int ax_private_results[128] = {0};

    // Raw mmap/mprotect publication args (hoisted; used after the forward).
    void* mp_addr = NULL;
    size_t mp_len = 0;
    vm_prot_t mp_protection = 0;
    shdw_svc_jit_transition_t mp_transition = SHDW_SVC_JIT_TRANSITION_NONE;
    size_t mm_len = 0;
    vm_prot_t mm_protection = 0;
    int mm_flags = 0;
    void* mu_addr = NULL;
    size_t mu_len = 0;

    // Raw socket syscall policy args (hoisted; after-success endpoint note).
    int sk_fd = -1;
    int sk_level = 0;
    int sk_option = 0;
    const void* sk_optval = NULL;
    socklen_t sk_optlen = 0;

    // Caller classification is read at the HOOK SITE (replaced_syscall /
    // replaced___syscall) and threaded in: this dispatch is a real, non-inlined
    // function with two callers, so an isCallerExternal() read HERE would see
    // the trampoline's own (ShadowCore) return address and misclassify every
    // caller as internal. Same explicit-caller shape the svc trampoline uses.
    shdw_raw_syscall_category_t cat = shdw_raw_syscall_category(number);
    // Handle single pathname syscalls. NOTE: SYS_access_extended's first
    // argument is a binary entries buffer, not a C string: the ACCESSX case
    // only captures the buffer/results pointers here and walks them AFTER
    // success, rewriting hidden entries' slots (never pre-denying a mixed
    // batch).
    // The category switch replaces the per-number membership chains: the
    // number→category mapping is generated from hooks/RawSyscalls.def.
    if(ext) {
        switch(cat) {
            case SHADW_RAW_CAT_CSOPS: {
                csops_pid = (pid_t) va_arg(inspect, intptr_t);
                csops_ops = (unsigned int) va_arg(inspect, intptr_t);
                csops_useraddr = (void *) va_arg(inspect, intptr_t);
                csops_usersize = (size_t) va_arg(inspect, intptr_t);

                // Restricted other pid answers the stock-dead shape (rc=-1
                // ESRCH) — same dead-shape discipline as the kill hook, so a
                // raw csops sweep agrees with the filtered pid lists. Dead
                // pids already fail ESRCH in the kernel; this only converts
                // the live-but-hidden answers. Checked before MARKKILL: a
                // dead pid marks ESRCH, not EBADEXEC.
                if(csops_pid > 0 && csops_pid != getpid() && shdw_pid_is_restricted(csops_pid)) {
                    errno = ESRCH;
                    va_end(inspect);
                    return -1;
                }

                // CS_OPS_MARKKILL on a process other than self: same policy as
                // the csops hook — reject BEFORE the original runs (never
                // execute-then-fail).
                if(csops_ops == CS_OPS_MARKKILL && csops_pid != getpid()) {
                    errno = EBADEXEC;
                    va_end(inspect);
                    return -1;
                }
            } break;

            case SHADW_RAW_CAT_AT: {
                int dirfd = (int) va_arg(inspect, intptr_t);
                const char* pathname = va_arg(inspect, const char *);
                BOOL creates = NO;
#ifdef SYS_mkfifoat
                creates |= number == SYS_mkfifoat;
#endif
#ifdef SYS_mknodat
                creates |= number == SYS_mknodat;
#endif
                BOOL opens = number == SYS_openat || number == SYS_openat_nocancel;
                int oflags = 0;
                if(opens) {
                    oflags = (int)va_arg(inspect, intptr_t);
                    creates = (oflags & O_CREAT) != 0;
                }
                int length = creates ? shdw_at_create_path_length(dirfd, pathname) : 0;
                if(length < 0 && opens) {
                    mode_t mode = (mode_t)va_arg(inspect, intptr_t);
                    va_end(inspect);
                    return original_syscall(number, pathname[0] == '/' ? AT_FDCWD : dirfd, "", oflags, mode);
                }
#ifdef SYS_mknodat
                if(length < 0 && number == SYS_mknodat) {
                    mode_t mode = (mode_t)va_arg(inspect, intptr_t);
                    dev_t dev = (dev_t)va_arg(inspect, intptr_t);
                    va_end(inspect);
                    return original_syscall(number, pathname && pathname[0] == '/' ? AT_FDCWD : dirfd, "", mode, dev);
                }
#endif
                if(length < 0) { errno = ENOENT; va_end(inspect); return -1; }
                if(length > 0) break;

                // Same dirfd-aware path policy as the libc.x *at hooks (shared
                // policy/PathPolicy.m). mkdirat preserves the kernel's
                // read-only-parent validation error (EROFS) via the shared
                // non-mutating helper; other AT syscalls keep ENOENT.
                if(number == SYS_mkdirat ? shdw_at_path_create_denied(dirfd, pathname)
                   : number == SYS_unlinkat ? shdw_at_path_denied_nofollow_positive(dirfd, pathname)
                                            : shdw_at_path_denied(dirfd, pathname)) {
                    int unlink_flags = number == SYS_unlinkat ? (int)va_arg(inspect, intptr_t) : 0;
                    if(number == SYS_mkdirat || SHDW_IS_DIR_REMOVAL(unlink_flags)) {
                        errno = shdw_at_path_mkdir_denied_errno(dirfd, pathname);
                    }
                    va_end(inspect);
                    return -1;
                }
            } break;

            // guarded_open_np / guarded_open_dprotected_np: same
            // external-hidden/ruleset predicate pair as every other raw path
            // lane. The hidden spelling is forwarded as "" (see the
            // forwarders) so kernel guard validation still decides its own
            // errors first.
            case SHADW_RAW_CAT_GUARDEDOPEN: {
                const char* pathname = va_arg(inspect, const char *);
                go_guard = (const void *) va_arg(inspect, intptr_t);
                (void) va_arg(inspect, intptr_t);  // guardflags
                int flags = (int) va_arg(inspect, intptr_t);
                int length = (flags & O_CREAT) ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
                if(pathname && (length < 0 || (!length &&
                   (((flags & O_CREAT) && shdw_detector_c_write_path_denied(pathname)) ||
                    shdw_path_is_external_hidden(pathname) ||
                    [_shadow isCPathRestricted:pathname])))) {
                    shdw_raw_guarded_path_override = "";
                }
            } break;

            // Plain-path mutators deny ENOENT; fd variants resolve via
            // F_GETPATH + EBADF (futimes contract), fail open when unnamed.
            case SHADW_RAW_CAT_PATH3I:
            case SHADW_RAW_CAT_PATHMD:
            case SHADW_RAW_CAT_PATHOFF: {
                const char* pathname = va_arg(inspect, const char *);

                int length = number == SYS_mknod ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
                if(length < 0) {
                    mode_t mode = (mode_t)va_arg(inspect, intptr_t);
                    dev_t dev = (dev_t)va_arg(inspect, intptr_t);
                    va_end(inspect);
                    return original_syscall(number, "", mode, dev);
                }
                if(length > 0) break;
                if(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname]) {
                    if(number == SYS_mknod) {
                        mode_t mode = (mode_t)va_arg(inspect, intptr_t);
                        dev_t dev = (dev_t)va_arg(inspect, intptr_t);
                        va_end(inspect);
                        return original_syscall(number, "", mode, dev);
                    }
                    errno = ENOENT;
                    va_end(inspect);
                    return -1;
                }
            } break;

            // Phase 2 copy/clone: BOTH endpoints classified (src exfil or
            // dst materialization). clonefileat resolves each path against
            // its own dirfd (linkat pattern); fclonefileat checks the src
            // fd fresh, dst via dirfd. Deny ENOENT (path contract).
            case SHADW_RAW_CAT_PATHPATH: {
                const char* from = va_arg(inspect, const char *);
                const char* to = va_arg(inspect, const char *);

                if(number == SYS_link) {
                    char absent[PATH_MAX];
                    const char* submitFrom = shdw_at_path_create_denied(AT_FDCWD, from) ? "" : from;
                    const char* submitTo = shdw_link_submit_destination(AT_FDCWD, to, absent);
                    if(submitFrom != from || submitTo != to) {
                        va_end(inspect);
                        return original_syscall(number, submitFrom, submitTo);
                    }
                    break;
                }
                if((from && (shdw_path_is_external_hidden(from) || [_shadow isCPathRestricted:from])) ||
                   (to && (shdw_path_is_external_hidden(to) || [_shadow isCPathRestricted:to]))) {
                    errno = ENOENT;
                    va_end(inspect);
                    return -1;
                }
            } break;
            // Raw copyfile pair: same both-endpoint verdict as PATHPATH, but
            // the lane is EINVAL-native (measured: an absent source answers
            // EINVAL through the raw number, while libc copyfile answers
            // ENOENT), so a hidden denial mimics EINVAL — otherwise hidden
            // (ENOENT) vs absent (EINVAL) is itself the oracle. Trailing
            // state/flags words are forwarded untouched, never inspected.
            case SHADW_RAW_CAT_COPYFILE: {
                const char* from = va_arg(inspect, const char *);
                const char* to = va_arg(inspect, const char *);

                if((from && (shdw_path_is_external_hidden(from) || [_shadow isCPathRestricted:from])) ||
                   (to && (shdw_path_is_external_hidden(to) || [_shadow isCPathRestricted:to]))) {
                    errno = EINVAL;
                    va_end(inspect);
                    return -1;
                }
            } break;

            case SHADW_RAW_CAT_CLONEAT: {
                int srcfd = (int) va_arg(inspect, intptr_t);
                const char* src = va_arg(inspect, const char *);
                int dstfd = (int) va_arg(inspect, intptr_t);
                const char* dst = va_arg(inspect, const char *);

                // clonefileat and linkat: denied operands become absent ones so
                // the kernel keeps its flags/source-first validation order.
                char absent[PATH_MAX];
                const char* submitSrc = shdw_at_path_create_denied(srcfd, src) ? "" : src;
                const char* submitDst = number == SYS_linkat
                    ? shdw_link_submit_destination(dstfd, dst, absent)
                    : shdw_at_path_create_denied(dstfd, dst)
                        ? shdw_absent_operand(dstfd, dst, absent) : dst;
                if(submitSrc != src || submitDst != dst) {
                    int flags = (int)va_arg(inspect, intptr_t);
                    va_end(inspect);
                    return original_syscall(number,
                        shdw_submit_dirfd(srcfd, src, submitSrc), submitSrc,
                        shdw_submit_dirfd(dstfd, dst, submitDst), submitDst, flags);
                }
            } break;
            // Rename pair (path, path): the full libc rename verdict — dest-home
            // write boundary plus entry identity on both ends — so a raw
            // SYS_rename agrees with rename(2) on every operand.
            case SHADW_RAW_CAT_RENAME: {
                const char* from = va_arg(inspect, const char *);
                const char* to = va_arg(inspect, const char *);

                char absentFrom[PATH_MAX], absentTo[PATH_MAX];
                const char* submitFrom = shdw_rename_submit_path(AT_FDCWD, from, NO, absentFrom);
                const char* submitTo = shdw_rename_submit_path(AT_FDCWD, to, YES, absentTo);
                if(submitFrom != from || submitTo != to) {
                    va_end(inspect);
                    return original_syscall(number, submitFrom, submitTo);
                }
            } break;

            // Renameat pair (dirfd, path, dirfd, path, ...): the full libc
            // renameat verdict — dest-home write boundary against the
            // dirfd-resolved spelling, then each endpoint against its own
            // dirfd with the entry-identity twin (trailing words such as
            // renameatx_np flags are forwarded untouched, never inspected).
            case SHADW_RAW_CAT_RENAMEAT: {
                int srcfd = (int) va_arg(inspect, intptr_t);
                const char* src = va_arg(inspect, const char *);
                int dstfd = (int) va_arg(inspect, intptr_t);
                const char* dst = va_arg(inspect, const char *);

                char absentSrc[PATH_MAX], absentDst[PATH_MAX];
                const char* submitSrc = shdw_rename_submit_path(srcfd, src, NO, absentSrc);
                const char* submitDst = shdw_rename_submit_path(dstfd, dst, YES, absentDst);
                if(submitSrc != src || submitDst != dst) {
                    unsigned int flags = number == SYS_renameatx_np
                        ? (unsigned int)va_arg(inspect, intptr_t) : 0;
                    va_end(inspect);
                    return original_syscall(number,
                        shdw_submit_dirfd(srcfd, src, submitSrc), submitSrc,
                        shdw_submit_dirfd(dstfd, dst, submitDst), submitDst, flags);
                }
            } break;
            case SHADW_RAW_CAT_FDPATH: {
                int srcfd = (int) va_arg(inspect, intptr_t);
                int dstfd = (int) va_arg(inspect, intptr_t);
                const char* dst = va_arg(inspect, const char *);

                BOOL fclone = number == SYS_fclonefileat;
                if(fclone ? shdw_fd_visible_path_restricted(srcfd)
                          : shdw_fd_path_restricted(srcfd)) {
                    errno = fclone ? ENOENT : EBADF;
                    va_end(inspect);
                    return -1;
                }
                if(shdw_at_path_create_denied(dstfd, dst)) {
                    char absent[PATH_MAX];
                    const char* submit = shdw_absent_operand(dstfd, dst, absent);
                    uint32_t flags = (uint32_t)va_arg(inspect, intptr_t);
                    va_end(inspect);
                    return original_syscall(number, srcfd,
                        shdw_submit_dirfd(dstfd, dst, submit), submit, flags);
                }
            } break;

            case SHADW_RAW_CAT_SYMLINKAT: {
                const char* target = va_arg(inspect, const char *);
                // symlink(2) shares this case: (target, link), no dirfd slot.
                int dstfd = number == SYS_symlink ? AT_FDCWD : (int) va_arg(inspect, intptr_t);
                const char* dst = va_arg(inspect, const char *);

                // Link LOCATION only (dst via dirfd): same single-path AT
                // policy as the libc symlinkat location check (hidden+ruleset,
                // ENOENT). The TARGET needs no raw check: a symlink target need
                // not exist, so hidden-vs-absent targets succeed identically —
                // no natural split to close.
                if(shdw_at_path_create_denied_nofollow(dstfd, dst)) {
                    int error = shdw_symlink_target_error(target);
                    errno = error ? error : shdw_at_path_mkdir_denied_errno(dstfd, dst);
                    va_end(inspect);
                    return -1;
                }
            } break;

            // Phase 4: kill liveness probe — ESRCH agrees with the
            // sysctl/libproc filtered lists. Self-signals pass through.
            case SHADW_RAW_CAT_KILL: {
                pid_t pid = (pid_t) va_arg(inspect, intptr_t);

                if(pid > 0 && pid != getpid() && shdw_pid_is_restricted(pid)) {
                    errno = ESRCH;
                    va_end(inspect);
                    return -1;
                }
            } break;

            // Raw kevent(kq, changelist, nchanges, ...): same EVFILT_PROC-only
            // inspection as the libc kevent hook — a raw syscall(SYS_kevent)
            // must not see a daemon the wrapper reports dead. Other filters
            // pass through untouched.
            case SHADW_RAW_CAT_KEVENT: {
                (void) va_arg(inspect, intptr_t);  // kq
                const struct kevent* changelist = (const struct kevent *) va_arg(inspect, intptr_t);
                int nchanges = (int) va_arg(inspect, intptr_t);

                if(changelist && nchanges > 0) {
                    pid_t self = getpid();
                    int limit = nchanges > SHDW_KEVENT_SCAN_MAX ? SHDW_KEVENT_SCAN_MAX : nchanges;

                    if(shdw_kevent_proc_restricted(changelist, limit, self)) {
                        errno = ESRCH;
                        va_end(inspect);
                        return -1;
                    }
                }
            } break;

            // Raw kevent64: same EVFILT_PROC-only inspection as KEVENT, with
            // the 64-bit changelist type (struct kevent64_s — filter is still
            // the s16 at offset 8, ident the u64 at offset 0, SDK sys/event.h).
            // Delete-after-ok parity: EV_DELETE entries are denied the same
            // way, exactly like the kevent path (the denied ADD registers
            // nothing, so there is nothing to delete).
            case SHADW_RAW_CAT_KEVENT64: {
                (void) va_arg(inspect, intptr_t);  // kq
                const struct kevent64_s* changelist64 = (const struct kevent64_s *) va_arg(inspect, intptr_t);
                int nchanges64 = (int) va_arg(inspect, intptr_t);

                if(changelist64 && nchanges64 > 0) {
                    pid_t self = getpid();
                    int limit = nchanges64 > SHDW_KEVENT_SCAN_MAX ? SHDW_KEVENT_SCAN_MAX : nchanges64;

                    if(shdw_kevent64_proc_restricted(changelist64, limit, self)) {
                        errno = ESRCH;
                        va_end(inspect);
                        return -1;
                    }
                }
            } break;

            case SHADW_RAW_CAT_FDOFF:
            case SHADW_RAW_CAT_FDMODE:
            case SHADW_RAW_CAT_FDUIDGID: {
                int fd = (int) va_arg(inspect, intptr_t);

                // An fd naming the caller's own bundle answers with the
                // kernel's shape, mirroring the libc fd accessors: denying
                // it here would split the raw view from the libc one.
                if(shdw_fd_path_bundle_exempt(fd)) {
                    break;
                }
                if(shdw_fd_path_restricted(fd)) {
                    errno = EBADF;
                    va_end(inspect);
                    return -1;
                }
            } break;

            case SHADW_RAW_CAT_SYSCTL: {
                sysctl_mib = (int *) va_arg(inspect, intptr_t);
                sysctl_miblen = (u_int) va_arg(inspect, intptr_t);
                sysctl_oldp = (void *) va_arg(inspect, intptr_t);
                sysctl_oldlenp = (size_t *) va_arg(inspect, intptr_t);
                sysctl_newp = (void *) va_arg(inspect, intptr_t);

                shdw_proc_mib_kind_t kind = shdw_proc_mib_kind(sysctl_mib, sysctl_miblen);

                // kern.bootargs: answered directly (empty string, stock
                // semantics) — see shdw_bootargs_filtered. Setting boot args
                // (newp) passes through.
                if(kind == SHADW_PROC_MIB_BOOTARGS && sysctl_newp == NULL) {
                    int ba_ret = shdw_bootargs_filtered(sysctl_oldp, sysctl_oldlenp);
                    va_end(inspect);
                    return ba_ret;
                }

                // KERN_PROC list enumeration (ALL/PGRP/TTY/UID/RUID): same
                // filtered-list policy as the libc.x sysctl hook, via the
                // shared filter (policy/ProcessPolicy.m), which snapshots the
                // supplied MIB so the selector arguments are honoured. Only
                // read queries divert (newp == NULL, oldlenp != NULL). The
                // own reentrancy guard keeps a nested (__syscall-delegating)
                // dispatch from re-applying it.
                if(kind == SHADW_PROC_MIB_LIST && sysctl_newp == NULL && sysctl_oldlenp != NULL) {
                    if(!shdw_proc_list_in_progress()) {
                        int proc_ret = shdw_proc_list_filtered(shdw_raw_sysctl_original, sysctl_mib, sysctl_miblen, sysctl_oldp, sysctl_oldlenp, YES);
                        va_end(inspect);
                        return proc_ret;
                    }
                }

                // Per-pid query of a filtered daemon answers the stock dead
                // shape (rc=0, *oldlenp=0): stock never errors here. The own
                // pid passes — its record is sanitized after success below.
                if(kind == SHADW_PROC_MIB_PID_OTHER && shdw_pid_restricted_uncached(sysctl_mib[3])) {
                    if(!sysctl_oldlenp) {
                        errno = EFAULT;
                        va_end(inspect);
                        return -1;
                    }
                    *sysctl_oldlenp = 0;
                    va_end(inspect);
                    return 0;
                }

                // KERN_PROCARGS(2) is a direct CTL_KERN child: {CTL_KERN, KERN_PROCARGS(2), pid}.
                if((kind == SHADW_PROC_MIB_ARGS2_OTHER || kind == SHADW_PROC_MIB_ARGS_OTHER) && shdw_pid_restricted_uncached(sysctl_mib[2])) {
                    errno = (kind == SHADW_PROC_MIB_ARGS2_OTHER) ? EINVAL : ENOENT;
                    va_end(inspect);
                    return -1;
                }
            } break;

            case SHADW_RAW_CAT_DIRENT:
                // Raw readdir-style enumeration bypasses the libc readdir hooks;
                // the buffer is filtered after success instead. Hoist all args;
                // the dir path is resolved (F_GETPATH) only if the call succeeds.
                gd_fd = (int) va_arg(inspect, intptr_t);
                gd_buf = (char *) va_arg(inspect, intptr_t);
                gd_nbytes = (size_t) va_arg(inspect, intptr_t);
                gd_basep = (off_t *) va_arg(inspect, intptr_t);
                break;
            case SHADW_RAW_CAT_GETATTRLISTBULK: {
                // Raw getattrlistbulk bypasses the libc bulk-record filter;
                // the buffer is filtered after success instead. Hoist
                // fd/buf/size; the dir path is resolved (F_GETPATH) only if
                // the call succeeds. A restricted dirfd answers the same
                // empty-listing shape the libc hook serves.
                int bulkfd = (int) va_arg(inspect, intptr_t);
                void* bulkattrlist = (void *) va_arg(inspect, intptr_t);
                void* bulkbuf = (void *) va_arg(inspect, intptr_t);
                size_t bulksize = (size_t) va_arg(inspect, intptr_t);
                uint64_t bulkflags = (uint64_t) va_arg(inspect, intptr_t);
                if(bulkflags & SHADW_FSOPT_LIST_SNAPSHOTS) {
                    break;  // snapshot listing: owned by its own hook
                }
                if(shdw_fd_path_restricted(bulkfd)) {
                    // An exempt parent (own bundle) enumerates, mirroring the
                    // libc hook; the shared post-success filter keeps its
                    // records for the same reason.
                    char exPath[PATH_MAX];
                    BOOL exempt = NO;
                    if(bulkfd == AT_FDCWD) {
                        exempt = getcwd(exPath, sizeof(exPath)) && shdw_path_is_main_bundle_exempt(exPath);
                    } else if(fcntl(bulkfd, F_GETPATH, exPath) != -1) {
                        exempt = shdw_path_is_main_bundle_exempt(exPath);
                    }
                    if(!exempt) {
                        va_end(inspect);
                        return 0;
                    }
                }
                gb_fd = bulkfd;
                gb_attrlist = bulkattrlist;
                gb_buf = bulkbuf;
                gb_size = bulksize;
                gb_flags = bulkflags;
            } break;

            case SHADW_RAW_CAT_MPROTECT: {
                mp_addr = (void *)va_arg(inspect, intptr_t);
                mp_len = (size_t)va_arg(inspect, intptr_t);
                int prot = (int)va_arg(inspect, intptr_t);
                mp_protection = shdw_vm_prot_from_posix(prot);

                if(prot & PROT_WRITE) {
                    kern_return_t guard = shdw_import_slot_guard(
                        ext, mach_task_self(), (uint64_t)(uintptr_t)mp_addr,
                        (uint64_t)mp_len, FALSE, mp_protection);
                    if(guard != KERN_SUCCESS) {
                        va_end(inspect);
                        errno = EACCES;
                        return -1;
                    }
                }

                if(prot & PROT_EXEC) {
                    int saved_errno = errno;
                    mp_transition = shdw_svc_jit_protect_before(
                        mp_addr, mp_len, mp_protection);
                    errno = saved_errno;
                }
            } break;

            case SHADW_RAW_CAT_MMAP: {
                (void)va_arg(inspect, intptr_t);  // address hint
                mm_len = (size_t)va_arg(inspect, intptr_t);
                int prot = (int)va_arg(inspect, intptr_t);
                mm_protection = shdw_vm_prot_from_posix(prot);
                mm_flags = (int)va_arg(inspect, intptr_t);
                (void)va_arg(inspect, intptr_t);  // fd
                (void)va_arg(inspect, intptr_t);  // offset
            } break;

            case SHADW_RAW_CAT_MUNMAP: {
                mu_addr = (void *)va_arg(inspect, intptr_t);
                mu_len = (size_t)va_arg(inspect, intptr_t);
            } break;

            case SHADW_RAW_CAT_GETFSSTAT:
                // Raw getfsstat(64) bypasses the libc getfsstat/getmntinfo
                // mount filter; the returned struct statfs array is compacted
                // after success instead. Hoist buf + record capacity (a NULL
                // buf / count-only probe carries no array to filter).
                fs_buf = (struct statfs *) va_arg(inspect, intptr_t);
                fs_capacity = (int) va_arg(inspect, intptr_t) / (int) sizeof(struct statfs);
                fs_flags = (int) va_arg(inspect, intptr_t);
                break;

            case SHADW_RAW_CAT_FSGETPATH:
                // fsgetpath(buf, bufsize, fsid, objid[, options]): the
                // kernel writes the path after the call; hoist the output
                // span for the after-success hidden-path filter.
                fsget_buf = (char *) va_arg(inspect, intptr_t);
                fsget_size = (size_t) va_arg(inspect, intptr_t);
                (void) va_arg(inspect, intptr_t); // fsid
                (void) va_arg(inspect, intptr_t); // objid
#ifdef SYS_fsgetpath_ext
                if(number == SYS_fsgetpath_ext) {
                    (void) va_arg(inspect, intptr_t); // options
                }
#endif
                break;

            case SHADW_RAW_CAT_PROCINFO: {
                // proc_info(callnum, pid, flavor, arg, buffer, buffersize).
                // Only the PIDINFO multiplexer's region-path flavors, for the
                // own pid, carry an injected backing path; everything else
                // forwards untouched. Hoist for the after-success reshape.
                int callnum = (int) va_arg(inspect, intptr_t);
                pi_pid = (int) va_arg(inspect, intptr_t);
                pi_flavor = (int) va_arg(inspect, intptr_t);
                pi_arg = (uint64_t) va_arg(inspect, intptr_t);
                pi_buffer = (void *) va_arg(inspect, intptr_t);
                pi_buffersize = (int) va_arg(inspect, intptr_t);

                // Let the kernel validate flavor/size before it reaches an
                // impossible PID. Valid queries retain the dead-process ESRCH
                // shape while malformed requests preserve their stock error.
                if(callnum == SHADOW_PROC_INFO_CALL_PIDINFO
                   && pi_pid > 0 && pi_pid != getpid()
                   && shdw_pid_is_restricted(pi_pid)) {
                    long result = original_syscall(number, callnum, -1,
                        pi_flavor, pi_arg, pi_buffer, pi_buffersize);
                    va_end(inspect);
                    return result;
                }

                pi_region_path = (callnum == SHADOW_PROC_INFO_CALL_PIDINFO
                    && pi_pid == getpid()
                    && (pi_flavor == SHADOW_PROC_PIDREGIONPATHINFO
                        || pi_flavor == SHADOW_PROC_PIDREGIONPATHINFO2
                        || pi_flavor == SHADOW_PROC_PIDREGIONPATHINFO3
                        || pi_flavor == SHADOW_PROC_PIDREGIONPATH));

                // Own cwd/root vnode paths (flavor 9): same shared reshape
                // the libc proc_pidinfo hook applies.
                pi_vnodepath = (callnum == SHADOW_PROC_INFO_CALL_PIDINFO
                    && pi_pid == getpid()
                    && pi_flavor == SHADOW_PROC_PIDVNODEPATHINFO);

                // proc_pidfdinfo/proc_pidfileportinfo vnode-path records carry
                // the same backing path view; suppress a hidden path with the
                // shared libc-hook sanitizer.
                pi_fdinfo_path = ((callnum == SHADOW_PROC_INFO_CALL_PIDFDINFO
                                   || callnum == SHADOW_PROC_INFO_CALL_PIDFILEPORTINFO)
                                  && pi_flavor == SHADOW_PROC_PIDFDVNODEPATHINFO);
            } break;

            case SHADW_RAW_CAT_FDXATTR: {
                int fd = (int) va_arg(inspect, intptr_t);

                // An fd naming the caller's own bundle answers with the
                // kernel's shape, mirroring the FDMODE/FDUIDGID lane: denying
                // it here would split the raw view from the libc one.
                if(shdw_fd_path_bundle_exempt(fd)) {
                    break;
                }
                // Same fd policy as the libc.x fgetxattr/flistxattr hooks:
                // resolve fresh, fail open when the path can't be named (the
                // descriptor is legitimate — tty/pipe/socket).
                if(shdw_fd_path_restricted(fd)) {
                    errno = ENOENT;
                    va_end(inspect);
                    return -1;
                }
            } break;

#ifdef SYS_freadlink
            case SHADW_RAW_CAT_FREADLINK: {
                // Raw freadlink(fd): same fd policy as the libc.x
                // freadlink hook — fail open when the fd has no nameable
                // path. Number present from the 15.6 floor; the libc
                // declaration is iOS 16+.
                int fd = (int) va_arg(inspect, intptr_t);

                if(shdw_fd_path_restricted(fd)) {
                    errno = ENOENT;
                    va_end(inspect);
                    return -1;
                }
            } break;
#endif

            case SHADW_RAW_CAT_PATH: {
                const char* pathname = va_arg(inspect, const char *);
                if(number == SYS_mkfifo || number == SYS_chflags) {
                    if(shdw_at_path_create_denied(AT_FDCWD, pathname)) {
                        errno = number == SYS_mkfifo
                            ? shdw_at_path_mkdir_denied_errno(AT_FDCWD, pathname)
                            : ENOENT;
                        va_end(inspect);
                        return -1;
                    }
                    break;
                }
                BOOL creates = NO;
                int flags = 0;
                if(number == SYS_open || number == SYS_open_nocancel ||
                    number == SYS_open_extended || number == SYS_open_dprotected_np) {
                    flags = (int)va_arg(inspect, intptr_t);
                    creates = (flags & O_CREAT) != 0;
                }
                // Invalid access mode is rejected before namei, without opening
                // or modifying the hidden object. Let the kernel report it.
                if(number == SYS_open_extended && (flags & O_ACCMODE) == O_ACCMODE)
                    break;
                int length = creates ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
                if(length < 0 && (number == SYS_open || number == SYS_open_nocancel)) {
                    mode_t mode = (mode_t)va_arg(inspect, intptr_t);
                    va_end(inspect);
                    return original_syscall(number, "", flags, mode);
                }
                if(length < 0 && number == SYS_open_dprotected_np) {
                    int dpclass = (int)va_arg(inspect, intptr_t);
                    int dpflags = (int)va_arg(inspect, intptr_t);
                    mode_t mode = (mode_t)va_arg(inspect, intptr_t);
                    va_end(inspect);
                    return original_syscall(number, "", flags, dpclass, dpflags, mode);
                }
                if(length < 0 && number == SYS_open_extended) {
                    uid_t uid = (uid_t)va_arg(inspect, intptr_t);
                    gid_t gid = (gid_t)va_arg(inspect, intptr_t);
                    int mode = (int)va_arg(inspect, intptr_t);
                    void *security = va_arg(inspect, void *);
                    va_end(inspect);
                    return original_syscall(number, "", flags, uid, gid, mode, security);
                }
                if(length < 0) { errno = ENOENT; va_end(inspect); return -1; }
                if(length > 0) break;

                if(number == SYS_mkdir_extended || number == SYS_mkfifo_extended) {
                    if(shdw_at_path_create_denied(AT_FDCWD, pathname)) {
                        uid_t uid = (uid_t)va_arg(inspect, intptr_t);
                        gid_t gid = (gid_t)va_arg(inspect, intptr_t);
                        int mode = (int)va_arg(inspect, intptr_t);
                        void* security = va_arg(inspect, void *);
                        va_end(inspect);
                        long created = original_syscall(number, "", uid, gid, mode, security);
                        if(created == -1 && errno == ENOENT)
                            errno = shdw_at_path_mkdir_denied_errno(AT_FDCWD, pathname);
                        return created;
                    }
                    break;
                }

                // Rmdir keeps the ruleset-only nofollow lane; external-hidden
                // mutation filtering is not observable on the read-only mount.
                if(number == SYS_rmdir) {
                    if(!shdw_path_is_main_bundle_exempt(pathname)
                        && shdw_path_ruleset_denied_nofollow(pathname)) {
                        errno = ENOENT;
                        va_end(inspect);
                        return -1;
                    }
                } else if(number == SYS_mkdir
                              ? shdw_at_path_create_denied(AT_FDCWD, pathname)
                              : (shdw_path_is_external_hidden(pathname)
                                 || [_shadow isCPathRestricted:pathname])) {
                    // Protection flags are checked by the kernel before namei.
                    if(number == SYS_open_dprotected_np) {
                        int dpclass = (int)va_arg(inspect, intptr_t);
                        int dpflags = (int)va_arg(inspect, intptr_t);
                        mode_t mode = creates ? (mode_t)va_arg(inspect, intptr_t) : 0;
                        va_end(inspect);
                        return original_syscall(number, "", flags, dpclass, dpflags, mode);
                    }
                    // Plain mkdir shares mkdirat's destination-parent
                    // validation order: a read-only parent answers EROFS
                    // rather than the hidden absent shape.
                    errno = (number == SYS_mkdir)
                                ? shdw_at_path_mkdir_denied_errno(AT_FDCWD,
                                                                  pathname)
                                : ENOENT;
                    va_end(inspect);
                    return -1;
                }
            } break;

            case SHADW_RAW_CAT_STATFS: {
                const char* pathname = va_arg(inspect, const char *);
                struct statfs* buf = va_arg(inspect, struct statfs *);

                if(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname]) {
                    errno = ENOENT;
                    va_end(inspect);
                    return -1;
                }
                sfs_path = pathname;
                sfs_buf = buf;
            } break;

            case SHADW_RAW_CAT_FSTATFS: {
                // fstatfs64(fd, buf): the policy is carried by the returned
                // mount record. Consume the fd argument and inspect the record
                // only after the kernel call succeeds.
                (void) va_arg(inspect, intptr_t);
                sfs_buf = va_arg(inspect, struct statfs *);
            } break;

            case SHADW_RAW_CAT_SOCKET: {
                int fd = (int) va_arg(inspect, intptr_t);
                BOOL denied = NO;

                if(number == SYS_connect || number == SYS_connect_nocancel) {
                    const struct sockaddr* addr =
                        va_arg(inspect, const struct sockaddr *);
                    socklen_t addrlen = (socklen_t) va_arg(inspect, intptr_t);
                    denied = shdw_socket_connect_denied(fd, addr, addrlen);
                } else if(number == SYS_connectx) {
                    const sa_endpoints_t* endpoints =
                        va_arg(inspect, const sa_endpoints_t *);
                    denied = shdw_socket_connectx_denied(fd, endpoints);
                } else if(number == SYS_disconnectx) {
                    (void) va_arg(inspect, intptr_t);  // sae_associd_t
                    (void) va_arg(inspect, intptr_t);  // sae_connid_t
                    sk_fd = fd;
                } else if(number == SYS_accept ||
                          number == SYS_accept_nocancel) {
                    (void) va_arg(inspect, struct sockaddr *);
                    (void) va_arg(inspect, socklen_t *);
                } else if(number == SYS_sendto ||
                          number == SYS_sendto_nocancel) {
                    (void) va_arg(inspect, const void *);
                    (void) va_arg(inspect, intptr_t);  // length
                    (void) va_arg(inspect, intptr_t);  // flags
                    const struct sockaddr* dest =
                        va_arg(inspect, const struct sockaddr *);
                    socklen_t destlen = (socklen_t) va_arg(inspect, intptr_t);
                    sk_fd = fd;
                    if(dest) {
                        denied = shdw_socket_connect_denied(fd, dest, destlen);
                    }
                } else if(number == SYS_recvfrom ||
                          number == SYS_recvfrom_nocancel) {
                    (void) va_arg(inspect, void *);
                    (void) va_arg(inspect, intptr_t);  // length
                    (void) va_arg(inspect, intptr_t);  // flags
                    (void) va_arg(inspect, struct sockaddr *);
                    (void) va_arg(inspect, socklen_t *);
                    sk_fd = fd;
                } else if(number == SYS_sendmsg ||
                          number == SYS_sendmsg_nocancel) {
                    const struct msghdr* msg =
                        va_arg(inspect, const struct msghdr *);
                    (void) va_arg(inspect, intptr_t);  // flags
                    sk_fd = fd;
                    if(msg && msg->msg_name) {
                        denied = shdw_socket_connect_denied(
                            fd, msg->msg_name, msg->msg_namelen);
                    }
                } else if(number == SYS_recvmsg ||
                          number == SYS_recvmsg_nocancel) {
                    (void) va_arg(inspect, struct msghdr *);
                    (void) va_arg(inspect, intptr_t);  // flags
                    sk_fd = fd;
                } else if(number == SYS_close ||
                          number == SYS_close_nocancel) {
                    sk_fd = fd;
                } else if(number == SYS_bind) {
                    (void) va_arg(inspect, const struct sockaddr *);
                    (void) va_arg(inspect, intptr_t);  // socklen_t
                    sk_fd = fd;
                } else if(number == SYS_listen) {
                    (void) va_arg(inspect, intptr_t);  // backlog
                    sk_fd = fd;
                } else if(number == SYS_setsockopt) {
                    sk_fd = fd;
                    sk_level = (int) va_arg(inspect, intptr_t);
                    sk_option = (int) va_arg(inspect, intptr_t);
                    sk_optval = va_arg(inspect, const void *);
                    sk_optlen = (socklen_t) va_arg(inspect, intptr_t);
                }

                if(denied) {
                    shdw_detector_detected("connect");
                    errno = ECONNREFUSED;
                    va_end(inspect);
                    return -1;
                }
            } break;

            case SHADW_RAW_CAT_ACCESSX:
                // argument (uses the real credential); capture all arguments
                // for forwarding and after-success filtering.
                ax_entries = va_arg(inspect, void *);
                ax_size = va_arg(inspect, size_t);
                ax_results = va_arg(inspect, int *);
                ax_uid = (uid_t) va_arg(inspect, intptr_t);
                break;

            case SHADW_RAW_CAT_NONE:
            case SHADW_RAW_CAT_PTRACE:
                break;
        }
    }

    // Handle ptrace (anti debug)
    if(cat == SHADW_RAW_CAT_PTRACE) {
        int _request = va_arg(inspect, int);

        if(_request == PT_DENY_ATTACH) {
            va_end(inspect);
            return 0;
        }
    }

    va_end(inspect);

    int ax_caller_errno = errno;
    void *ax_snapshot = NULL;
    shdw_accessx_snapshot_status_t ax_snapshot_status =
        SHDW_ACCESSX_SNAPSHOT_MALFORMED;
    BOOL ax_external = ext && cat == SHADW_RAW_CAT_ACCESSX;
    if(ax_external) {
        ax_snapshot_status =
            shdw_accessx_snapshot(ax_entries, ax_size, &ax_snapshot);
        if(ax_snapshot_status == SHDW_ACCESSX_SNAPSHOT_UNAVAILABLE) {
            errno = ENOENT;
            return -1;
        }
    }

    long result;
    if(ax_external) {
        const void *input = ax_snapshot_status == SHDW_ACCESSX_SNAPSHOT_READY
            ? ax_snapshot : ax_entries;
        result = original_syscall(number, input, ax_size,
                                  ax_private_results, ax_uid);
    } else {
        result = shdw_syscall_forward(number, args);
    }

    // After-success policies — same as the typed hooks, only on valid
    // success and only for app-origin callers.
    if(ext) {
        // Verify-after-use for raw fd-returning lookups (alias TOCTOU):
        // the handed-out fd, not the request spelling, decides.
        // Deterministic: the fd pins the object. (Raw stat/access keep
        // pre-check-only windows — noted as a residual.)
        if(shdw_raw_returns_fd(number) && result >= 0 &&
           shdw_fd_names_hidden((int)result)) {
            if(cat == SHADW_RAW_CAT_GUARDEDOPEN) {
                shdw_guarded_close_fd((int)result, go_guard);
            } else {
                close((int)result);
            }
            errno = ENOENT;
            return -1;
        }
        switch(cat) {
            case SHADW_RAW_CAT_CSOPS:
                if(result == 0 && csops_pid == getpid() && shdw_csops_apply_after_success(csops_ops, csops_useraddr, csops_usersize, NULL)) {
                    return -1;
                }
                break;

            case SHADW_RAW_CAT_SYSCTL:
                if(result == 0 && sysctl_mib) {
                    shdw_proc_mib_kind_t kind = shdw_proc_mib_kind(sysctl_mib, sysctl_miblen);

                    if(kind == SHADW_PROC_MIB_PID_SELF && sysctl_oldp && sysctl_oldlenp && *sysctl_oldlenp >= sizeof(struct kinfo_proc)) {
                        // Full self-record sanitize: trace flags AND e_ppid=1,
                        // matching the libc per-pid hook (libc_antidebugging.x)
                        // and the KERN_PROC list filter. A detector reading
                        // its own parent via the RAW syscall must see the same 1
                        // that getppid()/proc_pidinfo/libc sysctl report — else
                        // the raw path is a cross-API contradiction (real parent
                        // here, 1 everywhere else). The sanitizer is a plain
                        // struct-field write under the identical buffer guard, so
                        // there is no reentrancy/safety cost the trace-only path
                        // was avoiding.
                        shdw_proc_sanitize_self_record((struct kinfo_proc *) sysctl_oldp);
                    }

                    // Own KERN_PROCARGS(2): rebuild the raw payload to agree with the
                    // filtered NSProcessInfo/getenv views.
                    if((kind == SHADW_PROC_MIB_ARGS2_SELF || kind == SHADW_PROC_MIB_ARGS_SELF) && sysctl_oldp && sysctl_oldlenp && *sysctl_oldlenp > (size_t) sizeof(int)) {
                        shdw_procargs2_filter(sysctl_oldp, sysctl_oldlenp);
                    }
                }
                break;

            case SHADW_RAW_CAT_DIRENT: {
                // Raw getdirentries(64): compact restricted entries out of the
                // result buffer (after success, external callers only). An fd
                // whose path cannot be resolved passes through unfiltered —
                // fail-open, the libc readdir path still filters.
                if(result > 0 && gd_buf) {
                    char dir[PATH_MAX];

                    if(fcntl(gd_fd, F_GETPATH, dir) != -1) {
                        long saved_errno = errno;
                        for(;;) {
                            long filtered = shdw_dirents_filtered(gd_buf, result, dir, number == SYS_getdirentries);
                            if(filtered > 0) {
                                result = filtered;
                                errno = saved_errno;
                                break;
                            }
                            if(result <= 0) {
                                break;
                            }
                            // All entries in this kernel batch were hidden:
                            // fetch the next batch instead of reporting EOF.
                            result = original_syscall(number, gd_fd, gd_buf,
                                                      gd_nbytes, gd_basep);
                            saved_errno = errno;
                            if(result <= 0) {
                                break;
                            }
                        }
                    }
                }
            } break;
            case SHADW_RAW_CAT_GETATTRLISTBULK: {
                // Raw getattrlistbulk: compact restricted children out of the
                // returned records with the SAME shared filter the libc hook
                // uses, so raw and libc agree. An unresolvable dirfd passes
                // through unfiltered — fail open, the fd may be a tty/pipe.
                if(result > 0 && gb_buf) {
                    char dir[PATH_MAX];
                    BOOL have_dir = NO;
                    if(gb_fd == AT_FDCWD) {
                        have_dir = getcwd(dir, sizeof(dir)) != NULL;
                    } else if(fcntl(gb_fd, F_GETPATH, dir) != -1) {
                        have_dir = YES;
                    }
                    if(have_dir) {
                        long saved_errno = errno;
                        for(;;) {
                            long filtered = shdw_getattrlistbulk_filter(
                                gb_buf, gb_size, (int) result, dir);
                            if(filtered > 0) {
                                result = filtered;
                                errno = saved_errno;
                                break;
                            }
                            if(result <= 0) {
                                break;
                            }
                            result = original_syscall(number, gb_fd, gb_attrlist,
                                                      gb_buf, gb_size, gb_flags);
                            saved_errno = errno;
                            if(result <= 0) {
                                break;
                            }
                        }
                    }
                }
            } break;

            case SHADW_RAW_CAT_GETFSSTAT:
                // Raw getfsstat(64): compact hidden mounts out of the returned
                // struct statfs array (buffer case) or correct the reported
                // count (NULL-buffer count probe) so raw and libc agree. The
                // buffer case filters in place with the SAME shared predicate
                // (shdw_filter_mounts) the libc wrappers use; the count probe
                // re-snapshots and filters to return the same filtered count.
                if(result > 0) {
                    if(fs_buf && fs_capacity > 0) {
                        int written = (int) result;

                        if(written > fs_capacity) {
                            written = fs_capacity;
                        }

                        result = shdw_filter_mounts(fs_buf, written, YES);
                    } else if(!fs_buf) {
                        result = shdw_raw_getfsstat_filtered_count(number, fs_flags, result);
                    }
                }
                break;

            case SHADW_RAW_CAT_PROCINFO:
                // Raw proc_info(2) bypasses the libc proc_pidinfo hook; reshape
                // a hidden image's own-map region into an anonymous (un-named)
                // region via the SAME shared predicate the libc hook uses, so
                // the two views agree. Flavor 9 (own cwd/root vnode paths)
                // gets the same shared container-shape reshape.
                if(result > 0 && pi_region_path) {
                    shdw_region_path_result_sanitize(pi_flavor, pi_buffer, pi_buffersize);
                }
                if(result > 0 && pi_vnodepath) {
                    shdw_vnodepath_result_sanitize(pi_buffer, pi_buffersize);
                }
                if(result > 0 && pi_fdinfo_path) {
                    shdw_fdinfo_path_result_sanitize(pi_buffer, pi_buffersize);
                }
                break;

            case SHADW_RAW_CAT_FSGETPATH: {
                // Raw fsgetpath(ext): classify the path the kernel returned
                // and scrub it when it names a hidden/ruleset object.
                if(result > 0 && fsget_buf && fsget_size > 0) {
                    size_t len = (size_t) result;
                    if(len > fsget_size) {
                        len = fsget_size;
                    }
                    if(len > 0 && strnlen(fsget_buf, len) < len &&
                       shdw_returned_path_hidden(fsget_buf)) {
                        memset(fsget_buf, 0, len);
                        errno = ENOENT;
                        return -1;
                    }
                }
            } break;

            case SHADW_RAW_CAT_STATFS:
            case SHADW_RAW_CAT_FSTATFS: {
                // Both calls return one mount record. A rejected record is
                // cleared before ENOENT; a bind over a stock system mount is
                // reshaped to the covering rootfs instead. fstatfs64 uses the
                // record's mount point, so F_GETPATH spelling cannot diverge.
                if(result == 0 && sfs_buf
                   && shdw_filter_mounts(sfs_buf, 1, YES) == 0) {
                    BOOL systemBind = (sfs_path && shdw_path_under_system_bind_root(sfs_path))
                        || shdw_path_under_system_bind_root(sfs_buf->f_mntonname);
                    if(!systemBind || !shdw_statfs_copy_rootfs(sfs_buf, shdw_raw_root_statfs)) {
                        memset(sfs_buf, 0, sizeof(*sfs_buf));
                        errno = ENOENT;
                        return -1;
                    }
                }
            } break;

            case SHADW_RAW_CAT_MPROTECT:
                if(result == 0 &&
                   mp_transition == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER) {
                    int saved_errno = errno;
                    shdw_svc_jit_protect_after(mp_addr, mp_len,
                                               mp_protection);
                    errno = saved_errno;
                }
                break;

            case SHADW_RAW_CAT_MMAP:
                if(result > 0) {
                    size_t span = shdw_jit_page_round_size(mm_len);
                    if(span) {
                        int saved_errno = errno;
#ifdef MAP_JIT
                        if(mm_flags & MAP_JIT) {
                            shdw_svc_jit_track_range(
                                (void *)(uintptr_t)result, span);
                        }
#endif
                        if(mm_protection & VM_PROT_EXECUTE) {
                            shdw_svc_jit_protect_after(
                                (void *)(uintptr_t)result, span,
                                mm_protection);
                        }
                        errno = saved_errno;
                    }
                }
                break;

            case SHADW_RAW_CAT_MUNMAP:
                if(result == 0 && mu_addr && mu_len) {
                    int saved_errno = errno;
                    shdw_svc_jit_untrack_range(mu_addr, mu_len);
                    errno = saved_errno;
                }
                break;

            case SHADW_RAW_CAT_SOCKET:
                if((number == SYS_accept || number == SYS_accept_nocancel) &&
                   result >= 0) {
                    int saved_errno = errno;
                    shdw_socket_note_accept((int) result);
                    errno = saved_errno;
                } else if((number == SYS_sendto ||
                           number == SYS_sendto_nocancel ||
                           number == SYS_recvfrom ||
                           number == SYS_recvfrom_nocancel ||
                           number == SYS_sendmsg ||
                           number == SYS_sendmsg_nocancel ||
                           number == SYS_recvmsg ||
                           number == SYS_recvmsg_nocancel) &&
                          result >= 0) {
                    int saved_errno = errno;
                    shdw_socket_note_remote(sk_fd);
                    errno = saved_errno;
                } else if(result == 0) {
                    int saved_errno = errno;
                    if(number == SYS_bind) {
                        shdw_socket_note_bind(sk_fd);
                    } else if(number == SYS_listen) {
                        shdw_socket_note_listen(sk_fd);
                    } else if(number == SYS_disconnectx) {
                        shdw_socket_note_disconnect(sk_fd);
                    } else if(number == SYS_close ||
                              number == SYS_close_nocancel) {
                        shdw_socket_note_close(sk_fd);
                    } else if(number == SYS_setsockopt) {
                        shdw_socket_note_setsockopt(
                            sk_fd, sk_level, sk_option, sk_optval, sk_optlen);
                    }
                    errno = saved_errno;
                }
                break;

            case SHADW_RAW_CAT_ACCESSX:
                // Raw SYS_access_extended: the kernel answered every entry
                // and copied the results out. Rewrite ONLY the hidden
                // entries' slots to the ENOENT the libc access lane
                // reports; the mixed batch's legitimate results and the
                // caller's errno stay as the kernel left them.
                if(result == 0 && ax_external) {
                    if(ax_snapshot_status != SHDW_ACCESSX_SNAPSHOT_READY) {
                        result = -1;
                        errno = ENOENT;
                    } else {
                        size_t count = shdw_accessx_filter(
                            ax_snapshot, ax_size, ax_private_results);
                        if(count == 0) {
                            result = -1;
                            errno = ENOENT;
                        } else if(!shdw_accessx_write_results(
                                      ax_results, ax_private_results, count)) {
                            result = -1;
                            errno = EFAULT;
                        }
                    }
                }
                break;

            case SHADW_RAW_CAT_NONE:
            case SHADW_RAW_CAT_PATH:
            case SHADW_RAW_CAT_GUARDEDOPEN:
            case SHADW_RAW_CAT_PATH3I:
            case SHADW_RAW_CAT_PATHMD:
            case SHADW_RAW_CAT_PATHOFF:
            case SHADW_RAW_CAT_PATHPATH:
            case SHADW_RAW_CAT_COPYFILE:
            case SHADW_RAW_CAT_CLONEAT:
            case SHADW_RAW_CAT_RENAME:
            case SHADW_RAW_CAT_RENAMEAT:
            case SHADW_RAW_CAT_FDPATH:
            case SHADW_RAW_CAT_SYMLINKAT:
            case SHADW_RAW_CAT_KILL:
            case SHADW_RAW_CAT_KEVENT:
            case SHADW_RAW_CAT_KEVENT64:
            case SHADW_RAW_CAT_FDOFF:
            case SHADW_RAW_CAT_FDMODE:
            case SHADW_RAW_CAT_FDUIDGID:
            case SHADW_RAW_CAT_AT:
            case SHADW_RAW_CAT_FDXATTR:
#ifdef SYS_freadlink
            case SHADW_RAW_CAT_FREADLINK:
#endif
            case SHADW_RAW_CAT_PTRACE:
                break;
        }
    }

    int result_errno = errno;
    if(ax_snapshot) {
        munmap(ax_snapshot, ax_size);
    }
    if(ax_external && result == 0) {
        errno = ax_caller_errno;
    } else {
        errno = result_errno;
    }
    return result;
}

// Raw syscall registry membership table, generated from the same def as the
// dispatcher. The naked trampolines index it without touching argument
// registers (x16/r12 are the IP scratch registers on Darwin arm64/armv7).
enum { SHADW_RAW_SYSCALL_TABLE_SIZE = 1024 };
static const unsigned char shdw_raw_syscall_set[SHADW_RAW_SYSCALL_TABLE_SIZE]
    __attribute__((used)) = {
#define SHADW_RAWSYSCALL(NUM, CAT, FWD, REWRITE, FD) [NUM] = 1,
#include "RawSyscalls.def"
#undef SHADW_RAWSYSCALL
};

static long (*original___syscall)(int number, ...);
static BOOL shdw___syscall_alias = NO;

// C handlers reached only by the naked trampolines below. They keep the
// original hook return address (the trampolines use a branch, not a call), so
// isCallerExternal() still classifies the original caller.
static __attribute__((used, noinline)) long
shdw_replaced_syscall_dispatch(int number, ...) {
    BOOL ext = isCallerExternal();

    va_list args;
    va_start(args, number);
    long result = shdw_syscall_dispatch(number, ext, args);
    va_end(args);

    return result;
}

static __attribute__((used, noinline)) long
shdw_replaced___syscall_dispatch(int number, ...) {
    BOOL ext = isCallerExternal();

    va_list args;
    va_start(args, number);
    long result = shdw_syscall_dispatch(number, ext, args);
    va_end(args);

    return result;
}

// Inline-svc bridge: an external inline svc site whose category is not one
// of svc_patch.x's special-cased shapes is forwarded through the same raw
// dispatch as syscall(2)/__syscall(2), so every RawSyscalls.def category
// (proc_info, getattrlistbulk, getfsstat, kill, csops, sysctl, rename/xattr
// families, ...) inherits its shared policy and after-success filters.
static long shdw_svc_forward_va(int number, int *out_errno, ...) {
    va_list args;
    va_start(args, out_errno);
    int caller_errno = errno;
    long result = shdw_syscall_dispatch(number, YES, args);
    int result_errno = errno;
    va_end(args);
    errno = caller_errno;
    if(out_errno) {
        *out_errno = (result == -1 && result_errno) ? result_errno : 0;
    }
    return result;
}

long shdw_svc_raw_forward(int number, uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6,
                          uint64_t a7, int *out_errno) {
    return shdw_svc_forward_va(number, out_errno, (intptr_t)a0, (intptr_t)a1,
                               (intptr_t)a2, (intptr_t)a3, (intptr_t)a4,
                               (intptr_t)a5, (intptr_t)a6, (intptr_t)a7);
}

#if defined(__arm64e__)
#define SHDW_SYSCALL_TAIL_BRANCH "braaz x16\n"
#else
#define SHDW_SYSCALL_TAIL_BRANCH "br x16\n"
#endif

#if defined(__arm64__)
#define SHDW_SYSCALL_PASSTHROUGH_ASM(DISPATCH_SYM, ORIGINAL_SYM)              \
    "cmp w0, #1024\n"                                                         \
    "b.hs 1f\n"                                                               \
    "mov w17, w0\n"                                                           \
    "adrp x16, _shdw_raw_syscall_set@PAGE\n"                                  \
    "add x16, x16, _shdw_raw_syscall_set@PAGEOFF\n"                           \
    "ldrb w16, [x16, x17]\n"                                                  \
    "cbz w16, 1f\n"                                                           \
    "b " DISPATCH_SYM "\n"                                                    \
    "1:\n"                                                                    \
    "adrp x16, " ORIGINAL_SYM "@PAGE\n"                                       \
    "add x16, x16, " ORIGINAL_SYM "@PAGEOFF\n"                                \
    "ldr x16, [x16]\n"                                                        \
    SHDW_SYSCALL_TAIL_BRANCH
#elif defined(__arm__)
#define SHDW_SYSCALL_PASSTHROUGH_ASM(DISPATCH_SYM, ORIGINAL_SYM)              \
    "cmp.w r0, #1024\n"                                                       \
    "bhs 1f\n"                                                                \
    "movw r12, :lower16:(_shdw_raw_syscall_set - (2f + 4))\n"                 \
    "movt r12, :upper16:(_shdw_raw_syscall_set - (2f + 4))\n"                 \
    "2:\n"                                                                    \
    "add r12, pc\n"                                                           \
    "ldrb.w r12, [r12, r0]\n"                                                 \
    "cmp.w r12, #0\n"                                                         \
    "beq 1f\n"                                                                \
    "b.w " DISPATCH_SYM "\n"                                                  \
    "1:\n"                                                                    \
    "movw r12, :lower16:(" ORIGINAL_SYM " - (3f + 4))\n"                      \
    "movt r12, :upper16:(" ORIGINAL_SYM " - (3f + 4))\n"                      \
    "3:\n"                                                                    \
    "add r12, pc\n"                                                           \
    "ldr.w r12, [r12]\n"                                                      \
    "bx r12\n"
#else
#define SHDW_SYSCALL_PASSTHROUGH_ASM(DISPATCH_SYM, ORIGINAL_SYM)
#endif

static __attribute__((naked, used)) long replaced_syscall(int number, ...) {
    __asm__ volatile(
        SHDW_SYSCALL_PASSTHROUGH_ASM("_shdw_replaced_syscall_dispatch",
                                      "_original_syscall")
    );
}

// __syscall is libsystem_kernel's twin of syscall(2): same variadic shape.
// Runtime-resolved; skipped cleanly when absent.
static __attribute__((naked, used)) long replaced___syscall(int number, ...) {
    __asm__ volatile(
        SHDW_SYSCALL_PASSTHROUGH_ASM("_shdw_replaced___syscall_dispatch",
                                      "_original___syscall")
    );
}

static int replaced_sysctlbyname(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
static int replaced___sysctlbyname(const char* name, size_t namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
static int replaced___sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen);

void *shdw_sym_policy_lookup_syscall(const char *name) {
    if(!name) {
        return NULL;
    }

    if(strcmp(name, "syscall") == 0) {
        return original_syscall ? (void *)replaced_syscall : NULL;
    }
    if(strcmp(name, "sysctlbyname") == 0) {
        return original_sysctlbyname ? (void *)replaced_sysctlbyname : NULL;
    }
    if(strcmp(name, "__sysctlbyname") == 0) {
        return original___sysctlbyname ? (void *)replaced___sysctlbyname : NULL;
    }
    if(strcmp(name, "__sysctl") == 0) {
        return original___sysctl ? (void *)replaced___sysctl : NULL;
    }
    if(strcmp(name, "__syscall") == 0) {
        if(original___syscall) {
            return (void *)replaced___syscall;
        }
        if(shdw___syscall_alias && original_syscall) {
            return (void *)replaced_syscall;
        }
    }
    if(strcmp(name, "csops") == 0) {
        return original_csops ? (void *)replaced_csops : NULL;
    }
    if(strcmp(name, "csops_audittoken") == 0) {
        return original_csops_audittoken
            ? (void *)replaced_csops_audittoken
            : NULL;
    }
    if(strcmp(name, "_NSGetEnviron") == 0) {
        return original_NSGetEnviron ? (void *)replaced_NSGetEnviron : NULL;
    }
#if defined(__arm64__)
    if(strcmp(name, "mprotect") == 0) {
        return original_mprotect ? (void *)replaced_mprotect : NULL;
    }
    if(strcmp(name, "__mprotect") == 0) {
        return original___mprotect ? (void *)replaced___mprotect : NULL;
    }
    if(strcmp(name, "munmap") == 0) {
        return original_munmap ? (void *)replaced_munmap : NULL;
    }
    if(strcmp(name, "mmap") == 0) {
        return original_mmap ? (void *)replaced_mmap : NULL;
    }
    if(strcmp(name, "__mmap") == 0) {
        return original___mmap ? (void *)replaced___mmap : NULL;
    }
    if(strcmp(name, "mach_vm_map") == 0) {
        return original_mach_vm_map ? (void *)replaced_mach_vm_map : NULL;
    }
    if(strcmp(name, "mach_vm_remap") == 0) {
        return original_mach_vm_remap ? (void *)replaced_mach_vm_remap : NULL;
    }
    if(strcmp(name, "mach_vm_remap_new") == 0) {
        return original_mach_vm_remap_new
            ? (void *)replaced_mach_vm_remap_new
            : NULL;
    }
    if(strcmp(name, "_kernelrpc_mach_vm_remap") == 0) {
        return original_kernelrpc_mach_vm_remap
            ? (void *)replaced_kernelrpc_mach_vm_remap
            : NULL;
    }
    if(strcmp(name, "_kernelrpc_mach_vm_remap_new") == 0) {
        return original_kernelrpc_mach_vm_remap_new
            ? (void *)replaced_kernelrpc_mach_vm_remap_new
            : NULL;
    }
    if(strcmp(name, "mach_vm_copy") == 0) {
        return original_mach_vm_copy ? (void *)replaced_mach_vm_copy : NULL;
    }
    if(strcmp(name, "mach_vm_write") == 0) {
        return original_mach_vm_write ? (void *)replaced_mach_vm_write : NULL;
    }
    if(strcmp(name, "mach_vm_allocate") == 0) {
        return original_mach_vm_allocate
            ? (void *)replaced_mach_vm_allocate
            : NULL;
    }
    if(strcmp(name, "mach_vm_deallocate") == 0) {
        return original_mach_vm_deallocate
            ? (void *)replaced_mach_vm_deallocate
            : NULL;
    }
    if(strcmp(name, "vm_map") == 0) {
        return original_vm_map ? (void *)replaced_vm_map : NULL;
    }
    if(strcmp(name, "_kernelrpc_vm_map") == 0) {
        return original_kernelrpc_vm_map
            ? (void *)replaced_kernelrpc_vm_map
            : NULL;
    }
    if(strcmp(name, "_kernelrpc_mach_vm_map") == 0) {
        return original_kernelrpc_mach_vm_map
            ? (void *)replaced_kernelrpc_mach_vm_map
            : NULL;
    }
    if(strcmp(name, "vm_remap") == 0) {
        return original_vm_remap ? (void *)replaced_vm_remap : NULL;
    }
    if(strcmp(name, "_kernelrpc_vm_remap") == 0) {
        return original_kernelrpc_vm_remap
            ? (void *)replaced_kernelrpc_vm_remap
            : NULL;
    }
    if(strcmp(name, "vm_remap_new") == 0) {
        return original_vm_remap_new
            ? (void *)replaced_vm_remap_new
            : NULL;
    }
    if(strcmp(name, "_kernelrpc_vm_remap_new") == 0) {
        return original_kernelrpc_vm_remap_new
            ? (void *)replaced_kernelrpc_vm_remap_new
            : NULL;
    }
    if(strcmp(name, "vm_copy") == 0) {
        return original_vm_copy ? (void *)replaced_vm_copy : NULL;
    }
    if(strcmp(name, "vm_write") == 0) {
        return original_vm_write ? (void *)replaced_vm_write : NULL;
    }
    if(strcmp(name, "vm_allocate") == 0) {
        return original_vm_allocate ? (void *)replaced_vm_allocate : NULL;
    }
    if(strcmp(name, "vm_deallocate") == 0) {
        return original_vm_deallocate ? (void *)replaced_vm_deallocate : NULL;
    }
    if(strcmp(name, "_kernelrpc_mach_vm_map_trap") == 0) {
        return original_kernelrpc_mach_vm_map_trap
            ? (void *)replaced_kernelrpc_mach_vm_map_trap
            : NULL;
    }
    if(strcmp(name, "_kernelrpc_mach_vm_allocate_trap") == 0) {
        return original_kernelrpc_mach_vm_allocate_trap
            ? (void *)replaced_kernelrpc_mach_vm_allocate_trap
            : NULL;
    }
    if(strcmp(name, "_kernelrpc_mach_vm_deallocate_trap") == 0) {
        return original_kernelrpc_mach_vm_deallocate_trap
            ? (void *)replaced_kernelrpc_mach_vm_deallocate_trap
            : NULL;
    }
    if(strcmp(name, "_kernelrpc_mach_vm_allocate") == 0) {
        return original_kernelrpc_mach_vm_allocate
            ? (void *)replaced_kernelrpc_mach_vm_allocate
            : NULL;
    }
    if(strcmp(name, "_kernelrpc_mach_vm_deallocate") == 0) {
        return original_kernelrpc_mach_vm_deallocate
            ? (void *)replaced_kernelrpc_mach_vm_deallocate
            : NULL;
    }
    if(strcmp(name, "_kernelrpc_mach_vm_protect") == 0) {
        return shdw_kernelrpc_mach_vm_protect_replacement();
    }
    if(strcmp(name, "pthread_jit_write_protect_np") == 0) {
        return original_pthread_jit_write_protect_np
            ? (void *)replaced_pthread_jit_write_protect_np
            : NULL;
    }
    if(strcmp(name, "pthread_jit_write_with_callback_np") == 0) {
        return original_pthread_jit_write_with_callback_np
            ? (void *)replaced_pthread_jit_write_with_callback_np
            : NULL;
    }
    if(strcmp(name, "sys_icache_invalidate") == 0) {
        return original_sys_icache_invalidate
            ? (void *)replaced_sys_icache_invalidate
            : NULL;
    }
#endif
    if(strcmp(name, "vm_protect") == 0) {
        return shdw_vm_protect_replacement();
    }
    if(strcmp(name, "mach_vm_protect") == 0) {
        return shdw_mach_vm_protect_replacement();
    }
    if(strcmp(name, "_kernelrpc_mach_vm_protect_trap") == 0) {
        return shdw_kernelrpc_mach_vm_protect_trap_replacement();
    }
    return NULL;
}

// CS_DEBUGGED (0x10000000) is absent from the vendored codesign.h snapshot;
// define it here so the sanitizer normalizes that status bit.
#ifndef CS_DEBUGGED
#define CS_DEBUGGED 0x10000000
#endif

// Sanitizes the status word a successful CS_OPS_STATUS call wrote into the
// caller's buffer, moving it to the shape a store-signed App Store binary
// reports. Unknown bits are preserved.
//
// Cleared: the bits this process carries only because it is not store-signed
// (platform marker/path, get-task-allow, installer, entitlements-validated,
// debugged). The old code instead FAKED CS_JIT_ALLOW | CS_REQUIRE_LV —
// capabilities a stock binary lacks, which was itself a fingerprint and
// contradicted the real signing state — so those stay out.
//
// Set: the kernel-set anti-tamper pair a store signature enables,
// CS_HARD|CS_KILL ("kill if invalid"). An ad-hoc or development-signed binary
// — i.e. any injected process — lacks the pair, and a probe reading its
// ABSENCE as evidence flags it (roothider's mislabelled "jit-allow" =
// !(CS_HARD|CS_KILL)). Completing the pair is the same store-shape
// normalization as the clears above rather than a forced detector verdict, so
// it runs on the natural lane.
//
// CS_RESTRICT/CS_ENFORCEMENT/CS_REQUIRE_LV stay untouched: they are not part
// of the store shape, and setting them would claim capabilities the binary
// does not have.
static void shdw_csops_sanitize_status(uint32_t* flags) {
    *flags &= ~CS_PLATFORM_BINARY;
    *flags &= ~CS_PLATFORM_PATH;
    *flags &= ~CS_GET_TASK_ALLOW;
    *flags &= ~CS_INSTALLER;
    *flags &= ~CS_ENTITLEMENTS_VALIDATED;
    *flags &= ~CS_DEBUGGED;
    *flags |= (CS_HARD | CS_KILL);
}

// Shared post-success csops policy, applied only after the original call
// SUCCEEDED (on a failed call the kernel wrote no status/hash, and a
// synthetic EBADEXEC on top of a real error would deviate from stock):
// CS_OPS_STATUS gets the clear-only sanitization at *useraddr (the flags are
// written into the CALLER's buffer, not returned — editing `ret` would
// corrupt the return value); CS_OPS_CDHASH is hidden. `caller` is the hook
// replacement's return address (NULL on the raw-syscall dispatch path, which
// keeps the strict policy). Returns YES when the call must be converted into
// a denial (errno set), NO to pass through.
static BOOL shdw_csops_apply_after_success(unsigned int ops, void* useraddr, size_t usersize, const void* caller) {
    if(ops == CS_OPS_STATUS && useraddr) {
        // CS_OPS_STATUS always writes a 4-byte status word on success,
        // regardless of the `usersize` the caller declared: passing
        // usersize=0 (as some probes deliberately do to slip past a naive
        // `usersize >= 4` guard) does NOT stop the kernel from filling the
        // word, so the sanitiser must run whenever the kernel actually wrote
        // it. Guard only on a real success having occurred (checked by the
        // callers before invoking this) and a non-NULL destination.
        (void)usersize;
        shdw_csops_sanitize_status((uint32_t *) useraddr);
        return NO;
    }

    if(ops == CS_OPS_CDHASH) {
        // Hide CDHASH for trustcache checks — EXCEPT when the caller IS
        // Security.framework: its self-identity construction
        // (SecCodeCopySelf) reads the CDHASH through csops, and blinding
        // THAT degrades Security's answer to "unsigned" (-67065), a worse
        // leak than the hash itself (an unsigned main executable is direct
        // tamper evidence). Detectors calling csops directly remain blinded.
        if(!caller || !shdw_addr_in_security_framework(caller)) {
            errno = EBADEXEC;
            return YES;
        }

        return NO;
    }

    return NO;
}

static int (*original_csops)(pid_t pid, unsigned int ops, void* useraddr, size_t usersize);
static int replaced_csops(pid_t pid, unsigned int ops, void* useraddr, size_t usersize) {
    BOOL ext = isCallerExternal();

    if(ext) {
        // Restricted other pid answers the stock-dead shape (rc=-1 ESRCH) —
        // same dead-shape discipline as the kill hook, so a per-pid csops
        // sweep agrees with the filtered pid lists. Checked before MARKKILL:
        // a dead pid marks ESRCH, not EBADEXEC.
        if(pid > 0 && pid != getpid() && shdw_pid_is_restricted(pid)) {
            errno = ESRCH;
            return -1;
        }

        // CS_OPS_MARKKILL on a process other than self is jailbreak-style
        // marking (stock apps only ever mark THEMSELVES for kill). Reject
        // BEFORE the original runs — executing the mark and then failing
        // is the execute-then-fail fingerprint. Self-marks are legitimate
        // app anti-tamper and pass through untouched.
        if(ops == CS_OPS_MARKKILL && pid != getpid()) {
            errno = EBADEXEC;
            return -1;
        }
    }

    int ret = original_csops(pid, ops, useraddr, usersize);

    if(ext && pid == getpid() && ret == 0 && shdw_csops_apply_after_success(ops, useraddr, usersize, __builtin_return_address(0))) {
        return -1;
    }

    return ret;
}

// csops_audittoken: same policy as csops (MARKKILL pre-reject, status
// clear-only and CDHASH hiding after success). The audit token is passed
// through untouched — the policy keys on the pid, and the token is how the
// kernel identifies the target.
static int (*original_csops_audittoken)(pid_t pid, unsigned int ops, void* useraddr, size_t usersize, audit_token_t* token);
static int replaced_csops_audittoken(pid_t pid, unsigned int ops, void* useraddr, size_t usersize, audit_token_t* token) {
    BOOL ext = isCallerExternal();

    if(ext && pid > 0 && pid != getpid() && shdw_pid_is_restricted(pid)) {
        errno = ESRCH;
        return -1;
    }

    if(ext && ops == CS_OPS_MARKKILL && pid != getpid()) {
        errno = EBADEXEC;
        return -1;
    }

    int ret = original_csops_audittoken(pid, ops, useraddr, usersize, token);

    if(ext && ret == 0 && pid == getpid() && shdw_csops_apply_after_success(ops, useraddr, usersize, __builtin_return_address(0))) {
        return -1;
    }

    return ret;
}

// --- sysctlbyname/__sysctlbyname/__sysctl: kern.proc.* routed through the
// same filtering as the sysctl hooks, via the shared policy
// (policy/ProcessPolicy.m): "kern.proc.all" answers the filtered process
// list (same two-phase enumeration), and a KERN_PROC_PID query for self has
// its tracing flags cleared after a successful original call.
//
// The public sysctlbyname export is NUL-terminated (5 args); the private
// __sysctlbyname export carries an explicit name length (6 args:
// name, namelen, oldp, oldlenp, newp, newlen). One length-bounded policy
// body serves both; each lane keeps its own continuation ABI. ---

typedef int (*shdw_sysctlbyname_orig_fn)(const char* name, size_t namelen,
                                         void* oldp, size_t* oldlenp,
                                         void* newp, size_t newlen);

static BOOL shdw_sysctlbyname_name_is(const char* name, size_t namelen, const char* literal) {
    if(!name || !literal) {
        return NO;
    }
    size_t len = strlen(literal);
    return namelen == len && memcmp(name, literal, len) == 0;
}

static BOOL shdw_sysctlbyname_pid_after(const char* name, size_t namelen,
                                        const char* prefix, pid_t* outPid) {
    size_t plen = prefix ? strlen(prefix) : 0;
    if(!name || !prefix || namelen < plen || memcmp(name, prefix, plen) != 0) {
        return NO;
    }
    size_t digits = namelen - plen;
    char buf[16];
    if(digits >= sizeof(buf)) {
        digits = sizeof(buf) - 1;
    }
    memcpy(buf, name + plen, digits);
    buf[digits] = '\0';
    if(outPid) {
        *outPid = (pid_t) atoi(buf);
    }
    return YES;
}

static int shdw_sysctlbyname_policy(const char* name, size_t namelen,
                                    void* oldp, size_t* oldlenp, void* newp,
                                    size_t newlen, shdw_sysctlbyname_orig_fn original) {
    // Compare only the caller-supplied name span; the private export's
    // buffer is not required to be NUL-terminated.
    size_t compareLen = 0;
    if(name) {
        while(compareLen < namelen && name[compareLen]) {
            compareLen++;
        }
    }

    if(isCallerExternal() && name) {
        // kern.bootargs: answered directly (empty string, stock semantics)
        // — see shdw_bootargs_filtered. Setting boot args (newp) passes
        // through.
        if(shdw_sysctlbyname_name_is(name, compareLen, "kern.bootargs") && newp == NULL) {
            return shdw_bootargs_filtered(oldp, oldlenp);
        }

        if(shdw_sysctlbyname_name_is(name, compareLen, "kern.proc.all") && newp == NULL && oldlenp != NULL) {
            // The shared list filter takes a MIB; "kern.proc.all" is the
            // KERN_PROC_ALL selector. The original calls below re-enter the
            // (possibly __syscall-delegating) dispatch, hence reentrant=YES.
            int procMIB[3] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL };
            return shdw_proc_list_filtered(shdw_raw_sysctl_original, procMIB, 3, oldp, oldlenp, YES);
        }

        static const char procPidPrefix[] = "kern.proc.pid.";
        pid_t pid = 0;

        if(shdw_sysctlbyname_pid_after(name, compareLen, procPidPrefix, &pid)) {
            if(pid != getpid()) {
                // Same dead shape as the MIB path: stock never errors here.
                if(shdw_pid_restricted_uncached(pid)) {
                    if(!oldlenp) {
                        errno = EFAULT;
                        return -1;
                    }
                    *oldlenp = 0;
                    return 0;
                }

                return original(name, namelen, oldp, oldlenp, newp, newlen);
            }

            int ret = original(name, namelen, oldp, oldlenp, newp, newlen);

            // Remove trace flags from our own process record — only on
            // valid success and only when the buffer carries the record.
            if(ret == 0 && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
                shdw_proc_sanitize_self_record((struct kinfo_proc *) oldp);
            }

            return ret;
        }

        static const char procargs2Prefix[] = "kern.procargs2.";
        static const char procargsPrefix[] = "kern.procargs.";

        if(shdw_sysctlbyname_pid_after(name, compareLen, procargs2Prefix, &pid) ||
           shdw_sysctlbyname_pid_after(name, compareLen, procargsPrefix, &pid)) {
            if(pid != getpid()) {
                if(shdw_pid_restricted_uncached(pid)) {
                    errno = ENOENT;
                    return -1;
                }

                return original(name, namelen, oldp, oldlenp, newp, newlen);
            }

            int ret = original(name, namelen, oldp, oldlenp, newp, newlen);

            // Own payload: rebuild to agree with the filtered argv/env views.
            if(ret == 0 && oldp && oldlenp && *oldlenp > (size_t) sizeof(int)) {
                shdw_procargs2_filter(oldp, oldlenp);
            }

            return ret;
        }
    }

    return original(name, namelen, oldp, oldlenp, newp, newlen);
}

static int shdw_sysctlbyname_public_original(const char* name, size_t namelen,
                                             void* oldp, size_t* oldlenp,
                                             void* newp, size_t newlen) {
    (void) namelen;
    return original_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static int replaced_sysctlbyname(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    size_t namelen = 0;
    if(name) {
        while(name[namelen]) {
            namelen++;
        }
    }
    return shdw_sysctlbyname_policy(name, namelen, oldp, oldlenp, newp, newlen,
                                    shdw_sysctlbyname_public_original);
}

static int replaced___sysctlbyname(const char* name, size_t namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    return shdw_sysctlbyname_policy(name, namelen, oldp, oldlenp, newp, newlen,
                                    original___sysctlbyname);
}

static int replaced___sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    return shdw_sysctl_mib_policy(original___sysctl, name, namelen, oldp, oldlenp, newp, newlen);
}

// --- _NSGetEnviron: returns the ADDRESS of the caller's environ variable.
// Hooked to return a pointer to OUR OWN filtered snapshot — libc's environ
// pointer is never modified (callers may write through the returned
// pointer; ours is private storage). The snapshot is rebuilt on every call
// so variables added by setenv since the last call stay visible.
// The filtering itself lives in policy/EnvironmentPolicy.m and mirrors the
// libc envvar group's getenv policy EXACTLY (all DYLD_*/JAILBREAKD_*
// variables, the safe-mode flags, and jailbreak PATH components): a scan of
// *environ must agree with getenv() and NSProcessInfo.environment, or a
// detector comparing the two channels sees the contradiction.
// Direct reads of the raw `environ` data symbol ARE covered: external
// importers' `environ` slot is rebound (below, in shdw_universal_syscall) to
// a Shadow-owned cell pointing at a filtered copy of the array. This hook
// still handles the _NSGetEnviron() function channel; the two agree because
// both consult the same EnvironmentPolicy filter.

extern char*** _NSGetEnviron(void);

static char*** (*original_NSGetEnviron)(void);
static char*** replaced_NSGetEnviron(void) {
    if(!isCallerExternal()) {
        return original_NSGetEnviron();
    }

    // Filter the REAL array: the `environ` symbol is rebound process-wide to
    // Shadow's filtered copy, so reading it here would double-filter (harmless
    // but wasteful). shdw_env_real() is the true source.
    char*** snapshot = shdw_env_filtered_snapshot(shdw_env_real());

    return snapshot ? snapshot : original_NSGetEnviron();
}

#if defined(__arm64__)
static _Thread_local unsigned int shdw_jit_mmap_in_progress;

typedef void *(*shdw_mmap_fn)(void *, size_t, int, int, int, off_t);

static void *shdw_mmap_impl(shdw_mmap_fn original, BOOL external,
                            void *address, size_t size, int prot, int flags,
                            int fd, off_t offset) {
    if(!original) {
        errno = EINVAL;
        return MAP_FAILED;
    }

    BOOL nested = shdw_jit_mmap_in_progress != 0;
    BOOL scan = !nested && external && (prot & PROT_EXEC);
    shdw_jit_mmap_in_progress++;

    void *result = original(address, size, prot, flags, fd, offset);

    if(!nested && result != MAP_FAILED) {
        size_t span = shdw_jit_page_round_size(size);
        if(span) {
            int saved_errno = errno;
#ifdef MAP_JIT
            if(external && (flags & MAP_JIT)) {
                shdw_svc_jit_track_range(result, span);
            }
#endif
            if(scan) {
                shdw_svc_jit_protect_after(result, span,
                                           shdw_vm_prot_from_posix(prot));
            }
            errno = saved_errno;
        }
    }

    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }
    return result;
}

static void *replaced_mmap(void *address, size_t size, int prot, int flags,
                           int fd, off_t offset) {
    if(shdw_jit_mmap_in_progress) {
        if(!original_mmap) {
            errno = EINVAL;
            return MAP_FAILED;
        }
        return original_mmap(address, size, prot, flags, fd, offset);
    }
    return shdw_mmap_impl(original_mmap, isCallerExternal(), address, size,
                          prot, flags, fd, offset);
}

static void *replaced___mmap(void *address, size_t size, int prot, int flags,
                             int fd, off_t offset) {
    if(shdw_jit_mmap_in_progress) {
        if(!original___mmap) {
            errno = EINVAL;
            return MAP_FAILED;
        }
        return original___mmap(address, size, prot, flags, fd, offset);
    }
    return shdw_mmap_impl(original___mmap, isCallerExternal(), address, size,
                          prot, flags, fd, offset);
}

// MAP_JIT pages publish new code through pthread_jit_write_protect_np(1) or
// pthread_jit_write_with_callback_np; mmap/mprotect do not run again after
// the writes. Rescan tracked JIT ranges after execution is re-enabled so
// inline svc sites are patched before the app executes them.
static void (*original_pthread_jit_write_protect_np)(int);

static void replaced_pthread_jit_write_protect_np(int enabled) {
    if(!original_pthread_jit_write_protect_np) {
        return;
    }

    BOOL external = isCallerExternal();
    original_pthread_jit_write_protect_np(enabled);

    if(external && enabled) {
        int saved_errno = errno;
        shdw_svc_scan_map_jit_pages();
        errno = saved_errno;
    }
}

static int replaced_pthread_jit_write_with_callback_np(
    shdw_jit_write_callback_fn callback, void *context) {
    if(!original_pthread_jit_write_with_callback_np) {
        return callback ? callback(context) : 0;
    }

    BOOL external = isCallerExternal();
    int result = original_pthread_jit_write_with_callback_np(callback, context);

    if(external) {
        int saved_errno = errno;
        shdw_svc_scan_map_jit_pages();
        errno = saved_errno;
    }

    return result;
}

// Plain RWX JITs publish rewritten instructions with an external
// sys_icache_invalidate call and have no write-protect toggle to observe.
// Rescan that page-rounded range; the shared dispatch guard keeps Shadow's
// own instruction-cache invalidations from re-entering the scanner.
static void replaced_sys_icache_invalidate(void *address, size_t length) {
    if(!original_sys_icache_invalidate) {
        return;
    }

    BOOL outer = shdw_svc_jit_dispatch_enter();
    if(!outer) {
        original_sys_icache_invalidate(address, length);
        shdw_svc_jit_dispatch_leave();
        return;
    }

    BOOL external = isCallerExternal();
    original_sys_icache_invalidate(address, length);

    if(external) {
        int saved_errno = errno;
        shdw_svc_scan_icache_range(address, length);
        errno = saved_errno;
    }

    shdw_svc_jit_dispatch_leave();
}

static kern_return_t replaced_mach_vm_map(
    vm_map_t target_task, mach_vm_address_t *address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, mem_entry_name_port_t object,
    memory_object_offset_t offset, boolean_t copy, vm_prot_t cur_protection,
    vm_prot_t max_protection, vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    BOOL scan = !nested && isCallerExternal() &&
                target_task == mach_task_self() &&
                (cur_protection & VM_PROT_EXECUTE);
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_mach_vm_map(
        target_task, address, size, mask, flags, object, offset, copy,
        cur_protection, max_protection, inheritance);
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && scan && address && *address) {
        size_t span = shdw_jit_page_round_size((size_t)size);
        if(span) {
            int saved_errno = errno;
            shdw_svc_jit_protect_after((void *)(uintptr_t)*address, span,
                                       cur_protection);
            errno = saved_errno;
        }
    }

    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_map_trap(
    mach_port_name_t target, mach_vm_offset_t *address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, vm_prot_t cur_protection) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    BOOL scan = !nested && isCallerExternal() &&
                (task_t)target == mach_task_self() &&
                (cur_protection & VM_PROT_EXECUTE);
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_kernelrpc_mach_vm_map_trap
        ? original_kernelrpc_mach_vm_map_trap(target, address, size, mask,
                                              flags, cur_protection)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && scan && address && *address) {
        size_t span = shdw_jit_page_round_size((size_t)size);
        if(span) {
            int saved_errno = errno;
            shdw_svc_jit_protect_after((void *)(uintptr_t)*address, span,
                                       cur_protection);
            errno = saved_errno;
        }
    }

    return result;
}

static void shdw_svc_scan_remap_result(vm_map_t target_task,
                                       kern_return_t result,
                                       mach_vm_address_t target_address,
                                       mach_vm_size_t size,
                                       vm_prot_t protection) {
    if(result != KERN_SUCCESS || target_task != mach_task_self() ||
       !target_address || !(protection & VM_PROT_EXECUTE)) {
        return;
    }

    size_t span = shdw_jit_page_round_size((size_t)size);
    if(!span) {
        return;
    }

    int saved_errno = errno;
    shdw_svc_jit_track_range((void *)(uintptr_t)target_address, span);
    shdw_svc_jit_protect_after((void *)(uintptr_t)target_address, span,
                               protection);
    errno = saved_errno;
}

static kern_return_t replaced_mach_vm_remap(
    vm_map_t target_task, mach_vm_address_t *target_address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, vm_map_t src_task,
    mach_vm_address_t src_address, boolean_t copy, vm_prot_t *cur_protection,
    vm_prot_t *max_protection, vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_mach_vm_remap
        ? original_mach_vm_remap(target_task, target_address, size, mask,
                                 flags, src_task, src_address, copy,
                                 cur_protection, max_protection, inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_address) {
        vm_prot_t protection = cur_protection ? *cur_protection
                                              : (max_protection ? *max_protection : 0);
        shdw_svc_scan_remap_result(target_task, result, *target_address, size,
                                   protection);
    }
    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_remap(
    mach_port_name_t target, mach_vm_address_t *target_address,
    mach_vm_size_t size, mach_vm_offset_t mask, int flags,
    mach_port_name_t src_task, mach_vm_address_t src_address, boolean_t copy,
    vm_prot_t *cur_protection, vm_prot_t *max_protection,
    vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_kernelrpc_mach_vm_remap
        ? original_kernelrpc_mach_vm_remap(target, target_address, size, mask,
                                           flags, src_task, src_address, copy,
                                           cur_protection, max_protection,
                                           inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_address) {
        vm_prot_t protection = cur_protection ? *cur_protection
                                              : (max_protection ? *max_protection : 0);
        shdw_svc_scan_remap_result((vm_map_t)target, result, *target_address,
                                   size, protection);
    }
    return result;
}

static kern_return_t replaced_mach_vm_remap_new(
    mach_port_name_t target, mach_vm_address_t *target_address,
    mach_vm_size_t size, mach_vm_offset_t mask, int flags,
    mach_port_name_t src_task, mach_vm_address_t src_address, boolean_t copy,
    vm_prot_t *cur_protection, vm_prot_t *max_protection,
    vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_mach_vm_remap_new
        ? original_mach_vm_remap_new(target, target_address, size, mask, flags,
                                     src_task, src_address, copy,
                                     cur_protection, max_protection,
                                     inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_address) {
        vm_prot_t protection = cur_protection ? *cur_protection
                                              : (max_protection ? *max_protection : 0);
        shdw_svc_scan_remap_result((vm_map_t)target, result, *target_address,
                                   size, protection);
    }
    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_remap_new(
    mach_port_name_t target, mach_vm_address_t *target_address,
    mach_vm_size_t size, mach_vm_offset_t mask, int flags,
    mach_port_name_t src_task, mach_vm_address_t src_address, boolean_t copy,
    vm_prot_t *cur_protection, vm_prot_t *max_protection,
    vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_kernelrpc_mach_vm_remap_new
        ? original_kernelrpc_mach_vm_remap_new(target, target_address, size,
                                               mask, flags, src_task,
                                               src_address, copy,
                                               cur_protection, max_protection,
                                               inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_address) {
        vm_prot_t protection = cur_protection ? *cur_protection
                                              : (max_protection ? *max_protection : 0);
        shdw_svc_scan_remap_result((vm_map_t)target, result, *target_address,
                                   size, protection);
    }
    return result;
}

static kern_return_t replaced_mach_vm_copy(
    vm_map_t target_task, mach_vm_address_t source_address, mach_vm_size_t size,
    mach_vm_address_t dest_address) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_mach_vm_copy
        ? original_mach_vm_copy(target_task, source_address, size, dest_address)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_task == mach_task_self() && dest_address && size) {
        size_t span = (size_t)size;
        int saved_errno = errno;
        shdw_svc_scan_icache_range((void *)(uintptr_t)dest_address, span);
        errno = saved_errno;
    }
    return result;
}

static kern_return_t replaced_mach_vm_write(
    vm_map_t target_task, mach_vm_address_t address, vm_offset_t data,
    mach_msg_type_number_t dataCnt) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_mach_vm_write
        ? original_mach_vm_write(target_task, address, data, dataCnt)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_task == mach_task_self() && address && dataCnt) {
        int saved_errno = errno;
        shdw_svc_scan_icache_range((void *)(uintptr_t)address,
                                   (size_t)dataCnt);
        errno = saved_errno;
    }
    return result;
}

static kern_return_t replaced_vm_write(vm_map_t target_task,
                                       vm_address_t address, vm_offset_t data,
                                       mach_msg_type_number_t dataCnt) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_vm_write
        ? original_vm_write(target_task, address, data, dataCnt)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_task == mach_task_self() && address && dataCnt) {
        int saved_errno = errno;
        shdw_svc_scan_icache_range((void *)(uintptr_t)address,
                                   (size_t)dataCnt);
        errno = saved_errno;
    }
    return result;
}

static kern_return_t replaced_vm_copy(vm_map_t target_task,
                                      vm_address_t source_address,
                                      vm_size_t size,
                                      vm_address_t dest_address) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_vm_copy
        ? original_vm_copy(target_task, source_address, size, dest_address)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_task == mach_task_self() && dest_address && size) {
        int saved_errno = errno;
        shdw_svc_scan_icache_range((void *)(uintptr_t)dest_address,
                                   (size_t)size);
        errno = saved_errno;
    }
    return result;
}

static void shdw_svc_untrack_result(BOOL external, vm_map_t target_task,
                                    kern_return_t result,
                                    mach_vm_address_t address,
                                    mach_vm_size_t size) {
    if(external && result == KERN_SUCCESS &&
       target_task == mach_task_self() && address <= UINTPTR_MAX &&
       size <= SIZE_MAX) {
        shdw_svc_jit_untrack_range((void *)(uintptr_t)address, (size_t)size);
    }
}

static kern_return_t replaced_mach_vm_allocate(vm_map_t target_task,
                                               mach_vm_address_t *address,
                                               mach_vm_size_t size, int flags) {
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_mach_vm_allocate
        ? original_mach_vm_allocate(target_task, address, size, flags)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }
    return result;
}

static kern_return_t replaced_mach_vm_deallocate(vm_map_t target_task,
                                                 mach_vm_address_t address,
                                                 mach_vm_size_t size) {
    BOOL external = isCallerExternal();
    kern_return_t result = original_mach_vm_deallocate
        ? original_mach_vm_deallocate(target_task, address, size)
        : KERN_FAILURE;
    shdw_svc_untrack_result(external, target_task, result, address, size);
    return result;
}

static kern_return_t replaced_vm_allocate(vm_map_t target_task,
                                          vm_address_t *address,
                                          vm_size_t size, int flags) {
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_vm_allocate
        ? original_vm_allocate(target_task, address, size, flags)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }
    return result;
}

static kern_return_t replaced_vm_deallocate(vm_map_t target_task,
                                            vm_address_t address,
                                            vm_size_t size) {
    BOOL external = isCallerExternal();
    kern_return_t result = original_vm_deallocate
        ? original_vm_deallocate(target_task, address, size)
        : KERN_FAILURE;
    shdw_svc_untrack_result(external, target_task, result,
                            (mach_vm_address_t)address,
                            (mach_vm_size_t)size);
    return result;
}

static kern_return_t replaced_vm_map(
    vm_map_t target_task, vm_address_t *address, vm_size_t size,
    vm_address_t mask, int flags, mem_entry_name_port_t object,
    vm_offset_t offset, boolean_t copy, vm_prot_t cur_protection,
    vm_prot_t max_protection, vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    BOOL scan = !nested && isCallerExternal() &&
                target_task == mach_task_self() &&
                (cur_protection & VM_PROT_EXECUTE);
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_vm_map
        ? original_vm_map(target_task, address, size, mask, flags, object,
                          offset, copy, cur_protection, max_protection,
                          inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && scan && address && *address) {
        size_t span = shdw_jit_page_round_size((size_t)size);
        if(span) {
            int saved_errno = errno;
            shdw_svc_jit_protect_after((void *)(uintptr_t)*address, span,
                                       cur_protection);
            errno = saved_errno;
        }
    }
    return result;
}

static kern_return_t replaced_kernelrpc_vm_map(
    vm_map_t target_task, vm_address_t *address, vm_size_t size,
    vm_address_t mask, int flags, mem_entry_name_port_t object,
    vm_offset_t offset, boolean_t copy, vm_prot_t cur_protection,
    vm_prot_t max_protection, vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_kernelrpc_vm_map
        ? original_kernelrpc_vm_map(target_task, address, size, mask, flags,
                                    object, offset, copy, cur_protection,
                                    max_protection, inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       address && *address) {
        shdw_svc_scan_remap_result(target_task, result, *address,
                                   (mach_vm_size_t)size, cur_protection);
    }
    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_map(
    vm_map_t target_task, mach_vm_address_t *address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, mem_entry_name_port_t object,
    memory_object_offset_t offset, boolean_t copy, vm_prot_t cur_protection,
    vm_prot_t max_protection, vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_kernelrpc_mach_vm_map
        ? original_kernelrpc_mach_vm_map(target_task, address, size, mask,
                                         flags, object, offset, copy,
                                         cur_protection, max_protection,
                                         inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       address && *address) {
        shdw_svc_scan_remap_result(target_task, result, *address, size,
                                   cur_protection);
    }
    return result;
}

static kern_return_t replaced_vm_remap(
    vm_map_t target_task, vm_address_t *target_address, vm_size_t size,
    vm_address_t mask, int flags, vm_map_t src_task, vm_address_t src_address,
    boolean_t copy, vm_prot_t *cur_protection, vm_prot_t *max_protection,
    vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_vm_remap
        ? original_vm_remap(target_task, target_address, size, mask, flags,
                            src_task, src_address, copy, cur_protection,
                            max_protection, inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_address) {
        vm_prot_t protection = cur_protection ? *cur_protection
                                              : (max_protection ? *max_protection : 0);
        shdw_svc_scan_remap_result(target_task, result, *target_address,
                                   (mach_vm_size_t)size, protection);
    }
    return result;
}

static kern_return_t replaced_vm_remap_new(
    vm_map_t target_task, vm_address_t *target_address, vm_size_t size,
    vm_address_t mask, int flags, vm_map_t src_task,
    vm_address_t src_address, boolean_t copy, vm_prot_t *cur_protection,
    vm_prot_t *max_protection, vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_vm_remap_new
        ? original_vm_remap_new(target_task, target_address, size, mask, flags,
                                src_task, src_address, copy, cur_protection,
                                max_protection, inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_address) {
        vm_prot_t protection = cur_protection ? *cur_protection
                                              : (max_protection ? *max_protection : 0);
        shdw_svc_scan_remap_result(target_task, result, *target_address,
                                   (mach_vm_size_t)size, protection);
    }
    return result;
}

static kern_return_t replaced_kernelrpc_vm_remap_new(
    vm_map_t target_task, vm_address_t *target_address, vm_size_t size,
    vm_address_t mask, int flags, vm_map_t src_task,
    vm_address_t src_address, boolean_t copy, vm_prot_t *cur_protection,
    vm_prot_t *max_protection, vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_kernelrpc_vm_remap_new
        ? original_kernelrpc_vm_remap_new(target_task, target_address, size,
                                          mask, flags, src_task, src_address,
                                          copy, cur_protection,
                                          max_protection, inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_address) {
        vm_prot_t protection = cur_protection ? *cur_protection
                                              : (max_protection ? *max_protection : 0);
        shdw_svc_scan_remap_result(target_task, result, *target_address,
                                   (mach_vm_size_t)size, protection);
    }
    return result;
}

static kern_return_t replaced_kernelrpc_vm_remap(
    vm_map_t target_task, vm_address_t *target_address, vm_size_t size,
    vm_offset_t mask, int flags, vm_map_t src_task, vm_address_t src_address,
    boolean_t copy, vm_prot_t *cur_protection, vm_prot_t *max_protection,
    vm_inherit_t inheritance) {
    BOOL nested = shdw_jit_mmap_in_progress != 0;
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_kernelrpc_vm_remap
        ? original_kernelrpc_vm_remap(target_task, target_address, size, mask,
                                      flags, src_task, src_address, copy,
                                      cur_protection, max_protection,
                                      inheritance)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }

    if(result == KERN_SUCCESS && !nested && isCallerExternal() &&
       target_address) {
        vm_prot_t protection = cur_protection ? *cur_protection
                                              : (max_protection ? *max_protection : 0);
        shdw_svc_scan_remap_result(target_task, result, *target_address,
                                   (mach_vm_size_t)size, protection);
    }
    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_allocate_trap(
    mach_port_name_t target, mach_vm_offset_t *address, mach_vm_size_t size,
    int flags) {
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_kernelrpc_mach_vm_allocate_trap
        ? original_kernelrpc_mach_vm_allocate_trap(target, address, size,
                                                   flags)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }
    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_deallocate_trap(
    mach_port_name_t target, mach_vm_address_t address, mach_vm_size_t size) {
    BOOL external = isCallerExternal();
    kern_return_t result = original_kernelrpc_mach_vm_deallocate_trap
        ? original_kernelrpc_mach_vm_deallocate_trap(target, address, size)
        : KERN_FAILURE;
    shdw_svc_untrack_result(external, (vm_map_t)target, result, address, size);
    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_allocate(
    mach_port_name_t target, mach_vm_offset_t *address, mach_vm_size_t size,
    int flags) {
    shdw_jit_mmap_in_progress++;
    kern_return_t result = original_kernelrpc_mach_vm_allocate
        ? original_kernelrpc_mach_vm_allocate(target, address, size, flags)
        : KERN_FAILURE;
    if(shdw_jit_mmap_in_progress) {
        shdw_jit_mmap_in_progress--;
    }
    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_deallocate(
    mach_port_name_t target, mach_vm_address_t address, mach_vm_size_t size) {
    BOOL external = isCallerExternal();
    kern_return_t result = original_kernelrpc_mach_vm_deallocate
        ? original_kernelrpc_mach_vm_deallocate(target, address, size)
        : KERN_FAILURE;
    shdw_svc_untrack_result(external, (vm_map_t)target, result, address, size);
    return result;
}

typedef int (*shdw_mprotect_fn)(void *, size_t, int);

static int shdw_mprotect_impl(shdw_mprotect_fn original, BOOL external,
                              void *address, size_t size, int prot) {
    if(!original) {
        errno = EINVAL;
        return -1;
    }

    if(external && (prot & PROT_WRITE)) {
        kern_return_t guard = shdw_import_slot_guard(
            YES, mach_task_self(), (uint64_t)(uintptr_t)address, (uint64_t)size,
            FALSE, shdw_vm_prot_from_posix(prot));
        if(guard != KERN_SUCCESS) {
            errno = EACCES;
            return -1;
        }
    }

    shdw_svc_jit_transition_t transition = SHDW_SVC_JIT_TRANSITION_NONE;
    vm_prot_t protection = 0;

    if(external && (prot & PROT_EXEC)) {
        protection = shdw_vm_prot_from_posix(prot);

        int saved_errno = errno;
        transition = shdw_svc_jit_protect_before(address, size, protection);
        errno = saved_errno;
    }

    int result = original(address, size, prot);

    if(result == 0 && transition == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER) {
        int saved_errno = errno;
        shdw_svc_jit_protect_after(address, size, protection);
        errno = saved_errno;
    }

    return result;
}

static int replaced_mprotect(void *address, size_t size, int prot) {
    BOOL outer = shdw_svc_jit_dispatch_enter();
    if(!outer) {
        int result = original_mprotect
            ? original_mprotect(address, size, prot)
            : (errno = EINVAL, -1);
        shdw_svc_jit_dispatch_leave();
        return result;
    }
    int result = shdw_mprotect_impl(original_mprotect, isCallerExternal(),
                                    address, size, prot);
    shdw_svc_jit_dispatch_leave();
    return result;
}

static int replaced___mprotect(void *address, size_t size, int prot) {
    BOOL outer = shdw_svc_jit_dispatch_enter();
    if(!outer) {
        int result = original___mprotect
            ? original___mprotect(address, size, prot)
            : (errno = EINVAL, -1);
        shdw_svc_jit_dispatch_leave();
        return result;
    }
    int result = shdw_mprotect_impl(original___mprotect, isCallerExternal(),
                                    address, size, prot);
    shdw_svc_jit_dispatch_leave();
    return result;
}

static int replaced_munmap(void *address, size_t size) {
    if(!original_munmap) {
        errno = ENOMEM;
        return -1;
    }

    BOOL external = isCallerExternal();
    int result = original_munmap(address, size);

    if(external && result == 0 && address && size) {
        int saved_errno = errno;
        shdw_svc_jit_untrack_range(address, size);
        errno = saved_errno;
    }

    return result;
}
#endif

// syscall/__syscall/csops are hooked on a REBIND-ONLY lane, not `hooks`.
static BOOL shdw_sysctl_exports_installed = NO;

// Public sysctlbyname plus the private six-argument __sysctlbyname/__sysctl
// exports: fixed-ABI raw syscall surfaces that bypass the inline sysctl hook
// on every non-rebindable call lane. Resolve the stock export first and wire
// each replacement's continuation before rebinding: the rebind plan is
// original-agnostic (HK_ORIGINAL_NONE) so mixed lazy/GOT sites still bind,
// and the dlsym policy can answer even when no loaded image imports the
// symbol yet. Classic LC_DYLD_INFO bind slots get the same pass.
void shdw_universal_sysctl_exports_install(SHDWHookSession* hooks) {
    if(shdw_sysctl_exports_installed) {
        return;
    }
    shdw_sysctl_exports_installed = YES;

    void* sym = shdw_resolve_libsystem("_sysctlbyname");
    if(sym && !original_sysctlbyname) {
        original_sysctlbyname = (int (*)(const char*, void*, size_t*, void*, size_t)) sym;
    }
    if(original_sysctlbyname) {
        [hooks hookRebindSymbol:@"sysctlbyname"
                withReplacement:(void *)replaced_sysctlbyname
                       outOldPtr:NULL];
        SHDWRememberHookedIMPRemap((const void *)replaced_sysctlbyname,
                                   (const void *)original_sysctlbyname);
        SHDWRebindClassicBindSlots("sysctlbyname",
                                   (void *)replaced_sysctlbyname,
                                   (void *)original_sysctlbyname);
    }

    sym = shdw_resolve_libsystem("___sysctlbyname");
    if(sym && !original___sysctlbyname) {
        original___sysctlbyname = (int (*)(const char*, size_t, void*, size_t*, void*, size_t)) sym;
    }
    if(original___sysctlbyname) {
        [hooks hookRebindSymbol:@"__sysctlbyname"
                withReplacement:(void *)replaced___sysctlbyname
                       outOldPtr:NULL];
        SHDWRememberHookedIMPRemap((const void *)replaced___sysctlbyname,
                                   (const void *)original___sysctlbyname);
        SHDWRebindClassicBindSlots("__sysctlbyname",
                                   (void *)replaced___sysctlbyname,
                                   (void *)original___sysctlbyname);
    }

    sym = shdw_resolve_libsystem("___sysctl");
    if(sym && !original___sysctl) {
        original___sysctl = (int (*)(int*, u_int, void*, size_t*, void*, size_t)) sym;
    }
    if(original___sysctl) {
        [hooks hookRebindSymbol:@"__sysctl"
                withReplacement:(void *)replaced___sysctl
                       outOldPtr:NULL];
        SHDWRememberHookedIMPRemap((const void *)replaced___sysctl,
                                   (const void *)original___sysctl);
        SHDWRebindClassicBindSlots("__sysctl",
                                   (void *)replaced___sysctl,
                                   (void *)original___sysctl);
    }
}

void shdw_universal_syscall_exports_rebind_image(SHDWHookSession* hooks,
                                                 const void* imageHeader) {
    if(!hooks || !imageHeader) {
        return;
    }
    if(original_sysctlbyname) {
        [hooks hookRebindSymbol:@"sysctlbyname"
                withReplacement:(void *)replaced_sysctlbyname
                       outOldPtr:NULL
                 inCallerImage:imageHeader];
    }
    if(original___sysctlbyname) {
        [hooks hookRebindSymbol:@"__sysctlbyname"
                withReplacement:(void *)replaced___sysctlbyname
                       outOldPtr:NULL
                 inCallerImage:imageHeader];
    }
    if(original___sysctl) {
        [hooks hookRebindSymbol:@"__sysctl"
                withReplacement:(void *)replaced___sysctl
                       outOldPtr:NULL
                 inCallerImage:imageHeader];
    }
}

void shdw_universal_syscall(SHDWHookSession* hooks) {
    void* sym_syscall = shdw_resolve_libsystem("_syscall");
    if(sym_syscall) {
        [hooks hookRebindSymbol:@"syscall" withReplacement:replaced_syscall outOldPtr:(void **) &original_syscall];
        if(!original_syscall) {
            original_syscall = (long (*)(int, ...))sym_syscall;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_syscall,
                                   (const void *)original_syscall);
    }
    [hooks hookRebindSymbol:@"csops" withReplacement:replaced_csops outOldPtr:(void **) &original_csops];

    void* sym___syscall = shdw_resolve_libsystem("___syscall");
    if(sym___syscall && sym___syscall == sym_syscall) {
        shdw___syscall_alias = YES;
        // HookKit's C-name convention takes the C identifier; the Mach-O
        // import is `___syscall`, but its C name is `__syscall`.
        [hooks hookRebindSymbol:@"__syscall"
                withReplacement:replaced_syscall
                       outOldPtr:(void **) &original_syscall];
    } else if(sym___syscall) {
        [hooks hookRebindSymbol:@"__syscall" withReplacement:replaced___syscall outOldPtr:(void **) &original___syscall];
        if(!original___syscall) {
            original___syscall = (long (*)(int, ...))sym___syscall;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced___syscall,
                                   (const void *)original___syscall);
    }

    // Sibling sysctl exports are rebind-lane only (prologue-clean surface).
    shdw_universal_sysctl_exports_install(hooks);

    // Misc sibling surfaces: runtime-resolved, skipped cleanly when absent.
    void* sym_misc = shdw_resolve_libsystem("_csops_audittoken");
    if(sym_misc) {
        [hooks hookRebindSymbol:@"_csops_audittoken" withReplacement:replaced_csops_audittoken outOldPtr:(void **) &original_csops_audittoken];
    }

    sym_misc = shdw_resolve_libsystem("__NSGetEnviron");
    if(sym_misc) {
        [hooks hookRebindSymbol:@"_NSGetEnviron" withReplacement:replaced_NSGetEnviron outOldPtr:(void **) &original_NSGetEnviron];
    }

    // Raw `environ` data-symbol rebind: capture the real cell (&environ) via
    // the unhooked _NSGetEnviron() and publish the first filtered generation
    // BEFORE rebinding, so an importer's slot only ever resolves to a
    // fully-built filtered array. The slot is rebound to
    // &shdw_env_published_array — dereferencing it yields the filtered char**,
    // exactly environ's shape. The rebind is process-wide (ShadowCore's own
    // slot included), so Shadow's own code that needs the TRUE array (child
    // spawns propagating DYLD_INSERT_LIBRARIES to systemhook) reads
    // shdw_env_real() rather than `environ` (see sandbox.x exec family).
    // Late-loaded detector images get the same rebind via the RebindRepair
    // spec journal replay.
    char*** real_env_cell = _NSGetEnviron();
    shdw_env_capture_real_environ(real_env_cell);
    if(real_env_cell) {
        SHDWRememberHookedIMPRemap((const void *)&shdw_env_published_array,
                                   (const void *)real_env_cell);
    }
    [hooks hookRebindSymbol:@"environ"
            withReplacement:(void*)&shdw_env_published_array
                   outOldPtr:NULL];

    // Raw svc #0x80 interception (svc_patch.x): loaded-image writes are
    // serialized and stop-the-world before app code can execute them.
    shdw_svc_patch_install();

#if defined(__arm64__)
    // New JIT mappings publish through mprotect/vm_protect/mach_vm_protect,
    // mach_vm_map/remap/copy, and their legacy vm_* wrappers. vm_protect and
    // mach_vm_protect are owned by ImportSlotProtection.x; its early installer
    // activates the transition call while leaving the anti-fishhook guard
    // gated on Tier-2.
    void* sym_mprotect = shdw_resolve_libsystem("_mprotect");
    if(sym_mprotect) {
        [hooks hookRebindSymbol:@"mprotect"
                withReplacement:(void *)replaced_mprotect
                       outOldPtr:(void **)&original_mprotect];
        if(!original_mprotect) {
            original_mprotect = (int (*)(void *, size_t, int))sym_mprotect;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_mprotect,
                                   (const void *)original_mprotect);
    }

    void* sym___mprotect = shdw_resolve_libsystem("___mprotect");
    if(sym___mprotect) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym___mprotect
                  withReplacement:(void *)replaced___mprotect
                         outOldPtr:(void **)&original___mprotect];
        [hooks hookRebindSymbol:@"__mprotect"
                withReplacement:(void *)replaced___mprotect
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original___mprotect];
        if(!entrypointInstalled && !original___mprotect) {
            original___mprotect =
                (int (*)(void *, size_t, int))sym___mprotect;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced___mprotect,
                                   (const void *)original___mprotect);
    }

    // Direct executable mappings: post-return scan covers bytes already
    // present at return. MAP_JIT pages are rescanned when
    // pthread_jit_write_protect_np(1) publishes writes; plain direct RWX
    // pages are rescanned when an external sys_icache_invalidate announces
    // their code is ready. Raw
    // SYS_mmap/SYS_mprotect via syscall(2)/inline svc and the libsystem
    // __mmap/__mprotect raw stubs are covered. The raw stubs are
    // entrypoint-hooked for internal direct branches plus import-rebound;
    // nested libc->raw calls are deduped with a thread-local depth so
    // scans/transitions run once.
    void* sym_mmap = shdw_resolve_libsystem("_mmap");
    if(sym_mmap) {
        [hooks hookRebindSymbol:@"mmap"
                withReplacement:(void *)replaced_mmap
                       outOldPtr:(void **)&original_mmap];
        if(!original_mmap) {
            original_mmap =
                (void *(*)(void *, size_t, int, int, int, off_t))sym_mmap;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_mmap,
                                   (const void *)original_mmap);
    }

    void* sym_munmap = shdw_resolve_libsystem("_munmap");
    if(sym_munmap) {
        [hooks hookRebindSymbol:@"munmap"
                withReplacement:(void *)replaced_munmap
                       outOldPtr:(void **)&original_munmap];
        if(!original_munmap) {
            original_munmap = (int (*)(void *, size_t))sym_munmap;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_munmap,
                                   (const void *)original_munmap);
    }

    void* sym___mmap = shdw_resolve_libsystem("___mmap");
    if(sym___mmap) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym___mmap
                  withReplacement:(void *)replaced___mmap
                         outOldPtr:(void **)&original___mmap];
        [hooks hookRebindSymbol:@"__mmap"
                withReplacement:(void *)replaced___mmap
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original___mmap];
        if(!entrypointInstalled && !original___mmap) {
            original___mmap =
                (void *(*)(void *, size_t, int, int, int, off_t))sym___mmap;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced___mmap,
                                   (const void *)original___mmap);
    }

    void* sym_mach_vm_map = shdw_resolve_libsystem("_mach_vm_map");
    if(sym_mach_vm_map) {
        [hooks hookRebindSymbol:@"mach_vm_map"
                withReplacement:(void *)replaced_mach_vm_map
                       outOldPtr:(void **)&original_mach_vm_map];
        if(!original_mach_vm_map) {
            original_mach_vm_map = (kern_return_t (*)(
                vm_map_t, mach_vm_address_t *, mach_vm_size_t,
                mach_vm_offset_t, int, mem_entry_name_port_t,
                memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t,
                vm_inherit_t))sym_mach_vm_map;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_mach_vm_map,
                                   (const void *)original_mach_vm_map);
    }

    void* sym_mach_vm_map_trap =
        shdw_resolve_libsystem("__kernelrpc_mach_vm_map_trap");
    if(sym_mach_vm_map_trap) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_mach_vm_map_trap
                  withReplacement:(void *)replaced_kernelrpc_mach_vm_map_trap
                         outOldPtr:(void **)&original_kernelrpc_mach_vm_map_trap];
        [hooks hookRebindSymbol:@"_kernelrpc_mach_vm_map_trap"
                withReplacement:(void *)replaced_kernelrpc_mach_vm_map_trap
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_mach_vm_map_trap];
        if(!entrypointInstalled && !original_kernelrpc_mach_vm_map_trap) {
            original_kernelrpc_mach_vm_map_trap =
                (kern_return_t (*)(mach_port_name_t, mach_vm_offset_t *,
                                   mach_vm_size_t, mach_vm_offset_t, int,
                                   vm_prot_t))sym_mach_vm_map_trap;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_mach_vm_map_trap,
            (const void *)original_kernelrpc_mach_vm_map_trap);
    }

    void* sym_mach_vm_remap = shdw_resolve_libsystem("_mach_vm_remap");
    if(sym_mach_vm_remap) {
        [hooks hookRebindSymbol:@"mach_vm_remap"
                withReplacement:(void *)replaced_mach_vm_remap
                       outOldPtr:(void **)&original_mach_vm_remap];
        if(!original_mach_vm_remap) {
            original_mach_vm_remap = (kern_return_t (*)(
                vm_map_t, mach_vm_address_t *, mach_vm_size_t,
                mach_vm_offset_t, int, vm_map_t, mach_vm_address_t,
                boolean_t, vm_prot_t *, vm_prot_t *,
                vm_inherit_t))sym_mach_vm_remap;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_mach_vm_remap,
                                   (const void *)original_mach_vm_remap);
    }

    void* sym_mach_vm_remap_trap =
        shdw_resolve_libsystem("__kernelrpc_mach_vm_remap");
    if(sym_mach_vm_remap_trap) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_mach_vm_remap_trap
                  withReplacement:(void *)replaced_kernelrpc_mach_vm_remap
                         outOldPtr:(void **)&original_kernelrpc_mach_vm_remap];
        [hooks hookRebindSymbol:@"_kernelrpc_mach_vm_remap"
                withReplacement:(void *)replaced_kernelrpc_mach_vm_remap
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_mach_vm_remap];
        if(!entrypointInstalled && !original_kernelrpc_mach_vm_remap) {
            original_kernelrpc_mach_vm_remap = (kern_return_t (*)(
                mach_port_name_t, mach_vm_address_t *, mach_vm_size_t,
                mach_vm_offset_t, int, mach_port_name_t, mach_vm_address_t,
                boolean_t, vm_prot_t *, vm_prot_t *,
                vm_inherit_t))sym_mach_vm_remap_trap;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_mach_vm_remap,
            (const void *)original_kernelrpc_mach_vm_remap);
    }

    void* sym_mach_vm_remap_new =
        shdw_resolve_libsystem("_mach_vm_remap_new");
    if(sym_mach_vm_remap_new) {
        [hooks hookRebindSymbol:@"mach_vm_remap_new"
                withReplacement:(void *)replaced_mach_vm_remap_new
                       outOldPtr:(void **)&original_mach_vm_remap_new];
        if(!original_mach_vm_remap_new) {
            original_mach_vm_remap_new = (kern_return_t (*)(
                mach_port_name_t, mach_vm_address_t *, mach_vm_size_t,
                mach_vm_offset_t, int, mach_port_name_t,
                mach_vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *,
                vm_inherit_t))sym_mach_vm_remap_new;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_mach_vm_remap_new,
                                   (const void *)original_mach_vm_remap_new);
    }

    void* sym_mach_vm_remap_new_trap =
        shdw_resolve_libsystem("__kernelrpc_mach_vm_remap_new");
    if(sym_mach_vm_remap_new_trap) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_mach_vm_remap_new_trap
                  withReplacement:(void *)replaced_kernelrpc_mach_vm_remap_new
                         outOldPtr:(void **)&original_kernelrpc_mach_vm_remap_new];
        [hooks hookRebindSymbol:@"_kernelrpc_mach_vm_remap_new"
                withReplacement:(void *)replaced_kernelrpc_mach_vm_remap_new
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_mach_vm_remap_new];
        if(!entrypointInstalled &&
           !original_kernelrpc_mach_vm_remap_new) {
            original_kernelrpc_mach_vm_remap_new = (kern_return_t (*)(
                mach_port_name_t, mach_vm_address_t *, mach_vm_size_t,
                mach_vm_offset_t, int, mach_port_name_t,
                mach_vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *,
                vm_inherit_t))sym_mach_vm_remap_new_trap;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_mach_vm_remap_new,
            (const void *)original_kernelrpc_mach_vm_remap_new);
    }

    void* sym_mach_vm_write = shdw_resolve_libsystem("_mach_vm_write");
    if(sym_mach_vm_write) {
        [hooks hookRebindSymbol:@"mach_vm_write"
                withReplacement:(void *)replaced_mach_vm_write
                       outOldPtr:(void **)&original_mach_vm_write];
        if(!original_mach_vm_write) {
            original_mach_vm_write = (kern_return_t (*)(
                vm_map_t, mach_vm_address_t, vm_offset_t,
                mach_msg_type_number_t))sym_mach_vm_write;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_mach_vm_write,
                                   (const void *)original_mach_vm_write);
    }

    void* sym_mach_vm_copy = shdw_resolve_libsystem("_mach_vm_copy");
    if(sym_mach_vm_copy) {
        [hooks hookRebindSymbol:@"mach_vm_copy"
                withReplacement:(void *)replaced_mach_vm_copy
                       outOldPtr:(void **)&original_mach_vm_copy];
        if(!original_mach_vm_copy) {
            original_mach_vm_copy = (kern_return_t (*)(
                vm_map_t, mach_vm_address_t, mach_vm_size_t,
                mach_vm_address_t))sym_mach_vm_copy;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_mach_vm_copy,
                                   (const void *)original_mach_vm_copy);
    }

    void* sym_mach_vm_allocate = shdw_resolve_libsystem("_mach_vm_allocate");
    if(sym_mach_vm_allocate) {
        [hooks hookRebindSymbol:@"mach_vm_allocate"
                withReplacement:(void *)replaced_mach_vm_allocate
                       outOldPtr:(void **)&original_mach_vm_allocate];
        if(!original_mach_vm_allocate) {
            original_mach_vm_allocate = (kern_return_t (*)(
                vm_map_t, mach_vm_address_t *, mach_vm_size_t,
                int))sym_mach_vm_allocate;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_mach_vm_allocate,
                                   (const void *)original_mach_vm_allocate);
    }

    void* sym_mach_vm_deallocate =
        shdw_resolve_libsystem("_mach_vm_deallocate");
    if(sym_mach_vm_deallocate) {
        [hooks hookRebindSymbol:@"mach_vm_deallocate"
                withReplacement:(void *)replaced_mach_vm_deallocate
                       outOldPtr:(void **)&original_mach_vm_deallocate];
        if(!original_mach_vm_deallocate) {
            original_mach_vm_deallocate = (kern_return_t (*)(
                vm_map_t, mach_vm_address_t,
                mach_vm_size_t))sym_mach_vm_deallocate;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_mach_vm_deallocate,
                                   (const void *)original_mach_vm_deallocate);
    }

    void* sym_vm_map = shdw_resolve_libsystem("_vm_map");
    if(sym_vm_map) {
        [hooks hookRebindSymbol:@"vm_map"
                withReplacement:(void *)replaced_vm_map
                       outOldPtr:(void **)&original_vm_map];
        if(!original_vm_map) {
            original_vm_map = (kern_return_t (*)(
                vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int,
                mem_entry_name_port_t, vm_offset_t, boolean_t, vm_prot_t,
                vm_prot_t, vm_inherit_t))sym_vm_map;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_vm_map,
                                   (const void *)original_vm_map);
    }

    void* sym_kernelrpc_vm_map =
        shdw_resolve_libsystem("__kernelrpc_vm_map");
    if(sym_kernelrpc_vm_map) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_kernelrpc_vm_map
                  withReplacement:(void *)replaced_kernelrpc_vm_map
                         outOldPtr:(void **)&original_kernelrpc_vm_map];
        [hooks hookRebindSymbol:@"_kernelrpc_vm_map"
                withReplacement:(void *)replaced_kernelrpc_vm_map
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_vm_map];
        if(!entrypointInstalled && !original_kernelrpc_vm_map) {
            original_kernelrpc_vm_map = (kern_return_t (*)(
                vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int,
                mem_entry_name_port_t, vm_offset_t, boolean_t, vm_prot_t,
                vm_prot_t, vm_inherit_t))sym_kernelrpc_vm_map;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_vm_map,
            (const void *)original_kernelrpc_vm_map);
    }

    void* sym_kernelrpc_mach_vm_map =
        shdw_resolve_libsystem("__kernelrpc_mach_vm_map");
    if(sym_kernelrpc_mach_vm_map) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_kernelrpc_mach_vm_map
                  withReplacement:(void *)replaced_kernelrpc_mach_vm_map
                         outOldPtr:(void **)&original_kernelrpc_mach_vm_map];
        [hooks hookRebindSymbol:@"_kernelrpc_mach_vm_map"
                withReplacement:(void *)replaced_kernelrpc_mach_vm_map
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_mach_vm_map];
        if(!entrypointInstalled && !original_kernelrpc_mach_vm_map) {
            original_kernelrpc_mach_vm_map = (kern_return_t (*)(
                vm_map_t, mach_vm_address_t *, mach_vm_size_t,
                mach_vm_offset_t, int, mem_entry_name_port_t,
                memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t,
                vm_inherit_t))sym_kernelrpc_mach_vm_map;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_mach_vm_map,
            (const void *)original_kernelrpc_mach_vm_map);
    }

    void* sym_vm_remap = shdw_resolve_libsystem("_vm_remap");
    if(sym_vm_remap) {
        [hooks hookRebindSymbol:@"vm_remap"
                withReplacement:(void *)replaced_vm_remap
                       outOldPtr:(void **)&original_vm_remap];
        if(!original_vm_remap) {
            original_vm_remap = (kern_return_t (*)(
                vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int,
                vm_map_t, vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *,
                vm_inherit_t))sym_vm_remap;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_vm_remap,
                                   (const void *)original_vm_remap);
    }

    void* sym_kernelrpc_vm_remap =
        shdw_resolve_libsystem("__kernelrpc_vm_remap");
    if(sym_kernelrpc_vm_remap) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_kernelrpc_vm_remap
                  withReplacement:(void *)replaced_kernelrpc_vm_remap
                         outOldPtr:(void **)&original_kernelrpc_vm_remap];
        [hooks hookRebindSymbol:@"_kernelrpc_vm_remap"
                withReplacement:(void *)replaced_kernelrpc_vm_remap
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_vm_remap];
        if(!entrypointInstalled && !original_kernelrpc_vm_remap) {
            original_kernelrpc_vm_remap = (kern_return_t (*)(
                vm_map_t, vm_address_t *, vm_size_t, vm_offset_t, int,
                vm_map_t, vm_address_t, boolean_t, vm_prot_t *,
                vm_prot_t *, vm_inherit_t))sym_kernelrpc_vm_remap;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_vm_remap,
            (const void *)original_kernelrpc_vm_remap);
    }

    void* sym_vm_remap_new = shdw_resolve_libsystem("_vm_remap_new");
    if(sym_vm_remap_new) {
        [hooks hookRebindSymbol:@"vm_remap_new"
                withReplacement:(void *)replaced_vm_remap_new
                       outOldPtr:(void **)&original_vm_remap_new];
        if(!original_vm_remap_new) {
            original_vm_remap_new = (kern_return_t (*)(
                vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int,
                vm_map_t, vm_address_t, boolean_t, vm_prot_t *,
                vm_prot_t *, vm_inherit_t))sym_vm_remap_new;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_vm_remap_new,
                                   (const void *)original_vm_remap_new);
    }

    void* sym_vm_remap_new_trap =
        shdw_resolve_libsystem("__kernelrpc_vm_remap_new");
    if(sym_vm_remap_new_trap) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_vm_remap_new_trap
                  withReplacement:(void *)replaced_kernelrpc_vm_remap_new
                         outOldPtr:(void **)&original_kernelrpc_vm_remap_new];
        [hooks hookRebindSymbol:@"_kernelrpc_vm_remap_new"
                withReplacement:(void *)replaced_kernelrpc_vm_remap_new
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_vm_remap_new];
        if(!entrypointInstalled && !original_kernelrpc_vm_remap_new) {
            original_kernelrpc_vm_remap_new = (kern_return_t (*)(
                vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int,
                vm_map_t, vm_address_t, boolean_t, vm_prot_t *,
                vm_prot_t *, vm_inherit_t))sym_vm_remap_new_trap;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_vm_remap_new,
            (const void *)original_kernelrpc_vm_remap_new);
    }

    void* sym_vm_write = shdw_resolve_libsystem("_vm_write");
    if(sym_vm_write) {
        [hooks hookRebindSymbol:@"vm_write"
                withReplacement:(void *)replaced_vm_write
                       outOldPtr:(void **)&original_vm_write];
        if(!original_vm_write) {
            original_vm_write = (kern_return_t (*)(
                vm_map_t, vm_address_t, vm_offset_t,
                mach_msg_type_number_t))sym_vm_write;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_vm_write,
                                   (const void *)original_vm_write);
    }

    void* sym_vm_copy = shdw_resolve_libsystem("_vm_copy");
    if(sym_vm_copy) {
        [hooks hookRebindSymbol:@"vm_copy"
                withReplacement:(void *)replaced_vm_copy
                       outOldPtr:(void **)&original_vm_copy];
        if(!original_vm_copy) {
            original_vm_copy = (kern_return_t (*)(
                vm_map_t, vm_address_t, vm_size_t,
                vm_address_t))sym_vm_copy;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_vm_copy,
                                   (const void *)original_vm_copy);
    }

    void* sym_vm_allocate = shdw_resolve_libsystem("_vm_allocate");
    if(sym_vm_allocate) {
        [hooks hookRebindSymbol:@"vm_allocate"
                withReplacement:(void *)replaced_vm_allocate
                       outOldPtr:(void **)&original_vm_allocate];
        if(!original_vm_allocate) {
            original_vm_allocate = (kern_return_t (*)(
                vm_map_t, vm_address_t *, vm_size_t,
                int))sym_vm_allocate;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_vm_allocate,
                                   (const void *)original_vm_allocate);
    }

    void* sym_vm_deallocate = shdw_resolve_libsystem("_vm_deallocate");
    if(sym_vm_deallocate) {
        [hooks hookRebindSymbol:@"vm_deallocate"
                withReplacement:(void *)replaced_vm_deallocate
                       outOldPtr:(void **)&original_vm_deallocate];
        if(!original_vm_deallocate) {
            original_vm_deallocate = (kern_return_t (*)(
                vm_map_t, vm_address_t, vm_size_t))sym_vm_deallocate;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_vm_deallocate,
                                   (const void *)original_vm_deallocate);
    }

    void* sym_mach_vm_allocate_trap =
        shdw_resolve_libsystem("__kernelrpc_mach_vm_allocate_trap");
    if(sym_mach_vm_allocate_trap) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_mach_vm_allocate_trap
                  withReplacement:(void *)replaced_kernelrpc_mach_vm_allocate_trap
                         outOldPtr:(void **)&original_kernelrpc_mach_vm_allocate_trap];
        [hooks hookRebindSymbol:@"_kernelrpc_mach_vm_allocate_trap"
                withReplacement:(void *)replaced_kernelrpc_mach_vm_allocate_trap
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_mach_vm_allocate_trap];
        if(!entrypointInstalled &&
           !original_kernelrpc_mach_vm_allocate_trap) {
            original_kernelrpc_mach_vm_allocate_trap =
                (kern_return_t (*)(mach_port_name_t, mach_vm_offset_t *,
                                   mach_vm_size_t,
                                   int))sym_mach_vm_allocate_trap;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_mach_vm_allocate_trap,
            (const void *)original_kernelrpc_mach_vm_allocate_trap);
    }

    void* sym_mach_vm_deallocate_trap =
        shdw_resolve_libsystem("__kernelrpc_mach_vm_deallocate_trap");
    if(sym_mach_vm_deallocate_trap) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_mach_vm_deallocate_trap
                  withReplacement:(void *)replaced_kernelrpc_mach_vm_deallocate_trap
                         outOldPtr:(void **)&original_kernelrpc_mach_vm_deallocate_trap];
        [hooks hookRebindSymbol:@"_kernelrpc_mach_vm_deallocate_trap"
                withReplacement:(void *)replaced_kernelrpc_mach_vm_deallocate_trap
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_mach_vm_deallocate_trap];
        if(!entrypointInstalled &&
           !original_kernelrpc_mach_vm_deallocate_trap) {
            original_kernelrpc_mach_vm_deallocate_trap =
                (kern_return_t (*)(mach_port_name_t, mach_vm_address_t,
                                   mach_vm_size_t))sym_mach_vm_deallocate_trap;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_mach_vm_deallocate_trap,
            (const void *)original_kernelrpc_mach_vm_deallocate_trap);
    }

    void* sym_kernelrpc_mach_vm_allocate =
        shdw_resolve_libsystem("__kernelrpc_mach_vm_allocate");
    if(sym_kernelrpc_mach_vm_allocate) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_kernelrpc_mach_vm_allocate
                  withReplacement:(void *)replaced_kernelrpc_mach_vm_allocate
                         outOldPtr:(void **)&original_kernelrpc_mach_vm_allocate];
        [hooks hookRebindSymbol:@"_kernelrpc_mach_vm_allocate"
                withReplacement:(void *)replaced_kernelrpc_mach_vm_allocate
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_mach_vm_allocate];
        if(!entrypointInstalled && !original_kernelrpc_mach_vm_allocate) {
            original_kernelrpc_mach_vm_allocate = (kern_return_t (*)(
                mach_port_name_t, mach_vm_offset_t *, mach_vm_size_t,
                int))sym_kernelrpc_mach_vm_allocate;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_mach_vm_allocate,
            (const void *)original_kernelrpc_mach_vm_allocate);
    }

    void* sym_kernelrpc_mach_vm_deallocate =
        shdw_resolve_libsystem("__kernelrpc_mach_vm_deallocate");
    if(sym_kernelrpc_mach_vm_deallocate) {
        BOOL entrypointInstalled =
            [hooks hookFunction:sym_kernelrpc_mach_vm_deallocate
                  withReplacement:(void *)replaced_kernelrpc_mach_vm_deallocate
                         outOldPtr:(void **)&original_kernelrpc_mach_vm_deallocate];
        [hooks hookRebindSymbol:@"_kernelrpc_mach_vm_deallocate"
                withReplacement:(void *)replaced_kernelrpc_mach_vm_deallocate
                       outOldPtr:entrypointInstalled
                           ? NULL
                           : (void **)&original_kernelrpc_mach_vm_deallocate];
        if(!entrypointInstalled && !original_kernelrpc_mach_vm_deallocate) {
            original_kernelrpc_mach_vm_deallocate = (kern_return_t (*)(
                mach_port_name_t, mach_vm_address_t,
                mach_vm_size_t))sym_kernelrpc_mach_vm_deallocate;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_kernelrpc_mach_vm_deallocate,
            (const void *)original_kernelrpc_mach_vm_deallocate);
    }

    void* sym_jit_wp =
        shdw_resolve_libsystem("_pthread_jit_write_protect_np");
    if(sym_jit_wp) {
        [hooks hookRebindSymbol:@"pthread_jit_write_protect_np"
                withReplacement:(void *)replaced_pthread_jit_write_protect_np
                       outOldPtr:(void **)&original_pthread_jit_write_protect_np];
        if(!original_pthread_jit_write_protect_np) {
            original_pthread_jit_write_protect_np =
                (void (*)(int))sym_jit_wp;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_pthread_jit_write_protect_np,
            (const void *)original_pthread_jit_write_protect_np);
    }

    void* sym_jit_cb =
        shdw_resolve_libsystem("_pthread_jit_write_with_callback_np");
    if(sym_jit_cb) {
        [hooks hookRebindSymbol:@"pthread_jit_write_with_callback_np"
                withReplacement:(void *)replaced_pthread_jit_write_with_callback_np
                       outOldPtr:(void **)&original_pthread_jit_write_with_callback_np];
        if(!original_pthread_jit_write_with_callback_np) {
            original_pthread_jit_write_with_callback_np =
                (int (*)(shdw_jit_write_callback_fn, void *))sym_jit_cb;
        }
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_pthread_jit_write_with_callback_np,
            (const void *)original_pthread_jit_write_with_callback_np);
    }

    void* sym_icache =
        shdw_resolve_libsystem("_sys_icache_invalidate");
    if(sym_icache) {
        [hooks hookRebindSymbol:@"sys_icache_invalidate"
                withReplacement:(void *)replaced_sys_icache_invalidate
                       outOldPtr:(void **)&original_sys_icache_invalidate];
        if(!original_sys_icache_invalidate) {
            original_sys_icache_invalidate =
                (void (*)(void *, size_t))sym_icache;
        }
        SHDWRememberHookedIMPRemap((const void *)replaced_sys_icache_invalidate,
                                   (const void *)original_sys_icache_invalidate);
    }

    shdw_universal_vm_protect_transition_install(hooks);
#endif
}
