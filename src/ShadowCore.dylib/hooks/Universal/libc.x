#import "UniversalHooks.h"
#import "filters.h"
#import "../../policy/EnvironmentPolicy.h"
#import "../../policy/PathPolicy.h"
#import "../../policy/ProcessPolicy.h"

#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import <limits.h>
#import <sys/mman.h>
#import <sys/xattr.h>
#import <sys/resource.h>
#import <sys/attr.h>
#import <sys/stdio.h>
#import <sys/mount.h>
#import <sys/snapshot.h>
#import <copyfile.h>
#import <sys/clonefile.h>
#import <glob.h>
#import <fts.h>
#import <ftw.h>
#import <pthread.h>
#import <utime.h>

static int (*original_access)(const char* pathname, int mode);
// Objects hidden identically from every external API surface
// (shdw_path_is_external_hidden, policy/PathPolicy.m) yet left resolvable to
// Shadow's own loader (external-caller gate): the ruleset path gate can't carry
// them because the loader's own dlopen/spawn must still see them.
static int replaced_access(const char* pathname, int mode) {
    BOOL ext = isCallerExternal();
    int caller_errno = errno;
    SHADOW_TRIP(pathname, "access", ext);

    // Own-bundle reads are exempt on every lookup shape, exactly as the
    // open family already does: an app whose bundle lives under a restricted
    // root (rootless jailbreak installs sit in /private/preboot) must be able
    // to stat/access its own resources. Without this, open() succeeded while
    // stat()/access() reported ENOENT for the same file — a divergence that
    // breaks legitimate resource loading and reads as jailbreak evidence.
    if(ext && shdw_path_is_main_bundle_exempt(pathname)) {
        errno = caller_errno;
        return original_access(pathname, mode);
    }

    // The hidden verdict is recorded up front and denied AFTER the real
    // lookup below: the denial then costs the same trapped lookup as a
    // genuinely-absent path.
    BOOL hidden = ext && shdw_path_is_external_hidden_lexical(pathname);

    // Reuse this call's preflight verdict; concurrent filesystem or policy
    // changes are observed by later calls, not a second lookup here.
    BOOL restricted = NO;

    if(ext) {
        restricted = [_shadow isCPathRestricted:pathname];

        if(!hidden && restricted) {
            const char *rw = shdw_libc_try_rewrite(pathname);
            if(rw) {
                errno = caller_errno;
                return original_access(rw, mode);   // natural ENOENT (caller buffer untouched)
            }
        }
    }

    // The policy lookup can use libc internally. access(2) leaves errno
    // untouched on success, so do not leak an internal lookup's errno.
    errno = caller_errno;
    int result = original_access(pathname, mode);
    int result_errno = errno;

    // A hidden denial traps first and denies after, so it costs the same
    // trapped lookup as a genuinely-absent path.
    if(hidden) {
        errno = ENOENT;
        return -1;
    }
    // Verify-after-use (alias TOCTOU): bounded post re-check on success.
    if(!hidden && result != -1 && ext && shdw_path_post_hidden(pathname)) {
        errno = ENOENT;
        return -1;
    }

    // Restricted-root paths (e.g. /var/jb) are always jailbreak indicators —
    // deny unconditionally. Other restricted paths respect the external-caller
    // gate so Shadow's own code can still access them when needed.
    if(result != -1) {
        if(!ext) {
            restricted = [_shadow isCPathRestricted:pathname];
        }
        if(restricted && (shdw_is_restricted_root(pathname) || ext)) {
            errno = ENOENT;
            return -1;
        }
    }

    errno = result_errno;
    return result;
}

static int (*original_accessx_np)(const void* entries, size_t size, int* results, uid_t uid);
static int (*original_access_extended)(const void* entries, size_t size, int* results, uid_t uid);

static int shdw_accessx_call(const void* entries, size_t size, int* results, uid_t uid,
                             int (*original)(const void*, size_t, int*, uid_t)) {
    int caller_errno = errno;
    int private_results[128] = {0};
    void *snapshot = NULL;
    shdw_accessx_snapshot_status_t status =
        shdw_accessx_snapshot(entries, size, &snapshot);
    if(status == SHDW_ACCESSX_SNAPSHOT_UNAVAILABLE) {
        errno = ENOENT;
        return -1;
    }

    const void *input = status == SHDW_ACCESSX_SNAPSHOT_READY ? snapshot : entries;
    int result = original(input, size, private_results, uid);
    int final_errno = errno;
    if(result == 0) {
        if(status != SHDW_ACCESSX_SNAPSHOT_READY) {
            result = -1;
            final_errno = ENOENT;
        } else {
            size_t count = shdw_accessx_filter(snapshot, size, private_results);
            if(count == 0) {
                result = -1;
                final_errno = ENOENT;
            } else if(!shdw_accessx_write_results(results, private_results, count)) {
                result = -1;
                final_errno = EFAULT;
            } else {
                final_errno = caller_errno;
            }
        }
    }

    if(snapshot) {
        munmap(snapshot, size);
    }
    errno = final_errno;
    return result;
}

static int replaced_accessx_np(const void* entries, size_t size, int* results, uid_t uid) {
    if(!isCallerExternal()) {
        return original_accessx_np(entries, size, results, uid);
    }
    return shdw_accessx_call(entries, size, results, uid, original_accessx_np);
}

static int replaced_access_extended(const void* entries, size_t size, int* results, uid_t uid) {
    if(!isCallerExternal()) {
        return original_access_extended(entries, size, results, uid);
    }
    return shdw_accessx_call(entries, size, results, uid, original_access_extended);
}

static ssize_t (*original_readlink)(const char* pathname, char* buf, size_t bufsize);
static ssize_t replaced_readlink(const char* pathname, char* buf, size_t bufsize) {
    if(!isCallerExternal()) {
        return original_readlink(pathname, buf, bufsize);
    }

    if(shdw_path_is_external_hidden_nofollow(pathname)) {
        errno = ENOENT;
        return -1;
    }

    if([_shadow isCPathRestricted:pathname]) {
        const char *rw = shdw_libc_try_rewrite(pathname);
        if(rw) {
            return original_readlink(rw, buf, bufsize);   // natural ENOENT (caller buffer untouched)
        }
    }

    @autoreleasepool {
        NSString* path = [NSString stringWithUTF8String:pathname];

        // NoFollow: this is a link-LOCATION check — Core's resolve-before-exempt
        // must not realpath through the link, which would evaluate its target
        // instead of the link path itself.
        // A spelling that is not valid UTF-8 produces no string, and the string
        // engine answers NO for a nil path (silently skipping the check), so the
        // byte verdict — the only one left — decides for those.
        if((path && [_shadow isPathRestricted:path options:@{kShadowRestrictionNoFollow : @YES}]) ||
           (!path && [_shadow isCPathRestricted:pathname])) {
            errno = ENOENT;
            return -1;
        }
    }

    // buf NULL or bufsize 0: stock readlink fails (EFAULT/EINVAL); the
    // local-buffer path below must not turn those into a success.
    if(buf == NULL || bufsize == 0) {
        return original_readlink(pathname, buf, bufsize);
    }

    // Read into a temp buffer first: a link stored in a safe location can
    // still name a restricted path in its CONTENT, and on denial the
    // caller's buffer must be left untouched.
    char content[PATH_MAX + 1];
    ssize_t result = original_readlink(pathname, content, sizeof(content));

    if(result != -1 && result < (ssize_t) sizeof(content)) {
        content[result] = '\0';

        if(shdw_readlink_target_restricted(AT_FDCWD, pathname, content)) {
            errno = ENOENT;
            return -1;
        }

        size_t copy_len = (size_t) result;

        if(copy_len > bufsize) {
            copy_len = bufsize;
        }

        if(buf && copy_len > 0) {
            memcpy(buf, content, copy_len);
        }

        return (ssize_t) copy_len;
    }

    if(result == (ssize_t) sizeof(content)) {
        // Target exceeds the local validation buffer: preserve stock buffer
        // fill semantics rather than returning a positive count with an
        // untouched caller buffer.
        return original_readlink(pathname, buf, bufsize);
    }

    return result;
}

// freadlink (iOS 16+ public in unistd.h; SYS_freadlink already present on
// the 15.6 floor): same policy as readlink, but the link is named by
// descriptor — resolve via F_GETPATH through the shared fresh fd policy
// (shdw_fd_path_restricted, PathPolicy.m) and fail open when the fd has no
// nameable path (tty/pipe/socket). Runtime-gated like mkfifoat/mknodat:
// skipped cleanly where libSystem lacks the export.
static ssize_t (*original_freadlink)(int fd, char* buf, size_t bufsize);
static ssize_t replaced_freadlink(int fd, char* buf, size_t bufsize) {
    if(!isCallerExternal()) {
        return original_freadlink(fd, buf, bufsize);
    }

    // buf NULL or bufsize 0: stock fails (EFAULT/EINVAL); replay before
    // classification so a malformed call keeps its stock error.
    if(buf == NULL || bufsize == 0) {
        return original_freadlink(fd, buf, bufsize);
    }

    if(shdw_fd_names_hidden(fd) || shdw_fd_path_restricted(fd)) {
        errno = ENOENT;
        return -1;
    }

    // Read into a temp buffer first (same content check as readlink): a
    // link in a safe location can still name a restricted path.
    char content[PATH_MAX + 1];
    ssize_t result = original_freadlink(fd, content, sizeof(content));

    if(result != -1 && result < (ssize_t) sizeof(content)) {
        content[result] = '\0';

        char linkpath[PATH_MAX];
        BOOL named = fcntl(fd, F_GETPATH, linkpath) != -1;
        BOOL denied;
        if(content[0] == '/') {
            denied = shdw_readlink_target_restricted(AT_FDCWD, NULL, content);
        } else if(named) {
            denied = shdw_readlink_target_restricted(AT_FDCWD, linkpath, content);
        } else {
            denied = YES; // relative target on an unnameable fd: cannot classify
        }
        if(denied) {
            errno = ENOENT;
            return -1;
        }

        size_t copy_len = (size_t) result;

        if(copy_len > bufsize) {
            copy_len = bufsize;
        }

        if(copy_len > 0) {
            memcpy(buf, content, copy_len);
        }

        return (ssize_t) copy_len;
    }

    if(result == (ssize_t) sizeof(content)) {
        return original_freadlink(fd, buf, bufsize);
    }

    return result;
}

// Shared dirfd→path classification for the *at family, fresh fd/DIR
// resolution and the readlink target resolver live in policy/PathPolicy.m
// (also used by the raw-syscall surface in syscall.x — one resolver for every
// *at hook).

static ssize_t (*original_readlinkat)(int dirfd, const char* pathname, char* buf, size_t bufsize);
static ssize_t replaced_readlinkat(int dirfd, const char* pathname, char* buf, size_t bufsize) {
    if(!isCallerExternal()) {
        return original_readlinkat(dirfd, pathname, buf, bufsize);
    }

    if(shdw_at_path_denied(dirfd, pathname)) {
        return -1;
    }

    // buf NULL or bufsize 0: stock readlinkat fails (EFAULT/EINVAL); the
    // local-buffer path below must not turn those into a success.
    if(buf == NULL || bufsize == 0) {
        return original_readlinkat(dirfd, pathname, buf, bufsize);
    }

    // Read into a temp buffer first: a link in a safe location can still
    // name a restricted path in its CONTENT, and on denial the caller's
    // buffer must be left untouched.
    char content[PATH_MAX + 1];
    ssize_t result = original_readlinkat(dirfd, pathname, content, sizeof(content));

    if(result != -1 && result < (ssize_t) sizeof(content)) {
        content[result] = '\0';

        if(shdw_readlink_target_restricted(dirfd, pathname, content)) {
            errno = ENOENT;
            return -1;
        }

        size_t copy_len = (size_t) result;

        if(copy_len > bufsize) {
            copy_len = bufsize;
        }

        if(copy_len > 0) {
            memcpy(buf, content, copy_len);
        }

        return (ssize_t) copy_len;
    }

    if(result == (ssize_t) sizeof(content)) {
        return original_readlinkat(dirfd, pathname, buf, bufsize);
    }

    return result;
}

static int (*original_chdir)(const char* pathname);
static int replaced_chdir(const char* pathname) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname)
                               || [_shadow isCPathRestricted:pathname])) {
        return original_chdir(pathname);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_fchdir)(int fd);
static int replaced_fchdir(int fd) {
    if(!isCallerExternal()) {
        return original_fchdir(fd);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }

    return original_fchdir(fd);
}

static int (*original_chroot)(const char* pathname);
static int replaced_chroot(const char* pathname) {
    if(!isCallerExternal() || ![_shadow isCPathRestricted:pathname]) {
        return original_chroot(pathname);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_creat)(const char* pathname, mode_t mode);
static int replaced_creat(const char* pathname, mode_t mode) {
    BOOL ext = isCallerExternal();
    int length = ext ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
    if(length < 0) { errno = ENOENT; return -1; }
    if(!ext || length > 0 || ![_shadow isCPathRestricted:pathname]) {
        int fd = original_creat(pathname, mode);
        // Verify-after-use (alias TOCTOU): the handed-out fd decides.
        return ext ? shdw_fd_admit(fd) : fd;
    }

    errno = ENOENT;
    return -1;
}

// Shared mount sanitizer: iterates the first `count` records of `buf`,
// removes hidden mounts, compacts the survivors in place and returns the
// filtered count. The buffer is caller-owned — libc's static mount table is
// never mutated. The stock-represented root record gets MNT_RDONLY in
// f_flags only when `statfsFlags` is YES: statvfs-family f_flag carries only
// ST_* bits (those hooks apply ST_RDONLY themselves). MNT_SNAPSHOT and
// MNT_ROOTFS are preserved exactly as the kernel reported them — never OR'd
// in synthetically (that combination is the jailbreak synthetic-snapshot
// fingerprint).
int shdw_filter_mounts(struct statfs* buf, int count, BOOL statfsFlags) {
    if(!buf || count <= 0) {
        return count;
    }

    int out = 0;

    for(int i = 0; i < count; i++) {
        struct statfs* rec = &buf[i];

        int restricted = [_shadow isMountPathRestricted:rec->f_mntonname]
            || [_shadow isMountPathRestricted:rec->f_mntfromname];
        if(!shdw_mount_filter(rec->f_mntonname,
            (uint32_t*) &rec->f_flags, statfsFlags, restricted)) {
            continue;  // hidden mount: removed, compacted away below
        }

        if(out != i) {
            buf[out] = buf[i];
        }

        out++;
    }

    return out;
}

static int (*original_getfsstat)(struct statfs* buf, int bufsize, int flags);

static int shdw_getfsstat_filtered_snapshot(int flags, int rawCount,
                                            struct statfs* destination, int destinationCapacity) {
    if(rawCount <= 0 || rawCount > INT_MAX / (int)sizeof(struct statfs)) {
        return rawCount;
    }
    int snapshotSize = rawCount * (int)sizeof(struct statfs);
    struct statfs* snapshot = malloc((size_t)snapshotSize);
    if(!snapshot) {
        return rawCount;
    }
    int result = original_getfsstat(snapshot, snapshotSize, flags);
    if(result > 0) {
        int written = result;
        int capacity = snapshotSize / (int)sizeof(struct statfs);
        if(capacity < written) {
            written = capacity;
        }
        result = shdw_filter_mounts(snapshot, written, YES);
        if(destination && destinationCapacity > 0) {
            int copied = result < destinationCapacity ? result : destinationCapacity;
            memcpy(destination, snapshot, (size_t)copied * sizeof(*snapshot));
            result = copied;
        }
    }
    free(snapshot);
    return result;
}

static int replaced_getfsstat(struct statfs* buf, int bufsize, int flags) {
    if(!isCallerExternal()) {
        return original_getfsstat(buf, bufsize, flags);
    }

    if(!buf && bufsize == 0) {
        int rawCount = original_getfsstat(NULL, 0, flags);
        return rawCount > 0 ? shdw_getfsstat_filtered_snapshot(flags, rawCount, NULL, 0) : rawCount;
    }

    if(buf && bufsize >= (int) sizeof(struct statfs)) {
        int capacity = bufsize / (int) sizeof(struct statfs);
        // A two-pass caller sized this buffer from our filtered count. Read a
        // full raw snapshot before filtering, otherwise the kernel truncates
        // the raw list before restricted records can be removed.
        int rawCount = original_getfsstat(NULL, 0, flags);
        return rawCount > 0 ? shdw_getfsstat_filtered_snapshot(flags, rawCount, buf, capacity) : rawCount;
    }

    return original_getfsstat(buf, bufsize, flags);
}

static int (*original_getmntinfo)(struct statfs** mntbufp, int flags);

// Process-wide filter buffer for getmntinfo. The API's storage is static
// (stock libc keeps a static mount table that the next call may overwrite),
// so one realloc'd buffer matches that contract with zero per-call leaks —
// stock callers never free the returned table. Like stock getmntinfo, this
// is intentionally not thread-safe (same overwrite-on-next-call semantics).
static struct statfs* shdw_getmntinfo_buf = NULL;
static size_t shdw_getmntinfo_cap = 0;

// The overwrite-on-next-call contract is stock (see above); the realloc race is
// not. Two concurrent external callers could otherwise memcpy into — or be
// handed — a buffer another thread was reallocating. getmntinfo is not a hot
// path, so one mutex around grow+copy+publish is the whole fix. No
// os_unfair_lock: the legacy lane's floor predates it.
static pthread_mutex_t shdw_getmntinfo_lock = PTHREAD_MUTEX_INITIALIZER;

static int replaced_getmntinfo(struct statfs** mntbufp, int flags) {
    if(!isCallerExternal()) {
        return original_getmntinfo(mntbufp, flags);
    }

    int result = original_getmntinfo(mntbufp, flags);

    if(result <= 0 || *mntbufp == NULL) {
        return result;
    }

    // *mntbufp points at libc's static mount table: never mutate it in
    // place — the mangled entries would leak to the next caller of libc's
    // static getmntinfo. Filter into our own static buffer instead.
    size_t bytes = (size_t) result * sizeof(struct statfs);

    pthread_mutex_lock(&shdw_getmntinfo_lock);

    if(bytes > shdw_getmntinfo_cap) {
        struct statfs* grown = (struct statfs *) realloc(shdw_getmntinfo_buf, bytes);

        if(grown == NULL) {
            pthread_mutex_unlock(&shdw_getmntinfo_lock);
            return result;  // OOM: hand back the unfiltered stock table
        }

        shdw_getmntinfo_buf = grown;
        shdw_getmntinfo_cap = bytes;
    }

    memcpy(shdw_getmntinfo_buf, *mntbufp, bytes);

    result = shdw_filter_mounts(shdw_getmntinfo_buf, result, YES);
    *mntbufp = shdw_getmntinfo_buf;

    pthread_mutex_unlock(&shdw_getmntinfo_lock);

    return result;
}

// getmntinfo_r_np (iOS 16+) writes records into caller-provided storage
// instead of libc's static table; the sanitizer runs in place (the caller's
// buffer is ours to compact, same contract as getfsstat). The SDK's fcntl.h
// carries a truncated 2-arg prototype for this symbol, so the real 4-arg
// function is resolved at runtime and never referenced by name.
typedef int (*shdw_getmntinfo_r_np_fn)(struct statfs** mntbufp, int flags, char* buf, int bufsize);

static shdw_getmntinfo_r_np_fn original_getmntinfo_r_np = NULL;

static int shdw_replaced_getmntinfo_r_np(struct statfs** mntbufp, int flags, char* buf, int bufsize) {
    if(!isCallerExternal()) {
        return original_getmntinfo_r_np(mntbufp, flags, buf, bufsize);
    }

    int result = original_getmntinfo_r_np(mntbufp, flags, buf, bufsize);

    if(result > 0 && *mntbufp) {
        result = shdw_filter_mounts(*mntbufp, result, YES);
    }

    return result;
}

static int (*original_statfs)(const char* pathname, struct statfs* buf);

// A jailbreak bindfs (Dopamine's .fakelib) mounted OVER a stock system path
// leaves statfs(<stock path>) reporting a jailbreak f_mntfromname while
// f_mntonname stays the stock path itself. For an external caller querying
// such a path, adopt the covering rootfs record's name/type fields (shared
// with the raw syscall lane); leave geometry as the kernel reported it.
static int shdw_root_statfs(struct statfs* root) {
    return original_statfs("/", root);
}

static BOOL shdw_statfs_reshape_over_system(const char* pathname, struct statfs* buf) {
    if(!buf) return NO;
    if((!pathname || !shdw_path_under_system_bind_root(pathname))
       && !shdw_path_under_system_bind_root(buf->f_mntonname)) return NO;
    return shdw_statfs_copy_rootfs(buf, shdw_root_statfs);
}

static BOOL shdw_mount_argument_restricted(const char* pathname) {
    if(!pathname || !pathname[0]) return NO;
    if(pathname[0] == '/') return [_shadow isMountPathRestricted:pathname];

    int savedErrno = errno;
    BOOL restricted = NO;
    SHADOW_INTERNAL_SCOPE {
        char joined[PATH_MAX * 2];
        restricted = shdw_cwd_join(pathname, joined, sizeof(joined)) && [_shadow isMountPathRestricted:joined];
    }
    errno = savedErrno;
    return restricted;
}

static int replaced_statfs(const char* pathname, struct statfs* buf) {
    if(!isCallerExternal()) {
        return original_statfs(pathname, buf);
    }

    // /private/preboot exists on stock iOS and is READ-ONLY there; a jailbreak
    // remounts it writable to stage its bootstrap, so a probe reading a cleared
    // MNT_RDONLY ("preboot writeable") treats it as evidence. The path is
    // otherwise restricted (denied) to hide the jailbreak's contents, but a
    // hard denial here zeroes the caller's buffer — which the writeable probe
    // ALSO reads as evidence (flags & MNT_RDONLY == 0). So special-case it
    // BEFORE the restriction deny: let the query succeed but force the stock
    // read-only flag. Its directory contents stay hidden via the path hooks.
    if(pathname && strcmp(pathname, "/private/preboot") == 0) {
        int result = original_statfs(pathname, buf);
        if(result == 0 && buf) {
            buf->f_flags |= MNT_RDONLY;
        }
        return result;
    }

    // Hidden system artifacts / hidden containers answer the absent shape:
    // the mount record itself is not enough to expose the object's existence.
    // Use the positive metadata-only alias predicate: statfs never opens the
    // leaf (no FIFO wake), symlinks resolve by lstat/readlink, and a failed
    // resolution is NOT a hidden verdict (native errors pass through).
    if(pathname && !shdw_path_is_main_bundle_exempt(pathname)
       && shdw_path_is_external_hidden_metadata(pathname)) {
        errno = ENOENT;
        return -1;
    }

    if(shdw_mount_argument_restricted(pathname)) {
        errno = ENOENT;
        return -1;
    }

    int result = original_statfs(pathname, buf);

    if(result == 0 && buf && shdw_filter_mounts(buf, 1, YES) == 0) {
        // The mount record itself is restricted (a jailbreak bindfs). If it
        // shadows a stock system path the caller legitimately queries, reshape
        // its name fields to the rootfs it covers; otherwise deny — clearing
        // the rejected record so a caller that ignores the return value still
        // cannot read out the record it was denied.
        if(!shdw_statfs_reshape_over_system(pathname, buf)) {
            memset(buf, 0, sizeof(*buf));
            errno = ENOENT;
            return -1;
        }
    }

    return result;
}

static int (*original_fstatfs)(int fd, struct statfs* buf);
static int replaced_fstatfs(int fd, struct statfs* buf) {
    if(!isCallerExternal()) {
        return original_fstatfs(fd, buf);
    }

    int result = original_fstatfs(fd, buf);

    if(result == 0 && buf && shdw_filter_mounts(buf, 1, YES) == 0) {
        // The fd's mount record is restricted. If the record names a stock
        // system mount point, reshape to the covering rootfs; otherwise deny
        // and clear the rejected record before returning.
        if(!shdw_statfs_reshape_over_system(NULL, buf)) {
            memset(buf, 0, sizeof(*buf));
            errno = ENOENT;
            return -1;
        }
    }

    return result;
}

static int (*original_statvfs)(const char* pathname, struct statvfs* buf);
static int replaced_statvfs(const char* pathname, struct statvfs* buf) {
    if(!isCallerExternal()) {
        return original_statvfs(pathname, buf);
    }

    if(pathname && !shdw_path_is_main_bundle_exempt(pathname)
       && shdw_path_is_external_hidden_metadata(pathname)) {
        errno = ENOENT;
        return -1;
    }

    if(shdw_mount_argument_restricted(pathname)) {
        errno = ENOENT;
        return -1;
    }

    // use statfs to get f_mntonname; original version so the path/mount
    // restriction checks run once here instead of via the hooked statfs
    struct statfs st;
    if(original_statfs(pathname, &st) == -1) {
        // Failure path: return -1 without touching the output buffer or
        // clobbering errno (the failed original already set it).
        return -1;
    }

    if(shdw_filter_mounts(&st, 1, NO) == 0) {
        // The mount record itself is restricted. When it shadows a stock
        // system path the caller legitimately queries, reshape to the
        // covering rootfs record (same apfs/rootfs success shape statfs
        // returns) instead of ENOENT; otherwise deny.
        if(shdw_path_under_system_bind_root(pathname)
           || shdw_path_under_system_bind_root(st.f_mntonname)) {
            int r = original_statvfs("/", buf);
            if(r == 0 && buf) {
                buf->f_flag |= ST_RDONLY;
            }
            return r;
        }
        errno = ENOENT;
        return -1;
    }

    int result = original_statvfs(pathname, buf);

    if(result == 0 && buf && strcmp(st.f_mntonname, "/") == 0) {
        // Mark rootfs read-only. statvfs.f_flag only supports the ST_*
        // constants (ST_RDONLY/ST_NOSUID); the MNT_* bits belong to
        // struct statfs and must not be OR'd in here.
        buf->f_flag |= ST_RDONLY;
    }

    return result;
}

static int (*original_fstatvfs)(int fd, struct statvfs* buf);
static int replaced_fstatvfs(int fd, struct statvfs* buf) {
    if(!isCallerExternal()) {
        return original_fstatvfs(fd, buf);
    }

    // Use the original fstatfs to inspect the mount record without invoking
    // the hooked fstatfs reshape first.
    struct statfs st;

    if(original_fstatfs(fd, &st) == -1) {
        // Failure path: return -1 without touching the output buffer or
        // clobbering errno (the failed original already set it).
        return -1;
    }

    if(shdw_filter_mounts(&st, 1, NO) == 0) {
        // A bind over a stock system mount point answers with the covering
        // rootfs record. The record itself supplies the mount point, so this
        // works even when F_GETPATH would name the bind's backing store.
        if(shdw_path_under_system_bind_root(st.f_mntonname)) {
            int r = original_statvfs("/", buf);
            if(r == 0 && buf) {
                buf->f_flag |= ST_RDONLY;
            }
            return r;
        }
        errno = ENOENT;
        return -1;
    }

    int result = original_fstatvfs(fd, buf);

    if(result == 0 && buf && strcmp(st.f_mntonname, "/") == 0) {
        // Mark rootfs read-only (statvfs carries the flags in f_flag,
        // which only supports the ST_* constants, not MNT_*).
        buf->f_flag |= ST_RDONLY;
    }

    return result;
}
static int shdw_stat_substitute(int dirfd, const char* pathname, struct stat* buf, int flags);

static int (*original_stat)(const char* pathname, struct stat* buf);
int shdw_stat_filtered(int (*original)(const char*, struct stat*), const char* pathname, struct stat* buf, BOOL ext) {
    // Same own-bundle exemption as access()/open family (see replaced_access).
    if(ext && shdw_path_is_main_bundle_exempt(pathname)) {
        return original(pathname, buf);
    }

    BOOL hidden = ext && shdw_path_is_external_hidden_lexical(pathname);

    // Reuse this call's preflight verdict for both external-only checks.
    BOOL restricted = ext && [_shadow isCPathRestricted:pathname];

    if(!hidden && restricted) {
        const char *rw = shdw_libc_try_rewrite(pathname);
        if(rw) {
            return original(rw, buf);   // natural ENOENT (caller buffer untouched)
        }
    }

    // A hidden denial traps into a scratch buffer and denies after, so it
    // costs the same trapped lookup as a genuinely-absent path while the
    // caller's buffer stays untouched.
    struct stat trapbuf;
    int result;
    int sub = -2;
    // Fully allowed, resolution-unstable spelling: answer from the pinned
    // object (deterministic); anything else takes the original path below.
    if(!hidden && !restricted && ext && buf && shdw_path_needs_verify(pathname)) {
        sub = shdw_stat_substitute(AT_FDCWD, pathname, buf, 0);
    }
    if(sub != -2) {
        result = sub;
    } else {
        result = original(pathname, hidden ? &trapbuf : buf);
    }
    if(hidden) {
        errno = ENOENT;
        return -1;
    }

    if(result != -1 && restricted) {
        if(buf) {
            memset(buf, 0, sizeof(struct stat));
        }

        errno = ENOENT;
        return -1;
    }
    // The post-verify above is stability-only (one re-open sample, no
    // hiddenness question), so a raced alias that parks on the hidden
    // occupant for BOTH samples used to be handed back to the app — measured
    // as a rename-swap fixture reading the hidden object's dev/ino/size/mtime
    // (~1 run in 3, ~27% of successful stats). The spelling-based
    // shdw_at_post_hidden answers "benign" for a benign alias no matter what it
    // points at, so shdw_verify_open_hidden (pin + F_GETPATH + resolved-spelling
    // classification) is the one that can see where the raced alias actually went.
    // NOTE: measured, this hardening does NOT stop that leak — post-patch rates
    // (2 admissions in 6 staged runs) are indistinguishable from pre-patch — so it
    // is kept on its own terms (the fallback no longer answers unfiltered) and the
    // leak's admit path is still open.
    // Fallback re-verification with the identity the caller already holds:
    // only when substitution did not already answer (its verdict is final —
    // re-sampling could only re-open a window the substitution closed). The
    // match denial covers the atomic-swap case the admissibility shape
    // misses (see PathPolicy): an always-live entry whose occupant moved
    // between the answer and this sample denies as contradictory instead of
    // handing back the previous occupant's identity. Settled namespaces
    // still admit (both samples name the same object).
    if(sub == -2 && result != -1 && !hidden && ext && buf &&
        shdw_path_needs_verify(pathname) &&
        (shdw_at_post_verify_match(AT_FDCWD, pathname, (uint64_t)buf->st_dev, (uint64_t)buf->st_ino) != SHDW_POST_ADMIT ||
         shdw_verify_open_hidden(AT_FDCWD, pathname) == -1)) {
        memset(buf, 0, sizeof(struct stat));
        errno = ENOENT;
        return -1;
    }
    // Gap 2: a stock system directory bind-shadowed by a jailbreak fakelib
    // gets its own filesystem id; equalise it with the covering rootfs so a
    // parent/child st_dev split can't reveal the bind. Only for the covered
    // system prefixes, only when the id actually diverges from rootfs.
    if(result != -1 && ext && buf && shdw_path_under_system_bind_root(pathname)) {
        dev_t rootdev = shdw_rootfs_dev();
        if(rootdev != 0 && buf->st_dev != rootdev) {
            buf->st_dev = rootdev;
        }
    }

    return result;
}

static int replaced_stat(const char* pathname, struct stat* buf) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "stat", ext);
    return shdw_stat_filtered(original_stat, pathname, buf, ext);
}

static int (*original_lstat)(const char* pathname, struct stat* buf);
int shdw_lstat_filtered(int (*original)(const char*, struct stat*), const char* pathname, struct stat* buf) {
    // Same own-bundle exemption as access()/open family (see replaced_access).
    if(shdw_path_is_main_bundle_exempt(pathname)) {
        return original(pathname, buf);
    }

    BOOL hidden = shdw_path_is_external_hidden_lexical(pathname);

    // A NULL caller buffer keeps stock semantics: lstat(path, NULL) fails
    // with EFAULT. Replay it before classification so a restricted path is
    // answered with the stock EFAULT for the malformed call, not ENOENT.
    // A hidden path still answers ENOENT: it traps into scratch below.
    if(!hidden && buf == NULL) {
        return original(pathname, NULL);
    }

    if(!hidden && [_shadow isCPathRestricted:pathname]) {
        const char *rw = shdw_libc_try_rewrite(pathname);
        if(rw) {
            return original(rw, buf);   // natural ENOENT (caller buffer untouched)
        }
    }

    struct stat _buf;
    int result = original(pathname, &_buf);

    if(result == 0) {
        BOOL locationRestricted = NO;
        @autoreleasepool {
            NSString* path = [NSString stringWithUTF8String:pathname];

            // Only use resolve flag if target is not a symlink. NoFollow keeps
            // Core's resolve-before-exempt from realpath-ing through the link:
            // this is a link-LOCATION check, not a target check. As in
            // replaced_readlink, a non-UTF-8 spelling has no string to hand the
            // engine, so the byte predicate decides for it.
            locationRestricted =
                (path && [_shadow isPathRestricted:path options:@{
                    kShadowRestrictionEnableResolve : @(!S_ISLNK(_buf.st_mode)),
                    kShadowRestrictionNoFollow : @YES
                }]) ||
                (!path && [_shadow isCPathRestricted:pathname]);
        }
        if(locationRestricted) {
            errno = ENOENT;
            return -1;
        }

        // Gap 2: equalise a system bind mount's device id with rootfs (see
        // replaced_stat) before copying to the caller.
        if(shdw_path_under_system_bind_root(pathname)) {
            dev_t rootdev = shdw_rootfs_dev();
            if(rootdev != 0 && _buf.st_dev != rootdev) {
                _buf.st_dev = rootdev;
            }
        }

        // A hidden denial traps first and denies after, so it costs the
        // same trapped lookup as a genuinely-absent path.
        if(hidden) {
            errno = ENOENT;
            return -1;
        }
        // Verify-after-use (alias TOCTOU): bounded post re-check.
        if(!hidden && shdw_path_post_hidden(pathname)) {
            errno = ENOENT;
            return -1;
        }

        // Only copy on success: on failure _buf is uninitialized stack.
        memcpy(buf, &_buf, sizeof(struct stat));
    }

    if(hidden) {
        errno = ENOENT;
        return -1;
    }

    return result;
}

static int replaced_lstat(const char* pathname, struct stat* buf) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "lstat", ext);
    return ext ? shdw_lstat_filtered(original_lstat, pathname, buf) : original_lstat(pathname, buf);
}


// Deterministic answer for a resolution-unstable spelling (see
// shdw_path_needs_verify): pin the object with O_RDONLY|O_NONBLOCK (never
// CREAT/TRUNC — the lookup cannot mutate), classify the pinned fd, and
// fill buf from fstat — the same object the kernel would have statted, so
// flips before or after cannot move the answer. openat() and fstat() may
// route through Shadow's own hooks but resolve as internal (ShadowCore
// frame), so the verified fd is not judged again. Callers gate on
// resolution-unstable, buffered, follow-mode lookups and fall back to the
// original path (plus the shared re-verifier) on -2.
// Returns 0 (buf filled), -1 (denied hidden, ENOENT set, buf zeroed), or
// -2 (verifier unavailable — perm/device/fd pressure — caller falls back).
static int shdw_stat_substitute(int dirfd, const char* pathname, struct stat* buf, int flags) {
    if(flags != 0) return -2;
    int vfd = openat(dirfd, pathname, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if(vfd < 0 && errno != ENOENT) {
        // One retry: a racing flipper can fail the first sample with a
        // transient non-ENOENT error (measured: EINVAL bursts under an
        // unlink+symlink hammer); a settled namespace answers identically,
        // so the retry only ever converts transients into verdicts.
        vfd = openat(dirfd, pathname, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    }
    if(vfd < 0) {
        // Verifier-ENOENT answers directly (anti-flip): the object was
        // absent at the verifier sample, so no later flip can be admitted
        // through this lookup. A concurrent creation may false-negative
        // once (transient, self-healing on retry); every other verifier
        // failure replays the original lookup below to preserve its shape.
        if(errno == ENOENT) {
            memset(buf, 0, sizeof(struct stat));
            return -1;
        }
        return -2;
    }
    char canon[PATH_MAX];
    int r = -2;
    if(fcntl(vfd, F_GETPATH, canon) != -1) {
        if(shdw_resolved_spelling_hidden(canon)) {
            memset(buf, 0, sizeof(struct stat));
            errno = ENOENT;
            r = -1;
        } else if(fstat(vfd, buf) == 0) {
            r = 0;
        }
    }
    close(vfd);
    return r;
}

int shdw_fstat_filtered(int (*original)(int, struct stat*), int fd, struct stat* buf) {
    // Same own-bundle exemption as the path sibling (see shdw_stat_filtered):
    // an fd naming the caller's own bundle answers truthfully.
    if(!shdw_fd_path_bundle_exempt(fd) && shdw_fd_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }

    return original(fd, buf);
}

static int (*original_fstat)(int fd, struct stat* buf);
static int replaced_fstat(int fd, struct stat* buf) {
    return isCallerExternal() ? shdw_fstat_filtered(original_fstat, fd, buf) : original_fstat(fd, buf);
}

static int (*original_fstatat)(int dirfd, const char* pathname, struct stat* buf, int flags);
int shdw_fstatat_filtered(int (*original)(int, const char*, struct stat*, int), int dirfd, const char* pathname, struct stat* buf, int flags) {
    // Same own-bundle exemption as access()/open family (see replaced_access).
    if(shdw_at_path_bundle_exempt(dirfd, pathname)) {
        return original(dirfd, pathname, buf, flags);
    }

    BOOL hidden = shdw_path_is_absolute(pathname) && shdw_path_is_external_hidden_lexical(pathname);

    if(!hidden && shdw_path_is_absolute(pathname) &&
       [_shadow isCPathRestricted:pathname]) {
        const char *rw = shdw_libc_try_rewrite(pathname);
        if(rw) {
            return original(dirfd, rw, buf, flags);   // natural ENOENT (caller buffer untouched)
        }
    }

    if(!hidden && shdw_at_path_denied(dirfd, pathname)) {
        return -1;
    }

    // A hidden denial traps into scratch and denies after, so it costs the
    // same trapped lookup as a genuinely-absent path.
    struct stat trapbuf;
    int result;
    int sub = -2;
    // Fully allowed, follow-mode, buffered lookup of a resolution-unstable
    // spelling: answer from the pinned object (deterministic — dirfd-pinned
    // parent and fd-pinned object); anything else takes the original path.
    if(!hidden && buf && flags == 0 && shdw_path_needs_verify(pathname)) {
        sub = shdw_stat_substitute(dirfd, pathname, buf, flags);
    }
    if(sub != -2) {
        result = sub;
    } else {
        result = original(dirfd, pathname, hidden ? &trapbuf : buf, flags);
    }

    if(hidden) {
        errno = ENOENT;
        return -1;
    }
    // Bounded fallback with the answered identity (see replaced_stat):
    // re-verified with the same resolving shape as substitution, so an
    // atomic-swap move between the answer and this sample denies as
    // contradictory instead of disclosing the previous occupant.
    if(sub == -2 && result != -1 && !hidden && buf && flags == 0 &&
        shdw_path_needs_verify(pathname) &&
        (shdw_at_post_verify_match(dirfd, pathname, (uint64_t)buf->st_dev, (uint64_t)buf->st_ino) != SHDW_POST_ADMIT ||
         shdw_verify_open_hidden(dirfd, pathname) == -1)) {
        memset(buf, 0, sizeof(struct stat));
        errno = ENOENT;
        return -1;
    }

    // Gap 2: equalise a system bind mount's device id with rootfs (absolute
    // path only; relative operands resolve through the dirfd where the split
    // is not the probe surface).
    if(result != -1 && buf && shdw_path_is_absolute(pathname)
       && shdw_path_under_system_bind_root(pathname)) {
        dev_t rootdev = shdw_rootfs_dev();
        if(rootdev != 0 && buf->st_dev != rootdev) {
            buf->st_dev = rootdev;
        }
    }

    return result;
}

static int replaced_fstatat(int dirfd, const char* pathname, struct stat* buf, int flags) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "fstatat", ext);
    return ext ? shdw_fstatat_filtered(original_fstatat, dirfd, pathname, buf, flags)
               : original_fstatat(dirfd, pathname, buf, flags);
}

static int (*original_faccessat)(int dirfd, const char* pathname, int mode, int flags);
static int replaced_faccessat(int dirfd, const char* pathname, int mode, int flags) {
    int caller_errno = errno;
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "faccessat", ext);

    if(!ext) {
        return original_faccessat(dirfd, pathname, mode, flags);
    }

    // Same own-bundle exemption as access()/open family (see replaced_access).
    if(shdw_at_path_bundle_exempt(dirfd, pathname)) {
        errno = caller_errno;
        return original_faccessat(dirfd, pathname, mode, flags);
    }

    BOOL hidden = shdw_path_is_absolute(pathname) && shdw_path_is_external_hidden_lexical(pathname);

    // Relative operands must be classified against dirfd by shdw_at_path_denied.
    // The direct classification is only safe for absolute paths.
    BOOL restricted = shdw_path_is_absolute(pathname) && [_shadow isCPathRestricted:pathname];

    if(!hidden && restricted) {
        const char *rw = shdw_libc_try_rewrite(pathname);
        if(rw) {
            errno = caller_errno;
            return original_faccessat(dirfd, rw, mode, flags);   // natural ENOENT (caller buffer untouched)
        }
    }

    if(!hidden && shdw_at_path_denied(dirfd, pathname)) {
        return -1;
    }

    errno = caller_errno;
    int result = original_faccessat(dirfd, pathname, mode, flags);
    int result_errno = errno;

    // A hidden denial traps first and denies after, so it costs the same
    // trapped lookup as a genuinely-absent path.
    if(hidden) {
        errno = ENOENT;
        return -1;
    }
    // Verify-after-use (alias TOCTOU): bounded post re-check on success.
    if(!hidden && result != -1 && shdw_at_post_hidden(dirfd, pathname)) {
        errno = ENOENT;
        return -1;
    }

    // Restricted-root paths: deny unconditionally for external callers
    if(result != -1) {
        if(restricted && (shdw_is_restricted_root(pathname) || ext)) {
            errno = ENOENT;
            return -1;
        }
    }

    errno = result_errno;
    return result;
}

// readdir/readdir_r filtering: fresh DIR* parent resolution (including the
// denied-vnode fail-closed fallback) lives in policy/PathPolicy.m; the per-entry
// child check runs here, external-caller-gated.

// A parent listing must not expose an object the point-lookup hooks hide:
// join the entry onto the resolved parent (the readdir options' working dir)
// and consult the same external-hidden set access()/stat() use.
static BOOL shdw_dir_entry_external_hidden(NSDictionary* options, const char* d_name, unsigned char d_type) {
    if(!d_name) return NO;
    // The parent's F_GETPATH can name a bind mount's backing store rather than
    // its mount point, so a full-path join may not match the external-hidden
    // set. Consult the leaf-name predicate too: the entry is hidden if its
    // basename is a hidden leaf under a system bind directory (mount point or
    // backing), keeping readdir consistent with the point-lookup hooks.
    // Non-link entries are classified by name without opening every child;
    // links and unknown types retain the kernel-resolved target check.
    NSString* wd = options[kShadowRestrictionWorkingDir];
    if(wd.length) {
        char joined[PATH_MAX * 2];
        int n = snprintf(joined, sizeof(joined), "%s/%s", wd.fileSystemRepresentation, d_name);
        if(n > 0 && n < (int)sizeof(joined)) {
            BOOL resolvedCheck = (d_type == DT_LNK || d_type == DT_UNKNOWN);
            if(resolvedCheck ? shdw_path_is_external_hidden(joined)
                             : shdw_path_is_external_hidden_nofollow(joined)) {
                return YES;
            }
        }
    }
    return shdw_dir_leaf_external_hidden(wd.length ? wd.fileSystemRepresentation : NULL, d_name);
}

// An exempt parent (own bundle) enumerates unfiltered: sibling lookups
// exempt these paths, so filtering their entries would split the view.
static BOOL shdw_readdir_parent_exempt(NSDictionary* options) {
    NSString* wd = options[kShadowRestrictionWorkingDir];
    return wd.length && shdw_path_is_main_bundle_exempt(wd.fileSystemRepresentation);
}

static int (*original_readdir_r)(DIR* dirp, struct dirent* entry, struct dirent** oresult);
static int replaced_readdir_r(DIR* dirp, struct dirent* entry, struct dirent** oresult) {
    if(!isCallerExternal()) {
        return original_readdir_r(dirp, entry, oresult);
    }

    BOOL denied = NO;
    NSDictionary* options = shdw_readdir_options(dirp, &denied);

    if(denied) {
        // Fail closed: an unresolvable directory exposes nothing.
        if(oresult) {
            *oresult = NULL;
        }

        return 0;
    }

    int result = original_readdir_r(dirp, entry, oresult);
    if(result == 0 && *oresult) {
        // An exempt parent enumerates unfiltered (see above).
        if(options && !shdw_readdir_parent_exempt(options)) {
            do {
                // Per-entry pool: @(d_name) and the restriction check
                // autorelease per entry; without it raw-pthread callers
                // (no pool) leak every skipped name.
                @autoreleasepool {
                    if([_shadow isPathRestricted:@((*oresult)->d_name) options:options]
                       || shdw_dir_entry_external_hidden(options, (*oresult)->d_name, (*oresult)->d_type)) {
                        result = original_readdir_r(dirp, entry, oresult);
                    } else {
                        break;
                    }
                }
            } while(result == 0 && *oresult);
        }
    }

    // Options are retained only when parent resolution succeeds.
    if(options) {
        CFRelease((__bridge CFDictionaryRef)options);
    }

    return result;
}

static struct dirent* (*original_readdir)(DIR* dirp);
static struct dirent* replaced_readdir(DIR* dirp) {
    if(!isCallerExternal()) {
        return original_readdir(dirp);
    }

    BOOL denied = NO;
    NSDictionary* options = shdw_readdir_options(dirp, &denied);

    if(denied) {
        // Fail closed: an unresolvable directory exposes nothing.
        return NULL;
    }

    struct dirent* result = original_readdir(dirp);

    // An exempt parent enumerates unfiltered (see above).
    if(result && options && !shdw_readdir_parent_exempt(options)) {
        do {
            // Per-entry pool: @(d_name) and the restriction check autorelease
            // per entry; without it raw-pthread callers (no pool) leak every
            // skipped name.
            @autoreleasepool {
                if([_shadow isPathRestricted:@(result->d_name) options:options]
                   || shdw_dir_entry_external_hidden(options, result->d_name, result->d_type)) {
                    result = original_readdir(dirp);
                } else {
                    break;
                }
            }
        } while(result);
    }

    // Options are retained only when parent resolution succeeds.
    if(options) {
        CFRelease((__bridge CFDictionaryRef)options);
    }

    return result;
}


// --- Phase 3: dir-enumeration conveniences. scandir/glob/fts/nftw all
// bottom out at readdir/getdirentries64 (already filtered), but they
// BUFFER results: a detector calling them sees unfiltered snapshots.
// So: post-success output filters reusing the same per-entry policy.
// scandir: compact namelist in place (caller's selector/compar already
// ran; survivors keep their selected+sorted order). Restricted parent
// itself → empty list, NOT an error (stock empty-directory shape).
// NOTE: freed with free(), NOT a per-entry free — compact in place, never
// free individual entries (the caller frees namelist[i] + namelist).
static BOOL shdw_scandir_entry_restricted(const char* dirpath, const char* name) {
    // An exempt parent enumerates unfiltered (see shdw_readdir_parent_exempt).
    if(shdw_path_is_main_bundle_exempt(dirpath)) return NO;
    if(shdw_dir_leaf_external_hidden(dirpath, name)) return YES;
    char joined[PATH_MAX * 2];
    int n = snprintf(joined, sizeof(joined), "%s/%s", dirpath, name);
    return n > 0 && n < (int)sizeof(joined)
        && ([_shadow isCPathRestricted:joined] || shdw_path_is_external_hidden(joined));
}

static int shdw_scandir_filter(const char* dirpath, struct dirent*** namelist, int count) {
    if(count <= 0 || !namelist || !*namelist) {
        return count;
    }
    struct dirent** list = *namelist;
    int out = 0;
    for(int i = 0; i < count; i++) {
        @autoreleasepool {
            if(list[i] && !shdw_scandir_entry_restricted(dirpath, list[i]->d_name)) {
                list[out++] = list[i];
            } else if(list[i]) {
                free(list[i]);
            }
        }
    }
    return out;
}

static int (*original_scandir)(const char* dirname, struct dirent*** namelist,
    int (*selector)(const struct dirent*), int (*compar)(const struct dirent**, const struct dirent**));
static int replaced_scandir(const char* dirname, struct dirent*** namelist,
    int (*selector)(const struct dirent*), int (*compar)(const struct dirent**, const struct dirent**)) {
    if(!isCallerExternal()) {
        return original_scandir(dirname, namelist, selector, compar);
    }

    if(dirname && [_shadow isCPathRestricted:dirname] && !shdw_path_is_main_bundle_exempt(dirname)) {
        if(namelist) {
            *namelist = NULL;
        }
        return 0;  // stock empty-directory shape, not an error
    }

    int count = original_scandir(dirname, namelist, selector, compar);

    if(count > 0 && namelist && *namelist && dirname) {
        count = shdw_scandir_filter(dirname, namelist, count);
    }

    return count;
}

#ifdef __BLOCKS__
static int (*original_scandir_b)(const char* dirname, struct dirent*** namelist,
    int (^selector)(const struct dirent*), int (^compar)(const struct dirent**, const struct dirent**));
static int replaced_scandir_b(const char* dirname, struct dirent*** namelist,
    int (^selector)(const struct dirent*), int (^compar)(const struct dirent**, const struct dirent**)) {
    if(!isCallerExternal()) {
        return original_scandir_b(dirname, namelist, selector, compar);
    }

    if(dirname && [_shadow isCPathRestricted:dirname] && !shdw_path_is_main_bundle_exempt(dirname)) {
        if(namelist) {
            *namelist = NULL;
        }
        return 0;
    }

    int count = original_scandir_b(dirname, namelist, selector, compar);

    if(count > 0 && namelist && *namelist && dirname) {
        count = shdw_scandir_filter(dirname, namelist, count);
    }

    return count;
}
#endif

// glob: post-success filter of gl_pathv (pattern already expanded; each
// match is a concrete path). Compact in place, fix gl_pathc/gl_matchc,
// free removed strings. Emptied → GLOB_NOMATCH (stock contract when
// nothing matches and GLOB_NOCHECK is unset); with GLOB_NOCHECK the
// pattern itself is the single result — filter it too.
static BOOL shdw_glob_entry_restricted(const char* path) {
    // An exempt match (own bundle) enumerates unfiltered.
    if(!path || shdw_path_is_main_bundle_exempt(path)) return NO;
    return [_shadow isCPathRestricted:path] || shdw_path_is_external_hidden(path);
}

static int shdw_glob_filter(glob_t* pglob) {
    if(!pglob || !pglob->gl_pathv) {
        return 0;
    }
    size_t out = pglob->gl_offs;  // reserved slots stay put
    for(size_t i = pglob->gl_offs; i < pglob->gl_offs + pglob->gl_pathc; i++) {
        @autoreleasepool {
            if(pglob->gl_pathv[i] && !shdw_glob_entry_restricted(pglob->gl_pathv[i])) {
                pglob->gl_pathv[out++] = pglob->gl_pathv[i];
            } else if(pglob->gl_pathv[i]) {
                free(pglob->gl_pathv[i]);
                pglob->gl_pathv[i] = NULL;
            }
        }
    }
    size_t kept = out - pglob->gl_offs;
    pglob->gl_pathv[out] = NULL;
    pglob->gl_pathc = kept;
    pglob->gl_matchc = (int)kept;
    return (int)kept;
}

static int (*original_glob)(const char* pattern, int flags, int (*errfunc)(const char*, int), glob_t* pglob);
static int replaced_glob(const char* pattern, int flags, int (*errfunc)(const char*, int), glob_t* pglob) {
    if(!isCallerExternal()) {
        return original_glob(pattern, flags, errfunc, pglob);
    }

    int ret = original_glob(pattern, flags, errfunc, pglob);

    if(ret == 0 && pglob && shdw_glob_filter(pglob) == 0) {
        return GLOB_NOMATCH;
    }

    return ret;
}

static void (*original_globfree)(glob_t* pglob);
static void replaced_globfree(glob_t* pglob) {
    // Pass-through: replaced_glob compacts WITHOUT reallocating (same
    // buffer, fewer entries, NULL-terminated), so the stock globfree
    // frees exactly what it always freed. Hooked only for dlsym-policy
    // agreement (GOT-vs-dlsym comparison).
    return original_globfree(pglob);
}

#ifdef __BLOCKS__
static int (*original_glob_b)(const char* pattern, int flags, int (^errblk)(const char*, int), glob_t* pglob);
static int replaced_glob_b(const char* pattern, int flags, int (^errblk)(const char*, int), glob_t* pglob) {
    if(!isCallerExternal()) {
        return original_glob_b(pattern, flags, errblk, pglob);
    }

    int ret = original_glob_b(pattern, flags, errblk, pglob);

    if(ret == 0 && pglob && shdw_glob_filter(pglob) == 0) {
        return GLOB_NOMATCH;
    }

    return ret;
}
#endif

// FTS exempt-root table: replaced_fts_open resolves each root once via
// realpath; roots resolving into the own bundle are recorded keyed by the
// returned handle, so per-entry classification (which only sees the logical
// accpath) can exempt the whole subtree. Bounded and mutex-guarded;
// evicted on fts_close; overflow or unknown handles fail safe (filtered as
// today). Resolving once per open (not per entry) keeps walks cheap.
// Eviction is best-effort: a missed eviction can only over-retain within
// the bounded table, and the close hook installs on both lanes below.
#define SHDW_FTS_EXEMPT_HANDLES 8
#define SHDW_FTS_EXEMPT_ROOTS 4
typedef struct {
    FTS* handle;
    char roots[SHDW_FTS_EXEMPT_ROOTS][PATH_MAX];
    unsigned nroots;
} shdw_fts_exempt_entry_t;
static shdw_fts_exempt_entry_t shdw_fts_exempt_table[SHDW_FTS_EXEMPT_HANDLES];
static pthread_mutex_t shdw_fts_exempt_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int shdw_fts_exempt_live = 0;

static void shdw_fts_note_exempt_roots(FTS* handle, char* const* path_argv) {
    if(!handle || !path_argv) return;
    char collected[SHDW_FTS_EXEMPT_ROOTS][PATH_MAX];
    unsigned n = 0;
    for(char* const* p = path_argv; *p && n < SHDW_FTS_EXEMPT_ROOTS; p++) {
        if(!*p || !(*p)[0]) continue;
        char physical[PATH_MAX];
        // Resolve through an O_DIRECTORY fd, not realpath: realpath
        // measurably fails (ENOENT) on existing roots in a sandboxed
        // caller while an open + F_GETPATH on the same path succeeds.
        // Internal reads pass our own open/fcntl hooks through.
        int fd = open(*p, O_RDONLY | O_DIRECTORY);
        if(fd < 0) continue;
        BOOL resolved = fcntl(fd, F_GETPATH, physical) != -1;
        close(fd);
        if(!resolved) continue;
        if(!shdw_path_is_main_bundle_exempt(physical)) continue;
        if(strcmp(physical, *p) == 0) continue;  // canonical roots classify already
        snprintf(collected[n++], PATH_MAX, "%s", *p);
    }
    if(n == 0) return;
    pthread_mutex_lock(&shdw_fts_exempt_lock);
    shdw_fts_exempt_entry_t* slot = NULL;
    for(unsigned i = 0; i < SHDW_FTS_EXEMPT_HANDLES; i++) {
        if(shdw_fts_exempt_table[i].handle == handle) { slot = &shdw_fts_exempt_table[i]; break; }
    }
    if(!slot) {
        for(unsigned i = 0; i < SHDW_FTS_EXEMPT_HANDLES; i++) {
            if(shdw_fts_exempt_table[i].handle == NULL) { slot = &shdw_fts_exempt_table[i]; break; }
        }
    }
    if(!slot) slot = &shdw_fts_exempt_table[0];  // full: overwrite, fail-safe
    slot->handle = handle;
    slot->nroots = n;
    for(unsigned i = 0; i < n; i++) snprintf(slot->roots[i], PATH_MAX, "%s", collected[i]);
    atomic_store_explicit(&shdw_fts_exempt_live, 1, memory_order_release);
    pthread_mutex_unlock(&shdw_fts_exempt_lock);
}

static BOOL shdw_fts_accpath_exempt_rooted(FTS* handle, const char* accpath) {
    if(!handle || !accpath) return NO;
    if(!atomic_load_explicit(&shdw_fts_exempt_live, memory_order_acquire)) return NO;
    BOOL found = NO;
    pthread_mutex_lock(&shdw_fts_exempt_lock);
    for(unsigned i = 0; i < SHDW_FTS_EXEMPT_HANDLES && !found; i++) {
        if(shdw_fts_exempt_table[i].handle != handle) continue;
        for(unsigned r = 0; r < shdw_fts_exempt_table[i].nroots; r++) {
            const char* root = shdw_fts_exempt_table[i].roots[r];
            size_t n = strlen(root);
            if(strncmp(accpath, root, n) == 0 && (accpath[n] == '/' || accpath[n] == '\0')) {
                found = YES;
                break;
            }
        }
    }
    pthread_mutex_unlock(&shdw_fts_exempt_lock);
    return found;
}

static void shdw_fts_forget_handle(FTS* handle) {
    if(!handle) return;
    pthread_mutex_lock(&shdw_fts_exempt_lock);
    for(unsigned i = 0; i < SHDW_FTS_EXEMPT_HANDLES; i++) {
        if(shdw_fts_exempt_table[i].handle == handle) {
            shdw_fts_exempt_table[i].handle = NULL;
            shdw_fts_exempt_table[i].nroots = 0;
        }
    }
    pthread_mutex_unlock(&shdw_fts_exempt_lock);
}

// fts: wrap the traversal at fts_read/fts_children — skip restricted
// NODES by advancing to the next sibling (fts_link), never by failing
// the walk. fts_open paths are pre-screened (restricted ROOT fails with
// ENOENT like opendir); children of a restricted dir never surface
// because the parent node itself is skipped first.
static BOOL shdw_fts_entry_restricted(FTS* ftsp, FTSENT* ent) {
    if(!ent || !ent->fts_accpath) {
        return NO;
    }
    // Children reached through an exempt-resolved root enumerate with it.
    if(shdw_fts_accpath_exempt_rooted(ftsp, ent->fts_accpath)) {
        return NO;
    }
    // An exempt subtree (own bundle) enumerates unfiltered.
    if(shdw_path_is_main_bundle_exempt(ent->fts_accpath)) {
        return NO;
    }
    if(shdw_path_is_external_hidden(ent->fts_accpath)
       || (ent->fts_path && shdw_path_is_external_hidden(ent->fts_path))) {
        return YES;
    }
    if(ent->fts_level > 0 && ent->fts_parent && ent->fts_parent->fts_accpath
       && shdw_dir_leaf_external_hidden(ent->fts_parent->fts_accpath, ent->fts_name)) {
        return YES;
    }
    return [_shadow isCPathRestricted:ent->fts_accpath]
        || (ent->fts_path && [_shadow isCPathRestricted:ent->fts_path]);
}

static FTS* (*original_fts_open)(char* const* path_argv, int options, int (*compar)(const FTSENT**, const FTSENT**));
static FTS* replaced_fts_open(char* const* path_argv, int options, int (*compar)(const FTSENT**, const FTSENT**)) {
    if(!isCallerExternal()) {
        return original_fts_open(path_argv, options, compar);
    }

    // Pre-screen roots: any restricted root fails the open (stock
    // opendir-on-restricted shape). Mixed roots: let it open, filter
    // per-node below.
    if(path_argv) {
        BOOL allRestricted = YES;
        BOOL anyPath = NO;
        for(char* const* p = path_argv; *p; p++) {
            anyPath = YES;
            if(!shdw_path_is_external_hidden(*p) && (![_shadow isCPathRestricted:*p] || shdw_path_is_main_bundle_exempt(*p))) {
                allRestricted = NO;
                break;
            }
        }
        if(anyPath && allRestricted) {
            errno = ENOENT;
            return NULL;
        }
    }

    FTS* result = original_fts_open(path_argv, options, compar);
    if(result) {
        shdw_fts_note_exempt_roots(result, path_argv);
    }
    return result;
}

static FTSENT* (*original_fts_read)(FTS* ftsp);
static FTSENT* replaced_fts_read(FTS* ftsp) {
    if(!isCallerExternal()) {
        return original_fts_read(ftsp);
    }

    FTSENT* ent;
    while((ent = original_fts_read(ftsp)) != NULL) {
        @autoreleasepool {
            if(!shdw_fts_entry_restricted(ftsp, ent)) {
                break;
            }
        }
        // Restricted node: skip its entire subtree by telling fts to not
        // descend, then continue to the next entry.
        if(ent->fts_info == FTS_D) {
            fts_set(ftsp, ent, FTS_SKIP);
        }
    }
    return ent;
}

static FTSENT* (*original_fts_children)(FTS* ftsp, int instr);
static FTSENT* replaced_fts_children(FTS* ftsp, int instr) {
    if(!isCallerExternal()) {
        return original_fts_children(ftsp, instr);
    }

    FTSENT* head = original_fts_children(ftsp, instr);
    // Unlink restricted nodes from the sibling chain in place (fts_link).
    // Head may itself be restricted — advance past it.
    FTSENT** link = &head;
    while(*link) {
        @autoreleasepool {
            if(!shdw_fts_entry_restricted(ftsp, *link)) {
                link = &(*link)->fts_link;
            } else {
                *link = (*link)->fts_link;
            }
        }
    }
    return head;
}
static int (*original_fts_close)(FTS* ftsp);
static int replaced_fts_close(FTS* ftsp) {
    // No caller gate: forgetting publishes nothing and hides nothing. Only
    // external opens record, so an unconditional forget can only drop stale
    // entries, never live ones.
    shdw_fts_forget_handle(ftsp);
    return original_fts_close(ftsp);
}

// ftw/nftw: wrap the user callback — restricted paths are silently
// skipped (return 0, continue walk), never reported. The callback runs
// on our frame, so isCallerExternal() is read HERE (hook frame), not
// inside the trampoline.
static _Thread_local BOOL shdw_ftw_filtering = NO;
static _Thread_local int (*shdw_ftw_userfn)(const char*, const struct stat*, int) = NULL;
static _Thread_local int (*shdw_nftw_userfn)(const char*, const struct stat*, int, struct FTW*) = NULL;

static int shdw_ftw_trampoline(const char* path, const struct stat* sb, int typeflag) {
    if(shdw_ftw_filtering && path && !shdw_path_is_main_bundle_exempt(path) && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path])) {
        return 0;  // skip: continue walk without calling user fn
    }
    return shdw_ftw_userfn ? shdw_ftw_userfn(path, sb, typeflag) : 0;
}

static int shdw_nftw_trampoline(const char* path, const struct stat* sb, int typeflag, struct FTW* ftwbuf) {
    if(shdw_ftw_filtering && path && !shdw_path_is_main_bundle_exempt(path) && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path])) {
        // Skip restricted nodes without aborting the walk. nftw has no
        // FTW_ACTIONRETVAL/FTW_SKIP_SUBTREE on this SDK (plain BSD ftw.h:
        // FTW_F/D/DNR/DP/NS/SL/SLN only), so returning 0 continues the
        // walk — the restricted dir's CHILDREN are each classified on
        // their own callback and skipped the same way. No abort, no leak.
        (void)ftwbuf;
        (void)typeflag;
        return 0;
    }
    return shdw_nftw_userfn ? shdw_nftw_userfn(path, sb, typeflag, ftwbuf) : 0;
}

static int (*original_ftw)(const char* path, int (*fn)(const char*, const struct stat*, int), int nopenfd);
static int replaced_ftw(const char* path, int (*fn)(const char*, const struct stat*, int), int nopenfd) {
    if(!isCallerExternal()) {
        return original_ftw(path, fn, nopenfd);
    }

    if(path && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path]) && !shdw_path_is_main_bundle_exempt(path)) {
        errno = ENOENT;
        return -1;
    }

    // Save/restore rather than clearing: a walk started from inside a callback
    // (or any nesting) would otherwise leave the OUTER walk with a NULL
    // userfn, after which the trampoline returns 0 for every remaining entry
    // and the caller's callback silently stops being invoked.
    BOOL previous_filtering = shdw_ftw_filtering;
    int (*previous_fn)(const char*, const struct stat*, int) = shdw_ftw_userfn;

    shdw_ftw_filtering = YES;
    shdw_ftw_userfn = fn;
    int ret = original_ftw(path, shdw_ftw_trampoline, nopenfd);
    shdw_ftw_filtering = previous_filtering;
    shdw_ftw_userfn = previous_fn;
    return ret;
}

static int (*original_nftw)(const char* path, int (*fn)(const char*, const struct stat*, int, struct FTW*), int nopenfd, int flags);
static int replaced_nftw(const char* path, int (*fn)(const char*, const struct stat*, int, struct FTW*), int nopenfd, int flags) {
    if(!isCallerExternal()) {
        return original_nftw(path, fn, nopenfd, flags);
    }

    if(path && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path]) && !shdw_path_is_main_bundle_exempt(path)) {
        errno = ENOENT;
        return -1;
    }

    // Same save/restore as replaced_ftw: a nested walk must not clear the
    // outer walk's callback.
    BOOL previous_filtering = shdw_ftw_filtering;
    int (*previous_fn)(const char*, const struct stat*, int, struct FTW*) = shdw_nftw_userfn;

    shdw_ftw_filtering = YES;
    shdw_nftw_userfn = fn;
    int ret = original_nftw(path, shdw_nftw_trampoline, nopenfd, flags);
    shdw_ftw_filtering = previous_filtering;
    shdw_nftw_userfn = previous_fn;
    return ret;
}

// __readdir_unlocked: libsystem's lock-free directory-entry reader. Callers
// that enumerate single-threaded (including Foundation's URL feed) reach it
// directly, bypassing the readdir import — so it carries the identical
// per-entry filter. Same fail-closed parent resolution, same shared
// predicate, same stock shapes as replaced_readdir below.
static struct dirent* (*original___readdir_unlocked)(DIR* dirp);
static struct dirent* replaced___readdir_unlocked(DIR* dirp) {
    if(!isCallerExternal()) {
        return original___readdir_unlocked(dirp);
    }
    BOOL denied = NO;
    NSDictionary* options = shdw_readdir_options(dirp, &denied);
    if(denied) {
        // Fail closed: an unresolvable directory exposes nothing.
        return NULL;
    }
    struct dirent* result = original___readdir_unlocked(dirp);
    // An exempt parent enumerates unfiltered (see shdw_readdir_parent_exempt).
    if(result && options && !shdw_readdir_parent_exempt(options)) {
        do {
            // Per-entry pool: @(d_name) and the restriction check autorelease
            // per entry; without it raw-pthread callers (no pool) leak every
            // skipped name.
            @autoreleasepool {
                if([_shadow isPathRestricted:@(result->d_name) options:options]
                   || shdw_dir_entry_external_hidden(options, result->d_name, result->d_type)) {
                    // call the unlocked reader again to skip ahead
                    result = original___readdir_unlocked(dirp);
                } else {
                    break;
                }
            }
        } while(result);
    }
    // Options are retained only when parent resolution succeeds.
    if(options) {
        CFRelease((__bridge CFDictionaryRef)options);
    }
    return result;
}

// --- Phase 4: CFPreferences (same suite gate as NSUserDefaults).
// NSUserDefaults sits ON TOP of CFPreferences: a detector calling the CF
// layer directly bypasses the NSUserDefaults hooks entirely
// (AppEnvironment.x shadowhook_NSUserDefaults). The suite predicate is the
// AppEnvironment.x single source (shdw_nsuserdefaults_suite_restricted),
// declared in hooks.h — no duplicated tables here.
// Stock shapes: reads → nil/empty, sync → false.
// Writes pass through — a denied write would itself be observable, and
// nobody legitimate reads a restricted suite.
static BOOL shdw_cf_suite_restricted(CFStringRef applicationID) {
    if(!applicationID) {
        return NO;
    }

    return shdw_nsuserdefaults_suite_restricted((__bridge NSString*)applicationID);
}

static CFPropertyListRef (*original_CFPreferencesCopyAppValue)(CFStringRef key, CFStringRef applicationID);
static CFPropertyListRef replaced_CFPreferencesCopyAppValue(CFStringRef key, CFStringRef applicationID) {
    if(isCallerExternal() && shdw_cf_suite_restricted(applicationID)) {
        shdw_detector_detected("nsuserdefaults");
        return NULL;
    }
    return original_CFPreferencesCopyAppValue(key, applicationID);
}

static CFPropertyListRef (*original_CFPreferencesCopyValue)(CFStringRef key, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName);
static CFPropertyListRef replaced_CFPreferencesCopyValue(CFStringRef key, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName) {
    if(isCallerExternal() && shdw_cf_suite_restricted(applicationID)) {
        shdw_detector_detected("nsuserdefaults");
        return NULL;
    }
    return original_CFPreferencesCopyValue(key, applicationID, userName, hostName);
}

static CFDictionaryRef (*original_CFPreferencesCopyMultiple)(CFArrayRef keysToFetch, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName);
static CFDictionaryRef replaced_CFPreferencesCopyMultiple(CFArrayRef keysToFetch, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName) {
    if(isCallerExternal() && shdw_cf_suite_restricted(applicationID)) {
        shdw_detector_detected("nsuserdefaults");
        // Stock empty-dict shape: +1 dictionary the caller owns (Copy
        // rule); never a shared singleton a caller could mutate.
        return CFDictionaryCreate(NULL, NULL, NULL, 0, NULL, NULL);
    }
    return original_CFPreferencesCopyMultiple(keysToFetch, applicationID, userName, hostName);
}

static Boolean (*original_CFPreferencesAppSynchronize)(CFStringRef applicationID);
static Boolean replaced_CFPreferencesAppSynchronize(CFStringRef applicationID) {
    if(isCallerExternal() && shdw_cf_suite_restricted(applicationID)) {
        return false;
    }
    return original_CFPreferencesAppSynchronize(applicationID);
}

static FILE* (*original_fopen)(const char* pathname, const char* mode);
static FILE* replaced_fopen(const char* pathname, const char* mode) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "fopen", ext);
    int length = ext && mode && (mode[0] == 'w' || mode[0] == 'a')
        ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
    // Absent operand: libc still validates the mode before the lookup.
    if(length) return original_fopen(length < 0 ? "" : pathname, mode);

    if(ext && shdw_path_is_main_bundle_exempt(pathname)) {
        return original_fopen(pathname, mode);
    }
    if(ext && shdw_path_is_external_hidden_lexical(pathname)) {
        errno = ENOENT;
        return NULL;
    }
    if(!ext || ![_shadow isCPathRestricted:pathname]) {
        FILE* fp = original_fopen(pathname, mode);
        // Verify-after-use (alias TOCTOU): the handed-out FILE decides.
        if(fp && ext && shdw_fd_names_hidden(fileno(fp))) {
            fclose(fp);
            errno = ENOENT;
            return NULL;
        }
        return fp;
    }

    errno = ENOENT;
    return NULL;
}

// fopen's 64-bit SDK spelling maps to fopen$DARWIN_EXTSN. Same policy body
// as the legacy export with its own continuation cell; the install loop
// rebinds imports (like fopen) because the shared-cache entrypoint is not
// relocatable on iOS 15.
static FILE* (*original_fopen_extsn)(const char* pathname, const char* mode);
static FILE* replaced_fopen_extsn(const char* pathname, const char* mode) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "fopen", ext);
    int length = ext && mode && (mode[0] == 'w' || mode[0] == 'a')
        ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
    if(length) return original_fopen_extsn(length < 0 ? "" : pathname, mode);

    if(ext && shdw_path_is_main_bundle_exempt(pathname)) {
        return original_fopen_extsn(pathname, mode);
    }
    if(ext && shdw_path_is_external_hidden_lexical(pathname)) {
        errno = ENOENT;
        return NULL;
    }
    if(!ext || ![_shadow isCPathRestricted:pathname]) {
        FILE* fp = original_fopen_extsn(pathname, mode);
        // Verify-after-use (alias TOCTOU): the handed-out FILE decides.
        if(fp && ext && shdw_fd_names_hidden(fileno(fp))) {
            fclose(fp);
            errno = ENOENT;
            return NULL;
        }
        return fp;
    }

    errno = ENOENT;
    return NULL;
}

static FILE* (*original_freopen)(const char* pathname, const char* mode, FILE* stream);
static FILE* replaced_freopen(const char* pathname, const char* mode, FILE* stream) {
    BOOL ext = isCallerExternal();
    int length = ext && mode && (mode[0] == 'w' || mode[0] == 'a')
        ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
    if(length < 0) return original_freopen("", mode, stream);
    if(length > 0) return original_freopen(pathname, mode, stream);
    if(ext && shdw_path_is_main_bundle_exempt(pathname)) {
        return original_freopen(pathname, mode, stream);
    }
    if(ext && shdw_path_is_external_hidden_lexical(pathname)) {
        errno = ENOENT;
        return NULL;
    }
    if(!ext || ![_shadow isCPathRestricted:pathname]) {
        FILE* fp = original_freopen(pathname, mode, stream);
        // Verify-after-use (alias TOCTOU): the handed-out FILE decides.
        // fclose (not bare NULL): the stream already names the hidden
        // object — returning it detached would leak readable access.
        if(fp && ext && shdw_fd_names_hidden(fileno(fp))) {
            fclose(fp);
            errno = ENOENT;
            return NULL;
        }
        return fp;
    }

    errno = ENOENT;
    return NULL;
}

static char* (*original_realpath)(const char* pathname, char* resolved_path);
static char* (*original_realpath_extsn)(const char* pathname, char* resolved_path);
// Shared policy body: each installed lane keeps its own continuation, so the
// 64-bit __DARWIN_EXTSN alias and the legacy export never forward through
// each other's cell.
static char* shdw_realpath_policy(char* (*original)(const char* pathname, char* resolved_path),
                                  const char* pathname, char* resolved_path) {
    // Stock realpath leaves errno untouched on success, so the synthetic
    // successes below must hand back the caller's own errno.
    int caller_errno = errno;
    BOOL ext = isCallerExternal();

    // Deny hidden/restricted inputs before the resolver can observe them.
    if(ext
       && (shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])
       && !shdw_path_is_main_bundle_exempt(pathname)) {
        if(resolved_path) {
            shdw_realpath_buffer_commit(resolved_path, NULL, PATH_MAX, NO);
        }
        errno = ENOENT;
        return NULL;
    }

    // The original resolver may write incrementally before failing or before
    // post-resolution policy can reject its target. Never give it caller
    // memory: only commit a fully approved spelling below.
    char scratch[PATH_MAX];
    char* result = original(pathname, resolved_path ? scratch : NULL);

    if(!result) {
        int result_errno = errno;
        if(ext && pathname && shdw_path_under_system_bind_root(pathname)) {
            BOOL present = original_access ? (original_access(pathname, F_OK) == 0)
                                           : (access(pathname, F_OK) == 0);
            const char* stock = present ? shdw_standardize_lexical(pathname) : NULL;
            size_t stockLen = stock ? strlen(stock) : 0;
            if(stock && stockLen < PATH_MAX) {
                if(resolved_path == NULL) {
                    char* copy = strdup(stock);
                    if(!copy) {
                        errno = ENOMEM;
                        return NULL;
                    }
                    errno = caller_errno;
                    return copy;
                }
                if(shdw_realpath_buffer_commit(resolved_path, stock, PATH_MAX, YES)) {
                    errno = caller_errno;
                    return resolved_path;
                }
            }
        }
        if(resolved_path) {
            shdw_realpath_buffer_commit(resolved_path, NULL, PATH_MAX, NO);
        }
        errno = result_errno;
        return NULL;
    }
    const char* resolved = resolved_path ? scratch : result;
    if(resolved_path && !memchr(scratch, '\0', sizeof(scratch))) {
        shdw_realpath_buffer_commit(resolved_path, NULL, PATH_MAX, NO);
        errno = ENAMETOOLONG;
        return NULL;
    }

    #define SHDW_REALPATH_APPROVE(SOURCE)                                       \
        do {                                                                   \
            if(resolved_path) {                                                 \
                if(!shdw_realpath_buffer_commit(resolved_path, (SOURCE),        \
                                                 PATH_MAX, YES)) {              \
                    errno = ENAMETOOLONG;                                      \
                    return NULL;                                               \
                }                                                              \
                errno = caller_errno;                                          \
                return resolved_path;                                          \
            }                                                                  \
            errno = caller_errno;                                              \
            return (char *)(SOURCE);                                           \
        } while(0)

    if(!ext) {
        SHDW_REALPATH_APPROVE(resolved);
    }

    // A denied NULL-lane result is malloc'd; a buf-lane result is only in
    // private scratch and needs no free.
    #define SHDW_REALPATH_DENY(ERR)                                            \
        do {                                                                   \
            errno = (ERR);                                                     \
            if(resolved_path == NULL) {                                        \
                free(result);                                                  \
            } else {                                                           \
                shdw_realpath_buffer_commit(resolved_path, NULL, PATH_MAX, NO);\
            }                                                                  \
            return NULL;                                                       \
        } while(0)

    if(shdw_path_is_main_bundle_exempt(pathname) || shdw_path_is_main_bundle_exempt(resolved)) {
        SHDW_REALPATH_APPROVE(resolved);
    }

    // Check the resolved spelling too: an alias can land on a hidden object.
    if(shdw_resolved_spelling_hidden(resolved)) {
        SHDW_REALPATH_DENY(EACCES);
    }

    if([_shadow isCPathRestricted:resolved]) {
        // A benign stock system input can resolve through a rootless bind
        // mount to a restricted backing path. Return only its stock spelling.
        const char* stock = shdw_standardize_lexical(pathname);
        size_t stockLen = stock ? strlen(stock) : 0;
        if(!stock || stockLen >= PATH_MAX || !shdw_path_under_system_bind_root(pathname)) {
            SHDW_REALPATH_DENY(EACCES);
        }
        if(resolved_path == NULL) {
            char* copy = strdup(stock);
            if(!copy) {
                free(result);
                errno = ENOMEM;
                return NULL;
            }
            free(result);
            errno = caller_errno;
            return copy;
        }
        if(!shdw_realpath_buffer_commit(resolved_path, stock, PATH_MAX, YES)) {
            SHDW_REALPATH_DENY(EACCES);
        }
        errno = caller_errno;
        return resolved_path;
    }

    #undef SHDW_REALPATH_DENY
    SHDW_REALPATH_APPROVE(resolved);
    #undef SHDW_REALPATH_APPROVE
}

static char* replaced_realpath(const char* pathname, char* resolved_path) {
    return shdw_realpath_policy(original_realpath, pathname, resolved_path);
}
static char* replaced_realpath_extsn(const char* pathname, char* resolved_path) {
    return shdw_realpath_policy(original_realpath_extsn, pathname, resolved_path);
}

static int (*original_getattrlist)(const char* path, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options);
static int replaced_getattrlist(const char* path, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "getattrlist", ext);

    // Same own-bundle exemption as the open family (see replaced_access):
    // Foundation's fileExists/attributesOfItem land here, so without it an
    // app could open its own bundle resources but not see them.
    if(ext && path && shdw_path_is_main_bundle_exempt(path)) {
        return original_getattrlist(path, attrList, attrBuf, attrBufSize, options);
    }

    // Same predicate PAIR as replaced_stat: the ruleset AND the external-hidden
    // set, so ATTR_CMN_NAME can't surface an object stat/access report absent.
    // Denied BEFORE the original call: denying after it left the caller's
    // attrBuf holding the real record for a caller that reads the buffer
    // instead of the return value (the fd and *at siblings both deny first).
    if(ext && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path])) {
        errno = ENOENT;
        return -1;
    }

    return original_getattrlist(path, attrList, attrBuf, attrBufSize, options);
}

// APFS snapshot enumeration: a detector can list jailbreak fakefs snapshots
// via fs_snapshot_list, so external callers get the jailbreak snapshot names
// compacted out of the returned buffer. No raw-syscall hook: there is no
// public SYS_fs_snapshot_list number in the SDK (only SYS_fs_snapshot 518),
// so raw-syscall users are vanishingly rare — libc-level hook only.
//
// Buffer format (device-tested reference: SystemRulesGenerator.m
// _findSnapshotNameWithFd): fs_snapshot_list(2) is getattrlistbulk(2) with
// FSOPT_LIST_SNAPSHOTS — the attrlist is passed IN (requesting
// ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME), NOT written at the buffer start.
// The buffer holds variable-length records: uint32 length, attribute_set_t
// returned attrs, then the name attrreference_t at
// 4 + sizeof(attribute_set_t) = 24. The return value is the NUMBER OF
// RECORDS (not a byte count); 0 = empty. The name string sits at
// buf + offset + kNameRefOffset + nameRef.attr_dataoffset, NUL-terminated
// within the record. shdw_snapshot_is_jb only exact-matches "fakefs", so
// stock "com.apple.os.update-*" names are inherently safe.
static int (*original_fs_snapshot_list)(int, struct attrlist*, void*, size_t, uint32_t);
static int replaced_fs_snapshot_list(int dirfd, struct attrlist* attrs, void* buf, size_t bufsize, uint32_t flags) {
    if(!isCallerExternal()) {
        return original_fs_snapshot_list(dirfd, attrs, buf, bufsize, flags);
    }

    int result = original_fs_snapshot_list(dirfd, attrs, buf, bufsize, flags);

    if(result > 0 && buf) {
        // Record layout (mirrors SystemRulesGenerator.m:245-249): uint32
        // length, attribute_set_t returned attrs, then the name
        // attrreference_t at 4 + sizeof(attribute_set_t) = 24.
        const uint32_t kNameRefOffset = (uint32_t)(sizeof(uint32_t) + sizeof(attribute_set_t));
        const uint32_t kMinRecord = kNameRefOffset + (uint32_t)sizeof(attrreference_t) + 1;

        uint32_t offset = 0;
        int valid = 1;

        // Pass 1 (validate): walk `result` records exactly like
        // SystemRulesGenerator.m:253-322. If ANY record is malformed, leave
        // the buffer completely unchanged and return the original result
        // (fail soft — a partially compacted buffer would corrupt the
        // caller's record walk).
        for(int record = 0; record < result; record++) {
            // The record header must fit in the buffer.
            if((uint64_t) offset + sizeof(uint32_t) > bufsize) {
                valid = 0;
                break;
            }

            uint32_t recLen;
            memcpy(&recLen, (char*) buf + offset, sizeof(recLen));

            // Minimum record: length + attribute_set_t + attrreference + NUL.
            if(recLen < kMinRecord || (uint64_t) offset + recLen > bufsize) {
                valid = 0;
                break;
            }

            // Trust the name reference only if the returned-attrs bitmap
            // says the name attribute was actually returned.
            attribute_set_t returned;
            memcpy(&returned, (char*) buf + offset + sizeof(uint32_t), sizeof(returned));

            if(!(returned.commonattr & ATTR_CMN_NAME)) {
                valid = 0;
                break;
            }

            // nameRef follows the length and attribute_set_t; its
            // attr_dataoffset is relative to the START of the attrreference.
            attrreference_t nameRef;
            memcpy(&nameRef, (char*) buf + offset + kNameRefOffset, sizeof(nameRef));

            if(nameRef.attr_dataoffset < (int32_t) sizeof(nameRef)) {
                valid = 0;
                break;
            }

            // The NUL-terminated name string must fit inside the record.
            uint32_t nameOffset = (uint32_t) nameRef.attr_dataoffset;

            if((uint64_t) nameOffset + 1 > (uint64_t) recLen - kNameRefOffset) {
                valid = 0;
                break;
            }

            const char* nameStr = (char*) buf + offset + kNameRefOffset + nameOffset;

            // Bound the scan by the record tail AND the kernel-reported
            // attribute length; the NUL must be found within the bound.
            size_t avail = recLen - kNameRefOffset - nameOffset;

            if(nameRef.attr_length < avail) {
                avail = nameRef.attr_length;
            }

            if(strnlen(nameStr, avail) == avail) {
                valid = 0;  // no NUL within the bounded name: malformed
                break;
            }

            offset += recLen;  // recLen >= kMinRecord: offset strictly advances
        }

        if(valid) {
            // Pass 2 (compact): for each valid record, extract the name and
            // if shdw_snapshot_is_jb(name) is 1, memmove the tail down by
            // recLen and decrement the record count. Survivors stay in place.
            size_t totalBytes = offset;  // byte extent of the records region
            size_t originalTotal = totalBytes;
            offset = 0;

            // Offset-driven, not record-indexed: dropping a record slides the
            // next one into this offset, so a for(record < result) loop with
            // both record++ and result-- would skip it (the last record then
            // escapes filtering whenever a drop occurs). Re-read from the
            // same offset after a drop; pass 1 already validated every record
            // that can slide in, so the un-bounds-checked reads stay safe.
            while(offset < totalBytes) {
                uint32_t recLen;
                memcpy(&recLen, (char*) buf + offset, sizeof(recLen));

                attrreference_t nameRef;
                memcpy(&nameRef, (char*) buf + offset + kNameRefOffset, sizeof(nameRef));

                uint32_t nameOffset = (uint32_t) nameRef.attr_dataoffset;
                const char* nameStr = (char*) buf + offset + kNameRefOffset + nameOffset;

                if(shdw_snapshot_is_jb(nameStr)) {
                    // The next record now starts at the same offset.
                    memmove((char*) buf + offset, (char*) buf + offset + recLen, totalBytes - (offset + recLen));
                    totalBytes -= recLen;
                    result--;
                } else {
                    offset += recLen;
                }
            }

            if(totalBytes < originalTotal) {
                // The dropped records' bytes stay past the returned extent:
                // the record header, its attrs and the "fakefs" name are still
                // readable by a whole-buffer scan, and the dropped snapshot is
                // usually the newest (last) one. Clear what the compaction
                // vacated — the same reason shdw_getattrlistbulk_filter clears
                // its tail.
                memset((char*) buf + totalBytes, 0, originalTotal - totalBytes);
            }
        }
    }

    return result;
}

static ssize_t (*original_getxattr)(const char* path, const char* name, void* value, size_t size, u_int32_t position, int options);
static ssize_t replaced_getxattr(const char* path, const char* name, void* value, size_t size, u_int32_t position, int options) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "getxattr", ext);

    if(ext && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path])) {
        errno = ENOENT;
        return -1;
    }

    return original_getxattr(path, name, value, size, position, options);
}

static ssize_t (*original_listxattr)(const char* path, char* namebuf, size_t size, int options);
static ssize_t replaced_listxattr(const char* path, char* namebuf, size_t size, int options) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "listxattr", ext);

    if(ext && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path])) {
        errno = ENOENT;
        return -1;
    }

    return original_listxattr(path, namebuf, size, options);
}

static int (*original_setxattr)(const char* path, const char* name, const void* value, size_t size, u_int32_t position, int options);
static int replaced_setxattr(const char* path, const char* name, const void* value, size_t size, u_int32_t position, int options) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "setxattr", ext);

    if(ext && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path])) {
        errno = ENOENT;
        return -1;
    }

    return original_setxattr(path, name, value, size, position, options);
}

static int (*original_removexattr)(const char* path, const char* name, int options);
static int replaced_removexattr(const char* path, const char* name, int options) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "removexattr", ext);

    if(ext && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path])) {
        errno = ENOENT;
        return -1;
    }

    return original_removexattr(path, name, options);
}

static int (*original_fsetxattr)(int fd, const char* name, const void* value, size_t size, u_int32_t position, int options);
static int replaced_fsetxattr(int fd, const char* name, const void* value, size_t size, u_int32_t position, int options) {
    if(!isCallerExternal()) {
        return original_fsetxattr(fd, name, value, size, position, options);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = ENOENT;
        return -1;
    }

    return original_fsetxattr(fd, name, value, size, position, options);
}

static int (*original_fremovexattr)(int fd, const char* name, int options);
static int replaced_fremovexattr(int fd, const char* name, int options) {
    if(!isCallerExternal()) {
        return original_fremovexattr(fd, name, options);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = ENOENT;
        return -1;
    }

    return original_fremovexattr(fd, name, options);
}

// fd-based xattr/getattrlist variants: resolve the descriptor's path via
// F_GETPATH and deny a restricted path with the same ENOENT the path-based
// siblings answer. A descriptor whose path can't be named passes through
// unfiltered (fail open — the fd may be a tty/pipe/socket with no path).
static ssize_t (*original_fgetxattr)(int fd, const char* name, void* value, size_t size, u_int32_t position, int options);
static ssize_t replaced_fgetxattr(int fd, const char* name, void* value, size_t size, u_int32_t position, int options) {
    if(!isCallerExternal()) {
        return original_fgetxattr(fd, name, value, size, position, options);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = ENOENT;
        return -1;
    }

    return original_fgetxattr(fd, name, value, size, position, options);
}

static ssize_t (*original_flistxattr)(int fd, char* namebuf, size_t size, int options);
static ssize_t replaced_flistxattr(int fd, char* namebuf, size_t size, int options) {
    if(!isCallerExternal()) {
        return original_flistxattr(fd, namebuf, size, options);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = ENOENT;
        return -1;
    }

    return original_flistxattr(fd, namebuf, size, options);
}

static int (*original_fgetattrlist)(int fd, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options);
static int replaced_fgetattrlist(int fd, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options) {
    if(!isCallerExternal()) {
        return original_fgetattrlist(fd, attrList, attrBuf, attrBufSize, options);
    }

    // Same own-bundle exemption as the path sibling (see replaced_getattrlist).
    if(shdw_fd_path_bundle_exempt(fd)) {
        return original_fgetattrlist(fd, attrList, attrBuf, attrBufSize, options);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = ENOENT;
        return -1;
    }

    return original_fgetattrlist(fd, attrList, attrBuf, attrBufSize, options);
}

// getattrlistat: the *at variant of getattrlist — dirfd+path classified by
// the shared resolver (PathPolicy.m), denied with the same ENOENT the
// path-based getattrlist answers. Absolute paths ignore dirfd; relative
// paths classify the joined dirfd path + "/" + path (a restricted parent
// dirfd makes every entry in it restricted). An unresolvable dirfd replays
// the original call so the kernel reports the genuine EBADF/ENOTDIR.
static int (*original_getattrlistat)(int dirfd, const char* path, void* attrList, void* attrBuf, size_t attrBufSize, unsigned long options);
static int replaced_getattrlistat(int dirfd, const char* path, void* attrList, void* attrBuf, size_t attrBufSize, unsigned long options) {
    // Same own-bundle exemption as plain getattrlist (see replaced_getattrlist).
    if(isCallerExternal() && !shdw_at_path_bundle_exempt(dirfd, path) && shdw_at_path_denied(dirfd, path)) {
        return -1;
    }

    return original_getattrlistat(dirfd, path, attrList, attrBuf, attrBufSize, options);
}

static int (*original_setattrlist)(const char* path, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options);
static int replaced_setattrlist(const char* path, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path])) {
        return original_setattrlist(path, attrList, attrBuf, attrBufSize, options);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_setattrlistat)(int dirfd, const char* path, void* attrList, void* attrBuf, size_t attrBufSize, unsigned long options);
static int replaced_setattrlistat(int dirfd, const char* path, void* attrList, void* attrBuf, size_t attrBufSize, unsigned long options) {
    if(!isCallerExternal()) {
        return original_setattrlistat(dirfd, path, attrList, attrBuf, attrBufSize, options);
    }

    if(shdw_at_path_denied(dirfd, path)) {
        return -1;
    }

    return original_setattrlistat(dirfd, path, attrList, attrBuf, attrBufSize, options);
}

// getattrlistbulk: directory-entry enumeration (fs_snapshot_list's sibling
// with the same on-disk record ABI, but the dirfd is app-visible and the
// records carry no paths). The directory itself is judged first: when the
// dirfd's path is restricted, report 0 records with the buffer left
// untouched — the stock empty-directory result (fs_snapshot_list leaves the
// buffer as-is on an empty listing too, so a cleared buffer would be a
// fingerprint). When the dirfd is unrestricted, the returned records are
// post-processed with fs_snapshot_list's shared record ABI: each record's
// name is resolved, joined onto the dirfd's path, and restricted children
// are compacted out of the buffer (memmove tail down, count decremented,
// vacated tail cleared). The name reference sits at its fixed offset
// whenever the name attribute is returned, however many other attributes
// share the record; records that don't parse — bad length, no name
// attribute, malformed reference — are kept in place (fail open). Snapshot
// listings pass through untouched: fs_snapshot_list is getattrlistbulk with
// FSOPT_LIST_SNAPSHOTS and is hooked separately, owning that case.
//
// FSOPT_LIST_SNAPSHOTS lives in hooks.h, shared with the raw syscall lane.
// Bulk-record filter shared by the libc getattrlistbulk hook and the raw
// syscall lane: compacts restricted children out of the returned records
// and clears the vacated tail. Record layout mirrors
// replaced_fs_snapshot_list: uint32 length, attribute_set_t returned attrs,
// then the name attrreference_t at 4 + sizeof(attribute_set_t) = 24. The
// returned bitmap is the ATTR_CMN_RETURNED_ATTRS data ("always the first
// attribute in the return buffer", sys/attr.h), and the name bit is the
// lowest common bit, so the name reference sits at that fixed offset
// whenever the name attribute is returned, however many other attributes
// share the record. dirPath is the already-resolved directory path the
// names are joined onto. Returns the filtered record count.
int shdw_getattrlistbulk_filter(void* attrBuf, size_t attrBufSize, int count, const char* dirPath) {
    if(count <= 0 || !attrBuf || !dirPath) {
        return count;
    }
    // An exempt parent (own bundle) enumerates unfiltered: sibling lookups
    // exempt these paths, so filtering their entries would split the view.
    if(shdw_path_is_main_bundle_exempt(dirPath)) {
        return count;
    }
    const uint32_t kNameRefOffset = (uint32_t)(sizeof(uint32_t) + sizeof(attribute_set_t));
    // Pass 1 (bounds): walk `count` records to find the extent of the
    // trusted prefix, stopping at the first record whose length can't be
    // trusted (header out of range, shorter than the header, or extending
    // past the buffer). Everything from there on is kept as-is — fail
    // open, a partially compacted buffer would corrupt the caller's walk.
    uint32_t offset = 0;
    size_t totalBytes = 0;
    for(int record = 0; record < count; record++) {
        if((uint64_t) offset + sizeof(uint32_t) > attrBufSize) {
            break;
        }
        uint32_t recLen;
        memcpy(&recLen, (char*) attrBuf + offset, sizeof(recLen));
        if(recLen < sizeof(uint32_t) + sizeof(attribute_set_t) || (uint64_t) offset + recLen > attrBufSize) {
            break;
        }
        offset += recLen;
        totalBytes = offset;
    }
    // Pass 2 (compact): walk the trusted prefix again. Every record the
    // walk reaches is trustworthy (pass 1 verified the lengths), so no
    // re-validation is needed; a drop shrinks totalBytes by exactly the
    // bytes the tail shifts, so the loop stops where pass 1 stopped.
    // The record that slides into a dropped slot must be checked too, so
    // the offset only advances over kept records.
    size_t originalTotal = totalBytes;
    offset = 0;
    while(offset < totalBytes) {
        uint32_t recLen;
        memcpy(&recLen, (char*) attrBuf + offset, sizeof(recLen));
        attribute_set_t returned;
        memcpy(&returned, (char*) attrBuf + offset + sizeof(uint32_t), sizeof(returned));
        if(!(returned.commonattr & ATTR_CMN_NAME)) {
            offset += recLen;  // no name in this record: keep
            continue;
        }
        // The record must be long enough to hold the reference.
        if(recLen < kNameRefOffset + (uint32_t) sizeof(attrreference_t)) {
            offset += recLen;  // reference outside the record: keep
            continue;
        }
        attrreference_t nameRef;
        memcpy(&nameRef, (char*) attrBuf + offset + kNameRefOffset, sizeof(nameRef));
        if(nameRef.attr_dataoffset < (int32_t) sizeof(nameRef)) {
            offset += recLen;  // malformed reference: keep
            continue;
        }
        // The NUL-terminated name string must fit inside the record.
        uint32_t nameOffset = (uint32_t) nameRef.attr_dataoffset;
        if((uint64_t) nameOffset + 1 > (uint64_t) recLen - kNameRefOffset) {
            offset += recLen;  // name outside the record: keep
            continue;
        }
        const char* nameStr = (char*) attrBuf + offset + kNameRefOffset + nameOffset;
        // Bound the scan by the record tail AND the kernel-reported
        // attribute length; the NUL must be found within the bound
        // (fs_snapshot_list's check).
        size_t avail = recLen - kNameRefOffset - nameOffset;
        if(nameRef.attr_length < avail) {
            avail = nameRef.attr_length;
        }
        if(strnlen(nameStr, avail) == avail) {
            offset += recLen;  // no NUL within the bounded name: keep
            continue;
        }
        // Join the entry onto the directory path; a restricted child is
        // compacted out: shift the tail down over the record, the next
        // record now starts at the same offset.
        char joined[PATH_MAX * 2];
        int n = snprintf(joined, sizeof(joined), "%s/%s", dirPath, nameStr);
        if(n <= 0 || n >= (int) sizeof(joined)) {
            offset += recLen;  // join overflow: can't classify — keep
            continue;
        }
        // Per-record pool: @(joined) and the restriction check
        // autorelease per record; without it raw-pthread callers (no
        // pool) leak every skipped name (readdir's pattern).
        @autoreleasepool {
            if([_shadow isPathRestricted:@(joined) options:nil]
               || shdw_path_is_external_hidden(joined)
               || shdw_dir_leaf_external_hidden(dirPath, nameStr)) {
                memmove((char*) attrBuf + offset, (char*) attrBuf + offset + recLen, totalBytes - (offset + recLen));
                totalBytes -= recLen;
                count--;
                continue;
            }
        }
        offset += recLen;
    }
    // Clear the vacated tail: compaction leaves the dropped records'
    // bytes behind, and a whole-buffer scan would still read them.
    if(totalBytes < originalTotal) {
        memset((char*) attrBuf + totalBytes, 0, originalTotal - totalBytes);
    }
    return count;
}
static int (*original_getattrlistbulk)(int dirfd, void* attrList, void* attrBuf, size_t attrBufSize, uint64_t flags);
static int replaced_getattrlistbulk(int dirfd, void* attrList, void* attrBuf, size_t attrBufSize, uint64_t flags) {
    if(!isCallerExternal()) {
        return original_getattrlistbulk(dirfd, attrList, attrBuf, attrBufSize, flags);
    }

    if(flags & SHADW_FSOPT_LIST_SNAPSHOTS) {
        return original_getattrlistbulk(dirfd, attrList, attrBuf, attrBufSize, flags);
    }

    // Resolve the dirfd's own path once for the restriction check and the
    // per-record join — the shared *at resolver (shdw_resolve_dirfd_path)
    // classifies dirfd+path pairs, so a bare dirfd is resolved the way that
    // resolver resolves its dirfds: getcwd for AT_FDCWD, F_GETPATH otherwise.
    // An unresolvable dirfd passes through unfiltered (fail open — the fd
    // may be a tty/pipe with no path).
    char dirPath[PATH_MAX];

    if(dirfd == AT_FDCWD) {
        if(!getcwd(dirPath, sizeof(dirPath))) {
            return original_getattrlistbulk(dirfd, attrList, attrBuf, attrBufSize, flags);
        }
    } else if(fcntl(dirfd, F_GETPATH, dirPath) == -1) {
        return original_getattrlistbulk(dirfd, attrList, attrBuf, attrBufSize, flags);
    }

    // An exempt parent (own bundle) enumerates: sibling lookups exempt these
    // paths, so denying their listing would split the view. The shared
    // filter below keeps exempt-parent records for the same reason.
    if(shdw_fd_path_restricted(dirfd) && !shdw_path_is_main_bundle_exempt(dirPath)) {
        return 0;
    }

    int result = original_getattrlistbulk(dirfd, attrList, attrBuf, attrBufSize, flags);

    if(result <= 0 || !attrBuf) {
        return result;
    }

    for(;;) {
        int saved_errno = errno;
        int filtered = shdw_getattrlistbulk_filter(attrBuf, attrBufSize, result, dirPath);
        if(filtered > 0) {
            errno = saved_errno;
            return filtered;
        }
        // A batch whose records were all hidden is not end-of-directory:
        // fetch the next kernel batch so later visible entries survive.
        result = original_getattrlistbulk(dirfd, attrList, attrBuf, attrBufSize, flags);
        if(result <= 0) {
            return result;
        }
    }
}

static int shdw_symlink_policy_errno(int dirfd, const char* path) {
    if(path && strnlen(path, PATH_MAX) < PATH_MAX &&
       path[0] == '/' && path[strspn(path, "/")] == '\0')
        return EISDIR;
    if(path && path[0] && strnlen(path, PATH_MAX) < PATH_MAX &&
       shdw_at_path_mkdir_denied_errno(dirfd, path) == EROFS)
        return EROFS;
    return EACCES;
}

static int (*original_symlink)(const char* path1, const char* path2);
static int replaced_symlink(const char* path1, const char* path2) {
    if(!isCallerExternal() || shdw_symlink_target_error(path1)) {
        return original_symlink(path1, path2);
    }

    if(shdw_at_path_create_denied_nofollow(AT_FDCWD, path2)) {
        errno = shdw_at_path_mkdir_denied_errno(AT_FDCWD, path2);
        return -1;
    }
    if(shdw_create_path_overlong(path2))
        return original_symlink(path1, path2);

    // Check both the link location (path2) and the link TARGET (path1):
    // detection code can create a symlink pointing at a restricted path.
    if([_shadow isCPathRestricted:path1]) {
        errno = shdw_symlink_policy_errno(AT_FDCWD, path2);
        return -1;
    }

    // A RELATIVE target is interpreted by the filesystem relative to the
    // directory CONTAINING THE LINK, so the joined path is what actually
    // resolves when the link is used — check that instead of the raw
    // relative string (which the restriction check can't judge).
    if(path1 && path1[0] != '/') {
        NSString* target = [NSString stringWithUTF8String:path1];
        NSString* linkDir = path2 ? [[NSString stringWithUTF8String:path2] stringByDeletingLastPathComponent] : nil;

        if(!linkDir || linkDir.length == 0 || [linkDir isEqualToString:@"."]) {
            linkDir = [[NSFileManager defaultManager] currentDirectoryPath];
        } else if(![linkDir hasPrefix:@"/"]) {
            linkDir = [[[NSFileManager defaultManager] currentDirectoryPath] stringByAppendingPathComponent:linkDir];
        }

        if(!target || !linkDir) {
            // The joined spelling is the only verdict on a relative target
            // (the byte predicates saw the raw strings, not the join), and a
            // nil here would raise out of the hook. Fail closed.
            errno = EACCES;
            return -1;
        }

        NSString* joined = [[linkDir stringByAppendingPathComponent:target] stringByStandardizingPath];

        if([_shadow isCPathRestricted:[joined fileSystemRepresentation]]) {
            errno = shdw_symlink_policy_errno(AT_FDCWD, path2);
            return -1;
        }
    }

    return original_symlink(path1, path2);
}

static int (*original_link)(const char* path1, const char* path2);
static int replaced_link(const char* path1, const char* path2) {
    if(!isCallerExternal()) {
        return original_link(path1, path2);
    }

    if(shdw_path_is_external_hidden(path1) || [_shadow isCPathRestricted:path1]) {
        errno = ENOENT;
        return -1;
    }
    int length = shdw_at_create_path_length(AT_FDCWD, path2);
    if(length < 0) return original_link(path1, "");
    if(!length &&
       (shdw_detector_c_write_path_denied(path2) ||
        shdw_path_is_external_hidden(path2) || [_shadow isCPathRestricted:path2])) {
        errno = ENOENT;
        return -1;
    }

    return original_link(path1, path2);
}

static int (*original_exchangedata)(const char* path1, const char* path2, unsigned int options);
static int replaced_exchangedata(const char* path1, const char* path2, unsigned int options) {
    if(!isCallerExternal()) {
        return original_exchangedata(path1, path2, options);
    }

    // Same endpoint pair as replaced_rename and the raw PATHPATH lane (see
    // RawSyscalls.def): a hidden object looks absent from either operand.
    if((path1 && (shdw_path_is_external_hidden(path1) || [_shadow isCPathRestricted:path1])) ||
       (path2 && (shdw_path_is_external_hidden(path2) || [_shadow isCPathRestricted:path2]))) {
        errno = ENOENT;
        return -1;
    }

    return original_exchangedata(path1, path2, options);
}

static int (*original_rename)(const char* old, const char* new);
static int replaced_rename(const char* old, const char* new) {
    // Entry identity on both halves (see PathPolicy): the spelling as named.
    if(!isCallerExternal() || !(shdw_detector_c_write_path_denied(new) ||
       shdw_path_is_external_hidden_nofollow(old) || shdw_path_is_external_hidden_nofollow(new) ||
       shdw_path_ruleset_denied_nofollow(old) || shdw_path_ruleset_denied_nofollow(new))) {
        return original_rename(old, new);
    }

    errno = ENOENT;
    return -1;
}

static BOOL shdw_remove_path_denied(const char* pathname) {
    return pathname && !shdw_path_is_main_bundle_exempt(pathname)
        && shdw_path_ruleset_denied_nofollow(pathname);
}

static int (*original_remove)(const char* pathname);
static int replaced_remove(const char* pathname) {
    if(!isCallerExternal() || !shdw_remove_path_denied(pathname)) {
        return original_remove(pathname);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_unlink)(const char* pathname);
static int replaced_unlink(const char* pathname) {
    if(!isCallerExternal() || !shdw_remove_path_denied(pathname)) {
        return original_unlink(pathname);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_unlinkat)(int dirfd, const char* pathname, int flags);
static int replaced_unlinkat(int dirfd, const char* pathname, int flags) {
    if(!isCallerExternal()) {
        return original_unlinkat(dirfd, pathname, flags);
    }

    if(shdw_at_path_denied_nofollow_positive(dirfd, pathname)) {
        if(SHDW_IS_DIR_REMOVAL(flags))
            errno = shdw_at_path_mkdir_denied_errno(dirfd, pathname);
        return -1;
    }

    return original_unlinkat(dirfd, pathname, flags);
}

static int (*original_linkat)(int dirfd1, const char* path1, int dirfd2, const char* path2, int flags);
static int replaced_linkat(int dirfd1, const char* path1, int dirfd2, const char* path2, int flags) {
    if(!isCallerExternal()) {
        return original_linkat(dirfd1, path1, dirfd2, path2, flags);
    }

    // Classify the source before allowing the kernel to validate the destination.
    if(shdw_at_path_denied(dirfd1, path1))
        return -1;
    int length = shdw_at_create_path_length(dirfd2, path2);
    if(length < 0)
        return original_linkat(dirfd1, path1, path2 && path2[0] == '/' ? AT_FDCWD : dirfd2, "", flags);
    if(!length &&
       ((path2 && path2[0] == '/' && shdw_detector_c_write_path_denied(path2)) ||
        shdw_at_path_denied(dirfd2, path2))) {
        errno = ENOENT;
        return -1;
    }

    return original_linkat(dirfd1, path1, dirfd2, path2, flags);
}

static int (*original_symlinkat)(const char* path1, int dirfd, const char* path2);
static int replaced_symlinkat(const char* path1, int dirfd, const char* path2) {
    if(!isCallerExternal() || shdw_symlink_target_error(path1)) {
        return original_symlinkat(path1, dirfd, path2);
    }

    // Link LOCATION (path2, resolved against dirfd): same policy as symlink.
    if(shdw_at_path_create_denied_nofollow(dirfd, path2)) {
        errno = shdw_at_path_mkdir_denied_errno(dirfd, path2);
        return -1;
    }
    if(shdw_create_path_overlong(path2))
        return original_symlinkat(path1, dirfd, path2);

    // Link TARGET (path1): a relative target resolves against the directory
    // containing the link, so classify the joined path, not the raw string.
    if(path1 && path1[0] == '/') {
        if([_shadow isCPathRestricted:path1]) {
            errno = shdw_symlink_policy_errno(dirfd, path2);
            return -1;
        }
    } else if(path1 && path1[0]) {
        NSString* linkDir = nil;

        if(path2 && path2[0] == '/') {
            NSString* linkPath = [NSString stringWithUTF8String:path2];

            if(!linkPath) {
                errno = EACCES;
                return -1;
            }

            linkDir = [linkPath stringByDeletingLastPathComponent];
        } else {
            char parent[PATH_MAX];
            shdw_dirfd_status_t status = shdw_resolve_dirfd_path(dirfd, path2, parent, sizeof(parent));

            if(status == SHADW_DIRFD_OK) {
                linkDir = [NSString stringWithUTF8String:parent];

                if(path2 && path2[0]) {
                    NSString* linkPath = [NSString stringWithUTF8String:path2];

                    if(!linkPath) {
                        errno = EACCES;
                        return -1;
                    }

                    linkDir = [linkDir stringByAppendingPathComponent:[linkPath stringByDeletingLastPathComponent]];
                }
            }
        }

        NSString* target = [NSString stringWithUTF8String:path1];

        if(!target || !linkDir || linkDir.length == 0) {
            // The joined spelling is the ONLY verdict on a relative target (the
            // byte predicates saw the raw strings, not the join), and a nil
            // would raise out of the hook. Fail closed, like the location check
            // above does for an unresolvable dirfd.
            errno = EACCES;
            return -1;
        }

        NSString* joined = [[linkDir stringByAppendingPathComponent:target] stringByStandardizingPath];

        if([_shadow isCPathRestricted:[joined fileSystemRepresentation]]) {
            errno = shdw_symlink_policy_errno(dirfd, path2);
            return -1;
        }
    }

    return original_symlinkat(path1, dirfd, path2);
}

static int (*original_renameat)(int fromfd, const char* from, int tofd, const char* to);
static int replaced_renameat(int fromfd, const char* from, int tofd, const char* to) {
    if(!isCallerExternal()) {
        return original_renameat(fromfd, from, tofd, to);
    }
    // Dest-home write boundary against the dirfd-resolved spelling, matching
    // the plain rename lane (relative operands resolve against tofd here,
    // not the process cwd).
    if(shdw_detector_c_write_path_at_denied(tofd, to)) {
        errno = ENOENT;
        return -1;
    }

    // Both path arguments are resolved against their own dirfd; entries
    // classify as named (see PathPolicy), so link operands move like stock.
    if(shdw_at_path_denied_nofollow(fromfd, from) || shdw_at_path_denied_nofollow(tofd, to)) {
        return -1;
    }

    return original_renameat(fromfd, from, tofd, to);
}

static int (*original_renamex_np)(const char* from, const char* to, unsigned int flags);
static int replaced_renamex_np(const char* from, const char* to, unsigned int flags) {
    if(!isCallerExternal()) {
        return original_renamex_np(from, to, flags);
    }
    // Same write boundary as replaced_rename (the helper names absolute and
    // cwd-relative spellings alike).
    if(shdw_detector_c_write_path_denied(to)) {
        errno = ENOENT;
        return -1;
    }
    // Same endpoint pair as replaced_rename: a hidden object looks absent.
    // Entries classify as named (see PathPolicy), so link operands move.
    if((from && (shdw_path_is_external_hidden_nofollow(from) || shdw_path_ruleset_denied_nofollow(from))) ||
       (to && (shdw_path_is_external_hidden_nofollow(to) || shdw_path_ruleset_denied_nofollow(to)))) {
        errno = ENOENT;
        return -1;
    }
    return original_renamex_np(from, to, flags);
}
static int (*original_renameatx_np)(int fromfd, const char* from, int tofd, const char* to, unsigned int flags);
static int replaced_renameatx_np(int fromfd, const char* from, int tofd, const char* to, unsigned int flags) {
    if(!isCallerExternal()) {
        return original_renameatx_np(fromfd, from, tofd, to, flags);
    }
    // Dest-home write boundary against the dirfd-resolved spelling, matching
    // the plain rename lane (relative operands resolve against tofd here,
    // not the process cwd).
    if(shdw_detector_c_write_path_at_denied(tofd, to)) {
        errno = ENOENT;
        return -1;
    }
    // Both path arguments are resolved against their own dirfd; entries
    // classify as named (see PathPolicy), so link operands move like stock.
    if(shdw_at_path_denied_nofollow(fromfd, from) || shdw_at_path_denied_nofollow(tofd, to)) {
        return -1;
    }
    return original_renameatx_np(fromfd, from, tofd, to, flags);
}

static int (*original_mkdirat)(int dirfd, const char* path, mode_t mode);
static int replaced_mkdirat(int dirfd, const char* path, mode_t mode) {
    if(!isCallerExternal()) {
        return original_mkdirat(dirfd, path, mode);
    }

    if(shdw_at_path_create_denied(dirfd, path)) {
        // Kernel validation order: a read-only destination parent fails with
        // EROFS before the leaf's existence is consulted. The shared helper
        // inspects the parent mount non-mutatingly and answers EROFS there,
        // otherwise the hidden absent shape (ENOENT).
        errno = shdw_at_path_mkdir_denied_errno(dirfd, path);
        return -1;
    }

    return original_mkdirat(dirfd, path, mode);
}

// iOS 16+ *at creation variants. These are runtime-resolved below so the
// same binary still runs on the iOS 15 rootless floor.
static int (*original_mkfifoat)(int dirfd, const char* path, mode_t mode);
static int replaced_mkfifoat(int dirfd, const char* path, mode_t mode) {
    if(!isCallerExternal()) {
        return original_mkfifoat(dirfd, path, mode);
    }

    int length = shdw_at_create_path_length(dirfd, path);
    if(length < 0 || (!length && shdw_at_path_denied(dirfd, path))) {
        errno = ENOENT;
        return -1;
    }

    return original_mkfifoat(dirfd, path, mode);
}

static int (*original_mknodat)(int dirfd, const char* path, mode_t mode, dev_t dev);
static int replaced_mknodat(int dirfd, const char* path, mode_t mode, dev_t dev) {
    if(!isCallerExternal()) {
        return original_mknodat(dirfd, path, mode, dev);
    }

    int length = shdw_at_create_path_length(dirfd, path);
    if(length < 0)
        return original_mknodat(path && path[0] == '/' ? AT_FDCWD : dirfd, "", mode, dev);
    if(!length && shdw_at_path_denied(dirfd, path)) {
        return -1;
    }

    return original_mknodat(dirfd, path, mode, dev);
}

static int (*original_utimensat)(int dirfd, const char* path, const struct timespec times[2], int flags);
static int replaced_utimensat(int dirfd, const char* path, const struct timespec times[2], int flags) {
    if(!isCallerExternal()) {
        return original_utimensat(dirfd, path, times, flags);
    }

    if(shdw_at_path_denied(dirfd, path)) {
        return -1;
    }

    return original_utimensat(dirfd, path, times, flags);
}

static int (*original_fchmodat)(int dirfd, const char* path, mode_t mode, int flags);
static int replaced_fchmodat(int dirfd, const char* path, mode_t mode, int flags) {
    if(!isCallerExternal()) {
        return original_fchmodat(dirfd, path, mode, flags);
    }

    if(shdw_at_path_denied(dirfd, path)) {
        return -1;
    }

    return original_fchmodat(dirfd, path, mode, flags);
}

static int (*original_fchownat)(int dirfd, const char* path, uid_t owner, gid_t group, int flags);
static int replaced_fchownat(int dirfd, const char* path, uid_t owner, gid_t group, int flags) {
    if(!isCallerExternal()) {
        return original_fchownat(dirfd, path, owner, group, flags);
    }

    if(shdw_at_path_denied(dirfd, path)) {
        return -1;
    }

    return original_fchownat(dirfd, path, owner, group, flags);
}

// --- Plain-path metadata mutators (Phase 1 gaps). One (path) or
// (path, id/id) or (path, value...) shape, single-path policy, ENOENT on
// denial — same contract as replaced_rmdir/pathconf above. fd variants use
// shdw_fd_path_restricted + EBADF like replaced_futimes above.
// No external-hidden branch on the plain-path create/remove entrypoints
// below (mkdir/mknod/mkfifo/rmdir/symlink-location/unlink/remove): the
// kernel's write gate precedes its existence check, so a hidden path
// already answers the absent lane's errno via passthrough. A hidden object
// under a writable parent could still differ; no such location is
// reachable, so that shape is recorded here, not handled.
static int (*original_mkdir)(const char* pathname, mode_t mode);
static int replaced_mkdir(const char* pathname, mode_t mode) {
    if(!isCallerExternal()) {
        return original_mkdir(pathname, mode);
    }

    if(shdw_at_path_create_denied(AT_FDCWD, pathname)) {
        // Same denial contract as the raw/inline mkdir routes: a read-only
        // destination parent answers the kernel's pre-existence EROFS shape,
        // otherwise the hidden absent shape (ENOENT/ENOTDIR).
        errno = shdw_at_path_mkdir_denied_errno(AT_FDCWD, pathname);
        return -1;
    }

    return original_mkdir(pathname, mode);
}

static int (*original_chmodx_np)(const char* pathname, filesec_t fsec);
static int replaced_chmodx_np(const char* pathname, filesec_t fsec) {
    BOOL ext = isCallerExternal();
    if(!ext || shdw_path_is_main_bundle_exempt(pathname)) {
        return original_chmodx_np(pathname, fsec);
    }
    if(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname]) {
        errno = ENOENT;
        return -1;
    }
    return original_chmodx_np(pathname, fsec);
}

static int (*original_mkdirx_np)(const char* pathname, filesec_t fsec);
static int replaced_mkdirx_np(const char* pathname, filesec_t fsec) {
    BOOL ext = isCallerExternal();
    if(!ext || shdw_path_is_main_bundle_exempt(pathname)) {
        return original_mkdirx_np(pathname, fsec);
    }
    if(shdw_at_path_create_denied(AT_FDCWD, pathname)) {
        int result = original_mkdirx_np("", fsec);
        if(result == -1 && errno == ENOENT)
            errno = shdw_at_path_mkdir_denied_errno(AT_FDCWD, pathname);
        return result;
    }
    return original_mkdirx_np(pathname, fsec);
}

static int (*original_mkfifox_np)(const char* pathname, filesec_t fsec);
static int replaced_mkfifox_np(const char* pathname, filesec_t fsec) {
    BOOL ext = isCallerExternal();
    if(!ext || shdw_path_is_main_bundle_exempt(pathname)) {
        return original_mkfifox_np(pathname, fsec);
    }
    if(shdw_at_path_create_denied(AT_FDCWD, pathname)) {
        int result = original_mkfifox_np("", fsec);
        if(result == -1 && errno == ENOENT)
            errno = shdw_at_path_mkdir_denied_errno(AT_FDCWD, pathname);
        return result;
    }
    return original_mkfifox_np(pathname, fsec);
}

static int (*original_chmod)(const char* pathname, mode_t mode);
static int replaced_chmod(const char* pathname, mode_t mode) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        return original_chmod(pathname, mode);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_lchmod)(const char* pathname, mode_t mode);
static int replaced_lchmod(const char* pathname, mode_t mode) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        return original_lchmod(pathname, mode);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_fchmod)(int fd, mode_t mode);
static int replaced_fchmod(int fd, mode_t mode) {
    if(!isCallerExternal()) {
        return original_fchmod(fd, mode);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }

    return original_fchmod(fd, mode);
}

static int (*original_chown)(const char* pathname, uid_t owner, gid_t group);
static int replaced_chown(const char* pathname, uid_t owner, gid_t group) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        return original_chown(pathname, owner, group);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_lchown)(const char* pathname, uid_t owner, gid_t group);
static int replaced_lchown(const char* pathname, uid_t owner, gid_t group) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        return original_lchown(pathname, owner, group);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_fchown)(int fd, uid_t owner, gid_t group);
static int replaced_fchown(int fd, uid_t owner, gid_t group) {
    if(!isCallerExternal()) {
        return original_fchown(fd, owner, group);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }

    return original_fchown(fd, owner, group);
}

static int (*original_mknod)(const char* pathname, mode_t mode, dev_t dev);
static int replaced_mknod(const char* pathname, mode_t mode, dev_t dev) {
    BOOL ext = isCallerExternal();
    int length = ext ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
    if(length < 0) return original_mknod("", mode, dev);
    if(!ext || length > 0 || ![_shadow isCPathRestricted:pathname]) {
        return original_mknod(pathname, mode, dev);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_mkfifo)(const char* pathname, mode_t mode);
static int replaced_mkfifo(const char* pathname, mode_t mode) {
    BOOL ext = isCallerExternal();
    int length = ext ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
    if(length < 0) { errno = ENOENT; return -1; }
    if(!ext || length > 0 || ![_shadow isCPathRestricted:pathname]) {
        return original_mkfifo(pathname, mode);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_truncate)(const char* pathname, off_t length);
static int replaced_truncate(const char* pathname, off_t length) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        return original_truncate(pathname, length);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_ftruncate)(int fd, off_t length);
static int replaced_ftruncate(int fd, off_t length) {
    if(!isCallerExternal()) {
        return original_ftruncate(fd, length);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }

    return original_ftruncate(fd, length);
}

static int (*original_chflags)(const char* pathname, __uint32_t flags);
static int replaced_chflags(const char* pathname, __uint32_t flags) {
    BOOL ext = isCallerExternal();
    if(!ext || shdw_path_is_main_bundle_exempt(pathname)) {
        return original_chflags(pathname, flags);
    }
    if(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname]) {
        errno = ENOENT;
        return -1;
    }
    return original_chflags(pathname, flags);
}

static int (*original_lchflags)(const char* pathname, __uint32_t flags);
static int replaced_lchflags(const char* pathname, __uint32_t flags) {
    BOOL ext = isCallerExternal();
    if(!ext || shdw_path_is_main_bundle_exempt(pathname)) {
        return original_lchflags(pathname, flags);
    }
    if(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname]) {
        errno = ENOENT;
        return -1;
    }
    return original_lchflags(pathname, flags);
}

static int (*original_fchflags)(int fd, __uint32_t flags);
static int replaced_fchflags(int fd, __uint32_t flags) {
    if(!isCallerExternal()) {
        return original_fchflags(fd, flags);
    }

    char pathname[PATH_MAX];
    if(fcntl(fd, F_GETPATH, pathname) != -1 &&
       !shdw_path_is_main_bundle_exempt(pathname) &&
       (shdw_path_is_external_hidden(pathname) ||
        [_shadow isCPathRestricted:pathname])) {
        errno = EBADF;
        return -1;
    }

    return original_fchflags(fd, flags);
}


static int (*original_futimens)(int fd, const struct timespec times[2]);
static int replaced_futimens(int fd, const struct timespec times[2]) {
    if(!isCallerExternal()) {
        return original_futimens(fd, times);
    }

    if(shdw_fd_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }

    return original_futimens(fd, times);
}

static int (*original_lutimes)(const char* pathname, const struct timeval times[2]);
static int replaced_lutimes(const char* pathname, const struct timeval times[2]) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        return original_lutimes(pathname, times);
    }

    errno = ENOENT;
    return -1;
}

// --- Phase 2: copy/clone (dual-path + fd-state coverage). A detector can
// exfiltrate a restricted file to a readable location (copyfile/clonefile
// src→dst), or materialize restricted CONTENT at a readable path
// (fcopyfile/fclonefileat on fds resolved via COPYFILE_STATE fds or
// dirfd). So: classify BOTH endpoints, and resolve fd endpoints through
// the COPYFILE_STATE (copyfile_state_get SRC/DST_FILENAME or _FD) or the
// dirfd — never just the string args.

// Match the FD's mount to /usr/lib, then accept its top-level visible alias
// only when realpath proves it names the same path as F_GETPATH.
static BOOL shdw_copy_visible_alias(const char* fdpath,
                                   const char* fdfrom, const char* fdon,
                                   const char* libfrom, const char* libon,
                                   const char* visible_root,
                                   char* visible, size_t visible_size) {
    if(!fdpath || !fdfrom || !fdon || !libfrom || !libon ||
       !visible_root || !visible || !visible_size ||
       strcmp(fdfrom, libfrom) != 0 || strcmp(fdon, libon) != 0) {
        return NO;
    }
    const char* leaf = strrchr(fdpath, '/');
    if(!leaf || !leaf[1]) return NO;
    char candidate[PATH_MAX], resolved[PATH_MAX];
    int n = snprintf(candidate, sizeof(candidate), "%s/%s", visible_root, leaf + 1);
    if(n <= 0 || n >= (int)sizeof(candidate) ||
       !realpath(candidate, resolved) || strcmp(resolved, fdpath) != 0) {
        return NO;
    }
    n = snprintf(visible, visible_size, "%s", candidate);
    return n > 0 && n < (int)visible_size;
}

BOOL shdw_fd_visible_path_restricted(int fd) {
    int saved_errno = errno;
    char path[PATH_MAX];
    BOOL restricted = NO;
    if(fd >= 0 && fcntl(fd, F_GETPATH, path) != -1 &&
       !shdw_path_is_main_bundle_exempt(path)) {
        if(shdw_resolved_spelling_hidden(path)) {
            restricted = YES;
        } else {
            struct statfs fd_mount, lib_mount;
            char visible[PATH_MAX];
            if(fstatfs(fd, &fd_mount) == 0 && statfs("/usr/lib", &lib_mount) == 0 &&
               shdw_copy_visible_alias(path,
                   fd_mount.f_mntfromname, fd_mount.f_mntonname,
                   lib_mount.f_mntfromname, lib_mount.f_mntonname,
                   "/usr/lib", visible, sizeof(visible))) {
                restricted = shdw_path_is_external_hidden(visible) ||
                    [_shadow isCPathRestricted:visible];
            } else {
                restricted = shdw_path_is_external_hidden(path) ||
                    [_shadow isCPathRestricted:path];
            }
        }
    }
    errno = saved_errno;
    return restricted;
}

static BOOL shdw_copy_source_path_restricted(const char* path) {
    return path && path[0] &&
        (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path]);
}

// A caller-provided source spelling is authoritative when available. Only
// consult source FDs when neither copyfile's argument nor state names a path.
static BOOL shdw_copyfile_source_restricted(copyfile_state_t state, const char* sourcePath, int fallbackFd) {
    BOOL hasPath = NO;
    const char* statePath = NULL;
    if(state && copyfile_state_get(state, COPYFILE_STATE_SRC_FILENAME,
                                   (void*)&statePath) == 0 &&
       statePath && statePath[0]) {
        hasPath = YES;
        if(shdw_copy_source_path_restricted(statePath)) return YES;
    }
    if(sourcePath && sourcePath[0]) {
        hasPath = YES;
        if(shdw_copy_source_path_restricted(sourcePath)) return YES;
    }
    if(hasPath) return NO;

    int stateFd = -1;
    if(state && copyfile_state_get(state, COPYFILE_STATE_SRC_FD, &stateFd) == 0 &&
       stateFd >= 0 && shdw_fd_visible_path_restricted(stateFd)) {
        return YES;
    }
    return fallbackFd >= 0 && shdw_fd_visible_path_restricted(fallbackFd);
}

// Destination state follows the existing destination FD/path policy.
static BOOL shdw_copyfile_state_endpoint_restricted(copyfile_state_t state, uint32_t fnFlag, uint32_t fdFlag) {
    if(state) {
        const char* fn = NULL;
        if(copyfile_state_get(state, fnFlag, (void*)&fn) == 0 && fn && fn[0]) {
            return [_shadow isCPathRestricted:fn];
        }
        int fd = -1;
        if(copyfile_state_get(state, fdFlag, &fd) == 0 && fd >= 0) {
            return shdw_fd_path_restricted(fd);
        }
    }
    return NO;
}

static int (*original_copyfile)(const char* from, const char* to, copyfile_state_t state, copyfile_flags_t flags);
static int replaced_copyfile(const char* from, const char* to, copyfile_state_t state, copyfile_flags_t flags) {
    if(!isCallerExternal()) {
        return original_copyfile(from, to, state, flags);
    }

    if(shdw_copyfile_source_restricted(state, from, -1) ||
       (to && (shdw_path_is_external_hidden(to) || [_shadow isCPathRestricted:to])) ||
       shdw_copyfile_state_endpoint_restricted(state, COPYFILE_STATE_DST_FILENAME, COPYFILE_STATE_DST_FD)) {
        errno = ENOENT;
        return -1;
    }

    return original_copyfile(from, to, state, flags);
}

static int (*original_fcopyfile)(int from_fd, int to_fd, copyfile_state_t state, copyfile_flags_t flags);
static int replaced_fcopyfile(int from_fd, int to_fd, copyfile_state_t state, copyfile_flags_t flags) {
    if(!isCallerExternal()) {
        return original_fcopyfile(from_fd, to_fd, state, flags);
    }

    if(shdw_copyfile_source_restricted(state, NULL, from_fd) ||
       shdw_fd_path_restricted(to_fd) ||
       shdw_copyfile_state_endpoint_restricted(state, COPYFILE_STATE_DST_FILENAME, COPYFILE_STATE_DST_FD)) {
        errno = ENOENT;
        return -1;
    }

    return original_fcopyfile(from_fd, to_fd, state, flags);
}


static int (*original_clonefile)(const char* src, const char* dst, uint32_t flags);
static int replaced_clonefile(const char* src, const char* dst, uint32_t flags) {
    if(!isCallerExternal()) {
        return original_clonefile(src, dst, flags);
    }

    // Both halves (following — a clone materialises the source target, so an
    // alias names its target here): closes the EXDEV/ENOENT oracle the kernel
    // reports when a hidden clone reaches it (hidden EXDEV vs absent ENOENT).
    if(src && (shdw_path_is_external_hidden(src) || [_shadow isCPathRestricted:src])) {
        errno = ENOENT;
        return -1;
    }
    int length = shdw_at_create_path_length(AT_FDCWD, dst);
    if(length < 0) return original_clonefile(src, "", flags);
    if(!length && dst &&
       (shdw_path_is_external_hidden(dst) || [_shadow isCPathRestricted:dst])) {
        errno = ENOENT;
        return -1;
    }

    return original_clonefile(src, dst, flags);
}

static int (*original_clonefileat)(int src_dirfd, const char* src, int dst_dirfd, const char* dst, uint32_t flags);
static int replaced_clonefileat(int src_dirfd, const char* src, int dst_dirfd, const char* dst, uint32_t flags) {
    if(!isCallerExternal()) {
        return original_clonefileat(src_dirfd, src, dst_dirfd, dst, flags);
    }

    // Both path arguments are resolved against their own dirfd (linkat pattern).
    if(shdw_at_path_denied(src_dirfd, src))
        return -1;
    int length = shdw_at_create_path_length(dst_dirfd, dst);
    if(length < 0)
        return original_clonefileat(src_dirfd, src, dst && dst[0] == '/' ? AT_FDCWD : dst_dirfd, "", flags);
    if(!length && shdw_at_path_denied(dst_dirfd, dst)) {
        return -1;
    }

    return original_clonefileat(src_dirfd, src, dst_dirfd, dst, flags);
}

static int (*original_fclonefileat)(int srcfd, int dst_dirfd, const char* dst, uint32_t flags);
static int replaced_fclonefileat(int srcfd, int dst_dirfd, const char* dst, uint32_t flags) {
    if(!isCallerExternal()) {
        return original_fclonefileat(srcfd, dst_dirfd, dst, flags);
    }

    if(shdw_fd_visible_path_restricted(srcfd)) {
        errno = ENOENT;
        return -1;
    }

    int length = shdw_at_create_path_length(dst_dirfd, dst);
    if(length < 0)
        return original_fclonefileat(srcfd, dst && dst[0] == '/' ? AT_FDCWD : dst_dirfd, "", flags);
    if(!length && shdw_at_path_denied(dst_dirfd, dst)) {
        return -1;
    }

    return original_fclonefileat(srcfd, dst_dirfd, dst, flags);
}

static int (*original_rmdir)(const char* pathname);
static int replaced_rmdir(const char* pathname) {
    if(!isCallerExternal() || !shdw_remove_path_denied(pathname)) {
        return original_rmdir(pathname);
    }

    errno = ENOENT;
    return -1;
}

static long (*original_pathconf)(const char* pathname, int name);
static long replaced_pathconf(const char* pathname, int name) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        return original_pathconf(pathname, name);
    }

    errno = ENOENT;
    return -1;
}

static long (*original_fpathconf)(int fd, int name);
static long replaced_fpathconf(int fd, int name) {
    if(!isCallerExternal()) {
        return original_fpathconf(fd, name);
    }
    
    if(shdw_fd_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }

    return original_fpathconf(fd, name);
}

static int (*original_utimes)(const char* pathname, const struct timeval times[2]);
static int replaced_utimes(const char* pathname, const struct timeval times[2]) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        return original_utimes(pathname, times);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_utime)(const char* pathname, const struct utimbuf* times);
static int replaced_utime(const char* pathname, const struct utimbuf* times) {
    if(!isCallerExternal() || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        return original_utime(pathname, times);
    }

    errno = ENOENT;
    return -1;
}

static int (*original_futimes)(int fd, const struct timeval times[2]);
static int replaced_futimes(int fd, const struct timeval times[2]) {
    if(!isCallerExternal()) {
        return original_futimes(fd, times);
    }
    
    if(shdw_fd_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }

    return original_futimes(fd, times);
}

static int (*original_getdirentries64)(int fd, char* buf, int nbytes, long* basep);
static int replaced_getdirentries64(int fd, char* buf, int nbytes, long* basep) {
    BOOL ext = isCallerExternal();
    int result = original_getdirentries64(fd, buf, nbytes, basep);
    int result_errno = errno;
    if(ext && result > 0 && buf) {
        char dir[PATH_MAX];
        if(fcntl(fd, F_GETPATH, dir) == -1) {
            errno = result_errno;
            return result;
        }
        if(shdw_path_is_main_bundle_exempt(dir)) {
            errno = result_errno;
            return result;
        }

        for(;;) {
            int filtered = (int) shdw_dirents_filtered(buf, result, dir, NO);
            errno = result_errno;
            if(filtered > 0) {
                return filtered;
            }
            if(result <= 0) {
                return result;
            }
            // A batch whose entries were all hidden is not end-of-directory:
            // fetch the next kernel batch so later visible entries survive.
            result = original_getdirentries64(fd, buf, nbytes, basep);
            result_errno = errno;
            if(result <= 0) {
                return result;
            }
        }
    }
    errno = result_errno;
    return result;
}
// Private/path-returning metadata APIs that bypass the public stat/open hooks
// through libc-internal direct bindings: same external-hidden/ruleset policy
// (own bundle exempt) as the public surfaces they mirror.
typedef int (*shdw_statx_fn)(const char*, struct stat*, filesec_t);
static int shdw_statx_policy(shdw_statx_fn original, const char* pathname, struct stat* buf, filesec_t fsec, BOOL nofollow, BOOL ext) {
    if(!ext || shdw_at_path_bundle_exempt(AT_FDCWD, pathname)) {
        return original(pathname, buf, fsec);
    }
    if(nofollow ? shdw_at_path_denied_nofollow(AT_FDCWD, pathname)
                : shdw_at_path_denied(AT_FDCWD, pathname)) {
        return -1;
    }
    return original(pathname, buf, fsec);
}
static int (*original_statx_np)(const char*, struct stat*, filesec_t);
static int replaced_statx_np(const char* pathname, struct stat* buf, filesec_t fsec) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "statx_np", ext);
    return shdw_statx_policy(original_statx_np, pathname, buf, fsec, NO, ext);
}
static int (*original_lstatx_np)(const char*, struct stat*, filesec_t);
static int replaced_lstatx_np(const char* pathname, struct stat* buf, filesec_t fsec) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "lstatx_np", ext);
    return shdw_statx_policy(original_lstatx_np, pathname, buf, fsec, YES, ext);
}
static int (*original_fstatx_np)(int, struct stat*, filesec_t);
static int replaced_fstatx_np(int fd, struct stat* buf, filesec_t fsec) {
    if(isCallerExternal() && shdw_fd_visible_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }
    return original_fstatx_np(fd, buf, fsec);
}

static int (*original_dirstat_np)(const char*, int, void*, size_t);
static int replaced_dirstat_np(const char* pathname, int flags, void* ds, size_t ds_size) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "dirstat_np", ext);
    if(ext && !shdw_at_path_bundle_exempt(AT_FDCWD, pathname) &&
       shdw_at_path_denied(AT_FDCWD, pathname)) {
        return -1;
    }
    return original_dirstat_np(pathname, flags, ds, ds_size);
}
static int (*original_dirstatat_np)(int, const char*, int, void*, size_t);
static int replaced_dirstatat_np(int dirfd, const char* pathname, int flags, void* ds, size_t ds_size) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "dirstatat_np", ext);
    if(ext && !shdw_at_path_bundle_exempt(dirfd, pathname) &&
       shdw_at_path_denied(dirfd, pathname)) {
        return -1;
    }
    return original_dirstatat_np(dirfd, pathname, flags, ds, ds_size);
}

static ssize_t shdw_fsgetpath_finish(char* buf, size_t buflen, ssize_t result) {
    if(result < 0 || !buf || buflen == 0) {
        return result;
    }
    size_t len = (size_t) result;
    if(len > buflen) {
        len = buflen;
    }
    if(len > 0 && strnlen(buf, len) < len && shdw_returned_path_hidden(buf)) {
        memset(buf, 0, len);
        errno = ENOENT;
        return -1;
    }
    return result;
}
static ssize_t (*original_fsgetpath)(char*, size_t, fsid_t*, uint64_t);
static ssize_t replaced_fsgetpath(char* buf, size_t buflen, fsid_t* fsid, uint64_t objid) {
    if(!isCallerExternal()) {
        return original_fsgetpath(buf, buflen, fsid, objid);
    }
    return shdw_fsgetpath_finish(buf, buflen, original_fsgetpath(buf, buflen, fsid, objid));
}
static ssize_t (*original_fsgetpath_ext)(char*, size_t, fsid_t*, uint64_t, uint32_t);
static ssize_t replaced_fsgetpath_ext(char* buf, size_t buflen, fsid_t* fsid, uint64_t objid, uint32_t options) {
    if(!isCallerExternal()) {
        return original_fsgetpath_ext(buf, buflen, fsid, objid, options);
    }
    return shdw_fsgetpath_finish(buf, buflen,
        original_fsgetpath_ext(buf, buflen, fsid, objid, options));
}

static errno_t (*original_realpath_np)(int, char*);
static errno_t replaced_realpath_np(int fd, char* buff) {
    if(!isCallerExternal() || !buff) {
        return original_realpath_np(fd, buff);
    }
    errno_t err = original_realpath_np(fd, buff);
    if(err) {
        return err;
    }
    size_t len = strnlen(buff, PATH_MAX);
    if(len < PATH_MAX && shdw_returned_path_hidden(buff)) {
        memset(buff, 0, len + 1);
        errno = ENOENT;
        return ENOENT;
    }
    return 0;
}

// Per-row install behavior that used to live in separate symbol-name lists.
enum {
    SHDW_HOOK_FALLBACK_REBIND = 1 << 0, // inline refusal -> rebind existing imports
    SHDW_HOOK_PROC_LIST_REBIND = 1 << 1, // libproc/kevent import-slot fallback
};

// NULL-original continuations (wait family): table rows point at these cells,
// the replacements read them per call.
static void* shdw_wait_continuations[4];

// Shared descriptor metadata for installation and symbol lookup.
typedef struct {
    const char* symbol;     // dlsym name (C identifier, unmangled)
    void* replacement;      // the hook replacement
    void** original;        // original-slot out pointer (NULL = TU-local cell, see below)
    uint32_t installGroups; // bitmask: hooked when one of these groups installs
    uint32_t verifyGroups;  // required-export group mask (zero for optional exports)
    uint32_t flags;         // SHDW_HOOK_* install behavior
    void** continuation;    // NULL-original continuation cell (wait family)
} shdw_hook_desc_t;

#define LIBC   SHADW_HOOK_GROUP_LIBC
#define ENVVAR SHADW_HOOK_GROUP_ENVVAR
#define LOW    SHADW_HOOK_GROUP_LOWLEVEL
#define ANTIDBG SHADW_HOOK_GROUP_ANTIDEBUG
#define METADATA SHADW_HOOK_GROUP_FEATURE_METADATA

static const shdw_hook_desc_t shdw_libc_hooks[] = {
    // The narrow metadata feature owns these overlap symbols through the rebind lane.
    // Installing them again through libc would replace their predecessor with
    // an already-live entry hook and recurse.
    { "access",                 (void*)&replaced_access,                   (void**)&original_access,                   METADATA, METADATA },
    // Extended-access family: accessx_np and the exported __access_extended
    // syscall stub (dlsym-resolvable). The iOS-15 shared-cache inline patch
    // can be refused; the import-slot rebind fallback plus the dlsym symbol
    // policy keep both the direct and the dlsym lanes on the replacement.
    { "accessx_np",             (void*)&replaced_accessx_np,               (void**)&original_accessx_np,               LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "__access_extended",      (void*)&replaced_access_extended,          (void**)&original_access_extended,          LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "chmodx_np",              (void*)&replaced_chmodx_np,                (void**)&original_chmodx_np,                LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "mkdirx_np",              (void*)&replaced_mkdirx_np,                (void**)&original_mkdirx_np,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "mkfifox_np",             (void*)&replaced_mkfifox_np,               (void**)&original_mkfifox_np,               LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "chdir",                  (void*)&replaced_chdir,                    (void**)&original_chdir,                    LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "chroot",                 (void*)&replaced_chroot,                   (void**)&original_chroot,                   LIBC,   LIBC },
    { "exchangedata",             (void*)&replaced_exchangedata,             (void**)&original_exchangedata,             LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "creat",                  (void*)&replaced_creat,                    (void**)&original_creat,                    LIBC,   LIBC },
    { "statfs",                 (void*)&replaced_statfs,                   (void**)&original_statfs,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fstatfs",                (void*)&replaced_fstatfs,                  (void**)&original_fstatfs,                  LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "statvfs",                (void*)&replaced_statvfs,                  (void**)&original_statvfs,                  LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fstatvfs",               (void*)&replaced_fstatvfs,                 (void**)&original_fstatvfs,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "stat",                   (void*)&replaced_stat,                     (void**)&original_stat,                     METADATA, METADATA },
    { "lstat",                  (void*)&replaced_lstat,                    (void**)&original_lstat,                    METADATA, METADATA },
    { "statx_np",               (void*)&replaced_statx_np,                 (void**)&original_statx_np,                 LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "lstatx_np",              (void*)&replaced_lstatx_np,                (void**)&original_lstatx_np,                LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "fstatx_np",              (void*)&replaced_fstatx_np,                (void**)&original_fstatx_np,                LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "dirstat_np",             (void*)&replaced_dirstat_np,               (void**)&original_dirstat_np,               LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "dirstatat_np",           (void*)&replaced_dirstatat_np,             (void**)&original_dirstatat_np,             LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "faccessat",              (void*)&replaced_faccessat,                (void**)&original_faccessat,                METADATA, METADATA },
    { "readdir_r",              (void*)&replaced_readdir_r,                (void**)&original_readdir_r,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "readdir",                (void*)&replaced_readdir,                  (void**)&original_readdir,                  LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "__getdirentries64",      (void*)&replaced_getdirentries64,           (void**)&original_getdirentries64,           LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fopen",                  (void*)&replaced_fopen,                    (void**)&original_fopen,                    METADATA, METADATA },
    { "fopen$DARWIN_EXTSN",     (void*)&replaced_fopen_extsn,              (void**)&original_fopen_extsn,              METADATA, METADATA },
    { "freopen",                (void*)&replaced_freopen,                  (void**)&original_freopen,                  LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "realpath",               (void*)&replaced_realpath,                 (void**)&original_realpath,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    // 64-bit callers bind the __DARWIN_EXTSN alias: the SDK maps realpath()
    // to realpath$DARWIN_EXTSN on arm64, so the legacy row alone leaves the
    // measured call path stock. Same policy body, own continuation cell.
    { "realpath$DARWIN_EXTSN",  (void*)&replaced_realpath_extsn,           (void**)&original_realpath_extsn,           LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "readlink",               (void*)&replaced_readlink,                 (void**)&original_readlink,                 METADATA, METADATA },
    { "readlinkat",             (void*)&replaced_readlinkat,               (void**)&original_readlinkat,               METADATA, METADATA },
    { "freadlink",              (void*)&replaced_freadlink,                (void**)&original_freadlink,                LIBC,   0 },   // iOS 16+ export; SYS_freadlink on 15.6 floor
    { "link",                   (void*)&replaced_link,                     (void**)&original_link,                     LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "getmntinfo",             (void*)&replaced_getmntinfo,               (void**)&original_getmntinfo,               LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "getattrlist",            (void*)&replaced_getattrlist,              (void**)&original_getattrlist,              LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fs_snapshot_list",       (void*)&replaced_fs_snapshot_list,         (void**)&original_fs_snapshot_list,         LIBC,   LIBC },
    { "getxattr",               (void*)&replaced_getxattr,                 (void**)&original_getxattr,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "listxattr",              (void*)&replaced_listxattr,                (void**)&original_listxattr,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "setxattr",               (void*)&replaced_setxattr,                 (void**)&original_setxattr,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "removexattr",            (void*)&replaced_removexattr,              (void**)&original_removexattr,              LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fgetxattr",              (void*)&replaced_fgetxattr,                (void**)&original_fgetxattr,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "flistxattr",             (void*)&replaced_flistxattr,               (void**)&original_flistxattr,               LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fsetxattr",              (void*)&replaced_fsetxattr,                (void**)&original_fsetxattr,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fremovexattr",           (void*)&replaced_fremovexattr,             (void**)&original_fremovexattr,             LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fgetattrlist",           (void*)&replaced_fgetattrlist,             (void**)&original_fgetattrlist,             LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "getattrlistat",          (void*)&replaced_getattrlistat,            (void**)&original_getattrlistat,            LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "setattrlist",            (void*)&replaced_setattrlist,              (void**)&original_setattrlist,              LIBC,   0 },
    { "setattrlistat",          (void*)&replaced_setattrlistat,            (void**)&original_setattrlistat,            LIBC,   0 },
    { "getattrlistbulk",        (void*)&replaced_getattrlistbulk,          (void**)&original_getattrlistbulk,          LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "symlink",                (void*)&replaced_symlink,                  (void**)&original_symlink,                  LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "rename",                 (void*)&replaced_rename,                   (void**)&original_rename,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "remove",                 (void*)&replaced_remove,                   (void**)&original_remove,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "unlink",                 (void*)&replaced_unlink,                   (void**)&original_unlink,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "unlinkat",               (void*)&replaced_unlinkat,                 (void**)&original_unlinkat,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "linkat",                 (void*)&replaced_linkat,                   (void**)&original_linkat,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "symlinkat",              (void*)&replaced_symlinkat,                (void**)&original_symlinkat,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "renameat",               (void*)&replaced_renameat,                 (void**)&original_renameat,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "renamex_np",             (void*)&replaced_renamex_np,               (void**)&original_renamex_np,               LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "renameatx_np",           (void*)&replaced_renameatx_np,             (void**)&original_renameatx_np,             LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "mkdirat",                (void*)&replaced_mkdirat,                  (void**)&original_mkdirat,                  LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fchmodat",               (void*)&replaced_fchmodat,                 (void**)&original_fchmodat,                 LIBC,   LIBC },
    { "fchownat",               (void*)&replaced_fchownat,                 (void**)&original_fchownat,                 LIBC,   0 },
    { "rmdir",                  (void*)&replaced_rmdir,                    (void**)&original_rmdir,                    LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "pathconf",               (void*)&replaced_pathconf,                 (void**)&original_pathconf,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fpathconf",              (void*)&replaced_fpathconf,                (void**)&original_fpathconf,                LIBC,   LIBC },
    { "utimes",                 (void*)&replaced_utimes,                   (void**)&original_utimes,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "utime",                  (void*)&replaced_utime,                    (void**)&original_utime,                    LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "futimes",                (void*)&replaced_futimes,                  (void**)&original_futimes,                  LIBC,   LIBC },
    { "fchdir",                 (void*)&replaced_fchdir,                   (void**)&original_fchdir,                   LIBC,   LIBC },
    // Phase 1 mutators: plain-path deny ENOENT (rmdir contract), fd deny
    // EBADF (futimes contract). All present since the 15.6 floor.
    { "mkdir",                  (void*)&replaced_mkdir,                    (void**)&original_mkdir,                    LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "chmod",                  (void*)&replaced_chmod,                    (void**)&original_chmod,                    LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "lchmod",                 (void*)&replaced_lchmod,                   (void**)&original_lchmod,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fchmod",                 (void*)&replaced_fchmod,                   (void**)&original_fchmod,                   LIBC,   LIBC },
    { "chown",                  (void*)&replaced_chown,                    (void**)&original_chown,                    LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "lchown",                 (void*)&replaced_lchown,                   (void**)&original_lchown,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fchown",                 (void*)&replaced_fchown,                   (void**)&original_fchown,                   LIBC,   LIBC },
    { "mknod",                  (void*)&replaced_mknod,                    (void**)&original_mknod,                    LIBC,   LIBC },
    { "mkfifo",                 (void*)&replaced_mkfifo,                   (void**)&original_mkfifo,                   LIBC,   LIBC },
    { "truncate",               (void*)&replaced_truncate,                 (void**)&original_truncate,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "ftruncate",              (void*)&replaced_ftruncate,                (void**)&original_ftruncate,               LIBC,   LIBC },
    { "chflags",                (void*)&replaced_chflags,                  (void**)&original_chflags,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "lchflags",               (void*)&replaced_lchflags,                 (void**)&original_lchflags,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fchflags",               (void*)&replaced_fchflags,                 (void**)&original_fchflags,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "futimens",               (void*)&replaced_futimens,                 (void**)&original_futimens,                LIBC,   LIBC },
    { "lutimes",                (void*)&replaced_lutimes,                  (void**)&original_lutimes,                 LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    // Phase 2 copy/clone: dual-endpoint (src+dst) classification. Present
    // since the 15.6 floor; fd/state resolution fails open.
    { "copyfile",               (void*)&replaced_copyfile,                (void**)&original_copyfile,               LIBC,   LIBC },
    { "fcopyfile",              (void*)&replaced_fcopyfile,               (void**)&original_fcopyfile,              LIBC,   LIBC },
    { "clonefile",              (void*)&replaced_clonefile,               (void**)&original_clonefile,              LIBC,   LIBC },
    { "clonefileat",            (void*)&replaced_clonefileat,             (void**)&original_clonefileat,            LIBC,   LIBC },
    { "fclonefileat",           (void*)&replaced_fclonefileat,            (void**)&original_fclonefileat,           LIBC,   LIBC },
    // Phase 3 dir-enum conveniences: post-success output filters over the
    // already-filtered readdir/getdirentries64 substrate. globfree is a
    // pass-through for dlsym-policy agreement (no realloc in the filter).
    { "scandir",                (void*)&replaced_scandir,                 (void**)&original_scandir,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
#ifdef __BLOCKS__
    { "scandir_b",              (void*)&replaced_scandir_b,               (void**)&original_scandir_b,              LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
#endif
    { "glob",                   (void*)&replaced_glob,                    (void**)&original_glob,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "globfree",               (void*)&replaced_globfree,                (void**)&original_globfree,               LIBC,   0 },
#ifdef __BLOCKS__
    { "glob_b",                 (void*)&replaced_glob_b,                  (void**)&original_glob_b,                 LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
#endif
    { "fts_open",               (void*)&replaced_fts_open,                (void**)&original_fts_open,               LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fts_read",               (void*)&replaced_fts_read,                (void**)&original_fts_read,               LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fts_children",           (void*)&replaced_fts_children,            (void**)&original_fts_children,           LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "fts_close",              (void*)&replaced_fts_close,               (void**)&original_fts_close,              LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "ftw",                    (void*)&replaced_ftw,                     (void**)&original_ftw,                    LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "nftw",                   (void*)&replaced_nftw,                    (void**)&original_nftw,                   LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "__readdir_unlocked",     (void*)&replaced___readdir_unlocked,     (void**)&original___readdir_unlocked,     LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    // Phase 4 CFPreferences: same suite gate as NSUserDefaults (predicate
    // lives in AppEnvironment.x). Reads denied, sync fails closed, writes
    // pass through (unobservable).
    { "CFPreferencesCopyAppValue", (void*)&replaced_CFPreferencesCopyAppValue, (void**)&original_CFPreferencesCopyAppValue, LIBC, LIBC },
    { "CFPreferencesCopyValue", (void*)&replaced_CFPreferencesCopyValue, (void**)&original_CFPreferencesCopyValue, LIBC, LIBC },
    { "CFPreferencesCopyMultiple", (void*)&replaced_CFPreferencesCopyMultiple, (void**)&original_CFPreferencesCopyMultiple, LIBC, LIBC },
    { "CFPreferencesAppSynchronize", (void*)&replaced_CFPreferencesAppSynchronize, (void**)&original_CFPreferencesAppSynchronize, LIBC, 0 },
    { "getfsstat",              (void*)&replaced_getfsstat,                (void**)&original_getfsstat,                LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fsgetpath",              (void*)&replaced_fsgetpath,                (void**)&original_fsgetpath,                LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "fsgetpath_ext",          (void*)&replaced_fsgetpath_ext,            (void**)&original_fsgetpath_ext,            LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "realpath_np",            (void*)&replaced_realpath_np,              (void**)&original_realpath_np,              LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},
    { "fstat",                  (void*)&replaced_fstat,                    (void**)&original_fstat,                    LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    { "fstatat",                (void*)&replaced_fstatat,                  (void**)&original_fstatat,                  LIBC,   LIBC, SHDW_HOOK_FALLBACK_REBIND},
    // installed-only (verification excluded, matching the old code's exempt lists)
    { "utimensat",              (void*)&replaced_utimensat,                (void**)&original_utimensat,                LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},   // iOS 11+ gate: dlsym is the availability check
    { "getmntinfo_r_np",        (void*)&shdw_replaced_getmntinfo_r_np,     (void**)&original_getmntinfo_r_np,          LIBC,   0, SHDW_HOOK_FALLBACK_REBIND},   // iOS 16+ export
    { "mkfifoat",               (void*)&replaced_mkfifoat,                 (void**)&original_mkfifoat,                 LIBC,   0 },   // iOS 16+ export
    { "mknodat",                (void*)&replaced_mknodat,                  (void**)&original_mknodat,                  LIBC,   0 },   // iOS 16+ export

    // envvar group
    { "getenv",                 (void*)&replaced_getenv,                   (void**)&original_getenv,                   ENVVAR, ENVVAR },

    // lowlevel group
    { "open",                   (void*)&replaced_open,                     (void**)&original_open,                     LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "openat",                 (void*)&replaced_openat,                   (void**)&original_openat,                   LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "open_with_subsystem",    (void*)&replaced_open_with_subsystem,      (void**)&original_open_with_subsystem,      LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "openx_np",               (void*)&replaced_openx_np,                 (void**)&original_openx_np,                 LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "open$NOCANCEL",          (void*)&replaced_open_dollar_nocancel,     (void**)&original_open_dollar_nocancel,     LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "openat$NOCANCEL",        (void*)&replaced_openat_dollar_nocancel,   (void**)&original_openat_dollar_nocancel,   LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "opendir",                (void*)&replaced_opendir,                  (void**)&original_opendir,                  LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__opendir2",             (void*)&replaced___opendir2,               (void**)&original___opendir2,               LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "open_dprotected_np",     (void*)&replaced_open_dprotected_np,       (void**)&original_open_dprotected_np,       LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "openat_dprotected_np",   (void*)&replaced_openat_dprotected_np,     (void**)&original_openat_dprotected_np,     LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "openat_authenticated_np",(void*)&replaced_openat_authenticated_np,  (void**)&original_openat_authenticated_np,  LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "guarded_open_np",        (void*)&replaced_guarded_open_np,        (void**)&original_guarded_open_np,        LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "__guarded_open_np",      (void*)&replaced___guarded_open_np,      (void**)&original___guarded_open_np,      LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "guarded_open_dprotected_np",(void*)&replaced_guarded_open_dprotected_np,(void**)&original_guarded_open_dprotected_np,LOW,  0, SHDW_HOOK_FALLBACK_REBIND},
    { "__guarded_open_dprotected_np",(void*)&replaced___guarded_open_dprotected_np,(void**)&original___guarded_open_dprotected_np,LOW,  LOW, SHDW_HOOK_FALLBACK_REBIND},
    // Exported double-underscore raw syscall stubs: distinct shared-cache
    // entrypoints resolved by dlsym and linked imports. Fixed-ABI wrappers
    // share the public path/write policy; LOW verify skips the single-
    // underscore dladdr identity check that rejects the double-underscore
    // export names, and the rebind fallback keeps iOS-15 import slots on the
    // replacement when an inline entry patch is refused.
    { "__open",                 (void*)&replaced___open,                  (void**)&original___open,                   LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__open_nocancel",        (void*)&replaced___open_nocancel,         (void**)&original___open_nocancel,          LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__openat",               (void*)&replaced___openat,                (void**)&original___openat,                 LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__openat_nocancel",      (void*)&replaced___openat_nocancel,       (void**)&original___openat_nocancel,        LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__open_dprotected_np",   (void*)&replaced___open_dprotected_np,    (void**)&original___open_dprotected_np,     LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__open_extended",        (void*)&replaced___open_extended,         (void**)&original___open_extended,          LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__stat_extended",        (void*)&replaced___stat_extended,         (void**)&original___stat_extended,          LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__lstat_extended",       (void*)&replaced___lstat_extended,        (void**)&original___lstat_extended,         LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__stat64_extended",      (void*)&replaced___stat64_extended,       (void**)&original___stat64_extended,        LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__lstat64_extended",     (void*)&replaced___lstat64_extended,      (void**)&original___lstat64_extended,       LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__fstat_extended",       (void*)&replaced___fstat_extended,        (void**)&original___fstat_extended,         LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__fstat64_extended",     (void*)&replaced___fstat64_extended,      (void**)&original___fstat64_extended,       LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__getattrlist",          (void*)&replaced___getattrlist,           (void**)&original___getattrlist,            LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    // Exported libSystem mutation stubs: shared-cache entrypoints distinct
    // from the public wrappers. Each submits "" for an external hidden or
    // ruleset-restricted path so the kernel's own argument validation and
    // absent-path errno stay identical; benign paths forward untouched.
    { "__chmod",                (void*)&replaced___chmod,                 (void**)&original___chmod,                  LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__chmod_extended",       (void*)&replaced___chmod_extended,        (void**)&original___chmod_extended,         LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__mkdir_extended",       (void*)&replaced___mkdir_extended,        (void**)&original___mkdir_extended,         LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__mkfifo_extended",      (void*)&replaced___mkfifo_extended,       (void**)&original___mkfifo_extended,        LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__lchown",               (void*)&replaced___lchown,                (void**)&original___lchown,                 LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__setattrlist",          (void*)&replaced___setattrlist,           (void**)&original___setattrlist,            LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__pthread_chdir",        (void*)&replaced___pthread_chdir,         (void**)&original___pthread_chdir,          LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__rename",               (void*)&replaced___rename,                (void**)&original___rename,                 LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__renameat",             (void*)&replaced___renameat,              (void**)&original___renameat,               LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__renameatx_np",         (void*)&replaced___renameatx_np,          (void**)&original___renameatx_np,           LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__rmdir",                (void*)&replaced___rmdir,                 (void**)&original___rmdir,                  LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__unlink",               (void*)&replaced___unlink,                (void**)&original___unlink,                 LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__unlinkat",             (void*)&replaced___unlinkat,              (void**)&original___unlinkat,               LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    // libremovefile's public entrypoints share the stub policy. removefile
    // precedes removefileat (its continuation is used by both); removefileat
    // is absent on older releases.
    { "removefile",             (void*)&replaced_removefile,              (void**)&original_removefile,               LOW,    LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "removefileat",           (void*)&replaced_removefileat,            (void**)&original_removefileat,             LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "__removefile_tree_walker",(void*)&replaced___removefile_tree_walker,(void**)&original___removefile_tree_walker,LOW,   LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__removefile_tree_walker_slim",(void*)&replaced___removefile_tree_walker_slim,(void**)&original___removefile_tree_walker_slim,LOW,LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__removefile_rename_unlink",(void*)&replaced___removefile_rename_unlink,(void**)&original___removefile_rename_unlink,LOW,LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "__removefile_sunlink",   (void*)&replaced___removefile_sunlink,    (void**)&original___removefile_sunlink,     LOW,   LOW, SHDW_HOOK_FALLBACK_REBIND},
    { "stat64",                 (void*)&replaced_stat64,                   (void**)&original_stat64,                   LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "lstat64",                (void*)&replaced_lstat64,                  (void**)&original_lstat64,                  LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "fstat64",                (void*)&replaced_fstat64,                  (void**)&original_fstat64,                  LOW,    0, SHDW_HOOK_FALLBACK_REBIND},
    { "fstatat64",              (void*)&replaced_fstatat64,                (void**)&original_fstatat64,                LOW,    0, SHDW_HOOK_FALLBACK_REBIND},

    // antidebugging group
    { "ptrace",                 (void*)&replaced_ptrace,                   (void**)&original_ptrace,                   ANTIDBG,  ANTIDBG },
    { "sysctl",                 (void*)&replaced_sysctl,                   (void**)&original_sysctl,                   ANTIDBG,  ANTIDBG },
    { "getppid",                (void*)&replaced_getppid,                  (void**)&original_getppid,                  ANTIDBG,  ANTIDBG },
    { "getuid",                 (void*)&replaced_getuid,                   (void**)&original_getuid,                   ANTIDBG,  ANTIDBG },
    { "geteuid",                (void*)&replaced_geteuid,                 (void**)&original_geteuid,                 ANTIDBG,  ANTIDBG },
    { "getgid",                 (void*)&replaced_getgid,                   (void**)&original_getgid,                   ANTIDBG,  ANTIDBG },
    { "getegid",                (void*)&replaced_getegid,                 (void**)&original_getegid,                 ANTIDBG,  ANTIDBG },
    { "issetugid",              (void*)&replaced_issetugid,                (void**)&original_issetugid,                ANTIDBG,  ANTIDBG },
    { "getrusage",              (void*)&replaced_getrusage,                (void**)&original_getrusage,                ANTIDBG,  ANTIDBG },
    // wait family: rusage/siginfo out-param zeroing (matches getrusage
    // above). waitpid is a pure pass-through for dlsym-policy agreement
    // (no resource out-param to sanitize); installed, never verified.
    // wait4/wait3/waitid have no original cell (outOldPtr NULL): only the
    // out-param is sanitized post-success, never forwarded — same pattern
    // as the execle/execlp/execl/execv sandbox rows.
    { "wait4",                  (void*)&replaced_wait4,                    NULL,                                         ANTIDBG,  0, 0, &shdw_wait_continuations[0]},
    { "waitpid",                (void*)&replaced_waitpid,                  NULL,                                         ANTIDBG,  0, 0, &shdw_wait_continuations[1]},
    { "wait3",                  (void*)&replaced_wait3,                    NULL,                                         ANTIDBG,  0, 0, &shdw_wait_continuations[2]},
    { "waitid",                 (void*)&replaced_waitid,                   NULL,                                         ANTIDBG,  0, 0, &shdw_wait_continuations[3]},
    { "getrlimit",              (void*)&replaced_getrlimit,                (void**)&original_getrlimit,                ANTIDBG,  ANTIDBG },
    { "proc_listpids",          (void*)&replaced_proc_listpids,            (void**)&original_proc_listpids,            ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    { "proc_listallpids",       (void*)&replaced_proc_listallpids,         (void**)&original_proc_listallpids,         ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    { "proc_pidinfo",           (void*)&replaced_proc_pidinfo,             (void**)&original_proc_pidinfo,             ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    { "proc_pidfdinfo",         (void*)&replaced_proc_pidfdinfo,           (void**)&original_proc_pidfdinfo,           ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    { "proc_pidfileportinfo",   (void*)&replaced_proc_pidfileportinfo,     (void**)&original_proc_pidfileportinfo,     ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    { "proc_name",              (void*)&replaced_proc_name,                (void**)&original_proc_name,                ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    { "proc_listpidspath",      (void*)&replaced_proc_listpidspath,        (void**)&original_proc_listpidspath,        ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    { "proc_regionfilename",    (void*)&replaced_proc_regionfilename,      (void**)&original_proc_regionfilename,      ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    { "proc_pidpath",           (void*)&replaced_proc_pidpath,             (void**)&original_proc_pidpath,             ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    { "proc_pidpath_audittoken",(void*)&replaced_proc_pidpath_audittoken,  (void**)&original_proc_pidpath_audittoken,  ANTIDBG,  0, SHDW_HOOK_PROC_LIST_REBIND},
    // Phase 4: kill(pid, 0) liveness probe — ESRCH agrees with filtered lists.
    { "kill",                   (void*)&replaced_kill,                     (void**)&original_kill,                     ANTIDBG,  ANTIDBG },
    // Phase 4: kevent EVFILT_PROC registration liveness probe — same ESRCH
    // dead-shape discipline as kill (see libc_antidebugging.x).
    { "kevent",                 (void*)&replaced_kevent,                   (void**)&original_kevent,                   ANTIDBG,  ANTIDBG, SHDW_HOOK_PROC_LIST_REBIND},
    // kevent64 twin — same EVFILT_PROC ESRCH policy (see libc_antidebugging.x).
    { "kevent64",               (void*)&replaced_kevent64,                 (void**)&original_kevent64,                 ANTIDBG,  ANTIDBG, SHDW_HOOK_PROC_LIST_REBIND},
    // Phase 4 pass-throughs (dlsym-policy agreement only — bodies forward
    // untouched; see libc_antidebugging.x rationale per symbol).
    { "uname",                  (void*)&replaced_uname,                   (void**)&original_uname,                   ANTIDBG,  0 },
    { "getifaddrs",             (void*)&replaced_getifaddrs,              (void**)&original_getifaddrs,              ANTIDBG,  0 },
    { "ioctl",                  (void*)&replaced_ioctl,                   (void**)&original_ioctl,                   ANTIDBG,  0 },
};

#undef LIBC
#undef ENVVAR
#undef LOW
#undef ANTIDBG
#undef METADATA

// Fills a NULL-original row's continuation cell from the pre-hook dlsym at
// install (wait family). Defined below, next to the dlsym policy.
static void shdw_libc_resolve_null_original(const shdw_hook_desc_t* d,
                                            void* target);

// Import-slot fallback for the process-list surface (ANTIDEBUG group): an
// iOS 15 shared-cache entrypoint can fail the dladdr identity check or refuse
// the inline patch while its import slots still rebind fine — every caller
// reaches these symbols through an import or dlsym, so the rebind lane alone
// covers them. Keeps the verified export as the continuation so the
// replacement can always forward. No-op for any other symbol or group.
static void shdw_libc_rebind_proclist(SHDWHookSession* hooks,
                                      const shdw_hook_desc_t* d,
                                      uint32_t group, void* target) {
    if(group != SHADW_HOOK_GROUP_ANTIDEBUG || !d->original ||
       !(d->flags & SHDW_HOOK_PROC_LIST_REBIND)) {
        return;
    }

    [hooks hookRebindSymbol:[NSString stringWithUTF8String:d->symbol]
            withReplacement:d->replacement
                   outOldPtr:d->original];

    if(*d->original == NULL) {
        *d->original = target;
    }
}

// HookKit's classic-image rebind walks only indirect symbol-pointer sections
// (__la_symbol_ptr/__got); a saved file-scope pointer lives in a generic bind
// (__DATA_CONST,__const) and keeps the original address. After any rebind
// lane installs a symbol, rewrite those bind slots too so address-of-import
// callers route to the same replacement as dlsym and direct calls.
static void shdw_libc_rebind_classic_slots(const shdw_hook_desc_t* d) {
    if(!d || !d->original || !d->replacement || !*d->original) {
        return;
    }
    SHDWRebindClassicBindSlots(d->symbol, d->replacement, *d->original);
}

// realpath's 64-bit entrypoint is the __DARWIN_EXTSN alias (the SDK maps
// realpath() to realpath$DARWIN_EXTSN on arm64), while legacy/32-bit and
// dlsym binders use the realpath export. Some SDK revs publish both names at
// the SAME shared-cache address: patching that prologue twice would replace
// the first row's live entry hook (and its trampoline) behind a second
// entry, so the duplicate row must not call hookFunction — it rebinds its own
// import slots and continues through the first lane's continuation instead.
static BOOL shdw_libc_realpath_alias_duplicate(const shdw_hook_desc_t* d, void* target) {
    if(!d->symbol || strcmp(d->symbol, "realpath$DARWIN_EXTSN") != 0) {
        return NO;
    }
    void* legacy = dlsym(RTLD_DEFAULT, "realpath");
    return legacy && legacy == target;
}

void shdw_libc_install_group(SHDWHookSession* hooks, uint32_t group) {
    // Hook installs re-enter hooked libc functions: the backend's symbol
    // resolution (dyld image walk) and Foundation file APIs call
    // getppid/getrusage/sysctl/stat/fopen — which are themselves hooked by
    // this or earlier groups. Their replacements consult isCallerExternal()
    // and run the restriction engine, which during ctor-time install can
    // re-enter the installer or hit half-installed state (SIGSEGV at PC=0
    // observed on-device). Mark the install as an internal read so those
    // replacements short-circuit to their originals.
    [Shadow shdwEnterInternalRead];
    void *accessx_np_target = NULL;
    for(size_t i = 0; i < sizeof(shdw_libc_hooks) / sizeof(shdw_libc_hooks[0]); i++) {
        const shdw_hook_desc_t* d = &shdw_libc_hooks[i];

        if(!(d->installGroups & group)) {
            continue;
        }

        // Runtime-resolve; absent symbols skip cleanly. NULL-original
        // rows (wait family) resolve the same way — the target doubles as
        // their continuation (see shdw_libc_resolve_null_original).
        void* target = dlsym(RTLD_DEFAULT, d->symbol);

        if(!target) {
            continue;
        }
        if(strcmp(d->symbol, "accessx_np") == 0) {
            accessx_np_target = target;
        }

        if(!d->original) {
            // NULL-original rows (wait family): the pre-hook target is the
            // continuation. Captured BEFORE the dladdr alias check below
            // (which `continue`s past aliases without installing): an alias
            // that never installs must not leave a stale cell behind, and
            // resolving here keeps the cell in lockstep with the install.
            // The alias check still gates the hookFunction call per row —
            // wait4/waitpid/wait3/waitid are real exports, never aliases.
            shdw_libc_resolve_null_original(d, target);
        }

        // Optional compatibility exports may resolve to a modern alias
        // (stat64 -> stat) or an interior/private address. Installing a
        // second fishhook entry under the alias name can never match the
        // requested symbol and only reports a false backend failure.
        if(d->verifyGroups == 0) {
            Dl_info info;
            if(!dladdr(target, &info) || !info.dli_sname || info.dli_saddr != target) {
                shdw_libc_rebind_proclist(hooks, d, group, target);
                continue;
            }

            const char* resolved = info.dli_sname[0] == '_' ? info.dli_sname + 1 : info.dli_sname;
            if(strcmp(resolved, d->symbol) != 0) {
                shdw_libc_rebind_proclist(hooks, d, group, target);
                continue;
            }
        }

        if(strcmp(d->symbol, "__access_extended") == 0 &&
           accessx_np_target && accessx_np_target == target) {
            [hooks hookRebindSymbol:[NSString stringWithUTF8String:d->symbol]
                    withReplacement:d->replacement
                           outOldPtr:NULL];
            if(d->original) {
                *d->original = *original_accessx_np
                    ? (void *)*original_accessx_np : target;
            }
            shdw_libc_rebind_classic_slots(d);
            continue;
        }
        // getattrlist and __getattrlist are the same shared-cache stub on
        // iOS 15 (dlsym aliases the two names). When the public row already
        // installed, never patch the same prologue twice: rebind the
        // double-underscore import sites and chain through the public
        // continuation, with the stock address recorded for dladdr.
        if(strcmp(d->symbol, "__getattrlist") == 0 &&
           original_getattrlist && *original_getattrlist) {
            void* pub = dlsym(RTLD_DEFAULT, "getattrlist");
            if(pub && pub == target) {
                if(d->original) {
                    *d->original = *original_getattrlist;
                }
                [hooks hookRebindSymbol:@"__getattrlist"
                        withReplacement:d->replacement
                               outOldPtr:NULL];
                SHDWRememberHookedIMPRemap(d->replacement, target);
                shdw_libc_rebind_classic_slots(d);
                continue;
            }
        }
        if(shdw_libc_realpath_alias_duplicate(d, target)) {
            [hooks hookRebindSymbol:[NSString stringWithUTF8String:d->symbol]
                    withReplacement:d->replacement
                           outOldPtr:NULL];
            if(d->original) {
                *d->original = *original_realpath ? (void*)*original_realpath : target;
            }
            shdw_libc_rebind_classic_slots(d);
            continue;
        }

        // fopen's shared-cache entrypoint is not relocatable on iOS 15;
        // rebind its imports instead of leaving the detector surface open.
        if(strcmp(d->symbol, "fopen") == 0) {
            [hooks hookRebindSymbol:@"fopen" withReplacement:d->replacement outOldPtr:d->original];
            if(d->original && *d->original == NULL) {
                *d->original = target;
            }
            shdw_libc_rebind_classic_slots(d);
        // Same rebind-only shared-cache lane for the 64-bit SDK alias.
        } else if(strcmp(d->symbol, "fopen$DARWIN_EXTSN") == 0) {
            if(d->original && *d->original == NULL) {
                *d->original = target;
            }
            [hooks hookRebindSymbol:@"fopen$DARWIN_EXTSN" withReplacement:d->replacement outOldPtr:NULL];
            shdw_libc_rebind_classic_slots(d);
        // The narrow metadata feature (the adapter's path-query subset):
        // try the entrypoint hook first so a saved pointer to the exported
        // function also routes through the replacement; when iOS 15 refuses
        // the shared-cache prologue, fall back to import rebinding and the
        // classic bind-slot walk.
        } else if(group == SHADW_HOOK_GROUP_FEATURE_METADATA) {
            BOOL installed = [hooks hookFunction:target
                                 withReplacement:d->replacement
                                        outOldPtr:d->original];
            if(!installed) {
                [hooks hookRebindSymbol:[NSString stringWithUTF8String:d->symbol]
                        withReplacement:d->replacement
                               outOldPtr:d->original];
            }
            if(d->original && *d->original == NULL) {
                *d->original = target;
            }
            shdw_libc_rebind_classic_slots(d);
        // getppid's shared-cache text cannot receive an inline patch on iOS 15.
        // Keep its untouched export as the continuation before HookKit can
        // publish a rebind or journal a late-image replay.
        } else if(group == SHADW_HOOK_GROUP_ANTIDEBUG &&
                  strcmp(d->symbol, "getppid") == 0) {
            if(d->original) {
                *d->original = target;
            }
            [hooks hookRebindSymbol:@"getppid" withReplacement:d->replacement outOldPtr:NULL];
            shdw_libc_rebind_classic_slots(d);
        } else {
            BOOL installed = [hooks hookFunction:target withReplacement:d->replacement outOldPtr:d->original];

            // iOS 15's shared-cache open/opendir/stat64 entrypoints can be too
            // short or unaligned for a safe entry patch: when it is refused the
            // symbol is left unhooked, so an absolute open()/opendir() or *at
            // stat resolves what every rebind-lane probe hides. Rebind the
            // existing imports and saved bind slots, and keep the verified
            // export as the continuation (also when no import exists yet) so
            // direct-branch, saved-pointer and dlsym callers route through the
            // filter.
            if(!installed && d->original && group == SHADW_HOOK_GROUP_LOWLEVEL &&
               (d->flags & SHDW_HOOK_FALLBACK_REBIND)) {
                [hooks hookRebindSymbol:[NSString stringWithUTF8String:d->symbol]
                        withReplacement:d->replacement
                               outOldPtr:d->original];
                if(*d->original == NULL) {
                    *d->original = target;
                }
                shdw_libc_rebind_classic_slots(d);
                installed = YES;
            }

            // and mount-table entrypoints: when the inline patch is refused the
            // symbol is left unhooked, so a listing exposes what the point-lookup
            // rebind lane hides and a mount query leaks the bindfs record. Rebind
            // the existing imports (fishhook lane, which the metadata hooks prove
            // works here) and keep the verified export as the continuation so
            // both direct-branch and dlsym callers route through the filter.
            if(!installed && d->original && group == SHADW_HOOK_GROUP_LIBC &&
               (d->flags & SHDW_HOOK_FALLBACK_REBIND)) {
                [hooks hookRebindSymbol:[NSString stringWithUTF8String:d->symbol]
                        withReplacement:d->replacement
                               outOldPtr:d->original];
                // Keep the verified export as the continuation when the rebind
                // found no slot to journal an original into, so the
                // replacement can always forward.
                if(*d->original == NULL) {
                    *d->original = target;
                }
                shdw_libc_rebind_classic_slots(d);
                installed = YES;
            }

            // sysctl's shared-cache export (iOS 15) can refuse a safe inline
            // prologue patch, OR a Swift/ObjC detector may reach sysctl through
            // an import slot the inline patch does not cover. Either way a
            // detector calling sysctl() for KERN_PROC_ALL bypasses the
            // process-list filter (observed: SafetyNet suspicious-process
            // enumeration saw sshd). Additively rebind the sysctl import in
            // caller images so those call sites route through the filter too;
            // the inline hook (when it took) still covers direct-branch
            // callers. Keep the verified export address as the continuation so
            // the replacement can forward when only the rebind took.
            if(group == SHADW_HOOK_GROUP_ANTIDEBUG &&
               strcmp(d->symbol, "sysctl") == 0) {
                [hooks hookRebindSymbol:@"sysctl"
                        withReplacement:d->replacement
                               outOldPtr:d->original];
                if(d->original && *d->original == NULL) {
                    *d->original = target;
                }
                shdw_libc_rebind_classic_slots(d);
                installed = YES;
            }

            // Same iOS-15 shared-cache constraint for the libproc process-list
            // surface: when the inline patch is refused the caller keeps the
            // unfiltered enumeration, so rebind the existing imports (the lane
            // the sysctl additive rebind above proves works here) and keep the
            // verified export as the continuation so both direct-branch and
            // dlsym callers route through the filter.
            if(!installed && d->original) {
                shdw_libc_rebind_proclist(hooks, d, group, target);
                shdw_libc_rebind_classic_slots(d);
                installed = YES;
            }
            (void)installed;
        }

    }
    shdw_process_policy_set_sysctl(original_sysctl);
    [Shadow shdwExitInternalRead];
}

void shdw_universal_filesystem_c(SHDWHookSession* hooks) {
    shdw_libc_install_group(hooks, SHADW_HOOK_GROUP_LIBC);
}

void shdw_universal_feature_filesystem_metadata(SHDWHookSession* hooks) {
    shdw_libc_install_group(hooks, SHADW_HOOK_GROUP_FEATURE_METADATA);
}

// NULL-original continuations: rows installed with outOldPtr NULL (wait
// family) forward through the pre-hook dlsym captured at install. Same shape
// as the sandbox resolved_fork fallback: the replacement reads the cell per
// call, and the dlsym policy treats a resolved cell as installed.
static void shdw_libc_resolve_null_original(const shdw_hook_desc_t* d,
                                            void* target) {
    if(d->continuation) {
        *d->continuation = target;
    }
}

void* shdw_libc_null_original(const char* symbol) {
    for(size_t i = 0; i < sizeof(shdw_libc_hooks) / sizeof(shdw_libc_hooks[0]); i++) {
        const shdw_hook_desc_t* d = &shdw_libc_hooks[i];
        if(strcmp(symbol, d->symbol) == 0) {
            return d->continuation ? *d->continuation : NULL;
        }
    }

    return NULL;
}

// Symbol policy for the libc C-function groups (see dyld.x's
// shdw_sym_policy_table): dlsym must resolve every fishhook-rebound libc
// export to its replacement for external callers, so the GOT-vs-dlsym
// comparison agrees. Guarded by the original pointer: a symbol only resolves
// to its replacement when the hook actually installed (original != NULL), so
// runtime-conditional symbols that are absent on a given OS stay absent.
// NULL-original rows (wait family) gate on their resolved continuation cell.
void* shdw_sym_policy_lookup_libc(const char* name) {
    if(!name) {
        return NULL;
    }

    for(size_t i = 0; i < sizeof(shdw_libc_hooks) / sizeof(shdw_libc_hooks[0]); i++) {
        const shdw_hook_desc_t* d = &shdw_libc_hooks[i];

        if(strcmp(name, d->symbol) == 0) {
            if(!d->original) {
                return shdw_libc_null_original(name) ? d->replacement : NULL;
            }

            if(*d->original == NULL) {
                return NULL;  // runtime-conditional symbol not installed
            }

            return d->replacement;
        }
    }

    return NULL;
}

// Reverse of the policy lookup: given a replacement address (what dlsym hands
// an external caller for a hooked libc symbol), return the original function
// address so a dladdr() on it resolves to the genuine system image
// (a function-origin hook check). NULL-original rows resolve through the
// same continuation cells. NULL when the
// address is not a hooked libc replacement.
void* shdw_sym_original_for_replacement_libc(const void* addr) {
    if(!addr) {
        return NULL;
    }
    for(size_t i = 0; i < sizeof(shdw_libc_hooks) / sizeof(shdw_libc_hooks[0]); i++) {
        const shdw_hook_desc_t* d = &shdw_libc_hooks[i];
        if(d->replacement == addr) {
            if(!d->original) {
                return shdw_libc_null_original(d->symbol);
            }
            if(*d->original) {
                return *d->original;
            }
        }
    }
    return NULL;
}
