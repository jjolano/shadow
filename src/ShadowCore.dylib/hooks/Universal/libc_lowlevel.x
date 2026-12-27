#import "UniversalHooks.h"
#import <stdarg.h>
#import "../../policy/PathPolicy.h"

#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import <sys/attr.h>
#import <sys/kauth.h>

extern int __close_nocancel(int fd);
extern int __fcntl_nocancel(int fd, int cmd, void *arg);

int (*original_open)(const char *pathname, int oflag, ...);
int replaced_open(const char *pathname, int oflag, ...) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "open", ext);

    mode_t mode = 0;
    if(oflag & O_CREAT) {
        va_list args;
        va_start(args, oflag);
        mode = (mode_t) va_arg(args, int);
        va_end(args);
    }

    int length = ext && (oflag & O_CREAT) ? shdw_at_create_path_length(AT_FDCWD, pathname) : 0;
    // Absent operand: the kernel still validates open flags before lookup.
    if(length) return original_open(length < 0 ? "" : pathname, oflag, mode);

    if(ext && (oflag & O_CREAT) && shdw_detector_c_write_path_denied(pathname)) {
        errno = ENOENT;
        return -1;
    }

    if(ext && shdw_path_is_main_bundle_exempt(pathname)) {
        if(oflag & O_CREAT) {
            return original_open(pathname, oflag, mode);
        }
        return original_open(pathname, oflag);
    }

    // Same external-hidden set the stat/access hooks apply: an object hidden
    // from every absolute probe must not be openable by an external caller.
    // The denial traps first (a side-effect-free read-only open, never CREAT)
    // and denies after, so it costs the same trapped lookup as an absent path.
    if(ext && shdw_path_is_external_hidden_lexical(pathname)) {
        [_shadow isCPathRestricted:pathname];
        int tfd = original_open(pathname, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if(tfd >= 0) {
            close(tfd);
        }
        errno = ENOENT;
        return -1;
    }

    if(!ext || ![_shadow isCPathRestricted:pathname]) {
        int fd;
        if(oflag & O_CREAT) {
            fd = original_open(pathname, oflag, mode);
        } else {
            fd = original_open(pathname, oflag);
        }
        // Verify-after-use (alias TOCTOU): the handed-out fd, not the
        // request spelling, decides. Deterministic: the fd pins the object.
        return ext ? shdw_fd_admit(fd) : fd;
    }

    // Natural-ENOENT rewrite: only without O_CREAT (the munged path would
    // otherwise be CREATED as a side effect).
    if(!(oflag & O_CREAT)) {
        const char *rw = shdw_libc_try_rewrite(pathname);
        if(rw) {
            return original_open(rw, oflag);   // natural ENOENT (caller buffer untouched)
        }
    }

    errno = ENOENT;
    return -1;
}

int (*original_openat)(int dirfd, const char *pathname, int oflag, ...);

// The mode argument exists only with O_CREAT, on the way in and on the way out.
#define SHDW_OPEN_MODE(last, oflag)          \
    ({                                       \
        mode_t _mode = 0;                    \
        if((oflag) & O_CREAT) {              \
            va_list _args;                   \
            va_start(_args, last);           \
            _mode = (mode_t) va_arg(_args, int); \
            va_end(_args);                   \
        }                                    \
        _mode;                               \
    })
#define SHDW_OPEN_CALL(oflag, mode, original, ...) \
    (((oflag) & O_CREAT) ? original(__VA_ARGS__, mode) : original(__VA_ARGS__))

// What an external caller's open gets: the original's descriptor as is (own
// bundle), the descriptor after the hand-out check, or ENOENT.
typedef enum {
    SHDW_OPEN_FORWARD,
    SHDW_OPEN_VERIFY,
    SHDW_OPEN_DENY,
} shdw_open_verdict_t;

// A hidden ancestor before an overlong component forwards an absent operand, so
// the kernel still validates open flags before lookup. An absolute operand
// ignores dirfd, so its substitute must too.
static shdw_open_verdict_t shdw_openat_verdict(int* dirfd, const char** pathname, int oflag) {
    int length = (oflag & O_CREAT) ? shdw_at_create_path_length(*dirfd, *pathname) : 0;
    if(length) {
        if(length < 0) {
            if((*pathname)[0] == '/') *dirfd = AT_FDCWD;
            *pathname = "";
        }
        return SHDW_OPEN_FORWARD;
    }
    if((oflag & O_CREAT) && shdw_detector_c_write_path_denied(*pathname)) {
        return SHDW_OPEN_DENY;
    }
    if(shdw_at_path_bundle_exempt(*dirfd, *pathname)) {
        return SHDW_OPEN_FORWARD;
    }
    return shdw_at_path_denied(*dirfd, *pathname) ? SHDW_OPEN_DENY : SHDW_OPEN_VERIFY;
}

static int shdw_open_finish(shdw_open_verdict_t verdict, int fd) {
    return verdict == SHDW_OPEN_VERIFY ? shdw_fd_admit(fd) : fd;
}

int replaced_openat(int dirfd, const char *pathname, int oflag, ...) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "openat", ext);
    mode_t mode = SHDW_OPEN_MODE(oflag, oflag);
    shdw_open_verdict_t verdict = ext ? shdw_openat_verdict(&dirfd, &pathname, oflag) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, SHDW_OPEN_CALL(oflag, mode, original_openat, dirfd, pathname, oflag));
}

static shdw_open_verdict_t shdw_open_verdict(const char** pathname, int oflag) {
    int length = (oflag & O_CREAT) ? shdw_at_create_path_length(AT_FDCWD, *pathname) : 0;
    if(length) {
        if(length < 0) *pathname = "";
        return SHDW_OPEN_FORWARD;
    }
    if((oflag & O_CREAT) && shdw_detector_c_write_path_denied(*pathname)) {
        return SHDW_OPEN_DENY;
    }
    if(shdw_path_is_main_bundle_exempt(*pathname)) {
        return SHDW_OPEN_FORWARD;
    }
    if(shdw_path_is_external_hidden_lexical(*pathname) || [_shadow isCPathRestricted:*pathname]) {
        return SHDW_OPEN_DENY;
    }
    return SHDW_OPEN_VERIFY;
}

int (*original_openx_np)(const char *pathname, int oflag, filesec_t filesec);
int replaced_openx_np(const char *pathname, int oflag, filesec_t filesec) {
    shdw_open_verdict_t verdict = isCallerExternal() ? shdw_open_verdict(&pathname, oflag) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, original_openx_np(pathname, oflag, filesec));
}

int (*original_openat_dollar_nocancel)(int dirfd, const char *pathname, int oflag, ...);
int replaced_openat_dollar_nocancel(int dirfd, const char *pathname, int oflag, ...) {
    mode_t mode = SHDW_OPEN_MODE(oflag, oflag);
    shdw_open_verdict_t verdict = isCallerExternal() ? shdw_openat_verdict(&dirfd, &pathname, oflag) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, SHDW_OPEN_CALL(oflag, mode, original_openat_dollar_nocancel, dirfd, pathname, oflag));
}

int (*original_open_dollar_nocancel)(const char *pathname, int oflag, ...);
int replaced_open_dollar_nocancel(const char *pathname, int oflag, ...) {
    mode_t mode = SHDW_OPEN_MODE(oflag, oflag);
    shdw_open_verdict_t verdict = isCallerExternal() ? shdw_open_verdict(&pathname, oflag) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, SHDW_OPEN_CALL(oflag, mode, original_open_dollar_nocancel, pathname, oflag));
}

DIR* (*original___opendir2)(const char* pathname, int flags);

// Verify-after-use (alias TOCTOU): the handed-out DIR decides.
static DIR* shdw_dir_admit(DIR* dp) {
    if(!dp || !shdw_fd_names_hidden(dirfd(dp))) {
        return dp;
    }
    closedir(dp);
    errno = ENOENT;
    return NULL;
}
DIR* replaced___opendir2(const char* pathname, int flags) {
    BOOL ext = isCallerExternal();
    // Same own-bundle exemption as the open/stat family: an app whose bundle
    // lives under a restricted root must be able to list its own resources.
    if(ext && shdw_path_is_main_bundle_exempt(pathname)) {
        return original___opendir2(pathname, flags);
    }
    if(!ext || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        DIR* dp = original___opendir2(pathname, flags);
        return ext ? shdw_dir_admit(dp) : dp;
    }

    errno = ENOENT;
    return NULL;
}

// Public opendir: libSystem's public opendir() may call the private
// __opendir2 internally WITHOUT going through the rebindable PLT entry (the
// fishhook lane only intercepts import-table references), so hooking only
// __opendir2 leaves the public API visible to detectors that call opendir()
// directly (observed on-device: opendir("/var/jb") returned a handle while
// stat/open on the same path were filtered). Hook the public
// symbol too; when it is a weak alias of __opendir2 both entries chain to
// the same replacement, and the guard keeps the redirect idempotent.
DIR* (*original_opendir)(const char* pathname);
DIR* replaced_opendir(const char* pathname) {
    BOOL ext = isCallerExternal();
    // Same own-bundle exemption as the open/stat family: an app whose bundle
    // lives under a restricted root must be able to list its own resources.
    if(ext && shdw_path_is_main_bundle_exempt(pathname)) {
        return original_opendir(pathname);
    }
    if(!ext || !(shdw_path_is_external_hidden(pathname) || [_shadow isCPathRestricted:pathname])) {
        DIR* dp = original_opendir(pathname);
        return ext ? shdw_dir_admit(dp) : dp;
    }

    errno = ENOENT;
    return NULL;
}

// --- stat64 family + protected-open variants ---------------------------------
// These are legacy/compat exports: the stat64 family and open_dprotected_np/
// openat_dprotected_np are absent on modern iOS (64-bit stat IS stat64), and
// openat_authenticated_np is not in the SDK at all. All seven are resolved at
// runtime and skipped cleanly when libSystem doesn't export them. The stat64
// exports run the stat family's own bodies (libc.x); the protection args pass
// through untouched.

int (*original_stat64)(const char* pathname, shdw_stat64_t* buf);
int replaced_stat64(const char* pathname, shdw_stat64_t* buf) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "stat64", ext);
    return shdw_stat_filtered(original_stat64, pathname, buf, ext);
}

int (*original_lstat64)(const char* pathname, shdw_stat64_t* buf);
int replaced_lstat64(const char* pathname, shdw_stat64_t* buf) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "lstat64", ext);
    return ext ? shdw_lstat_filtered(original_lstat64, pathname, buf) : original_lstat64(pathname, buf);
}

int (*original_fstat64)(int fd, shdw_stat64_t* buf);
int replaced_fstat64(int fd, shdw_stat64_t* buf) {
    return isCallerExternal() ? shdw_fstat_filtered(original_fstat64, fd, buf) : original_fstat64(fd, buf);
}

int (*original_fstatat64)(int dirfd, const char* pathname, shdw_stat64_t* buf, int flags);
int replaced_fstatat64(int dirfd, const char* pathname, shdw_stat64_t* buf, int flags) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "fstatat64", ext);
    return ext ? shdw_fstatat_filtered(original_fstatat64, dirfd, pathname, buf, flags)
               : original_fstatat64(dirfd, pathname, buf, flags);
}

int (*original_open_dprotected_np)(const char* path, int flags, int class, int dpflags, ...);
int replaced_open_dprotected_np(const char* path, int flags, int class, int dpflags, ...) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "open_dprotected_np", ext);
    mode_t mode = SHDW_OPEN_MODE(dpflags, flags);
    shdw_open_verdict_t verdict = ext ? shdw_open_verdict(&path, flags) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, SHDW_OPEN_CALL(flags, mode, original_open_dprotected_np, path, flags, class, dpflags));
}

int (*original_openat_dprotected_np)(int dirfd, const char* path, int flags, int class, int dpflags, ...);
int replaced_openat_dprotected_np(int dirfd, const char* path, int flags, int class, int dpflags, ...) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "openat_dprotected_np", ext);
    mode_t mode = SHDW_OPEN_MODE(dpflags, flags);
    shdw_open_verdict_t verdict = ext ? shdw_openat_verdict(&dirfd, &path, flags) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, SHDW_OPEN_CALL(flags, mode, original_openat_dprotected_np, dirfd, path, flags, class, dpflags));
}

int (*original_openat_authenticated_np)(int dirfd, const char* path, struct ad_open_auth* auth, int flags, ...);
int replaced_openat_authenticated_np(int dirfd, const char* path, struct ad_open_auth* auth, int flags, ...) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "openat_authenticated_np", ext);
    mode_t mode = SHDW_OPEN_MODE(flags, flags);
    shdw_open_verdict_t verdict = ext ? shdw_openat_verdict(&dirfd, &path, flags) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, SHDW_OPEN_CALL(flags, mode, original_openat_authenticated_np, dirfd, path, auth, flags));
}

// Guarded open family: guarded_open_np / __guarded_open_np and the
// dprotected pair (the public wrappers forward to the __ stubs in
// libsystem_kernel). Same external-hidden/ruleset path policy as open();
// the kernel validates flags/guardflags/guard before it looks up the path,
// so a hidden/ruleset-restricted or write-denied path is submitted as ""
// instead of being pre-denied: the kernel's own validation order and
// absent-path result stay identical (no EINVAL/EFAULT-vs-ENOENT split
// between hidden and absent, and no libc-vs-raw guarded-open split).
void shdw_guarded_close_fd(int fd, const void *guard) {
    static int (*guarded_close)(int, const void *);
    if(!guarded_close) {
        guarded_close = dlsym(RTLD_DEFAULT, "guarded_close_np");
    }
    if(guarded_close && guard && guarded_close(fd, guard) == 0) {
        return;
    }
    close(fd);
}

static const char* shdw_guarded_open_submit_path(const char* path, int flags,
                                                 BOOL ext) {
    if(!ext) return path;
    int length = (flags & O_CREAT) ? shdw_at_create_path_length(AT_FDCWD, path) : 0;
    if(length) return length < 0 ? "" : path;

    if(((flags & O_CREAT) && shdw_detector_c_write_path_denied(path)) ||
       (!shdw_path_is_main_bundle_exempt(path) &&
        (shdw_path_is_external_hidden_lexical(path) || [_shadow isCPathRestricted:path]))) {
        return "";
    }

    return path;
}

static int shdw_guarded_open_finish(int fd, BOOL ext, const void* guard) {
    // Verify-after-use (alias TOCTOU): the handed-out fd decides, and the
    // guard id closes a GUARD_CLOSE descriptor without an exception.
    if(fd >= 0 && ext && shdw_fd_names_hidden(fd)) {
        shdw_guarded_close_fd(fd, guard);
        errno = ENOENT;
        return -1;
    }
    return fd;
}

int (*original_guarded_open_np)(const char* path, const void* guard, unsigned int guardflags, int flags, ...);
int replaced_guarded_open_np(const char* path, const void* guard, unsigned int guardflags, int flags, ...) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "guarded_open_np", ext);

    mode_t mode = 0;
    BOOL hasMode = (flags & O_CREAT) != 0;
    if(hasMode) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t) va_arg(args, int);
        va_end(args);
    }

    const char* submit = shdw_guarded_open_submit_path(path, flags, ext);

    int fd = hasMode ? original_guarded_open_np(submit, guard, guardflags, flags, mode)
                     : original_guarded_open_np(submit, guard, guardflags, flags);
    return shdw_guarded_open_finish(fd, ext, guard);
}

int (*original___guarded_open_np)(const char* path, const void* guard, unsigned int guardflags, int flags, int mode);
int replaced___guarded_open_np(const char* path, const void* guard, unsigned int guardflags, int flags, int mode) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "guarded_open_np", ext);

    const char* submit = shdw_guarded_open_submit_path(path, flags, ext);

    int fd = original___guarded_open_np(submit, guard, guardflags, flags, mode);
    return shdw_guarded_open_finish(fd, ext, guard);
}

int (*original_guarded_open_dprotected_np)(const char* path, const void* guard, unsigned int guardflags, int flags, int dpclass, int dpflags, ...);
int replaced_guarded_open_dprotected_np(const char* path, const void* guard, unsigned int guardflags, int flags, int dpclass, int dpflags, ...) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "guarded_open_dprotected_np", ext);

    mode_t mode = 0;
    BOOL hasMode = (flags & O_CREAT) != 0;
    if(hasMode) {
        va_list args;
        va_start(args, dpflags);
        mode = (mode_t) va_arg(args, int);
        va_end(args);
    }

    const char* submit = shdw_guarded_open_submit_path(path, flags, ext);

    int fd = hasMode ? original_guarded_open_dprotected_np(submit, guard, guardflags, flags, dpclass, dpflags, mode)
                     : original_guarded_open_dprotected_np(submit, guard, guardflags, flags, dpclass, dpflags);
    return shdw_guarded_open_finish(fd, ext, guard);
}

int (*original___guarded_open_dprotected_np)(const char* path, const void* guard, unsigned int guardflags, int flags, int dpclass, int dpflags, int mode);
int replaced___guarded_open_dprotected_np(const char* path, const void* guard, unsigned int guardflags, int flags, int dpclass, int dpflags, int mode) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "guarded_open_dprotected_np", ext);

    const char* submit = shdw_guarded_open_submit_path(path, flags, ext);

    int fd = original___guarded_open_dprotected_np(submit, guard, guardflags, flags, dpclass, dpflags, mode);
    return shdw_guarded_open_finish(fd, ext, guard);
}

// Exported double-underscore raw syscall stubs (libSystem dlsym and linked
// imports): distinct from the public wrappers above, with fixed-ABI
// continuations (the public open family is variadic, so its stack mode slot
// cannot serve these syscall-register callers). Denied paths are submitted as
// "" so kernel argument validation order and the absent-path error shape stay
// identical to the public hooks.
static BOOL shdw_stub_open_policy_denied(const char* path, int flags) {
    return ((flags & O_CREAT) && shdw_detector_c_write_path_denied(path)) ||
           (!shdw_path_is_main_bundle_exempt(path) &&
            (shdw_path_is_external_hidden_lexical(path) || [_shadow isCPathRestricted:path]));
}

static const char* shdw_stub_open_submit_path(const char* path, int flags,
                                              BOOL ext) {
    if(!ext) return path;
    int length = (flags & O_CREAT) ? shdw_at_create_path_length(AT_FDCWD, path) : 0;
    if(length) return length < 0 ? "" : path;
    return shdw_stub_open_policy_denied(path, flags) ? "" : path;
}

static BOOL shdw_stub_at_bundle_exempt(int dirfd, const char* path) {
    if(!path || !path[0]) {
        return NO;
    }
    if(path[0] == '/') {
        return shdw_path_is_main_bundle_exempt(path);
    }
    char parent[PATH_MAX];
    if(shdw_resolve_dirfd_path(dirfd, path, parent, sizeof(parent)) != SHADW_DIRFD_OK) {
        return NO;
    }
    char joined[PATH_MAX * 2];
    int n = snprintf(joined, sizeof(joined), "%s/%s", parent, path);
    return n > 0 && n < (int)sizeof(joined) && shdw_path_is_main_bundle_exempt(joined);
}

static const char* shdw_stub_openat_submit_path(int dirfd, const char* path,
                                                int flags, BOOL ext) {
    if(!ext) return path;
    int length = (flags & O_CREAT) ? shdw_at_create_path_length(dirfd, path) : 0;
    if(length) return length < 0 ? "" : path;
    if((flags & O_CREAT) && shdw_detector_c_write_path_at_denied(dirfd, path)) {
        return "";
    }
    if(shdw_stub_at_bundle_exempt(dirfd, path)) {
        return path;
    }
    if(shdw_at_path_denied(dirfd, path)) {
        return "";
    }
    return path;
}

static int shdw_stub_fd_finish(int fd, BOOL ext) {
    if(fd >= 0 && ext && shdw_fd_names_hidden(fd)) {
        close(fd);
        errno = ENOENT;
        return -1;
    }
    return fd;
}

int (*original___open)(const char* path, int flags, int mode);
int replaced___open(const char* path, int flags, int mode) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "open", ext);
    const char* submit = shdw_stub_open_submit_path(path, flags, ext);
    return shdw_stub_fd_finish(original___open(submit, flags, mode), ext);
}

// Noncancelable descriptor queries for the *_nocancel stubs: those entrypoints
// are not cancellation points, so the F_GETPATH issued on their behalf must
// not be either. Lexical classification only; nothing is opened.
static BOOL shdw_fd_names_hidden_nocancel(int fd) {
    int saved_errno = errno;
    char canon[PATH_MAX];
    BOOL hidden = NO;
    if(fd >= 0 && __fcntl_nocancel(fd, F_GETPATH, canon) != -1) {
        hidden = shdw_path_is_external_hidden_lexical(canon);
        char* slash = strrchr(canon, '/');
        if(!hidden && slash && slash != canon && slash[1]) {
            *slash = '\0';
            hidden = shdw_dir_leaf_external_hidden(canon, slash + 1);
        }
    }
    errno = saved_errno;
    return hidden;
}

// Noncancelable twin of shdw_resolve_dirfd_path() for a relative operand.
static shdw_dirfd_status_t shdw_resolve_relative_nocancel(int dirfd, char out[PATH_MAX]) {
    int saved_errno = errno;
    shdw_dirfd_status_t status;
    struct stat st;
    if(dirfd == AT_FDCWD) {
        status = getcwd(out, PATH_MAX) ? SHADW_DIRFD_OK : SHADW_DIRFD_DENY;
    } else if(__fcntl_nocancel(dirfd, F_GETPATH, out) != -1) {
        status = SHADW_DIRFD_OK;
    } else {
        status = fstat(dirfd, &st) == 0 && S_ISDIR(st.st_mode) ? SHADW_DIRFD_DENY : SHADW_DIRFD_ORIGINAL;
    }
    errno = saved_errno;
    return status;
}

int (*original___open_nocancel)(const char* path, int flags, int mode);
int replaced___open_nocancel(const char* path, int flags, int mode) {
    int caller_errno = errno;
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "open", ext);
    const char* submit = shdw_stub_open_submit_path(path, flags, ext);
    int fd = original___open_nocancel(submit, flags, mode);
    if(fd >= 0 && ext && shdw_fd_names_hidden_nocancel(fd)) {
        __close_nocancel(fd);
        errno = ENOENT;
        return -1;
    }
    if(fd >= 0) {
        errno = caller_errno;
    }
    return fd;
}

static int shdw_stub_openat_submit_fd(int fd, const char* path, const char* submit) {
    return path && path[0] == '/' && submit && !submit[0] ? AT_FDCWD : fd;
}

int (*original___openat)(int fd, const char* path, int flags, int mode);
int replaced___openat(int fd, const char* path, int flags, int mode) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "openat", ext);
    const char* submit = shdw_stub_openat_submit_path(fd, path, flags, ext);
    return shdw_stub_fd_finish(original___openat(
        shdw_stub_openat_submit_fd(fd, path, submit), submit, flags, mode), ext);
}

int (*original___openat_nocancel)(int fd, const char* path, int flags, int mode);
int replaced___openat_nocancel(int fd, const char* path, int flags, int mode) {
    int caller_errno = errno;
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "openat", ext);
    const char* submit = path;
    char parent[PATH_MAX], joined[PATH_MAX * 2];
    int length = ext && (flags & O_CREAT) ? shdw_at_create_path_length(fd, path) : 0;
    if(length < 0) {
        submit = "";
    } else if(length > 0) {
        submit = path;
    } else if(ext && path && path[0] == '/') {
        submit = shdw_stub_open_submit_path(path, flags, ext);
    } else if(ext && path && path[0]) {
        shdw_dirfd_status_t rel_status = shdw_resolve_relative_nocancel(fd, parent);
        if(rel_status == SHADW_DIRFD_DENY) {
            submit = "";
        } else if(rel_status == SHADW_DIRFD_OK) {
            int n = snprintf(joined, sizeof(joined), "%s/%s", parent, path);
            if(n <= 0 || n >= (int)sizeof(joined) ||
               shdw_stub_open_policy_denied(joined, flags) ||
               (!shdw_path_is_main_bundle_exempt(joined) &&
                shdw_dir_leaf_external_hidden(parent, path))) {
                submit = "";
            }
        }
    }
    int result = original___openat_nocancel(
        shdw_stub_openat_submit_fd(fd, path, submit), submit, flags, mode);
    if(result >= 0 && ext && shdw_fd_names_hidden_nocancel(result)) {
        __close_nocancel(result);
        errno = ENOENT;
        return -1;
    }
    if(result >= 0) {
        errno = caller_errno;
    }
    return result;
}

int (*original___open_dprotected_np)(const char* path, int flags, int dpclass, int dpflags, int mode);
int replaced___open_dprotected_np(const char* path, int flags, int dpclass, int dpflags, int mode) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "open_dprotected_np", ext);
    const char* submit = shdw_stub_open_submit_path(path, flags, ext);
    return shdw_stub_fd_finish(original___open_dprotected_np(submit, flags, dpclass, dpflags, mode), ext);
}

int (*original___open_extended)(const char* path, int flags, uid_t uid, gid_t gid, int mode, void* xsecurity);
int replaced___open_extended(const char* path, int flags, uid_t uid, gid_t gid, int mode, void* xsecurity) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "open", ext);
    const char* submit = shdw_stub_open_submit_path(path, flags, ext);
    return shdw_stub_fd_finish(original___open_extended(submit, flags, uid, gid, mode, xsecurity), ext);
}

typedef int (*shdw_stat_ext_fn)(const char*, void*, void*, void*);
static int shdw_stub_stat_extended(const char* path, void* buf, void* xsecurity,
                                   void* xsecurity_size, shdw_stat_ext_fn original,
                                   BOOL ext, BOOL nofollow, size_t stat_size) {
    SHADOW_TRIP(path, "stat", ext);
    if(!ext) {
        return original(path, buf, xsecurity, xsecurity_size);
    }
    if(!shdw_path_is_main_bundle_exempt(path) &&
       (nofollow ? (shdw_path_is_external_hidden_nofollow(path) ||
                    shdw_path_ruleset_denied_nofollow(path))
                 : (shdw_path_is_external_hidden_lexical(path) ||
                    [_shadow isCPathRestricted:path]))) {
        return original("", buf, xsecurity, xsecurity_size);
    }
    unsigned char private_stat[144];
    unsigned char private_security[KAUTH_FILESEC_SIZE(KAUTH_ACL_MAX_ENTRIES)];
    size_t private_size = sizeof(private_security);
    int result = original(path, buf ? private_stat : NULL,
                          xsecurity ? private_security : NULL,
                          xsecurity ? &private_size : xsecurity_size);
    int saved_errno = errno;
    if(result == 0 && !nofollow && shdw_path_needs_verify(path)) {
        uint32_t dev;
        uint64_t ino = 0;
        memcpy(&dev, private_stat, sizeof(dev));
        if(stat_size == 120) {
            uint32_t legacy_ino;
            memcpy(&legacy_ino, private_stat + 4, sizeof(legacy_ino));
            ino = legacy_ino;
        } else {
            memcpy(&ino, private_stat + 8, sizeof(ino));
        }
        shdw_post_verdict_t verdict = stat_size == 120
            ? shdw_at_post_verify_match_legacy(AT_FDCWD, path, dev, (uint32_t)ino)
            : shdw_at_post_verify_match(AT_FDCWD, path, dev, ino);
        if(verdict != SHDW_POST_ADMIT) {
            errno = ENOENT;
            return -1;
        }
    }
    if(result != 0) {
        errno = saved_errno;
        return result;
    }
    if(vm_write(mach_task_self(), (vm_address_t)(uintptr_t)buf,
                (vm_offset_t)(uintptr_t)private_stat,
                (mach_msg_type_number_t)stat_size) != KERN_SUCCESS) {
        errno = EFAULT;
        return -1;
    }
    if(xsecurity) {
        size_t supplied = SIZE_MAX;
        vm_size_t copied = 0;
        if(vm_read_overwrite(mach_task_self(), (vm_address_t)(uintptr_t)xsecurity_size,
                             sizeof(supplied), (vm_address_t)(uintptr_t)&supplied,
                             &copied) != KERN_SUCCESS || copied != sizeof(supplied)) {
            supplied = SIZE_MAX;
        }
        if(vm_write(mach_task_self(), (vm_address_t)(uintptr_t)xsecurity_size,
                    (vm_offset_t)(uintptr_t)&private_size, sizeof(private_size)) != KERN_SUCCESS ||
           (private_size && supplied >= private_size &&
            vm_write(mach_task_self(), (vm_address_t)(uintptr_t)xsecurity,
                     (vm_offset_t)(uintptr_t)private_security,
                     (mach_msg_type_number_t)private_size) != KERN_SUCCESS)) {
            errno = EFAULT;
            return -1;
        }
    }
    errno = saved_errno;
    return result;
}

int (*original___stat_extended)(const char* path, void* buf, void* xsecurity, void* xsecurity_size);
int replaced___stat_extended(const char* path, void* buf, void* xsecurity, void* xsecurity_size) {
    BOOL ext = isCallerExternal();
    return shdw_stub_stat_extended(path, buf, xsecurity, xsecurity_size, original___stat_extended, ext, NO, 120);
}

int (*original___lstat_extended)(const char* path, void* buf, void* xsecurity, void* xsecurity_size);
int replaced___lstat_extended(const char* path, void* buf, void* xsecurity, void* xsecurity_size) {
    BOOL ext = isCallerExternal();
    return shdw_stub_stat_extended(path, buf, xsecurity, xsecurity_size, original___lstat_extended, ext, YES, 120);
}

int (*original___stat64_extended)(const char* path, void* buf, void* xsecurity, void* xsecurity_size);
int replaced___stat64_extended(const char* path, void* buf, void* xsecurity, void* xsecurity_size) {
    BOOL ext = isCallerExternal();
    return shdw_stub_stat_extended(path, buf, xsecurity, xsecurity_size, original___stat64_extended, ext, NO, 144);
}

int (*original___lstat64_extended)(const char* path, void* buf, void* xsecurity, void* xsecurity_size);
int replaced___lstat64_extended(const char* path, void* buf, void* xsecurity, void* xsecurity_size) {
    BOOL ext = isCallerExternal();
    return shdw_stub_stat_extended(path, buf, xsecurity, xsecurity_size, original___lstat64_extended, ext, YES, 144);
}

int (*original___fstat_extended)(int fd, void* buf, void* xsecurity, void* xsecurity_size);
int replaced___fstat_extended(int fd, void* buf, void* xsecurity, void* xsecurity_size) {
    BOOL ext = isCallerExternal();
    if(ext && shdw_fd_visible_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }
    return original___fstat_extended(fd, buf, xsecurity, xsecurity_size);
}

int (*original___fstat64_extended)(int fd, void* buf, void* xsecurity, void* xsecurity_size);
int replaced___fstat64_extended(int fd, void* buf, void* xsecurity, void* xsecurity_size) {
    BOOL ext = isCallerExternal();
    if(ext && shdw_fd_visible_path_restricted(fd)) {
        errno = EBADF;
        return -1;
    }
    return original___fstat64_extended(fd, buf, xsecurity, xsecurity_size);
}

int (*original___getattrlist)(const char* path, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options);
int replaced___getattrlist(const char* path, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(path, "getattrlist", ext);
    if(ext && path && shdw_path_is_main_bundle_exempt(path)) {
        return original___getattrlist(path, attrList, attrBuf, attrBufSize, options);
    }
    if(ext && (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path])) {
        errno = ENOENT;
        return -1;
    }
    return original___getattrlist(path, attrList, attrBuf, attrBufSize, options);
}

// Exported libSystem mutation stubs. These are fixed-ABI shared-cache
// entrypoints (distinct from the public wrappers): denied external hidden or
// ruleset-restricted spellings are submitted as "" so the kernel validates
// the other arguments (mode/uid/gid/xsecurity/attrlist) first and answers the
// absent-path shape. Benign paths forward untouched.
static const char* shdw_stub_mutation_submit_path(const char* path, BOOL ext) {
    if(!ext || !path || !path[0]) {
        return path;
    }
    BOOL denied = shdw_path_is_external_hidden(path) ||
                  [_shadow isCPathRestricted:path];
    return denied ? "" : path;
}

int (*original___chmod)(const char* path, mode_t mode);
int replaced___chmod(const char* path, mode_t mode) {
    BOOL ext = isCallerExternal();
    const char* submit = shdw_stub_mutation_submit_path(path, ext);
    return original___chmod(submit, mode);
}

int (*original___chmod_extended)(const char* path, uid_t uid, gid_t gid, int mode, void* xsecurity);
int replaced___chmod_extended(const char* path, uid_t uid, gid_t gid, int mode, void* xsecurity) {
    BOOL ext = isCallerExternal();
    const char* submit = shdw_stub_mutation_submit_path(path, ext);
    return original___chmod_extended(submit, uid, gid, mode, xsecurity);
}

int (*original___mkdir_extended)(const char* path, uid_t uid, gid_t gid, int mode, void* xsecurity);
int replaced___mkdir_extended(const char* path, uid_t uid, gid_t gid, int mode, void* xsecurity) {
    if(!isCallerExternal() || !shdw_at_path_create_denied(AT_FDCWD, path)) {
        return original___mkdir_extended(path, uid, gid, mode, xsecurity);
    }
    int result = original___mkdir_extended("", uid, gid, mode, xsecurity);
    if(result == -1 && errno == ENOENT)
        errno = shdw_at_path_mkdir_denied_errno(AT_FDCWD, path);
    return result;
}

int (*original___mkfifo_extended)(const char* path, uid_t uid, gid_t gid, int mode, void* xsecurity);
int replaced___mkfifo_extended(const char* path, uid_t uid, gid_t gid, int mode, void* xsecurity) {
    if(!isCallerExternal() || !shdw_at_path_create_denied(AT_FDCWD, path)) {
        return original___mkfifo_extended(path, uid, gid, mode, xsecurity);
    }
    int result = original___mkfifo_extended("", uid, gid, mode, xsecurity);
    if(result == -1 && errno == ENOENT)
        errno = shdw_at_path_mkdir_denied_errno(AT_FDCWD, path);
    return result;
}

int (*original___lchown)(const char* path, uid_t uid, gid_t gid);
int replaced___lchown(const char* path, uid_t uid, gid_t gid) {
    BOOL ext = isCallerExternal();
    const char* submit = shdw_stub_mutation_submit_path(path, ext);
    return original___lchown(submit, uid, gid);
}

int (*original___setattrlist)(const char* path, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options);
int replaced___setattrlist(const char* path, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options) {
    BOOL ext = isCallerExternal();
    const char* submit = shdw_stub_mutation_submit_path(path, ext);
    return original___setattrlist(submit, attrList, attrBuf, attrBufSize, options);
}

int (*original___pthread_chdir)(const char* path);
int replaced___pthread_chdir(const char* path) {
    BOOL ext = isCallerExternal();
    const char* submit = shdw_stub_mutation_submit_path(path, ext);
    return original___pthread_chdir(submit);
}

static BOOL shdw_stub_at_path_denied(int dirfd, const char* path, BOOL ext) {
    return ext && path && path[0] && shdw_at_path_denied(dirfd, path);
}

int (*original___rename)(const char* from, const char* to);
int replaced___rename(const char* from, const char* to) {
    if(!isCallerExternal()) {
        return original___rename(from, to);
    }
    char absentFrom[PATH_MAX], absentTo[PATH_MAX];
    return original___rename(shdw_rename_submit_path(AT_FDCWD, from, NO, absentFrom),
                             shdw_rename_submit_path(AT_FDCWD, to, YES, absentTo));
}

int (*original___renameat)(int fromfd, const char* from, int tofd,
                           const char* to);
int replaced___renameat(int fromfd, const char* from, int tofd,
                        const char* to) {
    if(!isCallerExternal()) {
        return original___renameat(fromfd, from, tofd, to);
    }
    char absentFrom[PATH_MAX], absentTo[PATH_MAX];
    const char* submitFrom = shdw_rename_submit_path(fromfd, from, NO, absentFrom);
    const char* submitTo = shdw_rename_submit_path(tofd, to, YES, absentTo);
    return original___renameat(shdw_submit_dirfd(fromfd, from, submitFrom), submitFrom,
                               shdw_submit_dirfd(tofd, to, submitTo), submitTo);
}

int (*original___renameatx_np)(int fromfd, const char* from, int tofd,
                               const char* to, unsigned int flags);
int replaced___renameatx_np(int fromfd, const char* from, int tofd,
                            const char* to, unsigned int flags) {
    if(!isCallerExternal()) {
        return original___renameatx_np(fromfd, from, tofd, to, flags);
    }
    char absentFrom[PATH_MAX], absentTo[PATH_MAX];
    const char* submitFrom = shdw_rename_submit_path(fromfd, from, NO, absentFrom);
    const char* submitTo = shdw_rename_submit_path(tofd, to, YES, absentTo);
    return original___renameatx_np(shdw_submit_dirfd(fromfd, from, submitFrom), submitFrom,
                                   shdw_submit_dirfd(tofd, to, submitTo), submitTo, flags);
}

int (*original___rmdir)(const char* path);
int replaced___rmdir(const char* path) {
    BOOL ext = isCallerExternal();
    const char* submit = shdw_stub_mutation_submit_path(path, ext);
    return original___rmdir(submit);
}

int (*original___unlink)(const char* path);
int replaced___unlink(const char* path) {
    BOOL ext = isCallerExternal();
    const char* submit = shdw_stub_mutation_submit_path(path, ext);
    return original___unlink(submit);
}

int (*original___unlinkat)(int fd, const char* path, int flag);
int replaced___unlinkat(int fd, const char* path, int flag) {
    BOOL ext = isCallerExternal();
    if(ext && shdw_at_path_denied_nofollow_positive(fd, path)) {
        if(SHDW_IS_DIR_REMOVAL(flag)) {
            errno = shdw_at_path_mkdir_denied_errno(fd, path);
            return -1;
        }
        return original___unlinkat(fd, "", flag);
    }
    return original___unlinkat(fd, path, flag);
}

int (*original_removefile)(const char* path, removefile_state_t state, removefile_flags_t flags);
int replaced_removefile(const char* path, removefile_state_t state, removefile_flags_t flags) {
    BOOL ext = isCallerExternal();
    const char* submit = shdw_stub_mutation_submit_path(path, ext);
    return original_removefile(submit, state, flags);
}

int (*original_removefileat)(int fd, const char* path, removefile_state_t state, removefile_flags_t flags);
int replaced_removefileat(int fd, const char* path, removefile_state_t state, removefile_flags_t flags) {
    BOOL ext = isCallerExternal();
    if(shdw_stub_at_path_denied(fd, path, ext)) {
        // Never removefileat(fd, ""): libremovefile joins it to "<dir>/" and
        // would delete the directory behind fd.
        return original_removefile("", state, flags);
    }
    return original_removefileat(fd, path, state, flags);
}

// libremovefile private entrypoints share the public removefile policy for
// callers reaching them directly by symbol. Failures populate the state's
// errno field exactly like the library's own ENOENT path so a state-reading
// caller sees the same absent-object shape; errno mirrors it for direct
// callers.
static BOOL shdw_removefile_private_denied(const char* path) {
    return path && path[0] &&
           (shdw_path_is_external_hidden(path) || [_shadow isCPathRestricted:path]);
}

static void shdw_removefile_private_deny(removefile_state_t state) {
    int err = ENOENT;
    if(state) {
        removefile_state_set(state, REMOVEFILE_STATE_ERRNO, &err);
    }
    errno = ENOENT;
}

int (*original___removefile_tree_walker)(char** trees, removefile_state_t state);
int replaced___removefile_tree_walker(char** trees, removefile_state_t state) {
    if(isCallerExternal() && trees) {
        for(char** p = trees; *p; p++) {
            if(shdw_removefile_private_denied(*p)) {
                shdw_removefile_private_deny(state);
                return -1;
            }
        }
    }
    return original___removefile_tree_walker(trees, state);
}

int (*original___removefile_tree_walker_slim)(const char* path, removefile_state_t state);
int replaced___removefile_tree_walker_slim(const char* path, removefile_state_t state) {
    if(isCallerExternal() && shdw_removefile_private_denied(path)) {
        shdw_removefile_private_deny(state);
        return -1;
    }
    return original___removefile_tree_walker_slim(path, state);
}

int (*original___removefile_rename_unlink)(const char* path, removefile_state_t state);
int replaced___removefile_rename_unlink(const char* path, removefile_state_t state) {
    if(isCallerExternal() && shdw_removefile_private_denied(path)) {
        shdw_removefile_private_deny(state);
        return -1;
    }
    return original___removefile_rename_unlink(path, state);
}

int (*original___removefile_sunlink)(const char* path, removefile_state_t state);
int replaced___removefile_sunlink(const char* path, removefile_state_t state) {
    if(isCallerExternal() && shdw_removefile_private_denied(path)) {
        shdw_removefile_private_deny(state);
        return -1;
    }
    return original___removefile_sunlink(path, state);
}

int (*original_open_with_subsystem)(const char* pathname, int oflag);
int replaced_open_with_subsystem(const char* pathname, int oflag) {
    // Stock open_with_subsystem rejects O_CREAT with EINVAL before any path
    // lookup; keep that argument-validation shape ahead of path policy.
    if(oflag & O_CREAT) {
        return original_open_with_subsystem(pathname, oflag);
    }
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "open", ext);
    shdw_open_verdict_t verdict = ext ? shdw_open_verdict(&pathname, oflag) : SHDW_OPEN_FORWARD;
    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }
    return shdw_open_finish(verdict, original_open_with_subsystem(pathname, oflag));
}

void shdw_universal_low_level_c(SHDWHookSession* hooks) {
    shdw_libc_install_group(hooks, SHADW_HOOK_GROUP_LOWLEVEL);
}
