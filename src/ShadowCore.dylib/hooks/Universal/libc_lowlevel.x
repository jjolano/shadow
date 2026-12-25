#import "UniversalHooks.h"
#import <stdarg.h>
#import "../../policy/PathPolicy.h"

#import <string.h>
#import <stdlib.h>
#import <unistd.h>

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

static shdw_open_verdict_t shdw_openat_verdict(int dirfd, const char* pathname, int oflag) {
    if((oflag & O_CREAT) && shdw_detector_c_write_path_denied(pathname)) {
        return SHDW_OPEN_DENY;
    }
    if(shdw_at_path_bundle_exempt(dirfd, pathname)) {
        return SHDW_OPEN_FORWARD;
    }
    return shdw_at_path_denied(dirfd, pathname) ? SHDW_OPEN_DENY : SHDW_OPEN_VERIFY;
}

static int shdw_open_finish(shdw_open_verdict_t verdict, int fd) {
    return verdict == SHDW_OPEN_VERIFY ? shdw_fd_admit(fd) : fd;
}

int replaced_openat(int dirfd, const char *pathname, int oflag, ...) {
    BOOL ext = isCallerExternal();
    SHADOW_TRIP(pathname, "openat", ext);
    mode_t mode = SHDW_OPEN_MODE(oflag, oflag);
    shdw_open_verdict_t verdict = ext ? shdw_openat_verdict(dirfd, pathname, oflag) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, SHDW_OPEN_CALL(oflag, mode, original_openat, dirfd, pathname, oflag));
}

static shdw_open_verdict_t shdw_open_verdict(const char* pathname, int oflag) {
    if((oflag & O_CREAT) && shdw_detector_c_write_path_denied(pathname)) {
        return SHDW_OPEN_DENY;
    }
    if(shdw_path_is_main_bundle_exempt(pathname)) {
        return SHDW_OPEN_FORWARD;
    }
    if(shdw_path_is_external_hidden_lexical(pathname) || [_shadow isCPathRestricted:pathname]) {
        return SHDW_OPEN_DENY;
    }
    return SHDW_OPEN_VERIFY;
}

int (*original_openx_np)(const char *pathname, int oflag, filesec_t filesec);
int replaced_openx_np(const char *pathname, int oflag, filesec_t filesec) {
    shdw_open_verdict_t verdict = isCallerExternal() ? shdw_open_verdict(pathname, oflag) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, original_openx_np(pathname, oflag, filesec));
}

int (*original_openat_dollar_nocancel)(int dirfd, const char *pathname, int oflag, ...);
int replaced_openat_dollar_nocancel(int dirfd, const char *pathname, int oflag, ...) {
    mode_t mode = SHDW_OPEN_MODE(oflag, oflag);
    shdw_open_verdict_t verdict = isCallerExternal() ? shdw_openat_verdict(dirfd, pathname, oflag) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, SHDW_OPEN_CALL(oflag, mode, original_openat_dollar_nocancel, dirfd, pathname, oflag));
}

int (*original_open_dollar_nocancel)(const char *pathname, int oflag, ...);
int replaced_open_dollar_nocancel(const char *pathname, int oflag, ...) {
    mode_t mode = SHDW_OPEN_MODE(oflag, oflag);
    shdw_open_verdict_t verdict = isCallerExternal() ? shdw_open_verdict(pathname, oflag) : SHDW_OPEN_FORWARD;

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
    if(!ext || ![_shadow isCPathRestricted:pathname]) {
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
    if(!ext || ![_shadow isCPathRestricted:pathname]) {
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
    shdw_open_verdict_t verdict = ext ? shdw_open_verdict(path, flags) : SHDW_OPEN_FORWARD;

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
    shdw_open_verdict_t verdict = ext ? shdw_openat_verdict(dirfd, path, flags) : SHDW_OPEN_FORWARD;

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
    shdw_open_verdict_t verdict = ext ? shdw_openat_verdict(dirfd, path, flags) : SHDW_OPEN_FORWARD;

    if(verdict == SHDW_OPEN_DENY) {
        errno = ENOENT;
        return -1;
    }

    return shdw_open_finish(verdict, SHDW_OPEN_CALL(flags, mode, original_openat_authenticated_np, dirfd, path, auth, flags));
}

void shdw_universal_low_level_c(SHDWHookSession* hooks) {
    shdw_libc_install_group(hooks, SHADW_HOOK_GROUP_LOWLEVEL);
}
