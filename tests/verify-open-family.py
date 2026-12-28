"""Run every open-family hook body against fakes: who is denied, checked, forwarded."""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_common import anchor, anchor_pattern, brace_body

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "src/ShadowCore.dylib"
lowlevel = (CORE / "hooks/Universal/libc_lowlevel.x").read_text()
libc = (CORE / "hooks/Universal/libc.x").read_text()
policy = (CORE / "policy/PathPolicy.m").read_text()

rules = "\n".join(brace_body(policy, signature) for signature in (
    "BOOL shdw_create_path_overlong(",
    "static BOOL shdw_at_join(",
    "BOOL shdw_at_path_bundle_exempt(",
    "int shdw_fd_admit(",
))
hooks = lowlevel[anchor(lowlevel, "int (*original_open)(const char *pathname"):
                 anchor(lowlevel, "// Guarded open family:")]
hooks += "\n".join(brace_body(libc, f"static {kind} (*original_{name})")
                   for kind, name in (("int", "creat"), ("FILE*", "fopen"), ("FILE*", "freopen"),
                                      ("int", "link"), ("int", "linkat"), ("int", "mknod"),
                                      ("int", "mknodat"), ("int", "fclonefileat"),
                                      ("int", "rename"), ("int", "renameat"),
                                      ("int", "clonefileat"), ("int", "chmod"), ("int", "fchmodat"),
                                      ("int", "utimensat")))
hooks += brace_body(lowlevel, "static int shdw_stub_openat_submit_fd(")
hooks = re.sub(anchor_pattern("[_shadow isCPathRestricted:") + r"\s*(\*?\w+)\s*\]", r"is_restricted(\1)", hooks)
stub_policy = brace_body(lowlevel, "static BOOL shdw_stub_open_policy_denied(")
stub_policy = re.sub(anchor_pattern("[_shadow isCPathRestricted:") + r"\s*(\w+)\s*\]", r"is_restricted(\1)", stub_policy)
create_policy = brace_body(policy, "static BOOL shdw_at_path_create_denied_impl(")
create_length = brace_body(policy, "int shdw_at_create_path_length(")
submit_helpers = "\n".join(brace_body(source, signature) for source, signature in (
    (policy, "BOOL shdw_at_path_create_denied("),
    (policy, "BOOL shdw_at_path_create_denied_nofollow("),
    (policy, "static BOOL shdw_at_metadata_path_denied_impl("),
    (policy, "BOOL shdw_at_metadata_path_denied("),
    (policy, "BOOL shdw_at_attrlist_path_denied("),
    (policy, "const char *shdw_absent_operand("),
    (policy, "const char *shdw_rename_submit_path("),
    (policy, "const char *shdw_link_submit_destination("),
    ((CORE / "policy/PathPolicy.h").read_text(), "static inline int shdw_submit_dirfd("),
))

prefix = r'''
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

typedef bool BOOL;
#define YES true
#define NO false
#define AT_SYMLINK_NOFOLLOW_ANY 0x0800
#define FSOPT_NOFOLLOW 0x00000001
#define FSOPT_NOFOLLOW_ANY 0x00000800
typedef size_t vm_size_t;
typedef uintptr_t vm_address_t;
typedef int kern_return_t;
#define KERN_SUCCESS 0
#define mach_task_self() 0
static int vm_read_overwrite(int task, vm_address_t src, size_t n, vm_address_t dst, vm_size_t *copied) {
    (void)task; memcpy((void *)dst, (void *)src, n); *copied = n; return KERN_SUCCESS;
}
static int shdw_copy_path(const char *src, char *dst) {
    if(strlen(src) >= PATH_MAX) return -1;
    strcpy(dst, src); return 0;
}
typedef void* test_filesec_t;
#define filesec_t test_filesec_t
#define shdw_stat64_t struct stat
typedef enum { SHADW_DIRFD_OK, SHADW_DIRFD_ABSOLUTE, SHADW_DIRFD_ORIGINAL, SHADW_DIRFD_DENY } shdw_dirfd_status_t;

static bool external, fd_hidden, dp_invalid;
static int calls, admits, closed, last_mode, creat_calls, last_dirfd;
#define isCallerExternal() external
#define SHADOW_TRIP(...) ((void)0)

static bool under(const char* path, const char* root) { return path && !strncmp(path, root, strlen(root)); }
static bool is_restricted(const char* path) { return under(path, "/restricted"); }
static bool shdw_path_is_external_hidden_lexical(const char* path) { return under(path, "/hidden"); }
static bool shdw_path_is_external_hidden(const char* path) { return under(path, "/hidden"); }
static bool shdw_path_is_main_bundle_exempt(const char* path) { return under(path, "/bundle"); }
static bool shdw_detector_c_write_path_denied(const char* path) { return under(path, "/nowrite"); }
static bool shdw_detector_c_write_path_at_denied(int dirfd, const char* path) { return dirfd == 45 || under(path, "/nowrite"); }
static const char* shdw_libc_try_rewrite(const char* path) { (void)path; return "/absent"; }

static shdw_dirfd_status_t shdw_resolve_dirfd_path(int dirfd, const char* path, char* out, size_t len) {
    if(!path || !path[0]) return SHADW_DIRFD_ORIGINAL;
    if(path[0] == '/') return SHADW_DIRFD_ABSOLUTE;
    snprintf(out, len, "%s", dirfd == 43 ? "/bundle" : dirfd == 44 ? "/hidden" : "/ok");
    return SHADW_DIRFD_OK;
}
static bool shdw_at_path_denied(int dirfd, const char* path) {
    char parent[64] = "";
    if(shdw_resolve_dirfd_path(dirfd, path, parent, sizeof(parent)) == SHADW_DIRFD_ABSOLUTE) {
        snprintf(parent, sizeof(parent), "%s", path);
    }
    bool denied = under(parent, "/hidden") || is_restricted(parent) ||
                  under(parent, "/ok/hiddenlink");
    if(denied) errno = ENOENT;
    return denied;
}
static bool shdw_fd_names_hidden(int fd) { admits++; return fd >= 0 && fd_hidden; }
static bool shdw_fd_visible_path_restricted(int fd) { (void)fd; return false; }

// Handles are fakes: every wrapper names descriptor 71.
static int test_close(void) { closed++; return 0; }
#define close(fd) ((void)(fd), test_close())
#define closedir(dp) ((void)(dp), test_close())
#define fclose(fp) ((void)(fp), test_close())
#define dirfd(dp) ((void)(dp), 71)
#define fileno(fp) ((void)(fp), 71)

int shdw_stat_filtered(int (*o)(const char*, struct stat*), const char* p, struct stat* b, BOOL ext) { (void)ext; return o(p, b); }
int shdw_lstat_filtered(int (*o)(const char*, struct stat*), const char* p, struct stat* b) { return o(p, b); }
int shdw_fstat_filtered(int (*o)(int, struct stat*), int fd, struct stat* b) { return o(fd, b); }
int shdw_fstatat_filtered(int (*o)(int, const char*, struct stat*, int), int d, const char* p, struct stat* b, int f) { return o(d, p, b, f); }
struct ad_open_auth;
'''

create_fakes = r'''
#define SHADOW_INTERNAL_SCOPE if(1)
#define PTHREAD_CANCEL_DISABLE 1
static int cancel_state, require_cancel_disabled;
static int test_setcancelstate(int state, int *old) {
    if(old) *old = cancel_state;
    cancel_state = state;
    return 0;
}
#define pthread_setcancelstate test_setcancelstate
static size_t test_strlcpy(char *dst, const char *src, size_t size) {
    size_t n = strlen(src);
    if(size) { size_t copy = n < size - 1 ? n : size - 1; memcpy(dst, src, copy); dst[copy] = 0; }
    return n;
}
#define strlcpy test_strlcpy
static int create_stat(const char *path, struct stat *st) {
    if(require_cancel_disabled) assert(cancel_state == PTHREAD_CANCEL_DISABLE);
    memset(st, 0, sizeof(*st));
    if(!strcmp(path, "/hidden") || !strcmp(path, "/ok")) st->st_mode = S_IFDIR;
    else if(!strcmp(path, "/hidden/file") || !strcmp(path, "/ok/file")) st->st_mode = S_IFREG;
    else { errno = ENOENT; return -1; }
    return 0;
}
static int create_fstatat(int fd, const char *path, struct stat *st, int flags) {
    (void)fd; assert(flags == AT_SYMLINK_NOFOLLOW);
    if(!strcmp(path, "/hidden/link") || !strcmp(path, "/ok/link") ||
       !strcmp(path, "/ok/hiddenlink")) {
        memset(st, 0, sizeof(*st)); st->st_mode = S_IFLNK; return 0;
    }
    return create_stat(path, st);
}
#define fstatat(...) create_fstatat(__VA_ARGS__)
static BOOL shdw_path_is_external_hidden_metadata(const char *p) { return under(p, "/hidden"); }
static BOOL shdw_path_ruleset_denied_nofollow(const char *p) { return is_restricted(p); }
static BOOL shdw_at_path_denied_nofollow_positive(int d, const char *p) {
    if(!strcmp(p, "/ok/hiddenlink")) return NO;
    return shdw_at_path_denied(d, p);
}
static int shdw_at_path_mkdir_denied_errno(int d, const char *p) { (void)d; return under(p, "/hidden/ro") ? EROFS : ENOENT; }
#define stat(...) create_stat(__VA_ARGS__)
'''

suffix = r'''
static int answer(const char* path, int flags, va_list args) {
    calls++;
    last_mode = -1;
    if(flags & O_CREAT) {
        if(path[0]) creat_calls++;
        last_mode = va_arg(args, int);
    }
    if((flags & O_ACCMODE) == O_ACCMODE) { errno = EINVAL; return -1; }
    if(!path[0] || !strcmp(path, "/absent")) { errno = ENOENT; return -1; }
    return 71;
}
#define ANSWER(last) va_list args; va_start(args, last); int fd = answer(path, flags, args); va_end(args); return fd
static int o_open(const char* path, int flags, ...) { ANSWER(flags); }
static int o_openat(int d, const char* path, int flags, ...) { last_dirfd = d; ANSWER(flags); }
static int o_dp(const char* path, int flags, int c, int dp, ...) {
    assert(c == 1 && dp == 2);
    if(dp_invalid && (flags & O_ACCMODE)) { calls++; errno = EINVAL; return -1; }
    ANSWER(dp);
}
static int o_atdp(int d, const char* path, int flags, int c, int dp, ...) { last_dirfd = d; assert(c == 1 && dp == 2); ANSWER(dp); }
static int o_auth(int d, const char* path, struct ad_open_auth* a, int flags, ...) { last_dirfd = d; (void)a; ANSWER(flags); }
static int o_openx(const char* path, int flags, filesec_t f) {
    (void)f; calls++;
    if((flags & O_ACCMODE) == O_ACCMODE) { errno = EINVAL; return -1; }
    if(!path[0]) { errno = ENOENT; return -1; }
    return 71;
}
static int o_creat(const char* path, mode_t mode) { (void)path; (void)mode; calls++; return 71; }
static DIR* o_opendir(const char* path) { (void)path; calls++; return (DIR*)&calls; }
static DIR* o_opendir2(const char* path, int f) { (void)f; return o_opendir(path); }
static FILE* o_fopen(const char* path, const char* m) {
    calls++;
    if(strchr(m, 'q')) { errno = EINVAL; return NULL; }
    if(!path[0]) { errno = ENOENT; return NULL; }
    return stdout;
}
static int o_link(const char *src, const char *dst) {
    assert(!dst[0]); errno = !strcmp(src, "/directory") ? EPERM : ENOENT; return -1;
}
static int o_linkat(int srcfd, const char *src, int dstfd, const char *dst, int flags) {
    (void)srcfd; (void)flags; assert((dstfd == AT_FDCWD || dstfd == 45) && !dst[0]);
    errno = !strcmp(src, "/directory") ? EPERM : ENOENT; return -1;
}
static int o_mknod(const char *path, mode_t mode, dev_t dev) {
    (void)dev; assert(!path[0]); errno = S_ISFIFO(mode) ? ENOENT : EPERM; return -1;
}
static int o_mknodat(int fd, const char *path, mode_t mode, dev_t dev) {
    assert(fd == AT_FDCWD); return o_mknod(path, mode, dev);
}
static int o_fclonefileat(int srcfd, int dstfd, const char *dst, uint32_t flags) {
    (void)flags; assert(dstfd == AT_FDCWD && !dst[0]);
    errno = srcfd < 0 ? EBADF : ENOENT; return -1;
}
static char seen_from[PATH_MAX + 1], seen_to[PATH_MAX + 1];
static const char *from_ptr, *to_ptr;
static int seen_fromfd, seen_tofd;
static int o_renameat(int fromfd, const char *from, int tofd, const char *to) {
    seen_fromfd = fromfd; seen_tofd = tofd; from_ptr = from; to_ptr = to;
    // The operand may live on the wrapper's stack: copy it.
    snprintf(seen_from, sizeof(seen_from), "%s", from);
    snprintf(seen_to, sizeof(seen_to), "%s", to);
    return 0;
}
static int o_rename(const char *from, const char *to) { return o_renameat(AT_FDCWD, from, AT_FDCWD, to); }
static int o_clonefileat(int fromfd, const char *from, int tofd, const char *to, uint32_t flags) {
    (void)flags; return o_renameat(fromfd, from, tofd, to);
}
static int o_chmod(const char *path, mode_t mode) { (void)mode; from_ptr = path; return 0; }
static int o_fchmodat(int fd, const char *path, mode_t mode, int flags) {
    (void)mode; seen_fromfd = fd; from_ptr = path;
    if(!path[0]) { errno = ENOENT; return -1; }
    if((flags & AT_SYMLINK_NOFOLLOW_ANY) &&
       (!strcmp(path, "/hidden/link/child") || !strcmp(path, "/ok/link/child") ||
        !strcmp(path, "/ok/hiddenlink/child"))) {
        errno = ELOOP; return -1;
    }
    return 0;
}
static int o_utimensat(int fd, const char *path, const struct timespec times[2], int flags) {
    (void)times; return o_fchmodat(fd, path, 0, flags);
}
static FILE* o_freopen(const char* path, const char* m, FILE* s) {
    (void)s;
    if(!path[0]) { calls++; closed++; errno = ENOENT; return NULL; }
    return o_fopen(path, m);
}

typedef int (*lane_fn)(int d, const char* path, int flags, int mode);
#define LANE(name, expr) static int l_##name(int d, const char* path, int flags, int mode) \
    { (void)d; (void)flags; (void)mode; return expr; }
LANE(open, replaced_open(path, flags, mode))
LANE(open_nc, replaced_open_dollar_nocancel(path, flags, mode))
LANE(openx, replaced_openx_np(path, flags, NULL))
LANE(open_dp, replaced_open_dprotected_np(path, flags, 1, 2, mode))
LANE(openat, replaced_openat(d, path, flags, mode))
LANE(openat_nc, replaced_openat_dollar_nocancel(d, path, flags, mode))
LANE(openat_dp, replaced_openat_dprotected_np(d, path, flags, 1, 2, mode))
LANE(openat_auth, replaced_openat_authenticated_np(d, path, NULL, flags, mode))
LANE(creat, replaced_creat(path, mode))
LANE(opendir, replaced_opendir(path) ? 71 : -1)
LANE(opendir2, replaced___opendir2(path, 0) ? 71 : -1)
LANE(fopen, replaced_fopen(path, "r") ? 71 : -1)
LANE(freopen, replaced_freopen(path, "r", stdout) ? 71 : -1)

enum { AT = 1, MODE = 2, WRITE = 4, BUNDLE = 8, HIDDEN = 16 };
static const struct { const char* name; lane_fn call; int does; } lanes[] = {
    { "open", l_open, MODE | WRITE | BUNDLE | HIDDEN },
    { "open$NOCANCEL", l_open_nc, MODE | WRITE | BUNDLE | HIDDEN },
    { "openx_np", l_openx, WRITE | BUNDLE | HIDDEN },
    { "open_dprotected_np", l_open_dp, MODE | WRITE | BUNDLE | HIDDEN },
    { "openat", l_openat, AT | MODE | WRITE | BUNDLE | HIDDEN },
    { "openat$NOCANCEL", l_openat_nc, AT | MODE | WRITE | BUNDLE | HIDDEN },
    { "openat_dprotected_np", l_openat_dp, AT | MODE | WRITE | BUNDLE | HIDDEN },
    { "openat_authenticated_np", l_openat_auth, AT | MODE | WRITE | BUNDLE | HIDDEN },
    { "creat", l_creat, 0 },
    { "opendir", l_opendir, BUNDLE | HIDDEN },
    { "__opendir2", l_opendir2, BUNDLE | HIDDEN },
    { "fopen", l_fopen, BUNDLE | HIDDEN },
    { "freopen", l_freopen, BUNDLE | HIDDEN },
};
static const char* lane;
#define CHECK(condition) do { if(!(condition)) { \
    fprintf(stderr, "%s: line %d: %s\n", lane, __LINE__, #condition); return 1; } } while(0)

int main(void) {
    char path[PATH_MAX + 1];
    memset(path, 'x', 255); path[255] = 0;
    assert(!shdw_create_path_overlong(path));
    path[255] = 'x'; path[256] = 0;
    assert(shdw_create_path_overlong(path));
    for(int i = 0; i < 128; i++) { path[2*i] = '\xc3'; path[2*i+1] = '\xa9'; }
    path[256] = 0;
    assert(!shdw_create_path_overlong(path));
    for(int i = 0; i < 256; i++) { path[2*i] = '\xc3'; path[2*i+1] = '\xa9'; }
    path[510] = 0;
    assert(!shdw_create_path_overlong(path));
    path[510] = '\xc3'; path[511] = '\xa9'; path[512] = 0;
    assert(shdw_create_path_overlong(path));
    for(int i = 0; i < 127; i++) {
        path[4*i] = '\xf0'; path[4*i+1] = '\x9f';
        path[4*i+2] = '\x98'; path[4*i+3] = '\x80';
    }
    path[508] = 'x'; path[509] = 0;
    assert(!shdw_create_path_overlong(path));
    path[509] = 'x'; path[510] = 0;
    assert(shdw_create_path_overlong(path));
    memset(path, '/', PATH_MAX); path[PATH_MAX] = 0;
    assert(shdw_create_path_overlong(path));
    char joined[PATH_MAX + 20];
    memset(joined, 'x', sizeof(joined) - 1); joined[sizeof(joined) - 1] = 0;
    memcpy(joined, "/restricted/", 12);
    assert(shdw_create_path_overlong(joined));
    assert(shdw_stub_open_policy_denied(joined, O_CREAT));
    memcpy(path, "/hidden/file/", 13);
    memset(path + 13, 'x', 256); path[269] = 0;
    errno = 0;
    assert(shdw_at_path_create_denied_impl(AT_FDCWD, path, false) && errno == ENOENT);
    assert(shdw_at_path_create_denied_impl(AT_FDCWD, path, true));
    require_cancel_disabled = 1;
    assert(shdw_at_create_path_length(AT_FDCWD, path) == -1 && cancel_state == 0);
    assert(shdw_at_create_path_length(44, path + 8) == -1 && cancel_state == 0);
    require_cancel_disabled = 0;
    memcpy(path, "/ok/file/", 9);
    memset(path + 9, 'x', 256); path[265] = 0;
    assert(!shdw_at_path_create_denied_impl(AT_FDCWD, path, false));
    memcpy(path, "/hidden/", 8);
    memset(path + 8, 'x', 256); path[264] = 0;
    assert(!shdw_at_path_create_denied_impl(AT_FDCWD, path, true));
    assert(shdw_at_create_path_length(AT_FDCWD, path) == 1);
    memcpy(path, "/hidden/file/", 13);
    memset(path + 13, 'x', PATH_MAX - 13); path[PATH_MAX] = 0;
    assert(shdw_at_create_path_length(AT_FDCWD, path) == 1);
    original_open = o_open; original_open_dollar_nocancel = o_open;
    original_openx_np = o_openx; original_open_dprotected_np = o_dp;
    original_openat = o_openat; original_openat_dollar_nocancel = o_openat;
    original_openat_dprotected_np = o_atdp; original_openat_authenticated_np = o_auth;
    original_creat = o_creat; original_opendir = o_opendir; original___opendir2 = o_opendir2;
    original_fopen = o_fopen; original_freopen = o_freopen;
    original_link = o_link; original_linkat = o_linkat;
    original_mknod = o_mknod; original_mknodat = o_mknodat;
    original_fclonefileat = o_fclonefileat;
    original_rename = o_rename; original_renameat = o_renameat;
    original_clonefileat = o_clonefileat;
    original_chmod = o_chmod; original_fchmodat = o_fchmodat;
    original_utimensat = o_utimensat;
    external = true; dp_invalid = true;
    assert(replaced_open_dprotected_np("/hidden/file", O_WRONLY, 1, 2) == -1 && errno == EINVAL);
    assert(replaced_open_dprotected_np("/hidden", O_WRONLY, 1, 2) == -1 && errno == EINVAL);
    memcpy(path, "/hidden/", 8);
    memset(path + 8, 'x', 256); path[264] = 0;
    assert(replaced_open_dprotected_np(path, O_WRONLY, 1, 2) == -1 && errno == EINVAL);
    dp_invalid = false;
    memcpy(path, "/hidden/file/", 13);
    memset(path + 13, 'x', 256); path[269] = 0;
    external = true; calls = closed = 0;
    assert(!replaced_freopen(path, "w", stdout) && errno == ENOENT && calls == 1 && closed == 1);
    assert(!replaced_fopen(path, "w") && errno == ENOENT);
    assert(!replaced_fopen(path, "wq") && errno == EINVAL);
    assert(replaced_mknod(path, S_IFCHR, 0) == -1 && errno == EPERM);
    assert(replaced_mknodat(-99, path, S_IFCHR, 0) == -1 && errno == EPERM);
    assert(replaced_link("/directory", path) == -1 && errno == EPERM);
    assert(replaced_linkat(AT_FDCWD, "/directory", -99, path, 0) == -1 && errno == EPERM);
    assert(replaced_fclonefileat(-99, -98, path, 0) == -1 && errno == EBADF);
    // Hidden non-directory parent: absent operand, either side, dirfd dropped.
    replaced_rename("/hidden/file/child", "/ok/x");
    assert(!seen_from[0] && !strcmp(seen_to, "/ok/x"));
    replaced_renameat(-99, "/hidden/file/child", 42, "relative");
    assert(seen_fromfd == AT_FDCWD && !seen_from[0] && seen_tofd == 42 && !strcmp(seen_to, "relative"));
    replaced_clonefileat(42, "relative", -99, "/hidden/file/child", 0);
    assert(seen_fromfd == 42 && !strcmp(seen_from, "relative") && seen_tofd == AT_FDCWD && !seen_to[0]);
    // Overlong names reach the kernel past a hidden directory and the write gate.
    replaced_rename("/ok/x", "/nowrite/x");
    assert(!seen_to[0]);
    char overlong[300] = "/nowrite/";
    memset(overlong + 9, 'x', 256);
    replaced_rename(overlong, overlong);
    assert(from_ptr == overlong && to_ptr == overlong);
    memcpy(overlong, "/hidden/", 8); memset(overlong + 8, 'x', 256); overlong[264] = 0;
    replaced_rename("/ok/x", overlong);
    assert(to_ptr == overlong);
    // Read-only parent: an absent sibling, so the kernel itself answers EROFS.
    replaced_rename("/hidden/ro/file", "/ok/x");
    assert(!strcmp(seen_from, "/hidden/ro/\1"));
    replaced_renameat(AT_FDCWD, "/ok/x", -99, "/hidden/ro/dir//");
    assert(seen_tofd == AT_FDCWD);
    assert(!strcmp(seen_to, "/hidden/ro/\1//"));
    replaced_clonefileat(AT_FDCWD, "/hidden/ro/file", AT_FDCWD, "/hidden/ro/file", 0);
    assert(!seen_from[0] && !strcmp(seen_to, "/hidden/ro/\1"));
    replaced_rename("/hidden/ro/..", "/ok/x");
    assert(!seen_from[0]);
    // Write boundary applies to a dirfd-relative link destination too.
    assert(replaced_linkat(AT_FDCWD, "/ok/file", 45, "relative", 0) == -1 && errno == ENOENT);
    // Metadata: hidden non-directory parent is absent; overlong names forward.
    replaced_chmod("/hidden/file/child", 0);
    assert(!from_ptr[0]);
    replaced_fchmodat(-99, "/hidden/file/child", 0, 0);
    assert(seen_fromfd == AT_FDCWD && !from_ptr[0]);
    replaced_fchmodat(-99, "/hidden/file/child", 0, AT_SYMLINK_NOFOLLOW_ANY);
    assert(seen_fromfd == AT_FDCWD && !from_ptr[0]);
    assert(replaced_fchmodat(AT_FDCWD, "/hidden/link/child", 0, AT_SYMLINK_NOFOLLOW_ANY) == -1 && errno == ENOENT);
    assert(replaced_fchmodat(AT_FDCWD, "/ok/link/child", 0, AT_SYMLINK_NOFOLLOW_ANY) == -1 && errno == ELOOP);
    assert(replaced_fchmodat(AT_FDCWD, "/ok/hiddenlink/child", 0, AT_SYMLINK_NOFOLLOW_ANY) == -1 && errno == ELOOP);
    assert(replaced_utimensat(AT_FDCWD, "/hidden/link/child", NULL, AT_SYMLINK_NOFOLLOW_ANY) == -1 && errno == ENOENT);
    assert(replaced_utimensat(AT_FDCWD, "/ok/link/child", NULL, AT_SYMLINK_NOFOLLOW_ANY) == -1 && errno == ELOOP);
    assert(replaced_utimensat(AT_FDCWD, "/ok/hiddenlink/child", NULL, AT_SYMLINK_NOFOLLOW_ANY) == -1 && errno == ELOOP);
    // Attrlist nofollow classifies the final link, not its hidden target.
    assert(shdw_at_metadata_path_denied_impl(AT_FDCWD, "/ok/hiddenlink", 0, NO));
    assert(!shdw_at_metadata_path_denied_impl(AT_FDCWD, "/ok/hiddenlink", 0, YES));
    assert(!shdw_at_metadata_path_denied_impl(AT_FDCWD, "/ok/hiddenlink", AT_SYMLINK_NOFOLLOW_ANY, YES));
    assert(!shdw_at_metadata_path_denied_impl(AT_FDCWD, "/ok/hiddenlink/child", AT_SYMLINK_NOFOLLOW_ANY, YES));
    assert(!shdw_at_metadata_path_denied_impl(AT_FDCWD, "/ok/hiddenlink/", AT_SYMLINK_NOFOLLOW_ANY, YES));
    assert(shdw_at_metadata_path_denied_impl(AT_FDCWD, "/hidden/link/", AT_SYMLINK_NOFOLLOW_ANY, YES));
    assert(shdw_at_metadata_path_denied_impl(AT_FDCWD, "/hidden/link/child", AT_SYMLINK_NOFOLLOW_ANY, YES));
    for(int getter = 0; getter <= 1; getter++) {
        assert(shdw_at_attrlist_path_denied(AT_FDCWD, "/ok/hiddenlink", 0, getter));
        assert(!shdw_at_attrlist_path_denied(AT_FDCWD, "/ok/hiddenlink", FSOPT_NOFOLLOW, getter));
        assert(!shdw_at_attrlist_path_denied(AT_FDCWD, "/ok/hiddenlink", FSOPT_NOFOLLOW_ANY, getter));
        assert(!shdw_at_attrlist_path_denied(AT_FDCWD, "/ok/hiddenlink/child", FSOPT_NOFOLLOW_ANY, getter));
        assert(shdw_at_attrlist_path_denied(AT_FDCWD, "/hidden/link/child", FSOPT_NOFOLLOW_ANY, getter));
    }
    memcpy(overlong, "/ok/", 4); memset(overlong + 4, 'x', 256); overlong[260] = 0;
    replaced_chmod(overlong, 0);
    assert(from_ptr == overlong);
    assert(shdw_stub_openat_submit_fd(-99, path, "") == AT_FDCWD);
    assert(shdw_stub_openat_submit_fd(-99, "relative", "") == -99);
    assert(shdw_stub_openat_submit_fd(-99, path, path) == -99);

    for(size_t i = 0; i < sizeof(lanes) / sizeof(lanes[0]); i++) {
        lane = lanes[i].name;
        lane_fn call = lanes[i].call;
        int does = lanes[i].does;
#define RUN(dir, path, flags, mode) (calls = admits = closed = creat_calls = 0, errno = 0, call(dir, path, flags, mode))

        // Shadow's own calls reach the original whatever the path is.
        external = false; fd_hidden = true;
        CHECK(RUN(AT_FDCWD, "/restricted/x", O_RDONLY, 0) == 71 && calls == 1 && closed == 0);

        // An allowed path is opened, then the handed-out object is judged.
        external = true; fd_hidden = false;
        CHECK(RUN(AT_FDCWD, "/ok/x", O_RDONLY, 0) == 71 && calls == 1 && admits == 1 && closed == 0);
        fd_hidden = true;
        CHECK(RUN(AT_FDCWD, "/ok/x", O_RDONLY, 0) == -1 && errno == ENOENT && closed == 1);

        fd_hidden = false;
        CHECK(RUN(AT_FDCWD, "/restricted/x", O_RDONLY, 0) == -1 && errno == ENOENT);
        CHECK(RUN(AT_FDCWD, "/restricted/x", O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && calls == (call == l_open_dp));
        if(does & HIDDEN) {
            CHECK(RUN(AT_FDCWD, "/hidden/x", O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && creat_calls == 0);
        }
        if(does & BUNDLE) {
            fd_hidden = true;
            CHECK(RUN(AT_FDCWD, "/bundle/x", O_RDONLY, 0) == 71 && calls == 1 && closed == 0);
            fd_hidden = false;
        }
        if(does & WRITE) {
            CHECK(RUN(AT_FDCWD, "/nowrite/x", O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && calls == (call == l_open_dp));
            CHECK(RUN(AT_FDCWD, "/nowrite/x", O_RDONLY, 0) == 71);
            memcpy(path, "/restricted/", 12);
            for(int j = 0; j < 128; j++) { path[12 + 2*j] = '\xc3'; path[13 + 2*j] = '\xa9'; }
            path[268] = 0;
            CHECK(RUN(AT_FDCWD, path, O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && calls == (call == l_open_dp));
            memset(path + 12, 'x', 256); path[268] = 0;
            CHECK(RUN(AT_FDCWD, path, O_CREAT | O_WRONLY, 0600) == 71 && calls == 1);
            CHECK(RUN(AT_FDCWD, path, O_RDONLY, 0) == -1 && errno == ENOENT);
            memcpy(path, "/hidden/file/", 13);
            memset(path + 13, 'x', 256); path[269] = 0;
            CHECK(RUN(AT_FDCWD, path, O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && calls == 1);
            CHECK(RUN(AT_FDCWD, path, O_CREAT | O_WRONLY | O_RDWR, 0600) == -1 && errno == EINVAL);
            if(does & AT) {
                CHECK(RUN(42, path, O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && last_dirfd == AT_FDCWD);
                CHECK(RUN(44, path + 8, O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && last_dirfd == 44);
            }
        }
        if(does & MODE) {
            CHECK(RUN(AT_FDCWD, "/ok/x", O_CREAT | O_WRONLY, 0640) == 71 && last_mode == 0640);
        }
        if(does & AT) {
            // Relative operands are judged against the descriptor's directory.
            CHECK(RUN(42, "x", O_RDONLY, 0) == 71 && admits == 1 && last_dirfd == 42);
            CHECK(RUN(44, "x", O_RDONLY, 0) == -1 && errno == ENOENT && calls == 0);
            fd_hidden = true;
            CHECK(RUN(43, "x", O_RDONLY, 0) == 71 && closed == 0);
            fd_hidden = false;
        }
    }
    printf("verify-open-family: %zu hooks passed\n", sizeof(lanes) / sizeof(lanes[0]));
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="shadow-open-family-") as tmp:
    test, executable = Path(tmp) / "test.c", Path(tmp) / "test"
    test.write_text(prefix + rules + "\n" + stub_policy + "\n" + create_fakes +
                    create_policy + "\n" + create_length + "\n" + submit_helpers +
                    "\n#undef stat\n#undef fstatat\n#undef strlcpy\n#undef pthread_setcancelstate\n" + hooks + suffix)
    subprocess.run([os.environ.get("CC", "cc"), "-D_GNU_SOURCE", "-std=gnu11", "-Wall", "-Wextra",
                    str(test), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
