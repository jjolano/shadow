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
    "static BOOL shdw_at_join(",
    "BOOL shdw_at_path_bundle_exempt(",
    "int shdw_fd_admit(",
))
hooks = lowlevel[anchor(lowlevel, "int (*original_open)(const char *pathname"):
                 anchor(lowlevel, "// Guarded open family:")]
hooks += "\n".join(brace_body(libc, f"static {kind} (*original_{name})")
                   for kind, name in (("int", "creat"), ("FILE*", "fopen"), ("FILE*", "freopen")))
hooks = re.sub(anchor_pattern("[_shadow isCPathRestricted:") + r"\s*(\w+)\s*\]", r"is_restricted(\1)", hooks)

prefix = r'''
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

typedef bool BOOL;
#define YES true
#define NO false
typedef void* test_filesec_t;
#define filesec_t test_filesec_t
#define shdw_stat64_t struct stat
typedef enum { SHADW_DIRFD_OK, SHADW_DIRFD_ABSOLUTE, SHADW_DIRFD_ORIGINAL, SHADW_DIRFD_DENY } shdw_dirfd_status_t;

static bool external, fd_hidden;
static int calls, admits, closed, last_mode, creat_calls, last_dirfd;
#define isCallerExternal() external
#define SHADOW_TRIP(...) ((void)0)

static bool under(const char* path, const char* root) { return path && !strncmp(path, root, strlen(root)); }
static bool is_restricted(const char* path) { return under(path, "/restricted"); }
static bool shdw_path_is_external_hidden_lexical(const char* path) { return under(path, "/hidden"); }
static bool shdw_path_is_external_hidden(const char* path) { return under(path, "/hidden"); }
static bool shdw_path_is_main_bundle_exempt(const char* path) { return under(path, "/bundle"); }
static bool shdw_detector_c_write_path_denied(const char* path) { return under(path, "/nowrite"); }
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
    bool denied = under(parent, "/hidden") || is_restricted(parent);
    if(denied) errno = ENOENT;
    return denied;
}
static bool shdw_fd_names_hidden(int fd) { admits++; return fd >= 0 && fd_hidden; }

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

suffix = r'''
static int answer(const char* path, int flags, va_list args) {
    calls++;
    last_mode = -1;
    if(flags & O_CREAT) {
        creat_calls++;
        last_mode = va_arg(args, int);
    }
    if(!strcmp(path, "/absent")) { errno = ENOENT; return -1; }
    return 71;
}
#define ANSWER(last) va_list args; va_start(args, last); int fd = answer(path, flags, args); va_end(args); return fd
static int o_open(const char* path, int flags, ...) { ANSWER(flags); }
static int o_openat(int d, const char* path, int flags, ...) { last_dirfd = d; ANSWER(flags); }
static int o_dp(const char* path, int flags, int c, int dp, ...) { assert(c == 1 && dp == 2); ANSWER(dp); }
static int o_atdp(int d, const char* path, int flags, int c, int dp, ...) { last_dirfd = d; assert(c == 1 && dp == 2); ANSWER(dp); }
static int o_auth(int d, const char* path, struct ad_open_auth* a, int flags, ...) { last_dirfd = d; (void)a; ANSWER(flags); }
static int o_openx(const char* path, int flags, filesec_t f) { (void)path; (void)flags; (void)f; calls++; return 71; }
static int o_creat(const char* path, mode_t mode) { (void)path; (void)mode; calls++; return 71; }
static DIR* o_opendir(const char* path) { (void)path; calls++; return (DIR*)&calls; }
static DIR* o_opendir2(const char* path, int f) { (void)f; return o_opendir(path); }
static FILE* o_fopen(const char* path, const char* m) { (void)path; (void)m; calls++; return stdout; }
static FILE* o_freopen(const char* path, const char* m, FILE* s) { (void)s; return o_fopen(path, m); }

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
    original_open = o_open; original_open_dollar_nocancel = o_open;
    original_openx_np = o_openx; original_open_dprotected_np = o_dp;
    original_openat = o_openat; original_openat_dollar_nocancel = o_openat;
    original_openat_dprotected_np = o_atdp; original_openat_authenticated_np = o_auth;
    original_creat = o_creat; original_opendir = o_opendir; original___opendir2 = o_opendir2;
    original_fopen = o_fopen; original_freopen = o_freopen;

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
        CHECK(RUN(AT_FDCWD, "/restricted/x", O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && calls == 0);
        if(does & HIDDEN) {
            CHECK(RUN(AT_FDCWD, "/hidden/x", O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && creat_calls == 0);
        }
        if(does & BUNDLE) {
            fd_hidden = true;
            CHECK(RUN(AT_FDCWD, "/bundle/x", O_RDONLY, 0) == 71 && calls == 1 && closed == 0);
            fd_hidden = false;
        }
        if(does & WRITE) {
            CHECK(RUN(AT_FDCWD, "/nowrite/x", O_CREAT | O_WRONLY, 0600) == -1 && errno == ENOENT && calls == 0);
            CHECK(RUN(AT_FDCWD, "/nowrite/x", O_RDONLY, 0) == 71);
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
    test.write_text(prefix + rules + "\n" + hooks + suffix)
    subprocess.run([os.environ.get("CC", "cc"), "-D_GNU_SOURCE", "-std=gnu11", "-Wall", "-Wextra",
                    str(test), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
