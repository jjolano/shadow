#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#import "UniversalHooks.h"
#import "sym_policy.h"
#import "../../policy/EnvironmentPolicy.h"
#import "../../policy/PathPolicy.h"

#import <unistd.h>
#import <wordexp.h>
#import <pthread.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>

// Present from the iOS 15 rootless floor.  Older SDKs did not expose the
// name, but forwarding command 102 is harmless there: only a successful
// path-returning call is filtered below.
#ifndef F_GETPATH_NOFIRMLINK
#define F_GETPATH_NOFIRMLINK 102
#endif

// Shared bootstrap-service matcher defined in mach.x (see there); used by
// the mach-lookup denial below. Deliberately not in hooks.h — only the
// bootstrap hooks and this file consume it.
extern BOOL shdw_bootstrap_service_restricted(const char* name);

// The `type` argument of sandbox_check carries flag bits (SANDBOX_CHECK_NO_REPORT
// and friends) OR'd over the filter type. The flag values are not stable
// across OS versions — Apple's public header says (1 << 16), while the
// dyld3/WebKit fallback enums use 0x40000000 — and the vendored header
// declares them as extern consts with no compile-time value. The flags never
// collide with the filter-type range (0..17), so the low 5 bits recover the
// type for inspection. The ORIGINAL `type` is always forwarded unchanged.
#define SHADOW_SANDBOX_FILTER_TYPE_MASK 0x1F

static kern_return_t (*original_task_for_pid)(task_port_t task, pid_t pid, task_port_t* target);
static kern_return_t replaced_task_for_pid(task_port_t task, pid_t pid, task_port_t* target) {
    if(!isCallerExternal()) {
        return original_task_for_pid(task, pid, target);
    }

    kern_return_t result = original_task_for_pid(task, pid, target);

    // Hide only the unexpected elevation: a SUCCESS for a process other than
    // self — stock iOS only grants task_for_pid to entitled processes, so a
    // non-self success is jailbreak-acquired. Deallocate the obtained right,
    // clear the output port, report the stock failure. Self task_for_pid is
    // a legitimate app pattern and passes through.
    if(result == KERN_SUCCESS && pid != getpid()) {
        if(target && *target != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), *target);
            *target = MACH_PORT_NULL;
        }

        return KERN_FAILURE;
    }

    return result;
}

static kern_return_t (*original_host_get_special_port)(host_priv_t host_priv, int node, int which, mach_port_t* port);
static kern_return_t replaced_host_get_special_port(host_priv_t host_priv, int node, int which, mach_port_t* port) {
    if(!isCallerExternal()) {
        return original_host_get_special_port(host_priv, node, which, port);
    }

    kern_return_t result = original_host_get_special_port(host_priv, node, which, port);

    // HOST_PRIV_PORT is the jailbreak elevation: stock iOS denies it to
    // unentitled processes, so a SUCCESS is the anomaly. Every other special
    // port (HOST_PORT, HOST_BOOTSTRAP_PORT, ...) is stock-expected and
    // passes through.
    if(result == KERN_SUCCESS && which == HOST_PRIV_PORT) {
        if(port && *port != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), *port);
            *port = MACH_PORT_NULL;
        }

        return KERN_FAILURE;
    }

    return result;
}

static kern_return_t (*original_task_get_special_port)(task_inspect_t task, int which_port, mach_port_t *special_port);
static kern_return_t replaced_task_get_special_port(task_inspect_t task, int which_port, mach_port_t *special_port) {
    if(!isCallerExternal()) {
        return original_task_get_special_port(task, which_port, special_port);
    }

    kern_return_t result = original_task_get_special_port(task, which_port, special_port);

    // TASK_BOOTSTRAP_PORT (and TASK_ACCESS_PORT, which XPC reads on stock)
    // are stock-expected and pass through. A SUCCESS for any other special
    // port (TASK_KERNEL_PORT/TASK_DEBUG_PORT/...) is the jailbreak
    // elevation: deallocate the right, clear the output, report the stock
    // failure.
    if(result == KERN_SUCCESS
    && which_port != TASK_BOOTSTRAP_PORT
    && which_port != TASK_ACCESS_PORT) {
        if(special_port && *special_port != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), *special_port);
            *special_port = MACH_PORT_NULL;
        }

        return KERN_FAILURE;
    }

    return result;
}

static int (*original_sigaction)(int sig, const struct sigaction *restrict act, struct sigaction *restrict oact);
static int replaced_sigaction(int sig, const struct sigaction *restrict act, struct sigaction *restrict oact) {
    int result = original_sigaction(sig, act, oact);

    // Sanitize the previous-handler output only after the original
    // SUCCEEDED: a failed call leaves oact untouched, and zeroing it over a
    // real error would deviate from stock.
    if(isCallerExternal() && result == 0) {
        NSLog(@"%@: %d", @"sigaction", sig);

        if(oact && (shdw_addr_is_restricted((oact->__sigaction_u).__sa_handler) || shdw_addr_is_restricted((oact->__sigaction_u).__sa_sigaction))) {
            memset(oact, 0, sizeof(struct sigaction));
        }
    }

    return result;
}

// --- signal family: previous-handler output sanitized only after the
// original succeeds, mirroring replaced_sigaction. `filter` is the caller
// classification evaluated at the hook site (isCallerExternal() must never
// run inside a helper — its return-address read would classify the helper's
// caller instead of signal's caller). ---

typedef void (*shdw_sighandler_t)(int);

// Returns the previous handler to report: SIG_DFL when the real handler
// lives in a restricted image (a detector querying back a jailbreak-library
// handler sees "no handler"). SIG_ERR (failure) is never an address and
// passes through.
static shdw_sighandler_t shdw_signal_sanitize_previous(shdw_sighandler_t previous, BOOL filter) {
    if(filter && previous != SIG_ERR && shdw_addr_is_restricted((void *) previous)) {
        return SIG_DFL;
    }

    return previous;
}

static shdw_sighandler_t (*original_signal)(int sig, shdw_sighandler_t handler);
static shdw_sighandler_t replaced_signal(int sig, shdw_sighandler_t handler) {
    return shdw_signal_sanitize_previous(original_signal(sig, handler), isCallerExternal());
}

static shdw_sighandler_t (*original_bsd_signal)(int sig, shdw_sighandler_t handler);
static shdw_sighandler_t replaced_bsd_signal(int sig, shdw_sighandler_t handler) {
    return shdw_signal_sanitize_previous(original_bsd_signal(sig, handler), isCallerExternal());
}

static shdw_sighandler_t (*original___signal_nobind)(int sig, shdw_sighandler_t handler);
static shdw_sighandler_t replaced___signal_nobind(int sig, shdw_sighandler_t handler) {
    return shdw_signal_sanitize_previous(original___signal_nobind(sig, handler), isCallerExternal());
}

static int (*original___sigaction)(int sig, const struct sigaction* act, struct sigaction* oact);
static int replaced___sigaction(int sig, const struct sigaction* act, struct sigaction* oact) {
    int result = original___sigaction(sig, act, oact);

    if(isCallerExternal() && result == 0 && oact
    && (shdw_addr_is_restricted((oact->__sigaction_u).__sa_handler) || shdw_addr_is_restricted((oact->__sigaction_u).__sa_sigaction))) {
        memset(oact, 0, sizeof(struct sigaction));
    }

    return result;
}

// sandbox_check file-operation policy: a restricted path under a
// file-read/file-write operation is denied. Write operations classify with
// write intent (a probe target that does not exist yet must still be
// denied); reads with read intent. Relative paths resolve against the
// process cwd, same as the *at family. Returns YES when the query must be
// denied — the caller reports the normal positive denial (1).
// Base options are immutable singletons. Relative paths build one local
// dictionary from a fresh getcwd, so chdir/fchdir cannot leave a stale cached
// working directory and concurrent callers never mutate shared state.
static NSDictionary* shdw_sandbox_check_options(BOOL is_write, BOOL needs_cwd) {
    static dispatch_once_t once;
    static NSDictionary* read_base = nil;
    static NSDictionary* write_base = nil;

    dispatch_once(&once, ^{
        read_base = @{kShadowRestrictionOperation : kShadowRestrictionOpRead};
        write_base = @{kShadowRestrictionOperation : kShadowRestrictionOpWrite};
    });

    NSDictionary* base = is_write ? write_base : read_base;

    if(!needs_cwd) {
        return base;
    }

    char cwd[PATH_MAX];
    if(!getcwd(cwd, sizeof(cwd))) {
        return nil;
    }

    NSString* cwdString = [NSString stringWithUTF8String:cwd];
    if(!cwdString) {
        return nil;
    }

    return @{kShadowRestrictionOperation : (is_write ? kShadowRestrictionOpWrite : kShadowRestrictionOpRead),
             kShadowRestrictionWorkingDir : cwdString};
}

static BOOL shdw_sandbox_check_file_denied(const char* operation, const char* path) {
    if(!operation || !path) {
        return NO;
    }

    BOOL is_write = strncmp(operation, "file-write-", 11) == 0;

    if(strcmp(operation, "file-read-data") != 0
    && strcmp(operation, "file-read-metadata") != 0
    && !is_write) {
        return NO;
    }

    @autoreleasepool {
        NSString* pathString = [NSString stringWithUTF8String:path];
        NSDictionary* options = shdw_sandbox_check_options(is_write, path[0] != '/');

        if(!options) {
            return NO;
        }

        return [_shadow isPathRestricted:pathString options:options];
    }
}

// Shared name/path inspection for sandbox_check and
// sandbox_check_by_audit_token: reads the first vararg of `inspect` (a copy
// owned by the caller) as a string and returns YES when the query must be
// denied. Only the name/path-taking filter types are inspected; int-taking
// types are never read here.
static BOOL shdw_sandbox_check_inspect(const char* operation, int filter_type, va_list inspect) {
    if(!operation) {
        return NO;
    }

    if(filter_type == SANDBOX_FILTER_GLOBAL_NAME || filter_type == SANDBOX_FILTER_LOCAL_NAME) {
        const char* name = va_arg(inspect, const char *);

        return strcmp(operation, "mach-lookup") == 0 && name && shdw_bootstrap_service_restricted(name);
    }

    if(filter_type == SANDBOX_FILTER_PATH) {
        const char* path = va_arg(inspect, const char *);

        return shdw_sandbox_check_file_denied(operation, path);
    }

    return NO;
}

static int (*original_sandbox_check)(pid_t pid, const char *operation, enum sandbox_filter_type type, ...);
static int replaced_sandbox_check(pid_t pid, const char *operation, enum sandbox_filter_type type, ...) {
    va_list args;
    va_start(args, type);

    // Key the inspection on the OPERATION string; only read the first
    // vararg as a string when the filter type is one of the name/path-taking
    // types (mach service lookups use GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT;
    // file checks use PATH; PID/index-style types pass an int and are
    // forwarded without inspection).
    if(isCallerExternal() && operation) {
        // Read from a COPY so the forward below still sees the full list.
        va_list inspect;
        va_copy(inspect, args);

        if(shdw_sandbox_check_inspect(operation, (int) type & SHADOW_SANDBOX_FILTER_TYPE_MASK, inspect)) {
            va_end(inspect);
            va_end(args);

            // Positive denial: stock reports a profile-denied operation as
            // 1; -1 is reserved for operations unknown to the profile and
            // would fingerprint the hook.
            return 1;
        }

        va_end(inspect);
    }

    // Forward the exact varargs for the filter type: NONE takes none, the
    // path/name family takes one string. (Int-taking filters from newer
    // runtimes fall into default: the slot round-trip preserves the value
    // and no string inspection runs for them.)
    switch((int) type & SHADOW_SANDBOX_FILTER_TYPE_MASK) {
        case SANDBOX_FILTER_NONE:
            va_end(args);
            return original_sandbox_check(pid, operation, type);

        default: {
            const char* filter_name = va_arg(args, const char *);
            va_end(args);
            return original_sandbox_check(pid, operation, type, filter_name);
        }
    }
}

static int (*original_fcntl)(int fd, int cmd, ...);
static int replaced_fcntl(int fd, int cmd, ...) {
    // Only commands that take a third argument get one read: the getters
    // (F_GETFD/F_GETFL/F_GETOWN/F_GETPROTECTIONCLASS/F_GETLEASE/...) take
    // none and must not consume a vararg the caller never passed. Anything
    // not listed below takes an argument (including F_SETSIZE).
    intptr_t arg = 0;
    off_t size_arg = 0;
    BOOL has_arg = YES;
    BOOL is_size_arg = NO;

    switch(cmd) {
        case F_GETFD:
        case F_GETFL:
        case F_GETOWN:
        case F_FULLFSYNC:
        case F_FLUSH_DATA:
        case F_CHKCLEAN:
        case F_FREEZE_FS:
        case F_THAW_FS:
        case F_BARRIERFSYNC:
        case F_GETNOSIGPIPE:
        case F_GETPROTECTIONLEVEL:
        case F_GETPROTECTIONCLASS:
#ifdef F_GETLEASE
        case F_GETLEASE:    /* iOS 16.5+ */
#endif
            has_arg = NO;
            break;

        case F_SETSIZE:
            // F_SETSIZE takes a 64-bit off_t: on armv7 reading the slot as
            // intptr_t would truncate it, so it is read/forwarded as off_t.
            is_size_arg = YES;
            break;

        default:
            break;
    }

    if(has_arg) {
        // The third argument's type is command-dependent: a pointer for
        // F_GETPATH/F_CHECK_LV, an int for F_SETFL/F_SETFD/.... Read the
        // full pointer-width slot (ints are int-promoted into it on arm64)
        // and pass it through unchanged — narrowing to int would truncate
        // pointers.
        va_list args;
        va_start(args, cmd);

        if(is_size_arg) {
            size_arg = va_arg(args, off_t);
        } else {
            arg = va_arg(args, intptr_t);
        }

        va_end(args);
    }

    if(isCallerExternal()) {
        if((cmd == F_GETPATH || cmd == F_GETPATH_NOFIRMLINK) && arg != 0) {
            int result = original_fcntl(fd, cmd, (void *) arg);

            // Do not disclose a hidden descriptor through either path
            // spelling. Internal F_GETPATH calls in PathPolicy bypass this
            // branch through isCallerExternal(). Own-bundle paths are
            // exempt, mirroring the open/stat siblings.
            if(result == 0 && !shdw_path_is_main_bundle_exempt((const char *) arg) &&
               (shdw_resolved_spelling_hidden((const char *) arg) || [_shadow isCPathRestricted:(const char *) arg])) {
                errno = ENOENT;
                return -1;
            }

            return result;
        }

        if(cmd == F_ADDSIGS) {
            // Prevent adding invalid code signatures.
            errno = EINVAL;
            return -1;
        }

        if(cmd == F_CHECK_LV) {
            // Library Validation
            if(arg != 0) {
                int result = original_fcntl(fd, cmd, (void *) arg);

                // Only interpret the caller's buffer after a SUCCESSFUL
                // original call — a failed call leaves it untouched.
                if(result == 0) {
                    fchecklv_t* checkInfo = (fchecklv_t *) arg;

                    // lv_error_message is optional: the kernel can succeed
                    // without providing one, so only clear it when present.
                    if(checkInfo->lv_error_message != NULL) {
                        ((char *) checkInfo->lv_error_message)[0] = '\0';
                    }
                }

                return result;
            }
        }

        if(cmd == F_ADDFILESIGS_RETURN) {
            errno = EINVAL;
            return -1;
        }
    }

    if(has_arg) {
        if(is_size_arg) {
            return original_fcntl(fd, cmd, size_arg);
        }

        return original_fcntl(fd, cmd, (void *) arg);
    }

    return original_fcntl(fd, cmd);
}

// --- exec family: typed wrappers (no more blanket ENOSYS anywhere) ---

// The `environ` symbol is rebound process-wide to Shadow's filtered copy
// (EnvironmentPolicy.m), so a child launched with the raw symbol would lose
// DYLD_INSERT_LIBRARIES and never load systemhook. execl/execv dispatch
// through execve with the REAL environment via shdw_env_real().

static int (*original_execve)(const char* path, char* const argv[], char* const envp[]);
static int (*original_execvp)(const char* file, char* const argv[]);

// exec policy: a hidden executable path answers ENOENT (the tweak's hidden-
// path denial style); benign paths go to the original. Only app-origin
// callers are filtered. The classification must be passed in from the hook
// site: isCallerExternal() reads the return address, and inside this helper
// it would classify the hook's own frame (Shadow-owned) instead of the
// caller's.
static BOOL shdw_exec_path_denied(BOOL callerExternal, const char* path) {
    return callerExternal && path && [_shadow isCPathRestricted:path];
}

// Single spawn-deny contract for every process-creation surface: a hidden
// executable path answers ENOENT, any other external spawn answers EPERM
// (the stock app-sandbox denial). One helper so execve/posix_spawn/fork/
// system/popen/wordexp can never disagree on the errno a detector compares.
// posix_spawn reports failure as a positive errno return (no errno set);
// every other surface sets errno and returns -1/NULL.
static int shdw_spawn_deny_errno(const char* path) {
    return (path && [_shadow isCPathRestricted:path]) ? ENOENT : EPERM;
}

// Collects the NULL-terminated variadic argv of an execl* call into a
// malloc'd array (the varargs live in the caller's stack and are not
// contiguous). arg0 is included as argv[0]; when envp_out is non-NULL, the
// environment pointer after the NULL terminator is also consumed. Returns
// NULL on allocation failure.
static char** shdw_execl_collect_argv(const char* arg0, char* const** envp_out, va_list args) {
    int count = 0;

    va_list count_args;
    va_copy(count_args, args);

    while(va_arg(count_args, const char *) != NULL) {
        count++;
    }

    va_end(count_args);

    char** argv = calloc((size_t) count + 2, sizeof(char *));

    if(!argv) {
        return NULL;
    }

    argv[0] = (char *) arg0;

    for(int i = 0; i < count; i++) {
        argv[i + 1] = (char *) va_arg(args, const char *);
    }

    argv[count + 1] = NULL;

    if(envp_out) {
        // Consume the terminating NULL, then the environment pointer that
        // execle places immediately after it.
        (void) va_arg(args, const char *);
        *envp_out = va_arg(args, char* const*);
    }

    return argv;
}

static int replaced_execl(const char* path, const char* arg0, ...) {
    if(shdw_exec_path_denied(isCallerExternal(), path)) {
        errno = ENOENT;
        return -1;
    }

    va_list args;
    va_start(args, arg0);
    char** argv = shdw_execl_collect_argv(arg0, NULL, args);
    va_end(args);

    if(!argv) {
        errno = ENOMEM;
        return -1;
    }

    // execl does not search PATH: dispatch through execve with the current
    // (REAL) environment — see the shdw_env_real() note above.
    int result = original_execve(path, argv, shdw_env_real());
    free(argv);
    return result;
}

static int replaced_execlp(const char* file, const char* arg0, ...) {
    if(shdw_exec_path_denied(isCallerExternal(), file)) {
        errno = ENOENT;
        return -1;
    }

    va_list args;
    va_start(args, arg0);
    char** argv = shdw_execl_collect_argv(arg0, NULL, args);
    va_end(args);

    if(!argv) {
        errno = ENOMEM;
        return -1;
    }

    // execlp searches PATH: dispatch through execvp.
    int result = original_execvp(file, argv);
    free(argv);
    return result;
}

static int replaced_execle(const char* path, const char* arg0, ...) {
    if(shdw_exec_path_denied(isCallerExternal(), path)) {
        errno = ENOENT;
        return -1;
    }

    va_list args;
    va_start(args, arg0);
    char* const* envp = NULL;
    char** argv = shdw_execl_collect_argv(arg0, &envp, args);
    va_end(args);

    if(!argv) {
        errno = ENOMEM;
        return -1;
    }

    int result = original_execve(path, argv, envp);
    free(argv);
    return result;
}

static int replaced_execv(const char* path, char* const argv[]) {
    if(shdw_exec_path_denied(isCallerExternal(), path)) {
        errno = ENOENT;
        return -1;
    }

    return original_execve(path, argv, shdw_env_real());
}

static int replaced_execvp(const char* file, char* const argv[]) {
    if(shdw_exec_path_denied(isCallerExternal(), file)) {
        errno = ENOENT;
        return -1;
    }

    return original_execvp(file, argv);
}

static int replaced_execve(const char* path, char* const argv[], char* const envp[]) {
    if(shdw_exec_path_denied(isCallerExternal(), path)) {
        errno = ENOENT;
        return -1;
    }

    return original_execve(path, argv, envp);
}

static int (*original_posix_spawn)(pid_t* pid, const char* path, const posix_spawn_file_actions_t* file_actions, const posix_spawnattr_t* attrp, char* const argv[], char* const envp[]);
static int replaced_posix_spawn(pid_t* pid, const char* path, const posix_spawn_file_actions_t* file_actions, const posix_spawnattr_t* attrp, char* const argv[], char* const envp[]) {
    if(isCallerExternal()) {
        if(pid) *pid = -1;
        // posix_spawn(2) reports failure as a POSITIVE errno-number return
        // value and does not set errno. Stock app sandboxes deny process
        // creation before execution (see shdw_spawn_deny_errno). A
        // bundle-exempt path names an existing binary the lookups report
        // present, so it answers the stock creation-denied EPERM — never
        // the absent-lane ENOENT.
        if(shdw_path_is_main_bundle_exempt(path)) {
            return EPERM;
        }
        return shdw_spawn_deny_errno(path);
    }

    return original_posix_spawn(pid, path, file_actions, attrp, argv, envp);
}

static int (*original_posix_spawnp)(pid_t* pid, const char* file, const posix_spawn_file_actions_t* file_actions, const posix_spawnattr_t* attrp, char* const argv[], char* const envp[]);
static int replaced_posix_spawnp(pid_t* pid, const char* file, const posix_spawn_file_actions_t* file_actions, const posix_spawnattr_t* attrp, char* const argv[], char* const envp[]) {
    if(isCallerExternal()) {
        if(pid) *pid = -1;
        if(shdw_path_is_main_bundle_exempt(file)) {
            return EPERM;
        }
        return shdw_spawn_deny_errno(file);
    }

    return original_posix_spawnp(pid, file, file_actions, attrp, argv, envp);
}

static pid_t (*original_fork)(void);
static pid_t (*resolved_fork)(void);
static pid_t replaced_fork(void) {
    if(isCallerExternal()) {
        // Stock-like denial for app-origin callers (see
        // shdw_spawn_deny_errno: no path involved, so always EPERM).
        errno = EPERM;
        return -1;
    }

    pid_t (*call_fork)(void) = original_fork ?: resolved_fork;

    if(!call_fork) {
        errno = ENOSYS;
        return -1;
    }

    return call_fork();
}

static pid_t (*original_vfork)(void);
static pid_t replaced_vfork(void) {
    if(isCallerExternal()) {
        errno = EPERM;
        return -1;
    }

    return original_vfork();
}

// --- system/popen/wordexp: the executed binary is /bin/sh, so tokens that
// look like paths and name a restricted path deny the whole command.

static BOOL shdw_command_hides_restricted_path(const char* command) {
    if(!command) {
        return NO;
    }

    size_t len = strlen(command);
    char* copy = malloc(len + 1);

    if(!copy) {
        return NO;
    }

    memcpy(copy, command, len + 1);

    BOOL denied = NO;
    char* save = NULL;

    for(char* token = strtok_r(copy, " \t\r\n", &save); token; token = strtok_r(NULL, " \t\r\n", &save)) {
        if((token[0] == '~' || strchr(token, '/')) && [_shadow isCPathRestricted:token]) {
            denied = YES;
            break;
        }
    }

    free(copy);
    return denied;
}

static int (*original_system)(const char* command);
static int replaced_system(const char* command) {
    if(command == NULL) {
        // Stock system(NULL) answers shell availability.
        return original_system(NULL);
    }

    if(isCallerExternal() && shdw_command_hides_restricted_path(command)) {
        // Hidden-path denial shares the spawn contract (ENOENT); a
        // non-restricted external spawn still fails like the sibling
        // surfaces — every spawn surface reports one agreed answer.
        errno = ENOENT;
        return -1;
    }

    return original_system(command);
}

static FILE* (*original_popen)(const char* command, const char* type);
static FILE* replaced_popen(const char* command, const char* type) {
    if(isCallerExternal() && shdw_command_hides_restricted_path(command)) {
        errno = ENOENT;
        return NULL;
    }

    return original_popen(command, type);
}

// wordexp: the words string is a command line ("ls /var/jb/usr/bin") whose
// expansion materializes concrete paths a detector then stats/reads — a
// restricted path embedded in the words must never expand. Same literal-token
// pre-scan as system/popen above (tokens are the pre-expansion words; no
// variable substitution is chased). A restricted token denies the whole
// expansion with WRDE_NOSPACE — a generic, stock-plausible failure; wordexp
// does not use errno, and callers treat the return code as an opaque error.
// The output struct is zeroed so an error-returning call leaves an empty
// expansion (we_wordc 0), never a partial one.
static int (*original_wordexp)(const char* words, wordexp_t* pwordexp, int flags);
static int replaced_wordexp(const char* words, wordexp_t* pwordexp, int flags) {
    if(isCallerExternal() && shdw_command_hides_restricted_path(words)) {
        memset(pwordexp, 0, sizeof(wordexp_t));
        return WRDE_NOSPACE;
    }

    return original_wordexp(words, pwordexp, flags);
}

// wordfree: pass-through, not hooked — it only frees a prior successful
// expansion, and after a denied wordexp the zeroed struct makes any wordfree
// a no-op (free(NULL)), so there is no surface to filter.

// sandbox_check_by_audit_token: applies the sandbox_check policy only when
// the token belongs to THIS process (a jailbreak library judging a foreign
// process is not our surface — pass through). The audit token's pid
// component is val[5].
static int (*original_sandbox_check_by_audit_token)(audit_token_t token, const char *operation, enum sandbox_filter_type type, ...);
static int replaced_sandbox_check_by_audit_token(audit_token_t token, const char *operation, enum sandbox_filter_type type, ...) {
    va_list args;
    va_start(args, type);

    if(isCallerExternal() && (pid_t) token.val[5] == getpid() && operation) {
        // Read from a COPY so the forward below still sees the full list.
        va_list inspect;
        va_copy(inspect, args);

        if(shdw_sandbox_check_inspect(operation, (int) type & SHADOW_SANDBOX_FILTER_TYPE_MASK, inspect)) {
            va_end(inspect);
            va_end(args);
            return 1;
        }

        va_end(inspect);
    }

    // Forward with the exact varargs for the filter type (same arity matrix
    // as sandbox_check).
    switch((int) type & SHADOW_SANDBOX_FILTER_TYPE_MASK) {
        case SANDBOX_FILTER_NONE:
            va_end(args);
            return original_sandbox_check_by_audit_token(token, operation, type);

        default: {
            const char* filter_name = va_arg(args, const char *);
            va_end(args);
            return original_sandbox_check_by_audit_token(token, operation, type, filter_name);
        }
    }
}

// task_get_exception_ports: a jailbreak's exception-based hooking engine
// (ElleKit's EKLaunchExceptionHandler) registers a task-level handler right,
// and detectors (privileged-access / debugger / exception-port probes) treat
// ANY non-null handler as injection evidence. Return an empty handler set for
// external self-task queries so the process looks pristine; internal Shadow
// callers see truth.
static kern_return_t (*original_task_get_exception_ports)(task_t task, exception_mask_t exception_mask, exception_mask_array_t masks, mach_msg_type_number_t *masksCnt, exception_handler_array_t old_handlers, exception_behavior_array_t old_behaviors, exception_flavor_array_t old_flavors);
static kern_return_t replaced_task_get_exception_ports(task_t task, exception_mask_t exception_mask, exception_mask_array_t masks, mach_msg_type_number_t *masksCnt, exception_handler_array_t old_handlers, exception_behavior_array_t old_behaviors, exception_flavor_array_t old_flavors) {
    kern_return_t result = original_task_get_exception_ports(task, exception_mask, masks, masksCnt, old_handlers, old_behaviors, old_flavors);

    // Only filter external self-task queries; internal callers and cross-task
    // queries (task != self) see the raw kernel reply.
    if(result != KERN_SUCCESS || !isCallerExternal() ||
       task != mach_task_self() ||
       !masksCnt || !masks || !old_handlers || !old_behaviors || !old_flavors) {
        return result;
    }

    // A freshly-launched app under Shadow must look like a pristine process
    // with no task-level exception handler: a jailbreak's exception-based
    // hooking engine (ElleKit's EKLaunchExceptionHandler) installs one, and
    // exception-port probes flag ANY non-null handler for the debugger-relevant
    // masks. A pre-injection snapshot is unreliable — ElleKit may register its
    // handler in its own load constructor, before the ShadowCore ctor could
    // snapshot — so drop every handler right the query would return.
    //
    // Shape matters as much as content: on a stock process the kernel coalesces
    // every requested mask under the shared null handler into a SINGLE record
    // (mask=union, port/behavior/flavor=0), so a query returns count==1, not 0.
    // Returning an empty set is itself anomalous — a probe that flags count!=1
    // (roothider) trips on the emptiness. Collapse to one null-handler record:
    // release every real port, OR the masks into slot 0, zero its handler/
    // behavior/flavor, and report count=1. This satisfies both "any non-null
    // handler" probes and "exactly one null record" probes. Internal callers
    // (above) still see the real ports for Shadow's own use.
    exception_mask_t unionMask = 0;
    for(mach_msg_type_number_t i = 0; i < *masksCnt; i++) {
        unionMask |= masks[i];
        if(old_handlers[i] != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), old_handlers[i]);
        }
    }
    if(unionMask == 0) unionMask = EXC_MASK_ALL;
    masks[0] = unionMask;
    old_handlers[0] = MACH_PORT_NULL;
    old_behaviors[0] = 0;
    old_flavors[0] = 0;
    *masksCnt = 1;
    return result;
}

// Loopback restricted ports: outbound port scans are denied unless the app
// itself owns a bound/listening endpoint. Inbound bind/listen are left to
// the kernel so an app can legitimately use the port (including SO_REUSEPORT)
// and its own self-connect behaves like stock.
static BOOL shdw_connect_port_restricted(uint16_t port) {
    return port == 27042 || port == 27043 || port == 4444 || port == 1234 ||
           port == 2222 || port == 1337 || port == 44 || port == 22;
}

#define SHDW_SOCKET_OWNED_MAX 32

typedef struct {
    BOOL used;
    BOOL listening;
    int fd;
} shdw_socket_owned_t;

static shdw_socket_owned_t shdw_socket_owned[SHDW_SOCKET_OWNED_MAX];
static pthread_mutex_t shdw_socket_owned_lock = PTHREAD_MUTEX_INITIALIZER;

static BOOL shdw_socket_fd_type(int fd, int* out_type) {
    if(fd < 0 || !out_type) {
        return NO;
    }

    int type = 0;
    socklen_t option_len = (socklen_t) sizeof(type);
    if(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &option_len) != 0 ||
       option_len < (socklen_t) sizeof(type)) {
        return NO;
    }

    *out_type = type;
    return YES;
}

static BOOL shdw_socket_classify_endpoint(const struct sockaddr_storage* storage,
                                          socklen_t length, BOOL allow_wildcard,
                                          int fd, uint16_t* out_port,
                                          BOOL* out_serves_v4,
                                          BOOL* out_serves_v6) {
    if(!storage || !out_port || !out_serves_v4 || !out_serves_v6) {
        return NO;
    }

    uint16_t port = 0;
    BOOL serves_v4 = NO;
    BOOL serves_v6 = NO;

    if(storage->ss_family == AF_INET &&
       length >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in* sin =
            (const struct sockaddr_in*) storage;
        port = ntohs(sin->sin_port);
        if(shdw_connect_port_restricted(port) &&
           ((allow_wildcard && sin->sin_addr.s_addr == htonl(INADDR_ANY)) ||
            sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK))) {
            serves_v4 = YES;
        }
    } else if(storage->ss_family == AF_INET6 &&
              length >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6* sin6 =
            (const struct sockaddr_in6*) storage;
        port = ntohs(sin6->sin6_port);
        if(shdw_connect_port_restricted(port)) {
            if(allow_wildcard &&
               IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) {
                serves_v6 = YES;
                int v6only = 1;
                socklen_t option_len = (socklen_t) sizeof(v6only);
                if(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                              &option_len) == 0 && v6only == 0) {
                    serves_v4 = YES;
                }
            } else if(IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) {
                serves_v6 = YES;
            }
        }
    } else {
        return NO;
    }

    if(!serves_v4 && !serves_v6) {
        return NO;
    }

    *out_port = port;
    *out_serves_v4 = serves_v4;
    *out_serves_v6 = serves_v6;
    return YES;
}

static BOOL shdw_socket_bound_endpoint(int fd, uint16_t* out_port,
                                       BOOL* out_serves_v4,
                                       BOOL* out_serves_v6) {
    if(fd < 0 || !out_port || !out_serves_v4 || !out_serves_v6) {
        return NO;
    }

    struct sockaddr_storage storage;
    socklen_t length = (socklen_t) sizeof(storage);
    if(getsockname(fd, (struct sockaddr*) &storage, &length) != 0) {
        return NO;
    }

    return shdw_socket_classify_endpoint(&storage, length, YES, fd, out_port,
                                         out_serves_v4, out_serves_v6);
}

// A connected datagram socket has one remote peer. Record that peer's
// restricted-loopback endpoint alongside local bound endpoints; stream peers
// stay out of the table.
static BOOL shdw_socket_remote_endpoint(int fd, uint16_t* out_port,
                                        BOOL* out_serves_v4,
                                        BOOL* out_serves_v6) {
    if(fd < 0 || !out_port || !out_serves_v4 || !out_serves_v6) {
        return NO;
    }

    int type = 0;
    if(!shdw_socket_fd_type(fd, &type) || type != SOCK_DGRAM) {
        return NO;
    }

    struct sockaddr_storage storage;
    socklen_t length = (socklen_t) sizeof(storage);
    if(getpeername(fd, (struct sockaddr*) &storage, &length) != 0) {
        return NO;
    }

    return shdw_socket_classify_endpoint(&storage, length, NO, fd, out_port,
                                         out_serves_v4, out_serves_v6);
}

static void shdw_socket_owned_note_fd(int fd, BOOL listening,
                                      BOOL set_listening) {
    int saved_errno = errno;
    uint16_t port = 0;
    BOOL serves_v4 = NO;
    BOOL serves_v6 = NO;
    BOOL tracked = shdw_socket_bound_endpoint(fd, &port, &serves_v4, &serves_v6);
    if(!tracked) {
        tracked = shdw_socket_remote_endpoint(fd, &port, &serves_v4,
                                              &serves_v6);
    }

    pthread_mutex_lock(&shdw_socket_owned_lock);

    int found = -1;
    int free_slot = -1;
    for(int i = 0; i < SHDW_SOCKET_OWNED_MAX; i++) {
        if(shdw_socket_owned[i].used) {
            if(shdw_socket_owned[i].fd == fd) {
                found = i;
                break;
            }
        } else if(free_slot < 0) {
            free_slot = i;
        }
    }

    if(!tracked) {
        if(found >= 0) {
            shdw_socket_owned[found].used = NO;
            shdw_socket_owned[found].listening = NO;
            shdw_socket_owned[found].fd = -1;
        }
    } else if(found < 0) {
        if(free_slot < 0) {
            static unsigned int next_slot = 0;
            free_slot = (int) (next_slot++ % SHDW_SOCKET_OWNED_MAX);
        }
        shdw_socket_owned[free_slot].used = YES;
        shdw_socket_owned[free_slot].listening = listening;
        shdw_socket_owned[free_slot].fd = fd;
    } else if(set_listening) {
        shdw_socket_owned[found].listening = listening;
    }

    pthread_mutex_unlock(&shdw_socket_owned_lock);
    errno = saved_errno;
}

static BOOL shdw_socket_owned_matches(int connect_fd, int family, uint16_t port) {
    int saved_errno = errno;
    int connect_type = 0;
    if(!shdw_socket_fd_type(connect_fd, &connect_type) ||
       (connect_type != SOCK_STREAM && connect_type != SOCK_DGRAM)) {
        errno = saved_errno;
        return NO;
    }

    BOOL matched = NO;

    pthread_mutex_lock(&shdw_socket_owned_lock);

    for(int i = 0; i < SHDW_SOCKET_OWNED_MAX; i++) {
        if(!shdw_socket_owned[i].used) {
            continue;
        }

        int fd = shdw_socket_owned[i].fd;
        uint16_t bound_port = 0;
        BOOL serves_v4 = NO;
        BOOL serves_v6 = NO;
        BOOL has_local = shdw_socket_bound_endpoint(
            fd, &bound_port, &serves_v4, &serves_v6);
        uint16_t remote_port = 0;
        BOOL remote_v4 = NO;
        BOOL remote_v6 = NO;
        BOOL has_remote = NO;
        if(connect_type == SOCK_DGRAM) {
            has_remote = shdw_socket_remote_endpoint(
                fd, &remote_port, &remote_v4, &remote_v6);
        }
        if(!has_local && !has_remote) {
            shdw_socket_owned[i].used = NO;
            shdw_socket_owned[i].listening = NO;
            shdw_socket_owned[i].fd = -1;
            continue;
        }

        int bound_type = 0;
        if(!shdw_socket_fd_type(fd, &bound_type) || bound_type != connect_type) {
            continue;
        }

        if(connect_type == SOCK_STREAM && !shdw_socket_owned[i].listening) {
            continue;
        }

        if(has_local && bound_port == port &&
           ((family == AF_INET && serves_v4) ||
            (family == AF_INET6 && serves_v6))) {
            matched = YES;
        }
        if(connect_type == SOCK_DGRAM && has_remote &&
           remote_port == port &&
           ((family == AF_INET && remote_v4) ||
            (family == AF_INET6 && remote_v6))) {
            matched = YES;
        }
    }

    pthread_mutex_unlock(&shdw_socket_owned_lock);
    errno = saved_errno;
    return matched;
}

// Shared by the libc hooks here and the raw syscall dispatch in syscall.x.
// Non-static under the dylib's hidden visibility; no caller classification
// inside (the call sites decide whether the call is external).
BOOL shdw_socket_connect_denied(int sockfd, const struct sockaddr *addr,
                                socklen_t addrlen) {
    int saved_errno = errno;
    BOOL denied = NO;

    if(addr && addrlen >= sizeof(struct sockaddr)) {
        if(addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
            if(sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
                uint16_t port = ntohs(sin->sin_port);
                if(shdw_connect_port_restricted(port) &&
                   !shdw_socket_owned_matches(sockfd, AF_INET, port)) {
                    denied = YES;
                }
            }
        } else if(addr->sa_family == AF_INET6 &&
                  addrlen >= sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *sin6 =
                (const struct sockaddr_in6 *)addr;
            if(IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) {
                uint16_t port = ntohs(sin6->sin6_port);
                if(shdw_connect_port_restricted(port) &&
                   !shdw_socket_owned_matches(sockfd, AF_INET6, port)) {
                    denied = YES;
                }
            }
        }
    }

    errno = saved_errno;
    return denied;
}

BOOL shdw_socket_connectx_denied(int sockfd, const sa_endpoints_t *endpoints) {
    if(!endpoints || !endpoints->sae_dstaddr) {
        return NO;
    }
    return shdw_socket_connect_denied(sockfd, endpoints->sae_dstaddr,
                                      endpoints->sae_dstaddrlen);
}

void shdw_socket_note_bind(int sockfd) {
    shdw_socket_owned_note_fd(sockfd, NO, YES);
}

void shdw_socket_note_listen(int sockfd) {
    shdw_socket_owned_note_fd(sockfd, YES, YES);
}

// A successfully accepted stream socket proves the app owns that server-side
// endpoint too, including listeners it may not have bound itself.
void shdw_socket_note_accept(int sockfd) {
    shdw_socket_owned_note_fd(sockfd, YES, YES);
}

void shdw_socket_note_remote(int sockfd) {
    int saved_errno = errno;
    int type = 0;
    if(shdw_socket_fd_type(sockfd, &type) && type == SOCK_DGRAM) {
        shdw_socket_owned_note_fd(sockfd, NO, NO);
    }
    errno = saved_errno;
}

static void shdw_socket_owned_clear_fd(int sockfd) {
    int saved_errno = errno;
    pthread_mutex_lock(&shdw_socket_owned_lock);
    for(int i = 0; i < SHDW_SOCKET_OWNED_MAX; i++) {
        if(shdw_socket_owned[i].used && shdw_socket_owned[i].fd == sockfd) {
            shdw_socket_owned[i].used = NO;
            shdw_socket_owned[i].listening = NO;
            shdw_socket_owned[i].fd = -1;
        }
    }
    pthread_mutex_unlock(&shdw_socket_owned_lock);
    errno = saved_errno;
}

void shdw_socket_note_disconnect(int sockfd) {
    shdw_socket_owned_clear_fd(sockfd);
}

void shdw_socket_note_close(int sockfd) {
    shdw_socket_owned_clear_fd(sockfd);
}

void shdw_socket_note_setsockopt(int sockfd, int level, int option_name,
                                 const void *option_value,
                                 socklen_t option_len) {
    if(level == SOL_SOCKET && option_name == SO_REUSEPORT && option_value &&
       option_len >= (socklen_t) sizeof(int)) {
        int enabled = 0;
        memcpy(&enabled, option_value, sizeof(enabled));
        if(enabled != 0) {
            shdw_socket_owned_note_fd(sockfd, NO, NO);
        }
    }
}

static int (*original_connect)(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
static int replaced_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if(!isCallerExternal()) {
        return original_connect(sockfd, addr, addrlen);
    }

    if(shdw_socket_connect_denied(sockfd, addr, addrlen)) {
        shdw_detector_detected("connect");
        errno = ECONNREFUSED;
        return -1;
    }

    return original_connect(sockfd, addr, addrlen);
}

static int (*original_connectx)(int sockfd, const sa_endpoints_t *endpoints,
                                sae_associd_t associd, unsigned int flags,
                                const struct iovec *iov, unsigned int iovcnt,
                                size_t *lenp, sae_connid_t *connid);
static int replaced_connectx(int sockfd, const sa_endpoints_t *endpoints,
                             sae_associd_t associd, unsigned int flags,
                             const struct iovec *iov, unsigned int iovcnt,
                             size_t *lenp, sae_connid_t *connid) {
    if(!isCallerExternal()) {
        return original_connectx(sockfd, endpoints, associd, flags, iov,
                                 iovcnt, lenp, connid);
    }

    if(shdw_socket_connectx_denied(sockfd, endpoints)) {
        shdw_detector_detected("connect");
        errno = ECONNREFUSED;
        return -1;
    }

    return original_connectx(sockfd, endpoints, associd, flags, iov, iovcnt,
                             lenp, connid);
}

static int (*original_accept)(int sockfd, struct sockaddr *addr,
                              socklen_t *addrlen);
static int replaced_accept(int sockfd, struct sockaddr *addr,
                           socklen_t *addrlen) {
    BOOL external = isCallerExternal();
    int result = original_accept(sockfd, addr, addrlen);
    if(external && result >= 0) {
        shdw_socket_note_accept(result);
    }
    return result;
}

static int (*original_close)(int fd);
static int replaced_close(int fd) {
    BOOL external = isCallerExternal();
    int result = original_close(fd);
    if(external && result == 0) {
        shdw_socket_note_close(fd);
    }
    return result;
}

static int (*original_disconnectx)(int sockfd, sae_associd_t associd,
                                   sae_connid_t connid);
static int replaced_disconnectx(int sockfd, sae_associd_t associd,
                                sae_connid_t connid) {
    BOOL external = isCallerExternal();
    int result = original_disconnectx(sockfd, associd, connid);
    if(external && result == 0) {
        shdw_socket_note_disconnect(sockfd);
    }
    return result;
}

static int (*original_bind)(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
static int replaced_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    BOOL external = isCallerExternal();
    int result = original_bind(sockfd, addr, addrlen);
    if(external && result == 0) {
        shdw_socket_note_bind(sockfd);
    }
    return result;
}

static int (*original_listen)(int sockfd, int backlog);
static int replaced_listen(int sockfd, int backlog) {
    BOOL external = isCallerExternal();
    int result = original_listen(sockfd, backlog);
    if(external && result == 0) {
        shdw_socket_note_listen(sockfd);
    }
    return result;
}

static int (*original_setsockopt)(int sockfd, int level, int option_name,
                                  const void *option_value, socklen_t option_len);
static int replaced_setsockopt(int sockfd, int level, int option_name,
                               const void *option_value, socklen_t option_len) {
    BOOL external = isCallerExternal();
    int result = original_setsockopt(sockfd, level, option_name, option_value,
                                     option_len);
    if(external && result == 0) {
        shdw_socket_note_setsockopt(sockfd, level, option_name, option_value,
                                    option_len);
    }
    return result;
}

static ssize_t (*original_sendto)(int sockfd, const void *buffer,
                                  size_t length, int flags,
                                  const struct sockaddr *dest_addr,
                                  socklen_t dest_len);
static ssize_t replaced_sendto(int sockfd, const void *buffer, size_t length,
                               int flags, const struct sockaddr *dest_addr,
                               socklen_t dest_len) {
    BOOL external = isCallerExternal();
    if(external && dest_addr &&
       shdw_socket_connect_denied(sockfd, dest_addr, dest_len)) {
        shdw_detector_detected("connect");
        errno = ECONNREFUSED;
        return -1;
    }

    ssize_t result = original_sendto(sockfd, buffer, length, flags, dest_addr,
                                     dest_len);
    if(external && result >= 0) {
        shdw_socket_note_remote(sockfd);
    }
    return result;
}

static ssize_t (*original_recvfrom)(int sockfd, void *buffer, size_t length,
                                    int flags, struct sockaddr *src_addr,
                                    socklen_t *src_len);
static ssize_t replaced_recvfrom(int sockfd, void *buffer, size_t length,
                                 int flags, struct sockaddr *src_addr,
                                 socklen_t *src_len) {
    BOOL external = isCallerExternal();
    ssize_t result = original_recvfrom(sockfd, buffer, length, flags, src_addr,
                                       src_len);
    if(external && result >= 0) {
        shdw_socket_note_remote(sockfd);
    }
    return result;
}

static ssize_t (*original_sendmsg)(int sockfd, const struct msghdr *msg,
                                   int flags);
static ssize_t replaced_sendmsg(int sockfd, const struct msghdr *msg,
                                int flags) {
    BOOL external = isCallerExternal();
    if(external && msg && msg->msg_name &&
       shdw_socket_connect_denied(sockfd, msg->msg_name,
                                  msg->msg_namelen)) {
        shdw_detector_detected("connect");
        errno = ECONNREFUSED;
        return -1;
    }

    ssize_t result = original_sendmsg(sockfd, msg, flags);
    if(external && result >= 0) {
        shdw_socket_note_remote(sockfd);
    }
    return result;
}

static ssize_t (*original_recvmsg)(int sockfd, struct msghdr *msg,
                                   int flags);
static ssize_t replaced_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    BOOL external = isCallerExternal();
    ssize_t result = original_recvmsg(sockfd, msg, flags);
    if(external && result >= 0) {
        shdw_socket_note_remote(sockfd);
    }
    return result;
}

void shdw_universal_sandbox(SHDWHookSession* hooks) {
    // %init(shadowhook_sandbox);
    // host_get_special_port/task_get_special_port/task_for_pid are raw Mach
    // trap wrappers — the same structural class as syscall/csops (see
    // syscall.x's shadowhook_syscall comment): reached by most callers
    // through a direct/pre-resolved branch into the dyld shared cache rather
    // than a GOT/import slot, so HookKit's auto-cover [INLINE, REBIND] lane
    // can silently fall back to litehook's inline prologue patch, which races
    // any other thread executing through the same hot function. Not
    // reproduced with these three specifically (unlike syscall/csops, which
    // crashed deterministically), but the hazard shape is identical and the
    // cost of being wrong is a process kill — hook them rebind-only, same
    // "skip cleanly when unhookable" tradeoff as the syscall.x fix.
    void* sym_sandbox_check = (void*)sandbox_check;
    if(![hooks hookFunction:sandbox_check withReplacement:replaced_sandbox_check outOldPtr:(void **) &original_sandbox_check]) {
        [hooks hookRebindSymbol:@"sandbox_check"
                withReplacement:replaced_sandbox_check
                       outOldPtr:(void **) &original_sandbox_check];
    }
    if(!original_sandbox_check) {
        original_sandbox_check = sym_sandbox_check;
    }
    // fcntl carried the whole fd-path policy (F_ADDSIGS denial, F_GETPATH hiding,
    // F_CHECK_LV) as the only member of this group installed without checking the
    // result or falling back to a rebind — every neighbour below does both. When
    // hookFunction: refuses fcntl, the replacement is silently absent and not one
    // of those policies runs: measured on device as a plain F_ADDSIGS of a real
    // jailbreak signature blob being ACCEPTED (no EINVAL) and F_GETPATH handing the
    // app the resolved backing path of a hidden object.
    void* sym_fcntl = (void*)fcntl;
    if(![hooks hookFunction:fcntl withReplacement:replaced_fcntl outOldPtr:(void **) &original_fcntl]) {
        [hooks hookRebindSymbol:@"fcntl" withReplacement:replaced_fcntl outOldPtr:(void **) &original_fcntl];
    }
    if(!original_fcntl) {
        original_fcntl = sym_fcntl;
    }
    [hooks hookRebindSymbol:@"host_get_special_port" withReplacement:replaced_host_get_special_port outOldPtr:(void **) &original_host_get_special_port];
    [hooks hookRebindSymbol:@"task_get_special_port" withReplacement:replaced_task_get_special_port outOldPtr:(void **) &original_task_get_special_port];
    [hooks hookRebindSymbol:@"task_for_pid" withReplacement:replaced_task_for_pid outOldPtr:(void **) &original_task_for_pid];
    [hooks hookFunction:sigaction withReplacement:replaced_sigaction outOldPtr:(void **) &original_sigaction];

    // These four forward through original_execve/original_execvp, so no output
    // cell is needed, but the dlsym policy returns their replacements
    // unconditionally — record the entry origin for dladdr even if the inline
    // install is refused.
    SHDWRememberHookedIMPRemap((const void *)replaced_execle,
                               (const void *)execle);
    SHDWRememberHookedIMPRemap((const void *)replaced_execlp,
                               (const void *)execlp);
    SHDWRememberHookedIMPRemap((const void *)replaced_execl,
                               (const void *)execl);
    [hooks hookFunction:execle withReplacement:replaced_execle outOldPtr:NULL];
    [hooks hookFunction:execlp withReplacement:replaced_execlp outOldPtr:NULL];
    [hooks hookFunction:execl withReplacement:replaced_execl outOldPtr:NULL];
    [hooks hookFunction:execve withReplacement:replaced_execve outOldPtr:(void **) &original_execve];
    [hooks hookFunction:execvp withReplacement:replaced_execvp outOldPtr:(void **) &original_execvp];
    SHDWRememberHookedIMPRemap((const void *)replaced_execv,
                               (const void *)execv);
    [hooks hookFunction:execv withReplacement:replaced_execv outOldPtr:NULL];
    if(![hooks hookFunction:posix_spawn withReplacement:replaced_posix_spawn outOldPtr:(void **) &original_posix_spawn]) {
        [hooks hookRebindSymbol:@"posix_spawn" withReplacement:replaced_posix_spawn outOldPtr:(void **) &original_posix_spawn];
    }
    if(![hooks hookFunction:posix_spawnp withReplacement:replaced_posix_spawnp outOldPtr:(void **) &original_posix_spawnp]) {
        [hooks hookRebindSymbol:@"posix_spawnp" withReplacement:replaced_posix_spawnp outOldPtr:(void **) &original_posix_spawnp];
    }
    void* sym_fork = shdw_resolve_libsystem("_fork");
    if(sym_fork) {
        resolved_fork = (pid_t (*)(void))sym_fork;
        if(![hooks hookFunction:sym_fork withReplacement:replaced_fork outOldPtr:(void **) &original_fork]) {
            [hooks hookRebindSymbol:@"fork" withReplacement:replaced_fork outOldPtr:(void **) &original_fork];
        }
        SHDWRebindClassicBindSlots("fork", (void *)replaced_fork, sym_fork);
    }
    [hooks hookFunction:vfork withReplacement:replaced_vfork outOldPtr:(void **) &original_vfork];

    // Signal aliases: runtime-resolved, skipped cleanly when absent.
    void* sym_signal = shdw_resolve_libsystem("_signal");
    if(sym_signal) {
        [hooks hookFunction:sym_signal withReplacement:replaced_signal outOldPtr:(void **) &original_signal];
    }

    sym_signal = shdw_resolve_libsystem("_bsd_signal");
    if(sym_signal) {
        [hooks hookFunction:sym_signal withReplacement:replaced_bsd_signal outOldPtr:(void **) &original_bsd_signal];
    }

    sym_signal = shdw_resolve_libsystem("____signal_nobind");
    if(sym_signal) {
        [hooks hookFunction:sym_signal withReplacement:replaced___signal_nobind outOldPtr:(void **) &original___signal_nobind];
    }

    sym_signal = shdw_resolve_libsystem("___sigaction");
    if(sym_signal) {
        [hooks hookFunction:sym_signal withReplacement:replaced___sigaction outOldPtr:(void **) &original___sigaction];
    }

    // Misc sibling surfaces: runtime-resolved, skipped cleanly when absent.
    void* sym_misc = shdw_resolve_libsystem("_system");
    if(sym_misc) {
        [hooks hookFunction:sym_misc withReplacement:replaced_system outOldPtr:(void **) &original_system];
    }

    sym_misc = shdw_resolve_libsystem("_popen");
    if(sym_misc) {
        [hooks hookFunction:sym_misc withReplacement:replaced_popen outOldPtr:(void **) &original_popen];
    }

    sym_misc = shdw_resolve_libsystem("_wordexp");
    if(sym_misc) {
        [hooks hookFunction:sym_misc withReplacement:replaced_wordexp outOldPtr:(void **) &original_wordexp];
    }

    sym_misc = shdw_resolve_libsystem("_sandbox_check_by_audit_token");
    if(sym_misc) {
        if(![hooks hookFunction:sym_misc withReplacement:replaced_sandbox_check_by_audit_token outOldPtr:(void **) &original_sandbox_check_by_audit_token]) {
            [hooks hookRebindSymbol:@"sandbox_check_by_audit_token"
                    withReplacement:replaced_sandbox_check_by_audit_token
                           outOldPtr:(void **) &original_sandbox_check_by_audit_token];
        }
        if(!original_sandbox_check_by_audit_token) {
            original_sandbox_check_by_audit_token = sym_misc;
        }
    }

    sym_misc = shdw_resolve_libsystem("_task_get_exception_ports");
    if(sym_misc) {
        [hooks hookFunction:sym_misc withReplacement:replaced_task_get_exception_ports outOldPtr:(void **) &original_task_get_exception_ports];
    }
    // Additive import rebind for statically-linked call sites.
    [hooks hookRebindSymbol:@"task_get_exception_ports"
            withReplacement:replaced_task_get_exception_ports
                   outOldPtr:(void **) &original_task_get_exception_ports];
    if(!original_task_get_exception_ports && sym_misc) {
        original_task_get_exception_ports = sym_misc;
    }

    // connect: runtime-resolved like _signal/_system; absent on exotic OS → skip.
    // iOS 15 can refuse the shared-cache inline patch (same constraint as
    // fork above and the LOWLEVEL open/stat fallbacks): fall back to rebind
    // so loopback port-scan denials actually install — without it BAT/
    // SafetyNet connect() to 127.0.0.1:22 succeeds and both fire.
    void* sym_connect = shdw_resolve_libsystem("_connect");
    if(sym_connect) {
        if(![hooks hookFunction:sym_connect withReplacement:replaced_connect outOldPtr:(void **) &original_connect]) {
            [hooks hookRebindSymbol:@"connect" withReplacement:replaced_connect outOldPtr:(void **) &original_connect];
        }
        SHDWRebindClassicBindSlots("connect", (void *)replaced_connect, sym_connect);
    }

    // connectx is the endpoints-based libc sibling of connect (not covered by
    // the syscall dispatch when called through libsystem). Runtime-resolved
    // and skipped cleanly when absent.
    void* sym_connectx = shdw_resolve_libsystem("_connectx");
    if(sym_connectx) {
        if(![hooks hookFunction:sym_connectx withReplacement:replaced_connectx outOldPtr:(void **) &original_connectx]) {
            [hooks hookRebindSymbol:@"connectx" withReplacement:replaced_connectx outOldPtr:(void **) &original_connectx];
        }
        SHDWRebindClassicBindSlots("connectx", (void *)replaced_connectx, sym_connectx);
    }

    // disconnectx tears down a connectx association; clear the fd's tracked
    // app-owned endpoint on success. Runtime-resolved and skipped when absent.
    void* sym_disconnectx = shdw_resolve_libsystem("_disconnectx");
    if(sym_disconnectx) {
        if(![hooks hookFunction:sym_disconnectx withReplacement:replaced_disconnectx outOldPtr:(void **) &original_disconnectx]) {
            [hooks hookRebindSymbol:@"disconnectx" withReplacement:replaced_disconnectx outOldPtr:(void **) &original_disconnectx];
        }
        SHDWRebindClassicBindSlots("disconnectx", (void *)replaced_disconnectx, sym_disconnectx);
    }

    // close clears a tracked endpoint as soon as the descriptor is released.
    void* sym_close = shdw_resolve_libsystem("_close");
    if(sym_close) {
        if(![hooks hookFunction:sym_close withReplacement:replaced_close outOldPtr:(void **) &original_close]) {
            [hooks hookRebindSymbol:@"close" withReplacement:replaced_close outOldPtr:(void **) &original_close];
        }
        if(!original_close) {
            original_close = (int (*)(int)) sym_close;
        }
        SHDWRebindClassicBindSlots("close", (void *)replaced_close, sym_close);
    }

    // accept records the accepted stream socket's local endpoint as app-owned
    // even when the listener was inherited rather than bound through our hooks.
    void* sym_accept = shdw_resolve_libsystem("_accept");
    if(sym_accept) {
        if(![hooks hookFunction:sym_accept withReplacement:replaced_accept outOldPtr:(void **) &original_accept]) {
            [hooks hookRebindSymbol:@"accept" withReplacement:replaced_accept outOldPtr:(void **) &original_accept];
        }
        SHDWRebindClassicBindSlots("accept", (void *)replaced_accept, sym_accept);
    }

    // bind/listen/setsockopt cover inbound listeners and SO_REUSEPORT. They
    // pass through to the kernel and only record app-owned endpoints so
    // restricted-loopback connect filtering does not block an app's own server.
    void* sym_bind = shdw_resolve_libsystem("_bind");
    if(sym_bind) {
        if(![hooks hookFunction:sym_bind withReplacement:replaced_bind outOldPtr:(void **) &original_bind]) {
            [hooks hookRebindSymbol:@"bind" withReplacement:replaced_bind outOldPtr:(void **) &original_bind];
        }
        SHDWRebindClassicBindSlots("bind", (void *)replaced_bind, sym_bind);
    }

    void* sym_listen = shdw_resolve_libsystem("_listen");
    if(sym_listen) {
        if(![hooks hookFunction:sym_listen withReplacement:replaced_listen outOldPtr:(void **) &original_listen]) {
            [hooks hookRebindSymbol:@"listen" withReplacement:replaced_listen outOldPtr:(void **) &original_listen];
        }
        SHDWRebindClassicBindSlots("listen", (void *)replaced_listen, sym_listen);
    }

    void* sym_setsockopt = shdw_resolve_libsystem("_setsockopt");
    if(sym_setsockopt) {
        if(![hooks hookFunction:sym_setsockopt withReplacement:replaced_setsockopt outOldPtr:(void **) &original_setsockopt]) {
            [hooks hookRebindSymbol:@"setsockopt" withReplacement:replaced_setsockopt outOldPtr:(void **) &original_setsockopt];
        }
        SHDWRebindClassicBindSlots("setsockopt", (void *)replaced_setsockopt, sym_setsockopt);
    }

    // sendto/recvfrom cover datagram traffic to restricted loopback ports and
    // record the remote peer of connected datagram sockets. sendto checks an
    // explicit destination with the same policy as connect.
    void* sym_sendto = shdw_resolve_libsystem("_sendto");
    if(sym_sendto) {
        if(![hooks hookFunction:sym_sendto withReplacement:replaced_sendto outOldPtr:(void **) &original_sendto]) {
            [hooks hookRebindSymbol:@"sendto" withReplacement:replaced_sendto outOldPtr:(void **) &original_sendto];
        }
        SHDWRebindClassicBindSlots("sendto", (void *)replaced_sendto, sym_sendto);
    }

    void* sym_recvfrom = shdw_resolve_libsystem("_recvfrom");
    if(sym_recvfrom) {
        if(![hooks hookFunction:sym_recvfrom withReplacement:replaced_recvfrom outOldPtr:(void **) &original_recvfrom]) {
            [hooks hookRebindSymbol:@"recvfrom" withReplacement:replaced_recvfrom outOldPtr:(void **) &original_recvfrom];
        }
        SHDWRebindClassicBindSlots("recvfrom", (void *)replaced_recvfrom, sym_recvfrom);
    }

    // sendmsg/recvmsg are the msghdr siblings of sendto/recvfrom. sendmsg
    // checks msg_name with the same policy as sendto; recvmsg only records
    // connected datagram peers after success and never adopts output addresses.
    void* sym_sendmsg = shdw_resolve_libsystem("_sendmsg");
    if(sym_sendmsg) {
        if(![hooks hookFunction:sym_sendmsg withReplacement:replaced_sendmsg outOldPtr:(void **) &original_sendmsg]) {
            [hooks hookRebindSymbol:@"sendmsg" withReplacement:replaced_sendmsg outOldPtr:(void **) &original_sendmsg];
        }
        SHDWRebindClassicBindSlots("sendmsg", (void *)replaced_sendmsg, sym_sendmsg);
    }

    void* sym_recvmsg = shdw_resolve_libsystem("_recvmsg");
    if(sym_recvmsg) {
        if(![hooks hookFunction:sym_recvmsg withReplacement:replaced_recvmsg outOldPtr:(void **) &original_recvmsg]) {
            [hooks hookRebindSymbol:@"recvmsg" withReplacement:replaced_recvmsg outOldPtr:(void **) &original_recvmsg];
        }
        SHDWRebindClassicBindSlots("recvmsg", (void *)replaced_recvmsg, sym_recvmsg);
    }
}

// Symbol policy for the sandbox C-function group (see dyld.x's
// shdw_sym_policy_table): dlsym must resolve every fishhook-rebound sandbox
// export to its replacement for external callers, so the GOT-vs-dlsym
// comparison agrees. Guarded by the original pointer: runtime-resolved
// aliases (signal family, system/popen/wordexp, sandbox_check_by_audit_token,
// task_get_exception_ports) only resolve to their replacement when a callable
// continuation is available. The exec family hooks with outOldPtr:NULL
// (no original_* to check) are unconditional — always resolve to their replacement.
static const shdw_sym_policy_entry_t shdw_sandbox_sym_policy_table[] = {
    { "accept", (void*)&replaced_accept, (void* const*)&original_accept },
    { "bind", (void*)&replaced_bind, (void* const*)&original_bind },
    { "bsd_signal", (void*)&replaced_bsd_signal, (void* const*)&original_bsd_signal },
    { "close", (void*)&replaced_close, (void* const*)&original_close },
    { "connect", (void*)&replaced_connect, (void* const*)&original_connect },
    { "connectx", (void*)&replaced_connectx, (void* const*)&original_connectx },
    { "disconnectx", (void*)&replaced_disconnectx, (void* const*)&original_disconnectx },
    { "execl", (void*)&replaced_execl, NULL },
    { "execle", (void*)&replaced_execle, NULL },
    { "execlp", (void*)&replaced_execlp, NULL },
    { "execv", (void*)&replaced_execv, NULL },
    { "execve", (void*)&replaced_execve, (void* const*)&original_execve },
    { "execvp", (void*)&replaced_execvp, (void* const*)&original_execvp },
    { "fcntl", (void*)&replaced_fcntl, (void* const*)&original_fcntl },
    { "fork", (void*)&replaced_fork, (void* const*)&original_fork },
    { "host_get_special_port", (void*)&replaced_host_get_special_port, (void* const*)&original_host_get_special_port },
    { "listen", (void*)&replaced_listen, (void* const*)&original_listen },
    { "popen", (void*)&replaced_popen, (void* const*)&original_popen },
    { "posix_spawn", (void*)&replaced_posix_spawn, (void* const*)&original_posix_spawn },
    { "posix_spawnp", (void*)&replaced_posix_spawnp, (void* const*)&original_posix_spawnp },
    { "recvfrom", (void*)&replaced_recvfrom, (void* const*)&original_recvfrom },
    { "recvmsg", (void*)&replaced_recvmsg, (void* const*)&original_recvmsg },
    { "sandbox_check", (void*)&replaced_sandbox_check, (void* const*)&original_sandbox_check },
    { "sandbox_check_by_audit_token", (void*)&replaced_sandbox_check_by_audit_token, (void* const*)&original_sandbox_check_by_audit_token },
    { "sendmsg", (void*)&replaced_sendmsg, (void* const*)&original_sendmsg },
    { "sendto", (void*)&replaced_sendto, (void* const*)&original_sendto },
    { "setsockopt", (void*)&replaced_setsockopt, (void* const*)&original_setsockopt },
    { "sigaction", (void*)&replaced_sigaction, (void* const*)&original_sigaction },
    { "signal", (void*)&replaced_signal, (void* const*)&original_signal },
    { "system", (void*)&replaced_system, (void* const*)&original_system },
    { "task_for_pid", (void*)&replaced_task_for_pid, (void* const*)&original_task_for_pid },
    { "task_get_exception_ports", (void*)&replaced_task_get_exception_ports, (void* const*)&original_task_get_exception_ports },
    { "task_get_special_port", (void*)&replaced_task_get_special_port, (void* const*)&original_task_get_special_port },
    { "vfork", (void*)&replaced_vfork, (void* const*)&original_vfork },
    { "wordexp", (void*)&replaced_wordexp, (void* const*)&original_wordexp },
    { "__sigaction", (void*)&replaced___sigaction, (void* const*)&original___sigaction },
    { "__signal_nobind", (void*)&replaced___signal_nobind, (void* const*)&original___signal_nobind },
};

void* shdw_sym_policy_lookup_sandbox(const char* name) {
    const shdw_sym_policy_entry_t* entry =
        shdw_sym_policy_find(shdw_sandbox_sym_policy_table,
                             sizeof(shdw_sandbox_sym_policy_table) /
                                 sizeof(shdw_sandbox_sym_policy_table[0]),
                             name);

    if(!entry) {
        return NULL;
    }

    if(entry->original && *entry->original == NULL) {
        // Some adapters resolve fork with dlsym(RTLD_DEFAULT). Keep
        // that route covered even when its tiny entrypoint cannot be
        // patched and the app has no fork import to rebind.
        if(strcmp(name, "fork") != 0 || !resolved_fork) {
            return NULL;  // runtime-resolved symbol not installed
        }
    }

    return entry->replacement;
}

// Reverse of the policy lookup: given a replacement address (what dlsym hands
// an external caller for a hooked sandbox symbol), return the original
// function address so a dladdr() on it resolves to the genuine system image
// (a function-origin hook check). Mirrors
// shdw_sym_original_for_replacement_libc; rows without a captured original
// (exec family) cannot remap. NULL when the address is not a hooked sandbox
// replacement.
void* shdw_sym_original_for_replacement_sandbox(const void* addr) {
    if(!addr) {
        return NULL;
    }
    for(size_t i = 0; i < sizeof(shdw_sandbox_sym_policy_table) / sizeof(shdw_sandbox_sym_policy_table[0]); i++) {
        if(shdw_sandbox_sym_policy_table[i].replacement == addr) {
            if(!shdw_sandbox_sym_policy_table[i].original || !*shdw_sandbox_sym_policy_table[i].original) {
                return NULL;
            }
            return *shdw_sandbox_sym_policy_table[i].original;
        }
    }
    return NULL;
}
