#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#import <bootstrap.h>
#import <copyfile.h>
#import <dirent.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <fts.h>
#import <ftw.h>
#import <glob.h>
#import <ifaddrs.h>
#import <mach-o/dyld.h>
#import <mach-o/dyld_images.h>
#import <mach-o/nlist.h>
#import <mach/host_special_ports.h>
#import <mach/mach.h>
#import <mach/mach_traps.h>
#import <mach/task_info.h>
#import <mach/task_special_ports.h>
#import <objc/runtime.h>
#import <removefile.h>
#import <sandbox.h>
#import <spawn.h>
#import <stdatomic.h>
#import <stdio.h>
#import <sys/clonefile.h>
#import <sys/event.h>
#import <sys/mount.h>
#import <sys/stat.h>
#import <sys/statvfs.h>
#import <sys/syscall.h>
#import <sys/sysctl.h>
#import <sys/syslimits.h>
#import <sys/time.h>
#import <sys/utsname.h>

#import "../../common.h"
#import "../HookRuntime.h"
#import <Shadow.h>
#import <Shadow/JBPath.h>
#import <Shadow/SHDWPlugin.h>

#import "../SHDWHookSession.h"

#import "Universal/path_rewrite.h"

// --- Hook-lane contract (hook-concealment front) ---------------------------
//
// Every hooked symbol lives on one of two lanes, and the lane choice is a
// STEALTH decision, not an implementation detail:
//
//   * REBIND lane (hookRebindSymbol / fishhook-style GOT and lazy-pointer
//     rebinding): only the pointer slots change; the function body keeps its
//     original bytes. Byte-comparison "system library hooking" detectors
//     (dlsym the symbol, compare the prologue against known-good encodings)
//     see nothing. Required for detection-hot symbols.
//
//   * SUBSTITUTOR/INLINE lane ([hooks hookFunction:] — ElleKit substitutor,
//     brk-patched prologues, or HKStrategyInline trampolines): the function's
//     first instructions are modified and are detectable by prologue
//     comparison.
//
// MUST stay on the rebind lane (currently: syscall.x — syscall, csops,
// ___syscall, _sysctlbyname, ___sysctlbyname, _csops_audittoken,
// _NSGetEnviron; rationale: hottest concurrent calls AND byte-integrity
// surface). The device probe battery's prologue-clean check pins this at
// runtime — moving one of these to the inline lane turns that probe FAIL by
// design. New detection-hot hooks go rebind-first; deviating needs a written
// rationale here.
//
// Rebinds self-heal against anti-fishhook undos: every rebind journals its
// import slots (SHDWHookSession.m) and specs (RebindRepair.x); slot stores
// are re-applied on image events, detector escalation, and external
// dlsym/dladdr/vm_region lookups, and late-loaded images get a scoped replay.
// The shared import-slot write guard (ImportSlotProtection.x: vm_protect /
// mach_vm_protect, mprotect, raw SYS_mprotect, inline-svc mprotect) refuses
// external write grants against read-only pages containing a journaled slot
// (including setMaximum bumps and the RW|COPY fishhook shape), then trips
// escalation and queues repair; already-writable pages keep native behavior.
//
// ---------------------------------------------------------------------------

// --- Target-availability contract (version-gating front) -------------------
//
// A hook installs only where its target exists on THIS device, and that is
// decided by what the runtime reports — never by an OS version number:
//
//   * PHASE/IMAGE readiness — the lifecycle events in shadowcore.x (ctor,
//     UIKit image, detector escalation, SDK fallback) place a unit after the
//     images its classes need. UIKit-class groups cannot install earlier.
//
//   * PRESENCE PROBE — resolve the class, selector, symbol, or private dyld
//     entry at install and skip what is absent: objc_getClass +
//     class_getInstanceMethod, shdw_resolve_libsystem, findSymbolInImage.
//     A target missing on this OS is terminal — it cannot appear later — so
//     these need no retry.
//
//   * DEFERRAL — a target that can load AFTER its install event, i.e. any
//     framework the payload does not link (LocalAuthentication, DeviceCheck),
//     is queued with [hooks performWhenTargetAvailable:] and re-attempted on
//     every image add and dlopen. A bare one-shot probe silently drops that
//     hook for the whole process. Late-loaded detector images are separately
//     covered by the rebind journal replay (RebindRepair.x).
//
// A numeric iOS comparison is allowed only for a private ABI/layout fact that
// cannot be probed by name — currently only the dyld private entry selection
// in dyld.x's dynamic-libraries-extra installer, where both entries can exist
// while just one is on the live call path. Gating any other hook install on
// kCFCoreFoundationVersionNumber is a bug: it hides the hook on OSes where the
// target does exist, and claims coverage where it does not.
//
// ---------------------------------------------------------------------------

// Resolve a libsystem C export by its Mach-O symbol name (e.g. "_signal") for
// the hand-written C-function groups (sandbox/syscall/mach/iokit). Use this
// instead of [hooks findSymbolInImage:NULL symbolName:@"_x"]: the vendored
// HookKit's NULL-image lookup falls back to an O(~600 loaded images)
// dlopen(RTLD_NOLOAD)+dlsym walk, and each MISS (a private symbol that no image
// exports, e.g. "____signal_nobind") walks the whole list — ~4.6s per miss on
// an iPhone 7, which is the entire sandbox (9.3s, 2 misses) + syscall
// (4.6s, 1 miss) ctor cost. dlsym(RTLD_DEFAULT) hits dyld's export hash in
// O(1): found symbols resolve identically (all these live in the global
// libsystem namespace), and misses fail instantly instead of walking. Shadow's
// own dlsym hook short-circuits internal callers to original_dlsym (see
// replaced_dlsym), so this stays a real, unfiltered lookup during the ctor.
// findSymbolInImage takes the Mach-O name (leading '_'); dlsym wants the C
// name.
static inline void *shdw_resolve_libsystem(const char *mach_symbol) {
  if (!mach_symbol || !mach_symbol[0]) {
    return NULL;
  }

  const char *c_name = (mach_symbol[0] == '_') ? mach_symbol + 1 : mach_symbol;

  return dlsym(RTLD_DEFAULT, c_name);
}

// Universal_PathRewrite is configured from the constructor's resolved prefs
// before any hooks install. Reading NSUserDefaults lazily from a live
// Foundation hook re-enters the hook stack and can deadlock.

// Natural-ENOENT rewrite for libc path hooks: hand the caller a munged COPY
// and let the real function fail with the kernel's own ENOENT. Returns the
// copy (thread-local, valid until the next call on this thread) or NULL when
// the pref is off or the path cannot be rewritten.
//
// The caller's buffer is NEVER modified: stat/access/open/readlink take a
// const char *, so writing into it would corrupt caller memory and hand a
// detector a changed pathname after a call that is documented as pure.
static inline const char *shdw_libc_try_rewrite(const char *pathname) {
  static _Thread_local char rewritten[PATH_MAX];

  if (!shdw_path_rewrite_enabled() || pathname == NULL) {
    return NULL;
  }

  return shdw_path_rewrite_copy(pathname, rewritten, sizeof rewritten);
}

// Entry bound for the EVFILT_PROC changelist scans (kevent/kevent64 on the
// libc, syscall(2) and inline-svc lanes). Those scans walk the caller's
// changelist BEFORE the kernel validates it, so an oversized nchanges faults
// inside Shadow's own frame where stock would answer EFAULT from the kernel.
// Real changelists carry a handful of entries; past this bound the scan stops
// and the kernel answers (stock error shape), so the filter never turns a
// caller's bad argument into a crash in the hook.
#define SHDW_KEVENT_SCAN_MAX 256

// Rebind symbols owned by ImportSlotProtection.x and prioritized by repair.
#define SHDW_IMPORT_GUARD_SYMBOL "vm_protect"
#define SHDW_IMPORT_MACH_GUARD_SYMBOL "mach_vm_protect"
#define SHDW_IMPORT_KERNELRPC_GUARD_SYMBOL "_kernelrpc_mach_vm_protect_trap"
#define SHDW_IMPORT_KERNELRPC_PROTECT_GUARD_SYMBOL "_kernelrpc_mach_vm_protect"

// private symbols
#import "../../../vendor/apple/codesign.h"
#import "../../../vendor/apple/dyld_priv.h"
#import "../../../vendor/apple/ptrace.h"

// C0-2 caller classification for isCallerExternal(): YES = this caller must
// be shown FILTERED results (app code, embedded/static detectors, system
// frameworks, Foundation forwarding acting on their behalf); NO = Shadow's
// own code, which sees truth. The old model ("any image outside the app
// bundle is a tweak → truth") let every system frame and embedded detector
// bypass filtering; the new model grants truth ONLY to a return address in an
// exact installed Shadow package image, or a thread inside an internal read
// scope (SHADOW_INTERNAL_SCOPE; see shdwInternalBusy in Core.h).
// This is the predicate -[Shadow isAddrExternal:] applied per call. The
// Shadow-owned images are few and each span is fixed once its image is
// loaded, so dyld.x keeps a snapshot of their spans instead of answering
// every call with a dyld image-list walk (the old per-return-address table
// thrashed: ~260 distinct call sites vs 128 direct-mapped slots, and every
// add/remove image forced a wave of recomputes). Snapshot is
// double-buffered: the writer rebuilds the inactive copy and publishes it
// with one release store; readers take one acquire load and never see a
// torn buffer. dyld.x refreshes the snapshot at install — before any hook
// group installs — and on every add/remove image callback, so the published
// set is never stale in practice.
// NOTE: the collector in dyld.x gathers only literal package paths for the
// Shadow stub, framework, and ShadowCore payload. It rebuilds at install and
// on every add/remove image callback, so the published set tracks those mapped
// images. The internal-read scope remains the truth signal before a range
// refresh; outside ranges and scopes everyone is external.
// The tables themselves, and the pure lookup over them, live in ranges.h so
// host tests can exercise the lookup without this file's iOS-only headers.
#import "Universal/ranges.h"

extern shdw_own_ranges_t _shdw_own_ranges_a;
extern shdw_own_ranges_t _shdw_own_ranges_b;
extern shdw_own_ranges_t *_shdw_own_ranges_published; // atomic
extern _Atomic(uint32_t) _shdw_own_ranges_readers_a;
extern _Atomic(uint32_t) _shdw_own_ranges_readers_b;
extern _Atomic(uint64_t) _shdw_own_ranges_epoch;

static inline shdw_own_ranges_t *shdw_own_ranges_acquire(void) {
  for (;;) {
    uint64_t epoch =
        atomic_load_explicit(&_shdw_own_ranges_epoch, memory_order_seq_cst);
    shdw_own_ranges_t *r =
        __atomic_load_n(&_shdw_own_ranges_published, __ATOMIC_ACQUIRE);
    _Atomic(uint32_t) *readers = (r == &_shdw_own_ranges_a)
                                     ? &_shdw_own_ranges_readers_a
                                     : &_shdw_own_ranges_readers_b;
    atomic_fetch_add_explicit(readers, 1, memory_order_seq_cst);
    if (__atomic_load_n(&_shdw_own_ranges_published, __ATOMIC_ACQUIRE) == r &&
        atomic_load_explicit(&_shdw_own_ranges_epoch, memory_order_seq_cst) ==
            epoch) {
      return r;
    }
    atomic_fetch_sub_explicit(readers, 1, memory_order_release);
  }
}

static inline void shdw_own_ranges_release(shdw_own_ranges_t *r) {
  _Atomic(uint32_t) *readers = (r == &_shdw_own_ranges_a)
                                   ? &_shdw_own_ranges_readers_a
                                   : &_shdw_own_ranges_readers_b;
  atomic_fetch_sub_explicit(readers, 1, memory_order_release);
}

static inline BOOL shdw_addr_in_own_ranges(const void *addr) {
  if (!addr) {
    return NO;
  }

  uintptr_t a = (uintptr_t)addr;
  shdw_own_ranges_t *ranges = shdw_own_ranges_acquire();
  BOOL found = NO;
  for (uint32_t i = 0; i < ranges->count; i++) {
    if (a >= ranges->range[i].base && a < ranges->range[i].end) {
      found = YES;
      break;
    }
  }
  shdw_own_ranges_release(ranges);
  return found;
}

// Writers wait for readers holding the buffer they are about to overwrite.
void shdw_own_ranges_wait_quiescent(shdw_own_ranges_t *buffer);

// Restricted image spans for shdw_addr_is_restricted() — the address-keyed
// half of the same idea as the own-ranges snapshot above, built in the same
// walk (see shdw_own_ranges_refresh in dyld.x).
//
// -[Shadow isAddrRestricted:] answers "is the image containing this address
// restricted" by calling dyld_image_path_containing_address() — a linear walk
// of every loaded image — and then running the full string pipeline on the
// result. That is an address-keyed question answered by a path-keyed engine,
// once per call, and the hooks ask it in loops: class_copyMethodList asks it
// twice per method of the class, and UIKit's _classWithImplementationOfSelector
// walks a whole class hierarchy, so one appearance setter costs thousands of
// engine queries (observed on-device: Bitwarden, ~18s of launch CPU against a
// ~20s watchdog budget, killed with 0x8BADF00D).
//
// The set of restricted images is small (Shadow's own artifacts plus whatever
// jailbreak images a ruleset denies) and only changes when an image loads or
// the rulesets reload, so classify once per image per change and answer calls
// from a range table — the same trade shdw_own_ranges already makes.
extern shdw_restricted_ranges_t _shdw_restricted_ranges_a;
extern shdw_restricted_ranges_t _shdw_restricted_ranges_b;
extern shdw_restricted_ranges_t *_shdw_restricted_ranges_published; // atomic
extern _Atomic(uint32_t) _shdw_restricted_ranges_readers_a;
extern _Atomic(uint32_t) _shdw_restricted_ranges_readers_b;
extern _Atomic(uint64_t) _shdw_restricted_ranges_epoch;

static inline shdw_restricted_ranges_t *shdw_restricted_ranges_acquire(void) {
  for (;;) {
    uint64_t epoch = atomic_load_explicit(&_shdw_restricted_ranges_epoch,
                                          memory_order_seq_cst);
    shdw_restricted_ranges_t *r =
        __atomic_load_n(&_shdw_restricted_ranges_published, __ATOMIC_ACQUIRE);
    _Atomic(uint32_t) *readers = (r == &_shdw_restricted_ranges_a)
                                     ? &_shdw_restricted_ranges_readers_a
                                     : &_shdw_restricted_ranges_readers_b;
    atomic_fetch_add_explicit(readers, 1, memory_order_seq_cst);
    if (__atomic_load_n(&_shdw_restricted_ranges_published, __ATOMIC_ACQUIRE) ==
            r &&
        atomic_load_explicit(&_shdw_restricted_ranges_epoch,
                             memory_order_seq_cst) == epoch) {
      return r;
    }
    atomic_fetch_sub_explicit(readers, 1, memory_order_release);
  }
}

static inline void shdw_restricted_ranges_release(shdw_restricted_ranges_t *r) {
  _Atomic(uint32_t) *readers = (r == &_shdw_restricted_ranges_a)
                                   ? &_shdw_restricted_ranges_readers_a
                                   : &_shdw_restricted_ranges_readers_b;
  atomic_fetch_sub_explicit(readers, 1, memory_order_release);
}

static inline uint64_t shdw_restricted_ranges_generation(void) {
  shdw_restricted_ranges_t *r = shdw_restricted_ranges_acquire();
  uint64_t generation = r->generation;
  shdw_restricted_ranges_release(r);
  return generation;
}

void shdw_restricted_ranges_wait_quiescent(shdw_restricted_ranges_t *buffer);

// C0-2 internal-scope primitives for dylib code that needs truth (jailbreakd
// probes, own reads). SHADOW_INTERNAL_SCOPE itself is defined in Core.h and
// works from either binary; these helpers are the dylib-side equivalents of
// the macro's enter/exit halves for finer-grained control.
static inline void shdw_enter_internal(void) { [Shadow shdwEnterInternalRead]; }

static inline void shdw_exit_internal(void) { [Shadow shdwExitInternalRead]; }

static inline BOOL shdw_caller_is_external(const void *ra) {
  // ponytail: per-thread last-RA cache — most file/mach probes hit the same 2-3
  // call sites
  if (shdwInternalBusy() != 0)
    return NO;
  uintptr_t a = (uintptr_t)ra;
  static __thread uintptr_t cached_ra = 0;
  static __thread BOOL cached_res = YES;
  static __thread BOOL cached_valid = NO;
  if (cached_valid && cached_ra == a)
    return cached_res;
  shdw_own_ranges_t *ranges = shdw_own_ranges_acquire();
  for (uint32_t i = 0; i < ranges->count; i++) {
    if (a >= ranges->range[i].base && a < ranges->range[i].end) {
      shdw_own_ranges_release(ranges);
      cached_ra = a;
      cached_res = NO;
      cached_valid = YES;
      return NO;
    }
  }
  shdw_own_ranges_release(ranges);
  cached_ra = a;
  cached_res = YES;
  cached_valid = YES;
  return YES;
}

// Is the image containing `addr` restricted? Same verdict as
// -[Shadow isAddrRestricted:], answered from the snapshot above instead of a
// dyld image walk plus the string pipeline (see shdw_restricted_ranges_t).
//
// Falls back to the real predicate whenever the snapshot cannot be trusted to
// answer completely — it overflowed, or a ruleset reload has landed since it
// was classified. Both fall-backs are correctness-preserving and rare; the
// next refresh republishes a table that answers directly again.
static inline BOOL shdw_addr_is_restricted(const void *addr) {
  shdw_restricted_ranges_t *ranges = shdw_restricted_ranges_acquire();
  shdw_range_verdict_t verdict = shdw_ranges_lookup(
      ranges,
      atomic_load_explicit(&shdw_ruleset_generation, memory_order_acquire),
      (uintptr_t)addr);
  shdw_restricted_ranges_release(ranges);

  if (verdict == SHDW_RANGE_UNKNOWN) {
    return [_shadow isAddrRestricted:addr];
  }

  return verdict == SHDW_RANGE_YES;
}

// Rebuilds the Shadow-owned image spans and the restricted image spans from the
// current dyld image list. Called by dyld.x at install and from its add/remove
// image callbacks.
void shdw_own_ranges_refresh(void);

// `legacy` selects the getdirentries(2) 32-bit-inode record layout.
long shdw_dirents_filtered(char *buf, long count, const char *dir, BOOL legacy);
BOOL shdw_fd_visible_path_restricted(int fd);

// Contiguous mapping run of one image ([min segment vmaddr, run end) + slide,
// __PAGEZERO excluded), for both Mach-O header shapes the lanes ship. Shared by
// the restricted-image table, the rebind journal's unload prune and objc.x's
// main-image span. NO when the header magic is neither MH_MAGIC nor
// MH_MAGIC_64, or the segments are unusable: callers must treat that as
// "cannot answer", never as "not restricted".
BOOL shdw_image_span(const struct mach_header *mh, intptr_t slide,
                     uintptr_t *outBase, uintptr_t *outEnd);

// LC_UUID of a 64-bit image, bounds-checked against its load commands.
BOOL shdw_image_copy_uuid(const struct mach_header *header, uint8_t out[16]);

// Exact canonical package-path matcher for Shadow's runtime images. Defined
// in dyld.x and shared with objc.x; it is intentionally not the broader
// protected-image hiding predicate.
BOOL shdw_is_shadow_runtime_image(const char *path);

// Real main-executable resolution (see dyld.x). Do NOT use image index 0: a
// rootless jailbreak's launch dylib (systemhook) sits there instead of the app.
const struct mach_header *shdw_main_executable_image_index(uint32_t *outIndex);
const char *shdw_main_executable_name(void);

#define isCallerExternal()                                                     \
  shdw_caller_is_external(                                                     \
      __builtin_extract_return_addr(__builtin_return_address(0)))

#define SHADOW_RETURN_NIL_IF_PATH_RESTRICTED(path)                             \
  do {                                                                         \
    if (isCallerExternal() && [_shadow isPathRestricted:(path)]) {             \
      return nil;                                                              \
    }                                                                          \
  } while (0)

#define SHADOW_RETURN_NIL_IF_URL_RESTRICTED(url)                               \
  do {                                                                         \
    if (isCallerExternal() && [_shadow isURLRestricted:(url)]) {               \
      return nil;                                                              \
    }                                                                          \
  } while (0)

static inline NSDictionary *shdw_restriction_write_options(void) {
  return @{kShadowRestrictionOperation : kShadowRestrictionOpWrite};
}

// User opt-in for aggressive detector neutralization (global or per-app). When
// YES, adapters may run disable-style paths that force a detector's verdict;
// when NO, only natural stock-shaped bypasses run. See
// SHDWDetectorAggressiveID.
extern BOOL shdw_detector_aggressive;

// Emergency kill-switch for the dyld_all_image_infos memory-hiding patch
// (AR2). The patch is unconditional by default (untrusted callers read the
// raw struct via task_info / _dyld_get_all_image_infos), but a misbehaving
// patch on a new iOS must be disableable without a reinstall: set by dylib.x
// from the Universal_MemoryLevelHiding pref (default YES). When NO, dyld.x
// restores dyld's original struct fields and never re-patches — the
// direct-memory-read surface is re-exposed (detection exposure returns) but the
// crash stops.
extern BOOL shdw_memory_hiding_enabled;

// Behavioral tripwire escalation (dylib.x): called when a non-tweak caller
// probes the jailbreak (JB-indicator path/symbol/dylib) or a known detector
// loads post-spawn. Idempotent; installs the detector-gated hook groups the
// ctor skipped. Safe to call from hooked functions and the image watcher.
extern void shdw_detector_detected(const char *reason);

// Raw-syscall policy categories (hooks/Universal/syscall.x dispatch;
// shared with the svc-patch trampoline in hooks/Universal/svc_patch.x).
typedef enum {
  SHADW_RAW_CAT_NONE = 0,  // forwarded, never inspected (no current row)
  SHADW_RAW_CAT_ACCESSX,   // access_extended batch: after-success per-entry
  SHADW_RAW_CAT_PTRACE,    // PT_DENY_ATTACH short-circuit
  SHADW_RAW_CAT_PATH,      // single pathname inspection
  SHADW_RAW_CAT_AT,        // dirfd-aware *at inspection
  SHADW_RAW_CAT_SYSCTL,    // KERN_PROC/KERN_PROCARGS2 policy
  SHADW_RAW_CAT_CSOPS,     // MARKKILL pre-reject + after-success
  SHADW_RAW_CAT_DIRENT,    // raw getdirentries(64) after-success filter
  SHADW_RAW_CAT_FDXATTR,   // fd-based xattr inspection
  SHADW_RAW_CAT_PATH3I,    // (path, uid/gid/int, ...) mutators: chown/lchown
  SHADW_RAW_CAT_PATHMD,    // (path, mode, dev) mutators: mknod
  SHADW_RAW_CAT_PATHOFF,   // (path, off_t) mutators: truncate
  SHADW_RAW_CAT_FDOFF,     // (fd, off_t) mutators: ftruncate (EBADF)
  SHADW_RAW_CAT_FDMODE,    // (fd, mode) mutators: fchmod (EBADF)
  SHADW_RAW_CAT_FDUIDGID,  // (fd, uid, gid) mutators: fchown (EBADF)
  SHADW_RAW_CAT_PATHPATH,  // (path, path, ...) copy: copyfile (both ends)
  SHADW_RAW_CAT_COPYFILE,  // raw copyfile pair: same endpoints, EINVAL-native
                           // lane
  SHADW_RAW_CAT_CLONEAT,   // (dirfd, path, dirfd, path, ...) clone: clonefileat
  SHADW_RAW_CAT_FDPATH,    // (fd, dirfd, path, ...) clone: fclonefileat
  SHADW_RAW_CAT_SYMLINKAT, // (path, dirfd, path) link: symlinkat (location via
                           // dirfd); also symlink (path, path)
  SHADW_RAW_CAT_KILL,      // kill(pid, sig) liveness probe (ESRCH)
  SHADW_RAW_CAT_KEVENT,    // kevent EVFILT_PROC liveness probe (ESRCH)
  SHADW_RAW_CAT_KEVENT64,  // kevent64 EVFILT_PROC liveness probe (ESRCH)
  SHADW_RAW_CAT_GETFSSTAT, // raw getfsstat(64) after-success mount filter
  SHADW_RAW_CAT_FSGETPATH, // raw fsgetpath(ext) after-success path filter
  SHADW_RAW_CAT_PROCINFO, // raw proc_info(2) region-path after-success sanitize
  SHADW_RAW_CAT_STATFS,   // raw statfs64 single-mount filter
  SHADW_RAW_CAT_FSTATFS,  // raw fstatfs64(fd, buf) single-mount filter
  SHADW_RAW_CAT_GETATTRLISTBULK, // raw getattrlistbulk(2) after-success record
                                 // filter
  SHADW_RAW_CAT_MMAP,            // raw SYS_mmap direct executable mapping
  SHADW_RAW_CAT_MPROTECT,        // raw SYS_mprotect publication transition
  SHADW_RAW_CAT_MUNMAP,          // raw SYS_munmap drops tracked JIT ranges
  SHADW_RAW_CAT_SOCKET, // restricted-loopback connect/bind/listen/setsockopt
  SHADW_RAW_CAT_RENAME, // (path, path) rename pair: both ends, entry identity
  SHADW_RAW_CAT_GUARDEDOPEN, // guarded_open_np family: hidden path -> ""
  SHADW_RAW_CAT_RENAMEAT, // (dirfd, path, dirfd, path, ...) renameat pair: both
                          // ends, entry identity
#ifdef SYS_freadlink
  SHADW_RAW_CAT_FREADLINK, // raw freadlink(fd) inspection (15.6-floor number)
#endif
} shdw_raw_syscall_category_t;

shdw_raw_syscall_category_t shdw_raw_syscall_category(int number);
// Forward an external raw-svc call through the shared syscall dispatch so
// inline svc sites inherit every raw category's policy/filters. Returns the
// syscall result; out_errno receives the errno for a -1 failure (0 otherwise).
long shdw_svc_raw_forward(int number, uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6,
                          uint64_t a7, int *out_errno);

// Shared mount-array sanitizer (defined in hooks/Universal/libc.x): removes
// hidden mounts, compacts survivors in place, returns the filtered count. The
// libc getfsstat/getmntinfo hooks AND the raw getfsstat(64) syscall dispatch
// call the SAME function so both surfaces agree on which mounts are hidden.
int shdw_filter_mounts(struct statfs *buf, int count, BOOL statfsFlags);
// Shared bulk-record filter (defined in hooks/Universal/libc.x): compacts
// restricted children out of a getattrlistbulk result buffer, clears the
// vacated tail, and returns the filtered record count. The libc
// getattrlistbulk hook AND the raw SYS_getattrlistbulk syscall dispatch call
// the SAME function so both surfaces agree on which names are hidden.
int shdw_getattrlistbulk_filter(void *attrBuf, size_t attrBufSize, int count,
                                const char *dirPath);
// FSOPT_LIST_SNAPSHOTS is a private flag, absent from the SDK headers
// (sys/attr.h jumps from FSOPT_PACK_INVAL_ATTRS 0x8 to FSOPT_ATTR_CMN_EXTENDED
// 0x20); value from XNU bsd/sys/attr.h. Snapshot listings are owned by the
// fs_snapshot_list hook, never the bulk-record filter.
#define SHADW_FSOPT_LIST_SNAPSHOTS 0x00000010

// Raw svc #0x80 interception (hooks/Universal/svc_patch.x): scans loaded
// images' instruction sections and executable anonymous regions for inline svc
// sites and redirects them through a naked trampoline that applies the same
// path policy as the syscall(2) dispatch (synthetic ENOENT for restricted
// paths, original svc otherwise). Called from the universal syscall installer,
// so its preference gates it. Idempotent.
void shdw_svc_patch_install(void);
// True when the address lies in a JIT stub island mapped by svc_patch.x.
BOOL shdw_svc_addr_in_island(const void *address);
// Track anonymous executable mappings (MAP_JIT and pre-existing JIT ranges)
// so write-protect toggles, executable transitions and external
// sys_icache_invalidate publications can rescan their code.
void shdw_svc_jit_track_range(void *address, size_t size);
void shdw_svc_jit_untrack_range(void *address, size_t size);
void shdw_svc_scan_map_jit_pages(void);
// Rescan the page-rounded range after an external sys_icache_invalidate
// publication; only anonymous executable regions are admitted.
void shdw_svc_scan_icache_range(void *address, size_t length);

typedef enum {
  SHDW_SVC_JIT_TRANSITION_NONE = 0,
  SHDW_SVC_JIT_TRANSITION_SCAN_AFTER,
} shdw_svc_jit_transition_t;

// Protection-transition hooks: mprotect/vm_protect/mach_vm_protect prepare a
// plain RW->RX publication before forwarding the transition, or request a
// post-transition scan for an already-executable/direct mapping. Implemented
// in svc_patch.x.
shdw_svc_jit_transition_t
shdw_svc_jit_protect_before(void *address, size_t size, vm_prot_t protection);
void shdw_svc_jit_protect_after(void *address, size_t size,
                                vm_prot_t protection);
// Reentrancy guard shared by all protection and cache-publication wrappers.
// enter returns YES for the outermost wrapper on this thread; nested
// original-call paths skip transitions/guards so libsystem wrappers and
// Shadow's own JIT chunk writes cannot re-enter the scanner.
BOOL shdw_svc_jit_dispatch_enter(void);
void shdw_svc_jit_dispatch_leave(void);

// Replacement pointers for vm_protect, mach_vm_protect, and the raw
// _kernelrpc_mach_vm_protect_trap export once ImportSlotProtection installs
// them, so external dlsym sees the same target as rebound GOT slots.
void *shdw_vm_protect_replacement(void);
void *shdw_mach_vm_protect_replacement(void);
void *shdw_kernelrpc_mach_vm_protect_trap_replacement(void);
void *shdw_kernelrpc_mach_vm_protect_replacement(void);
// Anti-fishhook write guard shared by the Mach vm_protect hooks and the
// POSIX mprotect/syscall lanes. Returns KERN_PROTECTION_FAILURE (and trips
// escalation + queues slot repair) when an external write grant targets a
// read-only page containing a journaled import slot; KERN_SUCCESS otherwise.
// Implemented in hooks/Universal/ImportSlotProtection.x.
kern_return_t shdw_import_slot_guard(BOOL external, task_t task,
                                     uint64_t address, uint64_t size,
                                     boolean_t setMaximum,
                                     vm_prot_t protection);

// YES when the return address lies inside the Security.framework image.
// Used by the csops policy: Security constructs its own code-identity views
// (SecCodeCopySelf) by reading the CDHASH through csops — blinding THOSE
// queries degrades Security's answer to "unsigned" (-67065), which is a
// worse leak than the hash itself. Direct detector csops probes stay
// blinded. Implemented in hooks/Universal/security.x.
BOOL shdw_addr_in_security_framework(const void *return_address);

// --- libc split shared surface ---------------------------------------------
// libc.x owns the single shdw_libc_hooks descriptor table and the
// installation machinery; the envvar / lowlevel / antidebugging bodies live
// in their own files (libc_envvar.x, libc_lowlevel.x, libc_antidebugging.x)
// and call back into the shared installer/verifier here.

// Trip on the attempt, before any restricted-path filtering: the probe is the
// caller touching a JB indicator, independent of how the filter answers it.
// isCallerExternal() reads the return address, so it must expand inline at the
// hook site — never route it through a helper function. The probe predicate
// itself lives in policy/PathPolicy.m.
#define SHADOW_TRIP(pathname, kind, ext)                                       \
  if (ext && shdw_is_jb_probe(pathname)) {                                     \
    shdw_detector_detected(kind);                                              \
  }

typedef enum {
  SHADW_HOOK_GROUP_LIBC = 1 << 0,
  SHADW_HOOK_GROUP_ENVVAR = 1 << 1,
  SHADW_HOOK_GROUP_LOWLEVEL = 1 << 2,
  SHADW_HOOK_GROUP_ANTIDEBUG = 1 << 3,
  SHADW_HOOK_GROUP_FEATURE_METADATA = 1 << 4,
} shdw_hook_group_t;

void shdw_libc_install_group(SHDWHookSession *hooks, uint32_t group);

// The iOS SDK declares no struct stat64: struct stat already has the 64-bit
// inode layout on every iOS architecture, armv7 included.
#define shdw_stat64_t struct stat

// Filtered bodies of the stat family (libc.x), shared by the plain and the
// *64 exports; `original` is the export being filtered.
int shdw_stat_filtered(int (*original)(const char *, struct stat *),
                       const char *pathname, struct stat *buf, BOOL ext);
int shdw_lstat_filtered(int (*original)(const char *, struct stat *),
                        const char *pathname, struct stat *buf);
int shdw_fstat_filtered(int (*original)(int, struct stat *), int fd,
                        struct stat *buf);
int shdw_fstatat_filtered(int (*original)(int, const char *, struct stat *,
                                          int),
                          int dirfd, const char *pathname, struct stat *buf,
                          int flags);

struct ad_open_auth; // <sys/open.h> is not in the theos SDK
struct attrlist;

// The descriptor table in libc.x addresses the group bodies by symbol; the
// bodies themselves live in the group files, so the pairs are extern here.
// envvar group (libc_envvar.x)
extern char *(*original_getenv)(const char *name);
extern char *replaced_getenv(const char *name);
// lowlevel group (libc_lowlevel.x)
extern int (*original_open)(const char *pathname, int oflag, ...);
extern int replaced_open(const char *pathname, int oflag, ...);
extern int (*original_openat)(int dirfd, const char *pathname, int oflag, ...);
extern int replaced_openat(int dirfd, const char *pathname, int oflag, ...);
extern int (*original_openx_np)(const char *pathname, int oflag,
                                filesec_t filesec);
extern int replaced_openx_np(const char *pathname, int oflag,
                             filesec_t filesec);
extern int (*original_open_with_subsystem)(const char *pathname, int oflag);
extern int replaced_open_with_subsystem(const char *pathname, int oflag);
extern int (*original_open_dollar_nocancel)(const char *pathname, int oflag,
                                            ...);
extern int replaced_open_dollar_nocancel(const char *pathname, int oflag, ...);
extern int (*original_openat_dollar_nocancel)(int dirfd, const char *pathname,
                                              int oflag, ...);
extern int replaced_openat_dollar_nocancel(int dirfd, const char *pathname,
                                           int oflag, ...);
extern DIR *(*original___opendir2)(const char *pathname, int flags);
extern DIR *replaced___opendir2(const char *pathname, int flags);
extern DIR *(*original_opendir)(const char *pathname);
extern DIR *replaced_opendir(const char *pathname);
extern int (*original_open_dprotected_np)(const char *path, int flags,
                                          int class, int dpflags, ...);
extern int replaced_open_dprotected_np(const char *path, int flags, int class,
                                       int dpflags, ...);
extern int (*original_openat_dprotected_np)(int dirfd, const char *path,
                                            int flags, int class, int dpflags,
                                            ...);
extern int replaced_openat_dprotected_np(int dirfd, const char *path, int flags,
                                         int class, int dpflags, ...);
extern int (*original_openat_authenticated_np)(int dirfd, const char *path,
                                               struct ad_open_auth *auth,
                                               int flags, ...);
extern int replaced_openat_authenticated_np(int dirfd, const char *path,
                                            struct ad_open_auth *auth,
                                            int flags, ...);
// Guarded open family: same external-hidden/ruleset path policy as open();
// a hidden/ruleset-restricted path is forwarded as "" so the kernel's own
// guard validation and absent-path error shape stay stock.
extern int (*original_guarded_open_np)(const char *path, const void *guard,
                                       unsigned int guardflags, int flags, ...);
extern int replaced_guarded_open_np(const char *path, const void *guard,
                                    unsigned int guardflags, int flags, ...);
extern int (*original___guarded_open_np)(const char *path, const void *guard,
                                         unsigned int guardflags, int flags,
                                         int mode);
extern int replaced___guarded_open_np(const char *path, const void *guard,
                                      unsigned int guardflags, int flags,
                                      int mode);
extern int (*original_guarded_open_dprotected_np)(const char *path,
                                                  const void *guard,
                                                  unsigned int guardflags,
                                                  int flags, int dpclass,
                                                  int dpflags, ...);
extern int replaced_guarded_open_dprotected_np(const char *path,
                                               const void *guard,
                                               unsigned int guardflags,
                                               int flags, int dpclass,
                                               int dpflags, ...);
extern int (*original___guarded_open_dprotected_np)(const char *path,
                                                    const void *guard,
                                                    unsigned int guardflags,
                                                    int flags, int dpclass,
                                                    int dpflags, int mode);
extern int replaced___guarded_open_dprotected_np(const char *path,
                                                 const void *guard,
                                                 unsigned int guardflags,
                                                 int flags, int dpclass,
                                                 int dpflags, int mode);
// Close a guarded descriptor with its guard id when the export exists so a
// GUARD_CLOSE descriptor never leaks on an alias denial.
void shdw_guarded_close_fd(int fd, const void *guard);
// Exported double-underscore raw syscall stubs (libc_lowlevel.x). Fixed-ABI
// entrypoints distinct from the public wrappers; the continuations keep the
// stock kernel argument registers intact for callers that link or dlsym them.
extern int (*original___open)(const char *path, int flags, int mode);
extern int replaced___open(const char *path, int flags, int mode);
extern int (*original___open_nocancel)(const char *path, int flags, int mode);
extern int replaced___open_nocancel(const char *path, int flags, int mode);
extern int (*original___openat)(int fd, const char *path, int flags, int mode);
extern int replaced___openat(int fd, const char *path, int flags, int mode);
extern int (*original___openat_nocancel)(int fd, const char *path, int flags,
                                         int mode);
extern int replaced___openat_nocancel(int fd, const char *path, int flags,
                                      int mode);
extern int (*original___open_dprotected_np)(const char *path, int flags,
                                            int dpclass, int dpflags, int mode);
extern int replaced___open_dprotected_np(const char *path, int flags,
                                         int dpclass, int dpflags, int mode);
extern int (*original___open_extended)(const char *path, int flags, uid_t uid,
                                       gid_t gid, int mode, void *xsecurity);
extern int replaced___open_extended(const char *path, int flags, uid_t uid,
                                    gid_t gid, int mode, void *xsecurity);
extern int (*original___stat_extended)(const char *path, void *buf,
                                       void *xsecurity, void *xsecurity_size);
extern int replaced___stat_extended(const char *path, void *buf,
                                    void *xsecurity, void *xsecurity_size);
extern int (*original___lstat_extended)(const char *path, void *buf,
                                        void *xsecurity, void *xsecurity_size);
extern int replaced___lstat_extended(const char *path, void *buf,
                                     void *xsecurity, void *xsecurity_size);
extern int (*original___stat64_extended)(const char *path, void *buf,
                                         void *xsecurity, void *xsecurity_size);
extern int replaced___stat64_extended(const char *path, void *buf,
                                      void *xsecurity, void *xsecurity_size);
extern int (*original___lstat64_extended)(const char *path, void *buf,
                                          void *xsecurity,
                                          void *xsecurity_size);
extern int replaced___lstat64_extended(const char *path, void *buf,
                                       void *xsecurity, void *xsecurity_size);
extern int (*original___fstat_extended)(int fd, void *buf, void *xsecurity,
                                        void *xsecurity_size);
extern int replaced___fstat_extended(int fd, void *buf, void *xsecurity,
                                     void *xsecurity_size);
extern int (*original___fstat64_extended)(int fd, void *buf, void *xsecurity,
                                          void *xsecurity_size);
extern int replaced___fstat64_extended(int fd, void *buf, void *xsecurity,
                                       void *xsecurity_size);
extern int (*original___getattrlist)(const char *path,
                                     struct attrlist *attrList, void *attrBuf,
                                     size_t attrBufSize, unsigned long options);
extern int replaced___getattrlist(const char *path, struct attrlist *attrList,
                                  void *attrBuf, size_t attrBufSize,
                                  unsigned long options);
extern int (*original___chmod)(const char *path, mode_t mode);
extern int replaced___chmod(const char *path, mode_t mode);
extern int (*original___chmod_extended)(const char *path, uid_t uid, gid_t gid,
                                        int mode, void *xsecurity);
extern int replaced___chmod_extended(const char *path, uid_t uid, gid_t gid,
                                     int mode, void *xsecurity);
extern int (*original___mkdir_extended)(const char *path, uid_t uid, gid_t gid,
                                        int mode, void *xsecurity);
extern int replaced___mkdir_extended(const char *path, uid_t uid, gid_t gid,
                                     int mode, void *xsecurity);
extern int (*original___mkfifo_extended)(const char *path, uid_t uid, gid_t gid,
                                         int mode, void *xsecurity);
extern int replaced___mkfifo_extended(const char *path, uid_t uid, gid_t gid,
                                      int mode, void *xsecurity);
extern int (*original___lchown)(const char *path, uid_t uid, gid_t gid);
extern int replaced___lchown(const char *path, uid_t uid, gid_t gid);
extern int (*original___setattrlist)(const char *path,
                                     struct attrlist *attrList, void *attrBuf,
                                     size_t attrBufSize, unsigned int options);
extern int replaced___setattrlist(const char *path, struct attrlist *attrList,
                                  void *attrBuf, size_t attrBufSize,
                                  unsigned int options);
extern int (*original___pthread_chdir)(const char *path);
extern int replaced___pthread_chdir(const char *path);
extern int (*original___rename)(const char *from, const char *to);
extern int replaced___rename(const char *from, const char *to);
extern int (*original___renameat)(int fromfd, const char *from, int tofd,
                                  const char *to);
extern int replaced___renameat(int fromfd, const char *from, int tofd,
                               const char *to);
extern int (*original___renameatx_np)(int fromfd, const char *from, int tofd,
                                      const char *to, unsigned int flags);
extern int replaced___renameatx_np(int fromfd, const char *from, int tofd,
                                   const char *to, unsigned int flags);
extern int (*original___rmdir)(const char *path);
extern int replaced___rmdir(const char *path);
extern int (*original___unlink)(const char *path);
extern int replaced___unlink(const char *path);
extern int (*original___unlinkat)(int fd, const char *path, int flag);
extern int replaced___unlinkat(int fd, const char *path, int flag);
extern int (*original_removefile)(const char *path, removefile_state_t state,
                                  removefile_flags_t flags);
extern int replaced_removefile(const char *path, removefile_state_t state,
                               removefile_flags_t flags);
extern int (*original_removefileat)(int fd, const char *path,
                                    removefile_state_t state,
                                    removefile_flags_t flags);
extern int replaced_removefileat(int fd, const char *path,
                                 removefile_state_t state,
                                 removefile_flags_t flags);
extern int (*original___removefile_tree_walker)(char **trees,
                                                removefile_state_t state);
extern int replaced___removefile_tree_walker(char **trees,
                                             removefile_state_t state);
extern int (*original___removefile_tree_walker_slim)(const char *path,
                                                     removefile_state_t state);
extern int replaced___removefile_tree_walker_slim(const char *path,
                                                  removefile_state_t state);
extern int (*original___removefile_rename_unlink)(const char *path,
                                                  removefile_state_t state);
extern int replaced___removefile_rename_unlink(const char *path,
                                               removefile_state_t state);
extern int (*original___removefile_sunlink)(const char *path,
                                            removefile_state_t state);
extern int replaced___removefile_sunlink(const char *path,
                                         removefile_state_t state);
extern int (*original_stat64)(const char *pathname, shdw_stat64_t *buf);
extern int replaced_stat64(const char *pathname, shdw_stat64_t *buf);
extern int (*original_lstat64)(const char *pathname, shdw_stat64_t *buf);
extern int replaced_lstat64(const char *pathname, shdw_stat64_t *buf);
extern int (*original_fstat64)(int fd, shdw_stat64_t *buf);
extern int replaced_fstat64(int fd, shdw_stat64_t *buf);
extern int (*original_fstatat64)(int dirfd, const char *pathname,
                                 shdw_stat64_t *buf, int flags);
extern int replaced_fstatat64(int dirfd, const char *pathname,
                              shdw_stat64_t *buf, int flags);
// antidebugging group (libc_antidebugging.x)
extern int (*original_ptrace)(int _request, pid_t _pid, caddr_t _addr,
                              int _data);
extern int replaced_ptrace(int _request, pid_t _pid, caddr_t _addr, int _data);
extern int (*original_sysctl)(int *name, u_int namelen, void *oldp,
                              size_t *oldlenp, void *newp, size_t newlen);
extern int replaced_sysctl(int *name, u_int namelen, void *oldp,
                           size_t *oldlenp, void *newp, size_t newlen);
extern pid_t (*original_getppid)(void);
extern pid_t replaced_getppid(void);
extern uid_t (*original_getuid)(void);
extern uid_t replaced_getuid(void);
extern uid_t (*original_geteuid)(void);
extern uid_t replaced_geteuid(void);
extern gid_t (*original_getgid)(void);
extern gid_t replaced_getgid(void);
extern gid_t (*original_getegid)(void);
extern gid_t replaced_getegid(void);
extern int (*original_issetugid)(void);
extern int replaced_issetugid(void);
extern int (*original_getrusage)(int who, struct rusage *usage);
extern int replaced_getrusage(int who, struct rusage *usage);
// wait family (libc_antidebugging.x): rusage/siginfo out-param zeroing only
extern pid_t replaced_wait4(pid_t pid, int *status, int options,
                            struct rusage *rusage);
extern pid_t replaced_waitpid(pid_t pid, int *status, int options);
extern pid_t replaced_wait3(int *status, int options, struct rusage *rusage);
extern int replaced_waitid(idtype_t idtype, id_t id, siginfo_t *infop,
                           int options);
extern int (*original_getrlimit)(int resource, struct rlimit *rlp);
extern int replaced_getrlimit(int resource, struct rlimit *rlp);
extern int (*original_proc_listpids)(uint32_t type, uint32_t typeinfo,
                                     void *buffer, int buffersize);
extern int replaced_proc_listpids(uint32_t type, uint32_t typeinfo,
                                  void *buffer, int buffersize);
extern int (*original_proc_listallpids)(void *buffer, int buffersize);
extern int replaced_proc_listallpids(void *buffer, int buffersize);
extern int (*original_proc_pidinfo)(int pid, int flavor, uint64_t arg,
                                    void *buffer, int buffersize);
extern int replaced_proc_pidinfo(int pid, int flavor, uint64_t arg,
                                 void *buffer, int buffersize);
extern int (*original_proc_pidfdinfo)(int pid, int fd, int flavor, void *buffer,
                                      int buffersize);
extern int replaced_proc_pidfdinfo(int pid, int fd, int flavor, void *buffer,
                                   int buffersize);
extern int (*original_proc_pidfileportinfo)(int pid, uint32_t fileport,
                                            int flavor, void *buffer,
                                            int buffersize);
extern int replaced_proc_pidfileportinfo(int pid, uint32_t fileport, int flavor,
                                         void *buffer, int buffersize);
extern int (*original_proc_name)(int pid, void *buffer, uint32_t buffersize);
extern int replaced_proc_name(int pid, void *buffer, uint32_t buffersize);
extern int (*original_proc_listpidspath)(uint32_t type, uint32_t typeinfo,
                                         const char *path, uint32_t pathflags,
                                         void *buffer, int buffersize);
extern int replaced_proc_listpidspath(uint32_t type, uint32_t typeinfo,
                                      const char *path, uint32_t pathflags,
                                      void *buffer, int buffersize);
extern int (*original_proc_regionfilename)(int pid, uint64_t address,
                                           void *buffer, uint32_t buffersize);
extern int replaced_proc_regionfilename(int pid, uint64_t address, void *buffer,
                                        uint32_t buffersize);
extern int (*original_proc_pidpath)(int pid, void *buffer, uint32_t buffersize);
extern int replaced_proc_pidpath(int pid, void *buffer, uint32_t buffersize);
extern int (*original_proc_pidpath_audittoken)(audit_token_t *token,
                                               void *buffer,
                                               uint32_t buffersize);
extern int replaced_proc_pidpath_audittoken(audit_token_t *token, void *buffer,
                                            uint32_t buffersize);
// Phase 4: kill liveness probe (libc_antidebugging.x, ANTIDBG group)
extern int (*original_kill)(pid_t pid, int sig);
extern int replaced_kill(pid_t pid, int sig);
// Phase 4: kevent EVFILT_PROC liveness probe (libc_antidebugging.x, ANTIDBG
// group) — same ESRCH dead-shape discipline as kill.
extern int (*original_kevent)(int kq, const struct kevent *changelist,
                              int nchanges, struct kevent *eventlist,
                              int nevents, const struct timespec *timeout);
extern int replaced_kevent(int kq, const struct kevent *changelist,
                           int nchanges, struct kevent *eventlist, int nevents,
                           const struct timespec *timeout);
// kevent64 twin (libc_antidebugging.x, ANTIDBG group) — 64-bit changelist
// element (struct kevent64_s, SDK sys/event.h), same EVFILT_PROC-only ESRCH.
extern int (*original_kevent64)(int kq, const struct kevent64_s *changelist,
                                int nchanges, struct kevent64_s *eventlist,
                                int nevents, unsigned int flags,
                                const struct timespec *timeout);
extern int replaced_kevent64(int kq, const struct kevent64_s *changelist,
                             int nchanges, struct kevent64_s *eventlist,
                             int nevents, unsigned int flags,
                             const struct timespec *timeout);
// Phase 4 pass-throughs (bodies forward untouched; dlsym-policy agreement)
extern int (*original_uname)(struct utsname *buf);
extern int replaced_uname(struct utsname *buf);
extern int (*original_getifaddrs)(struct ifaddrs **ifap);
extern int replaced_getifaddrs(struct ifaddrs **ifap);
extern int (*original_ioctl)(int fd, unsigned long request, ...);
extern int replaced_ioctl(int fd, unsigned long request, ...);
// Phase 1 mutators + Phase 2 copy/clone + Phase 4 CFPreferences are
// libc.x-file-local (static original_/replaced_ pairs + table rows in the
// same TU). Declaring them extern here would collide with the statics,
// so no hooks.h externs (same rule as the Phase 3 note below).

// Symbol policy lookups for the C-function hook groups (libc/mach/sandbox/
// mem). The dlsym hook in dyld.x consults these after its own table misses,
// so every fishhook-rebound export resolves to its replacement for external
// callers — the GOT-vs-dlsym comparison then agrees. Each returns the
// replacement only when that hook actually installed (original != NULL), so
// runtime-conditional symbols that are absent on a given OS stay absent.
void *shdw_sym_policy_lookup_cfbookmark(const char *name);
void *shdw_sym_policy_lookup_cfenumerator(const char *name);
void *shdw_sym_policy_lookup_cfreachable(const char *name);
void *shdw_sym_policy_lookup_libc(const char *name);
void *shdw_sym_policy_lookup_mach(const char *name);
void *shdw_sym_policy_lookup_sandbox(const char *name);
void *shdw_sym_policy_lookup_mem(const char *name);
void *shdw_sym_policy_lookup_syscall(const char *name);
void *shdw_sym_policy_lookup_objc(const char *name);
void *shdw_sym_policy_lookup_objc_hide(const char *name);
void *shdw_sym_policy_lookup_objc_methodimpl(const char *name);
void *shdw_sym_policy_lookup_libc_envvar(const char *name);
void *shdw_sym_policy_lookup_dyld_internal(const char *name);
// Reverse map: hooked-libc replacement address -> original function address,
// so dladdr on a dlsym-returned replacement resolves to the system image.
void *shdw_sym_original_for_replacement_libc(const void *addr);
// Same reverse map for the sandbox group (defined in sandbox.x): hooked
// sandbox replacement address -> original function address.
void *shdw_sym_original_for_replacement_sandbox(const void *addr);
// Shared NSUserDefaults/CFPreferences suite gate (AppEnvironment.x defines;
// libc.x CFPreferences hooks consume). Same TU-linkage discipline as the
// objc predicates below: one definition, extern declaration here.
extern BOOL shdw_nsuserdefaults_suite_restricted(NSString *suitename);
// Shared across the objc satellites (Universal/objc.x defines;
// Universal/objc_hidetweakclasses.x and Universal/objc_methodimpl.x consume):
// class/address/image hiding predicates and the
// method_getImplementation original cell (rebind lane, defined in
// objc_methodimpl.x).
extern BOOL shdw_objc_addr_is_hidden(const void *addr);
extern BOOL shdw_objc_image_path_is_hidden(const char *path);
extern BOOL shdw_objc_class_is_hidden(Class cls);
extern IMP (*original_method_getImplementation)(Method m);
extern void *shdw_sym_policy_lookup_iokit(const char *name);
