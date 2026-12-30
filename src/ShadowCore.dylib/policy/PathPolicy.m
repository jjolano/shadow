// Path/fd/dirfd classification shared by the libc and raw-syscall hook
// surfaces; a behavior change here changes every surface at once.

#import "PathPolicy.h"

#import "../HookRuntime.h"
#include "../hooks/Universal/jb-identifiers.h"
#import <Shadow/JBPath.h>

#import <fcntl.h>
#import <limits.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <pthread.h>
#import <stdatomic.h>
#import <stdint.h>
#import <stdlib.h>
#import <string.h>
#import <sys/mman.h>
#import <sys/mount.h>
#import <sys/stat.h>
#import <unistd.h>

static _Atomic BOOL shdw_detector_write_policy_active = NO;

void shdw_detector_write_policy_set_enabled(BOOL enabled) {
  atomic_store_explicit(&shdw_detector_write_policy_active, enabled,
                        memory_order_release);
}

BOOL shdw_detector_write_policy_is_enabled(void) {
  return atomic_load_explicit(&shdw_detector_write_policy_active,
                              memory_order_acquire);
}

BOOL shdw_detector_write_path_denied(NSString *path) {
  if (!shdw_detector_write_policy_is_enabled() || !path.length) {
    return NO;
  }

  Shadow *shadow = [Shadow sharedInstance];
  if (!shadow.hasAppSandbox)
    return NO;

  @autoreleasepool {
    NSString *absolute = path;
    if (!absolute.isAbsolutePath) {
      char cwd[PATH_MAX];
      if (!getcwd(cwd, sizeof(cwd)))
        return NO;
      absolute = [[NSString stringWithUTF8String:cwd]
          stringByAppendingPathComponent:absolute];
    }
    absolute = [Shadow getStandardizedPath:absolute];
    if (!absolute.length)
      return NO;

    // The C surface cannot enumerate the engine's context, so it keeps the
    // broad app-group root the pre-refactor policy used.
    return SHDWDetectorWritePathDenied(
        absolute, YES, shadow.hasAppSandbox, shadow.bundlePath, shadow.homePath,
        nil, @"/var/mobile/Containers/Shared/AppGroup");
  }
}

BOOL shdw_detector_c_write_path_denied(const char *path) {
  return path &&
         shdw_detector_write_path_denied([NSString stringWithUTF8String:path]);
}

// Joins a relative operand onto the directory `dirfd` names. NO when that
// directory cannot be named or the result does not fit.
static BOOL shdw_at_join(int dirfd, const char *path, char *out,
                         size_t outlen) {
  char parent[PATH_MAX];
  if (shdw_resolve_dirfd_path(dirfd, path, parent, sizeof(parent)) !=
      SHADW_DIRFD_OK)
    return NO;
  int n = snprintf(out, outlen, "%s/%s", parent, path);
  return n > 0 && (size_t)n < outlen;
}

// Dirfd-aware twin (see the header contract): the gate itself only names
// absolute spellings, so dirfd-relative operands resolve first — against
// the dirfd, never the process cwd, which names a different directory.
BOOL shdw_detector_c_write_path_at_denied(int dirfd, const char *path) {
  if (!path || !path[0])
    return NO;
  if (path[0] == '/')
    return shdw_detector_c_write_path_denied(path);
  int saved_errno = errno;
  char joined[PATH_MAX * 2];
  BOOL denied = shdw_at_join(dirfd, path, joined, sizeof(joined)) &&
                shdw_detector_c_write_path_denied(joined);
  errno = saved_errno;
  return denied;
}

// Behavioral tripwire: any non-tweak caller touching a jailbreak-indicator
// path is a detector, whatever it calls itself — renamed, obfuscated, or
// statically linked into the app binary (which has no image name at all for
// the watcher's name scan to see). High-signal set: stock devices never have
// these paths and app code never touches them except to probe.
// ponytail: jb-root prefixes centralized via JBPath
// shdw_path_contains_restricted_root_c (single source)
BOOL shdw_is_jb_probe(const char *path) {
  if (!path || !path[0]) {
    return NO;
  }

  // Centralized jb-root prefix check (single source: JBPath). Covers
  // /var/jb, /private/preboot, /preboot, /cores and the dynamic jbroot.
  if (shdw_path_contains_restricted_root_c(path)) {
    return YES;
  }

  return strstr(path, "/binpack") != NULL || strstr(path, "/jbroot") != NULL ||
         strstr(path, "/.jbroot") != NULL ||
         strstr(path, "/.installed_") != NULL ||
         strstr(path, "/.bootstrapped_") != NULL ||
         strstr(path, "/.procursus_strapped") != NULL ||
         strstr(path, "/bootstrap") != NULL ||
         strstr(path, "/chimera") != NULL || strstr(path, "/odyssey") != NULL ||
         strstr(path, "/taurine") != NULL ||
         strstr(path, "/meridian") != NULL ||
         strstr(path, "/electra") != NULL ||
         strstr(path, "/Library/Substitute") != NULL ||
         strstr(path, "/Library/TweakInject") != NULL ||
         strstr(path, "/usr/libexec/libhooker") != NULL ||
         strstr(path, "/usr/lib/TweakInject") != NULL ||
         strstr(path, "/etc/apt") != NULL ||
         strstr(path, "/var/lib/undecimus") != NULL ||
         strstr(path, "/var/lib/dpkg") != NULL ||
         strstr(path, "/var/lib/apt") != NULL ||
         strstr(path, "ShadowCore") != NULL ||
         strstr(path, "Shadow.dylib") != NULL ||
         strstr(path, "/usr/lib/libhooker.dylib") != NULL ||
         strstr(path, "/usr/lib/libsubstrate.dylib") != NULL ||
         strstr(path, "/usr/lib/libsubstitute") != NULL ||
         strstr(path, "/usr/lib/libellekit.dylib") != NULL ||
         strstr(path, "/usr/lib/pspawn_payload") != NULL ||
         strstr(path, "/usr/lib/tweakloader.dylib") != NULL ||
         strstr(path, "/usr/lib/libjailbreak.dylib") != NULL ||
         strstr(path, "MobileSubstrate.dylib") != NULL;
}

static BOOL shdw_path_is_jb_app_container(const char *pathname) {
  if (!pathname)
    return NO;
  const char *rest = NULL;
  if (strncmp(pathname, "/var/mobile/Library/", 20) == 0)
    rest = pathname + 20;
  else if (strncmp(pathname, "/var/root/Library/", 18) == 0)
    rest = pathname + 18;
  if (!rest)
    return NO;

  const char *leaf = strrchr(rest, '/');
  leaf = leaf ? leaf + 1 : rest;

  for (const char *const *p = shdw_jb_preference_domain_ids; *p; p++) {
    size_t n = strlen(*p);
    if (strncmp(leaf, *p, n) == 0)
      return YES;
  }
  return NO;
}

// Cheap lexical standardization for the hot C predicates below (single
// linear-scan fast path; bounded component walk otherwise — no allocation,
// no filesystem, no symlink resolution). Collapses duplicate slashes,
// drops "/./" (and a trailing "/."), and pops "/../" lexically clamped at
// root. A single trailing slash is preserved so a directory spelling never
// compares equal to a file. Returns the input unchanged when already
// canonical, the input unchanged when absurdly long, and thread-local
// scratch otherwise — compare immediately, never retain. "/../" across a
// symlinked component can diverge from the kernel; the predicates below
// close that with a kernel-resolved second opinion (shdw_path_physical_
// spelling) on the residual ".." spellings.
static _Thread_local char shdw_lex_scratch[PATH_MAX];

const char *shdw_standardize_lexical(const char *path) {
  if (!path || path[0] != '/')
    return path;
  BOOL clean = YES;
  for (const char *p = path; *p; p++) {
    // "//" anywhere, or "/." only when it opens "/./", "/../" or a
    // trailing "/." — dotfile names ("/.hidden") need no work.
    if (p[0] == '/' &&
        (p[1] == '/' ||
         (p[1] == '.' && (p[2] == '/' || p[2] == '.' || p[2] == '\0')))) {
      clean = NO;
      break;
    }
  }
  if (clean)
    return path;
  size_t len = strlen(path);
  if (len >= sizeof(shdw_lex_scratch))
    return path;
  size_t starts[PATH_MAX / 2 + 1];
  size_t depth = 0;
  size_t w = 0;
  shdw_lex_scratch[w++] = '/';
  size_t i = 1;
  BOOL trailing_slash = NO;
  while (i <= len) {
    size_t j = i;
    while (j < len && path[j] != '/')
      j++;
    size_t clen = j - i;
    BOOL last = (j >= len);
    if (clen == 0) {
      if (last)
        trailing_slash = YES;
    } else if (clen == 1 && path[i] == '.') {
      // Interior "/./" skipped; trailing "/." dropped (the kernel
      // answers ENOENT for "absent/.", matching the absent lane).
    } else if (clen == 2 && path[i] == '.' && path[i + 1] == '.') {
      if (depth > 0)
        w = starts[--depth];
      // else clamp at root: drop
    } else {
      if (depth >= sizeof(starts) / sizeof(starts[0]))
        return path;
      starts[depth++] = w;
      if (w + clen + 2 > sizeof(shdw_lex_scratch))
        return path;
      memcpy(shdw_lex_scratch + w, path + i, clen);
      w += clen;
      shdw_lex_scratch[w++] = '/';
    }
    i = j + 1;
  }
  if (!trailing_slash && w > 1)
    w--;
  shdw_lex_scratch[w] = '\0';
  return shdw_lex_scratch;
}
// Kernel-resolved second opinion for ".." spellings, defined after the
// predicates that consult it so the pinned standardizer extraction above
// stays self-contained.
static const char *shdw_path_physical_spelling(const char *path);
static const char *shdw_path_parent_spelling(const char *path);
static BOOL shdw_path_is_terminal_directory_form(const char *path);
static BOOL shdw_path_terminal_directory_realpath(const char *path,
                                                  char out[PATH_MAX]);
// Immutable system prefixes for alias resolution below: no sandboxed caller
// can plant a symlink under them, so a spelling rooted here cannot alias
// anywhere else through an attacker-controlled link. Deliberately tight —
// anything not listed resolves (fail closed, costs an open, stays correct).
static BOOL shdw_path_under_immutable_prefix(const char *path);
// Full kernel-spelling resolution (parent AND final-component links) for
// alias coverage, defined after the predicates that consult it so the
// pinned standardizer extraction above stays self-contained.
static const char *shdw_path_kernel_spelling(const char *path);
// Union check for a kernel-resolved spelling (mount-point OR backing-store
// naming), defined after the leaf check it consults so the pinned
// standardizer extraction above stays self-contained.
BOOL shdw_resolved_spelling_hidden(const char *canon);
// Hidden system artifacts named in more than one place: the point-lookup
// exact list and the directory-listing leaf check read this table together.
typedef struct {
  const char *path;
  const char *parent;
  const char *leaf;
} shdw_hidden_artifact_t;

static const shdw_hidden_artifact_t kHiddenSystemArtifacts[] = {
    {"/.file", "/", ".file"},
    {"/usr/sbin/cfprefsd", "/usr/sbin", "cfprefsd"},
    {"/usr/lib/systemhook.dylib", "/usr/lib", "systemhook.dylib"},
    {"/usr/lib/sandbox.plist", "/usr/lib", "sandbox.plist"},
    {"/var/log/launchdhook.log", "/var/log", "launchdhook.log"},
    {NULL, NULL, NULL},
};

BOOL shdw_cwd_join(const char *pathname, char *out, size_t outlen) {
  int saved_errno = errno;
  int fd = open(".", O_RDONLY | O_CLOEXEC);
  BOOL ok = NO;
  if (fd >= 0) {
    char cwd[PATH_MAX];
    if (fcntl(fd, F_GETPATH, cwd) != -1) {
      int n = snprintf(out, outlen, "%s/%s", cwd, pathname);
      ok = n > 0 && (size_t)n < outlen;
    }
    close(fd);
  }
  errno = saved_errno;
  return ok;
}

// Lexical-only half of the hidden predicate (no filesystem): the exact
// list plus the container predicate over the standardized spelling.
// Relative spellings never match (callers join first). Exported for
// pre-call verdicts whose resolving post already covers aliases.
BOOL shdw_path_is_external_hidden_lexical(const char *path) {
  if (!path || path[0] != '/')
    return NO;
  // Compare the standardized spelling: detectors routinely probe
  // "//", "/./" and "/../" variants of the same object.
  const char *std = shdw_standardize_lexical(path);
  // Classification names the object, and a trailing slash never changes
  // which object that is: match the exact list with one trailing slash
  // ignored so a directory spelling of a hidden file hides like the file.
  size_t n = strlen(std);
  if (n > 1 && std[n - 1] == '/')
    n--;
  for (const shdw_hidden_artifact_t *a = kHiddenSystemArtifacts; a->path; a++) {
    if (strlen(a->path) == n && strncmp(std, a->path, n) == 0)
      return YES;
  }
  return shdw_path_is_jb_app_container(std);
}
BOOL shdw_returned_path_hidden(const char *path) {
  if (!path || !path[0])
    return NO;
  int saved_errno = errno;
  BOOL hidden = NO;
  if (!shdw_path_is_main_bundle_exempt(path)) {
    hidden =
        shdw_resolved_spelling_hidden(path) || [_shadow isCPathRestricted:path];
  }
  errno = saved_errno;
  return hidden;
}
BOOL shdw_path_is_external_hidden(const char *pathname) {
  if (!pathname)
    return NO;
  // Bare relative lookup: the kernel resolves against the physical cwd
  // vnode, so classify the joined spelling, not the bare leaf (which no
  // exact list can carry). open(".")+F_GETPATH names the vnode without
  // getcwd's fallback scan; an unresolvable cwd falls through to the
  // lexical verdict below (always miss for relative spellings — the
  // kernel fails those lookups the same way). Absolute spellings skip
  // this entirely, so dirfd-joined callers pay nothing extra.
  if (pathname[0] != '/') {
    char joined[PATH_MAX * 2];
    if (shdw_cwd_join(pathname, joined, sizeof(joined)))
      return shdw_path_is_external_hidden(joined);
  }
  // The lexical half below (no filesystem) is also consulted directly by
  // pre-call verdicts whose resolving post (substitution/fd-verify)
  // already covers the alias window — paying a second resolving open in
  // pre would double the gate's timing cost for zero added coverage.
  const char *raw = pathname;
  if (shdw_path_is_external_hidden_lexical(pathname))
    return YES;
  // A ".." the lexical pass popped on the spelling may pop on a symlink
  // target in the kernel: re-check the spelling the kernel answers for.
  // The physical form is canonical, so this recurses at most once.
  const char *physical = shdw_path_physical_spelling(raw);
  BOOL physicalHit = physical && shdw_path_is_external_hidden(physical);
  if (physicalHit)
    return YES;
  // A bare alias (no ".." anywhere): the link target is only visible to
  // the kernel, so resolve the full spelling and re-check that. Covers
  // parent-directory aliases and final-component links in one traversal;
  // confined to attacker-reachable prefixes (see the gate), so system
  // hot paths pay one prefix scan. Canonical output recurses at most once.
  const char *kernel = shdw_path_kernel_spelling(raw);
  BOOL kernelHit = kernel && shdw_resolved_spelling_hidden(kernel);
  if (kernelHit)
    return YES;
  return NO;
}
// Entry-identity half of the hidden predicate (see the header contract):
// same cwd-join for relative spellings, same lexical exact list, same ".."
// parent second opinion — but the leaf itself is never opened, so a trailing
// symlink classifies as the link, not its target. The physical spelling is
// already canonical past the leaf, so one lexical pass decides it; the call
// still recurses at most once through the relative join above.
BOOL shdw_path_is_external_hidden_nofollow(const char *pathname) {
  if (!pathname)
    return NO;
  if (pathname[0] != '/') {
    char joined[PATH_MAX * 2];
    if (shdw_cwd_join(pathname, joined, sizeof(joined)))
      return shdw_path_is_external_hidden_nofollow(joined);
  }
  if (shdw_path_is_external_hidden_lexical(pathname))
    return YES;
  if (shdw_path_is_terminal_directory_form(pathname)) {
    char resolved[PATH_MAX];
    if (!shdw_path_terminal_directory_realpath(pathname, resolved))
      return YES;
    if (shdw_path_is_external_hidden_lexical(resolved))
      return YES;
    if (strcmp(resolved, pathname) != 0 &&
        shdw_path_is_external_hidden_nofollow(resolved))
      return YES;
    return NO;
  }
  const char *physical = shdw_path_parent_spelling(pathname);
  if (physical) {
    if (shdw_path_is_external_hidden_lexical(physical))
      return YES;
    const char *slash = strrchr(physical, '/');
    if (slash && slash != physical && slash[1]) {
      char parent[PATH_MAX];
      size_t n = (size_t)(slash - physical);
      if (n < sizeof(parent)) {
        memcpy(parent, physical, n);
        parent[n] = '\0';
        if (shdw_dir_leaf_external_hidden(parent, slash + 1))
          return YES;
      }
    }
  }
  return NO;
}

// Entry-identity ruleset verdict (see the header contract): the same
// link-LOCATION shape the readlink/lstat hooks already use — the spelling
// as named, never kernel-resolved, so a mutator operand reached through an
// alias is judged as the entry the kernel will move. The default
// read-operation query applies, so the detector write boundary (a write
// operation) never fires here; that verdict stays with the hooks' explicit
// write-gate calls, exactly one place per lane.
BOOL shdw_path_ruleset_denied_nofollow(const char *path) {
  if (!path || !path[0])
    return NO;
  int saved_errno = errno;
  if (path[0] != '/') {
    char joined[PATH_MAX * 2];
    BOOL denied = !shdw_cwd_join(path, joined, sizeof(joined)) ||
                  shdw_path_ruleset_denied_nofollow(joined);
    errno = saved_errno;
    return denied;
  }
  if (shdw_path_is_terminal_directory_form(path)) {
    char resolved[PATH_MAX];
    if (!shdw_path_terminal_directory_realpath(path, resolved)) {
      errno = saved_errno;
      return YES;
    }
    BOOL denied = strcmp(resolved, path) != 0 &&
                  shdw_path_ruleset_denied_nofollow(resolved);
    if (!denied) {
      @autoreleasepool {
        NSString *entry = [NSString stringWithUTF8String:resolved];
        denied = entry && [_shadow isPathRestricted:entry
                                            options:@{
                                              kShadowRestrictionNoFollow : @YES
                                            }];
      }
    }
    errno = saved_errno;
    return denied;
  }
  BOOL denied = NO;
  @autoreleasepool {
    NSString *p = [NSString stringWithUTF8String:path];
    denied = p && [_shadow isPathRestricted:p
                                    options:@{
                                      kShadowRestrictionNoFollow : @YES
                                    }];
    if (!denied) {
      const char *resolved = shdw_path_parent_spelling(path);
      if (resolved) {
        NSString *entry = [NSString stringWithUTF8String:resolved];
        denied = entry && [_shadow isPathRestricted:entry
                                            options:@{
                                              kShadowRestrictionNoFollow : @YES
                                            }];
      }
    }
  }
  errno = saved_errno;
  return denied;
}

BOOL shdw_dir_leaf_external_hidden(const char *parent, const char *d_name) {
  if (!d_name || !parent || !parent[0])
    return NO;

  const char *stdparent = shdw_standardize_lexical(parent);
  for (const shdw_hidden_artifact_t *a = kHiddenSystemArtifacts; a->path; a++) {
    if (strcmp(d_name, a->leaf) != 0)
      continue;
    if (strcmp(stdparent, a->parent) == 0)
      return YES;
    // A bind mount's backing store can name a system directory differently.
    if (shdw_path_under_system_bind_root(stdparent) ||
        strstr(stdparent, ".fakelib") != NULL ||
        strstr(stdparent, "/procursus/basebin") != NULL)
      return YES;
  }
  return NO;
}

// Union check for a kernel-resolved spelling: F_GETPATH can name a bind
// mount's BACKING store (.../procursus/basebin/...) instead of its mount
// point (/usr/lib/...) for the same object, depending on how the lookup
// traversed into the mount (measured on device). The enumeration hooks
// already classify that union through the leaf check — apply it to the
// resolved spelling too, so either naming hides.
BOOL shdw_resolved_spelling_hidden(const char *canon) {
  if (!canon || canon[0] == '\0')
    return NO;
  // `canon` came from F_GETPATH/realpath: it is already canonical, so a
  // resolving external-hidden query would only re-open the same path. Use
  // the lexical half; the bind-root leaf union below covers backing names.
  if (shdw_path_is_external_hidden_lexical(canon))
    return YES;
  const char *slash = strrchr(canon, '/');
  if (!slash || slash == canon || slash[1] == '\0')
    return NO;
  char parent[PATH_MAX];
  size_t pn = (size_t)(slash - canon);
  if (pn >= sizeof(parent))
    return NO;
  memcpy(parent, canon, pn);
  parent[pn] = '\0';
  return shdw_dir_leaf_external_hidden(parent, slash + 1);
}

BOOL shdw_path_under_system_bind_root(const char *pathname) {
  if (!pathname)
    return NO;
  // Standardize first: every caller benefits, and kernel-equivalent
  // spellings must classify identically.
  pathname = shdw_standardize_lexical(pathname);
  static const char *const roots[] = {"/usr/lib", "/usr/libexec", "/System",
                                      NULL};
  for (int i = 0; roots[i]; i++) {
    size_t n = strlen(roots[i]);
    if (strncmp(pathname, roots[i], n) == 0 &&
        (pathname[n] == '\0' || pathname[n] == '/')) {
      return YES;
    }
  }
  return NO;
}

// Verifier pin for non-stat lanes (access, fileExists): pin the object
// with O_RDONLY|O_NONBLOCK and classify it, without filling data. Returns
// -1 (pinned-hidden or verifier-ENOENT, ENOENT set), 0 (pinned-and-benign
// — caller still runs the original for the authoritative answer plus the
// bounded post), or -2 (verifier unavailable — caller falls back). No
// CREAT/TRUNC flag exists on this path, so the lookup cannot mutate.
// Callers gate on fully-allowed lookups; errno is preserved on 0/-2 and
// ENOENT is set on -1.
int shdw_verify_open_hidden(int dirfd, const char *pathname) {
  int saved_errno = errno;
  int vfd = openat(dirfd, pathname, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (vfd < 0) {
    if (errno == ENOENT) {
      errno = ENOENT;
      return -1;
    }
    errno = saved_errno;
    return -2;
  }
  char canon[PATH_MAX];
  int r = -2;
  if (fcntl(vfd, F_GETPATH, canon) != -1) {
    r = shdw_resolved_spelling_hidden(canon) ? -1 : 0;
  }
  close(vfd);
  if (r == -1) {
    errno = ENOENT;
  } else {
    errno = saved_errno;
  }
  return r;
}

BOOL shdw_path_is_main_bundle_exempt(const char *pathname) {
  if (!pathname || pathname[0] != '/')
    return NO;
  // The ".." gate below must see the raw spelling (standardization pops
  // ".." lexically, which is exactly what can diverge across a symlink).
  const char *raw = pathname;
  // Compare the standardized spelling so "//" and "/./" variants of an
  // exempt location resolve exactly like the canonical form.
  pathname = shdw_standardize_lexical(pathname);
  static NSString *cachedBundle = nil;
  static NSString *cachedExe = nil;
  static dispatch_once_t once = 0;
  dispatch_once(&once, ^{
    CFURLRef burl = CFBundleCopyBundleURL(CFBundleGetMainBundle());
    if (burl) {
      NSURL *nsurl = CFBridgingRelease(burl);
      cachedBundle = [[nsurl path] copy];
    }
    CFURLRef eurl = CFBundleCopyExecutableURL(CFBundleGetMainBundle());
    if (eurl) {
      NSURL *nsurl = CFBridgingRelease(eurl);
      cachedExe = [[nsurl path] copy];
    }
    if (!cachedBundle)
      cachedBundle = [[[NSBundle mainBundle] bundlePath] copy];
    if (!cachedExe)
      cachedExe = [[[NSBundle mainBundle] executablePath] copy];
  });
  if (!cachedBundle && !cachedExe)
    return NO;
  @autoreleasepool {
    NSString *p = [NSString stringWithUTF8String:pathname];
    if (!p)
      return NO;
    if (cachedExe && [p isEqualToString:cachedExe])
      return YES;
    if (cachedBundle &&
        ([p isEqualToString:cachedBundle] ||
         [p hasPrefix:[cachedBundle stringByAppendingString:@"/"]]))
      return YES;
    // A ".." the lexical pass popped on the spelling may pop on a
    // symlink target in the kernel: an exempt location spelled through
    // one still exempts. The physical form is canonical, so this
    // recurses at most once.
    const char *physical = shdw_path_physical_spelling(raw);
    if (physical && shdw_path_is_main_bundle_exempt(physical))
      return YES;
    return NO;
  }
}
// Physical second opinion for ".." spellings: the lexical pass above pops
// ".." on the spelling, but the kernel pops it on the target when the left
// sibling names a symlink, so the two can resolve to different objects.
// When the spelling contains ".." and the lexical verdict missed, the
// parent directory is resolved through the kernel (F_GETPATH or realpath) and
// the leaf re-attached, yielding the spelling the kernel actually answers
// for. Parent-only, never the leaf: resolving the leaf itself would follow
// a trailing symlink and change what the caller asked about. Returns NULL
// when there is no "..", when the parent cannot be resolved, or when the
// physical spelling equals the input (the lexical verdict then stands).
// Thread-local scratch, compare immediately, never retain. Only reached on
// a lexical miss, so the steady state pays one substring scan, not one lookup.
// Caller errno is preserved throughout.
static _Thread_local char shdw_physical_scratch[PATH_MAX];

static const char *shdw_path_physical_spelling(const char *path) {
  if (!path || strstr(path, "..") == NULL)
    return NULL;
  return shdw_path_parent_spelling(path);
}

static BOOL shdw_path_is_terminal_directory_form(const char *path) {
  if (!path || !path[0])
    return NO;
  size_t len = strlen(path);
  if (path[len - 1] == '/')
    return YES;
  const char *slash = strrchr(path, '/');
  const char *leaf = slash ? slash + 1 : path;
  return strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0;
}

static BOOL shdw_path_terminal_directory_realpath(const char *path,
                                                  char out[PATH_MAX]) {
  if (!path || path[0] != '/' || !out)
    return NO;
  int saved_errno = errno;
  BOOL ok = realpath(path, out) != NULL;
  errno = saved_errno;
  return ok;
}

static const char *shdw_path_parent_spelling(const char *path) {
  if (!path || path[0] != '/') {
    return NULL;
  }
  size_t len = strlen(path);
  if (len >= sizeof(shdw_physical_scratch)) {
    return NULL;
  }
  // Split off the leaf without resolving it; a trailing slash belongs to
  // the parent (a directory spelling).
  size_t end = len;
  while (end > 1 && path[end - 1] == '/')
    end--;
  size_t slash = end;
  while (slash > 0 && path[slash - 1] != '/')
    slash--;
  if (slash == 0 || end - slash < 1) {
    return NULL;
  }
  // A dot or dot-dot leaf is already decided lexically; re-resolving it
  // can only echo the input back.
  if ((end - slash == 1 && path[slash] == '.') ||
      (end - slash == 2 && path[slash] == '.' && path[slash + 1] == '.')) {
    return NULL;
  }
  int saved_errno = errno;
  const char *physical = NULL;
  char parent[PATH_MAX];
  if (slash < sizeof(parent)) {
    memcpy(parent, path, slash);
    parent[slash] = '\0';
    char resolved[PATH_MAX];
    BOOL found = NO;
    SHADOW_INTERNAL_SCOPE {
      int fd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (fd >= 0) {
        found = fcntl(fd, F_GETPATH, resolved) != -1;
        close(fd);
      }
      // Search permission suffices for namei even when opening the parent for
      // reading fails. Resolve only that parent, never the final entry.
      if (!found)
        found = realpath(parent, resolved) != NULL;
    }
    if (found) {
      size_t rn = strlen(resolved);
      size_t leafn = end - slash;
      if (rn + 1 + leafn < sizeof(shdw_physical_scratch)) {
        memcpy(shdw_physical_scratch, resolved, rn);
        shdw_physical_scratch[rn] = '/';
        memcpy(shdw_physical_scratch + rn + 1, path + slash, leafn);
        shdw_physical_scratch[rn + 1 + leafn] = '\0';
        if (strcmp(shdw_physical_scratch, path) != 0)
          physical = shdw_physical_scratch;
      }
    }
  }
  errno = saved_errno;
  return physical;
}
// Positive metadata-only hidden verdict for mount-metadata hooks (contract in
// PathPolicy.h): lexical exact list first, then parent-alias resolution via
// shdw_path_parent_spelling (resolved parent, never the leaf), then
// terminal-symlink resolution with lstat/readlink (never open). Only a
// positive hidden identification returns YES; a failed resolution leaves the
// original query to answer the native error. Kept outside the verifier-
// extracted spans.
BOOL shdw_path_is_external_hidden_metadata(const char *path) {
  if (!path || !path[0]) {
    return NO;
  }
  int saved_errno = errno;
  BOOL hidden = NO;
  char cur[PATH_MAX * 2];
  if (path[0] == '/') {
    int n = snprintf(cur, sizeof(cur), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(cur)) {
      errno = saved_errno;
      return NO;
    }
  } else if (!shdw_cwd_join(path, cur, sizeof(cur))) {
    errno = saved_errno;
    return NO;
  }

  for (int depth = 0; depth < 8; depth++) {
    if (shdw_path_is_external_hidden_lexical(cur)) {
      hidden = YES;
      break;
    }
    const char *physical = shdw_path_parent_spelling(cur);
    if (physical) {
      if (shdw_path_is_external_hidden_lexical(physical)) {
        hidden = YES;
        break;
      }
      const char *slash = strrchr(physical, '/');
      if (slash && slash != physical && slash[1]) {
        char parent[PATH_MAX];
        size_t pn = (size_t)(slash - physical);
        if (pn < sizeof(parent)) {
          memcpy(parent, physical, pn);
          parent[pn] = '\0';
          if (shdw_dir_leaf_external_hidden(parent, slash + 1)) {
            hidden = YES;
            break;
          }
        }
      }
    }

    BOOL isLink = NO;
    SHADOW_INTERNAL_SCOPE {
      struct stat st;
      memset(&st, 0, sizeof(st));
      isLink = (lstat(cur, &st) == 0 && S_ISLNK(st.st_mode));
    }
    if (!isLink) {
      break;
    }
    char target[PATH_MAX];
    ssize_t tn = -1;
    SHADOW_INTERNAL_SCOPE { tn = readlink(cur, target, sizeof(target) - 1); }
    if (tn <= 0 || tn >= (ssize_t)(sizeof(target) - 1)) {
      break;
    }
    target[tn] = '\0';
    char next[PATH_MAX * 2];
    if (target[0] == '/') {
      int n = snprintf(next, sizeof(next), "%s", target);
      if (n <= 0 || (size_t)n >= sizeof(next)) {
        break;
      }
    } else {
      char dir[PATH_MAX * 2];
      strlcpy(dir, cur, sizeof(dir));
      char *slash = strrchr(dir, '/');
      if (slash) {
        if (slash == dir) {
          dir[1] = '\0';
        } else {
          *slash = '\0';
        }
      } else {
        strlcpy(dir, ".", sizeof(dir));
      }
      int n = snprintf(next, sizeof(next), "%s/%s", dir, target);
      if (n <= 0 || (size_t)n >= sizeof(next)) {
        break;
      }
    }
    strlcpy(cur, next, sizeof(cur));
  }

  errno = saved_errno;
  return hidden;
}
// Whether a spelling can resolve through attacker-controlled links (see the
// definition after the immutable gate): gates verify-after-use
// substitution, which only pays off where the kernel could resolve
// elsewhere than the lexical verdict names.
BOOL shdw_path_needs_verify(const char *path);
// Immutable system prefixes: no sandboxed caller can plant a symlink under
// them, so a spelling rooted here cannot alias anywhere else through an
// attacker-controlled link. Deliberately tight — anything not listed
// resolves (fail closed, costs an open, stays correct).
static BOOL shdw_path_under_immutable_prefix(const char *path) {
  if (!path || path[0] != '/')
    return NO;
  static const char *const roots[] = {
      "/usr/",     "/System/",       "/bin/",
      "/sbin/",    "/etc/",          "/private/etc/",
      "/Library/", "/Applications/", "/Developer/",
      "/cores/",   "/dev/",          "/private/preboot/",
      "/preboot/", "/var/jb/",       "/private/var/jb/",
      NULL,
  };
  for (int i = 0; roots[i]; i++) {
    size_t n = strlen(roots[i]);
    if (strncmp(path, roots[i], n) == 0)
      return YES;
  }
  return NO;
}

// Whether a spelling can resolve through attacker-controlled links: anything
// but an absolute, dotdot-free path under an immutable prefix. Relative
// spellings follow the (flippable) cwd, ".." can climb out of immutable
// roots, and anything elsewhere may traverse a planted symlink. Pure string
// logic, no filesystem, no errno effect — safe to consult on hot paths.
BOOL shdw_path_needs_verify(const char *path) {
  if (!path || path[0] == '\0')
    return NO;
  if (path[0] != '/')
    return YES;
  if (strstr(path, "..") != NULL)
    return YES;
  return !shdw_path_under_immutable_prefix(path);
}
// Full kernel-spelling resolution for alias coverage: opens the path itself
// (following parent AND final-component links in one kernel traversal) and
// returns F_GETPATH's canonical spelling when it differs. Identity
// comparison cannot do this job (measured: the hidden file reports
// different (st_dev, st_ino) through the bindfs mount than canonically).
// Gated to attacker-reachable areas (above) so system hot paths pay one
// prefix scan, not one open. O_NONBLOCK so a fifo alias cannot hang the
// lookup; dangling or unsearchable paths fail NULL and the lexical verdict
// stands (the kernel fails those lookups the same way). Thread-local
// scratch, compare immediately, never retain. Caller errno is preserved.
static _Thread_local char shdw_kernel_scratch[PATH_MAX];

static const char *shdw_path_kernel_spelling(const char *path) {
  if (!path || path[0] != '/' || shdw_path_under_immutable_prefix(path)) {
    return NULL;
  }
  size_t len = strlen(path);
  if (len <= 1 || len >= sizeof(shdw_kernel_scratch)) {
    return NULL;
  }
  int saved_errno = errno;
  const char *spelling = NULL;
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd >= 0) {
    char canon[PATH_MAX];
    if (fcntl(fd, F_GETPATH, canon) != -1 && strcmp(canon, path) != 0) {
      size_t cn = strlen(canon);
      if (cn < sizeof(shdw_kernel_scratch)) {
        memcpy(shdw_kernel_scratch, canon, cn + 1);
        spelling = shdw_kernel_scratch;
      }
    }
    close(fd);
  }
  errno = saved_errno;
  return spelling;
}

// Verify-after-use for the alias TOCTOU window (see the header contract):
// re-sample through the kernel after the original call succeeded and deny
// only on a positive hidden identification. Lexical re-classification is
// deliberately skipped — the request string cannot change between the
// pre-call verdict and here, only its resolution can.
BOOL shdw_fd_names_hidden(int fd) {
  int saved_errno = errno;
  char canon[PATH_MAX];
  BOOL hidden = fd >= 0 && fcntl(fd, F_GETPATH, canon) != -1 &&
                shdw_resolved_spelling_hidden(canon);
  errno = saved_errno;
  return hidden;
}

int shdw_fd_admit(int fd) {
  if (!shdw_fd_names_hidden(fd))
    return fd;
  close(fd);
  errno = ENOENT;
  return -1;
}

BOOL shdw_path_post_hidden(const char *path) {
  if (!path || !path[0])
    return NO;
  int saved_errno = errno;
  BOOL hidden = NO;
  if (path[0] != '/') {
    char joined[PATH_MAX * 2];
    if (shdw_cwd_join(path, joined, sizeof(joined))) {
      const char *k = shdw_path_kernel_spelling(joined);
      hidden = k && shdw_resolved_spelling_hidden(k);
    }
  } else {
    const char *k = shdw_path_kernel_spelling(path);
    hidden = k && shdw_resolved_spelling_hidden(k);
  }
  errno = saved_errno;
  return hidden;
}

// Shared shape of both twins below (see the header contract): re-open the
// request spelling and classify the re-opened object with the same resolving
// shape as the substitution verifier. With match_identity set, a re-opened
// object that is not the answered one (the atomic-swap case) denies as
// contradictory instead of admitting.
static shdw_post_verdict_t
shdw_at_post_verify_impl(int dirfd, const char *pathname, uint64_t answered_dev,
                         uint64_t answered_ino, BOOL match_identity,
                         BOOL legacy) {
  if (!pathname || !pathname[0])
    return SHDW_POST_ADMIT;
  int saved_errno = errno;
  shdw_post_verdict_t verdict = SHDW_POST_ADMIT;
  int fd = openat(dirfd, pathname, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    // Vanished within microseconds of a success: the flip signature
    // (unlink gap or flip to a dangling spelling). Any other open
    // failure admits, preserving the original answer's shape.
    verdict =
        (errno == ENOENT) ? SHDW_POST_DENY_CONTRADICTION : SHDW_POST_ADMIT;
  } else {
    char canon[PATH_MAX];
    struct stat sb;
    // The fstat confirms the re-opened witness is statable before it
    // is classified, exactly as the substitution verifier does.
    if (fcntl(fd, F_GETPATH, canon) != -1 && fstat(fd, &sb) == 0) {
      if (shdw_resolved_spelling_hidden(canon)) {
        verdict = SHDW_POST_DENY_HIDDEN;
      } else if (match_identity &&
                 ((uint64_t)sb.st_dev != answered_dev ||
                  (legacy ? (uint32_t)sb.st_ino != answered_ino
                          : (uint64_t)sb.st_ino != answered_ino))) {
        // The re-opened object is not the answered one: the entry
        // moved between the samples (atomic-swap flipper). Admitting
        // would hand back the previous occupant's identity; denying
        // as contradictory hands back nothing.
        verdict = SHDW_POST_DENY_CONTRADICTION;
      }
    }
    close(fd);
  }
  errno = saved_errno;
  return verdict;
}

// Tri-state re-verification of a successful lookup (see the header
// contract): re-open the request spelling and classify the re-opened
// object with the same resolving shape as the substitution verifier.
shdw_post_verdict_t shdw_at_post_verify(int dirfd, const char *pathname) {
  return shdw_at_post_verify_impl(dirfd, pathname, 0, 0, NO, NO);
}

// Identity-matched twin (see the header contract): same single re-open
// sample as shdw_at_post_verify, with the mismatch denial the atomic-swap
// pattern forces. When the admissibility sample and the re-open sample name
// different objects, the answer is stale by construction — denying as
// contradictory keeps the answered identity unspeakable, and a settled
// namespace answers identically (the samples agree), so only the live swap
// pays the false-negative. Same single-sample cost; benign-but-moved
// answers deny exactly like hidden ones (the error name carries no occupant
// information). Never re-resolves the path beyond the one re-open; errno
// preserved throughout.
shdw_post_verdict_t shdw_at_post_verify_match(int dirfd, const char *pathname,
                                              uint64_t answered_dev,
                                              uint64_t answered_ino) {
  return shdw_at_post_verify_impl(dirfd, pathname, answered_dev, answered_ino,
                                  YES, NO);
}
shdw_post_verdict_t shdw_at_post_verify_match_legacy(int dirfd,
                                                     const char *pathname,
                                                     uint64_t answered_dev,
                                                     uint32_t answered_ino) {
  return shdw_at_post_verify_impl(dirfd, pathname, answered_dev, answered_ino,
                                  YES, YES);
}
BOOL shdw_at_post_hidden(int dirfd, const char *pathname) {
  if (!pathname || !pathname[0])
    return NO;
  if (pathname[0] == '/')
    return shdw_path_post_hidden(pathname);
  int saved_errno = errno;
  char joined[PATH_MAX * 2];
  BOOL hidden = shdw_at_join(dirfd, pathname, joined, sizeof(joined)) &&
                shdw_path_post_hidden(joined);
  errno = saved_errno;
  return hidden;
}

BOOL shdw_region_backing_path_hidden(const char *path) {
  if (!path || !path[0])
    return NO;
  @autoreleasepool {
    NSString *p = [NSString stringWithUTF8String:path];
    if (!p)
      return NO;
    // The process's own executable and bundled frameworks are backed by
    // paths under the app bundle; on a rootless device that prefix lives
    // under a jailbreak-root marker yet is not injected code.
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    if (bundlePath &&
        ([p isEqualToString:bundlePath] ||
         [p hasPrefix:[bundlePath stringByAppendingString:@"/"]])) {
      return NO;
    }
    // Same image classification the dyld-enumeration/NSBundle hooks apply:
    // the external-hidden set (systemhook and the bind-covered artifacts)
    // OR the ruleset/protected-image predicate (the jb-root payload +
    // Shadow's own runtime images). One predicate so a region-path view
    // cannot expose what those surfaces hide.
    return shdw_path_is_external_hidden(path) ||
           [_shadow isProtectedImagePath:p];
  }
}

// Region-path result layouts (bsd/sys/proc_info.h; not shipped in the theos
// SDK). Only the flavors that EMBED a path are handled — the fixed-size
// PROC_PIDREGIONINFO (address/size only) carries no name to clear. Layouts are
// the documented public ABI; the path field's offset is all that is
// read/written.
struct shdw_vinfo_stat {
  uint32_t vst_dev;
  uint16_t vst_mode;
  uint16_t vst_nlink;
  uint64_t vst_ino;
  uint32_t vst_uid;
  uint32_t vst_gid;
  int64_t vst_atime, vst_atimensec, vst_mtime, vst_mtimensec, vst_ctime,
      vst_ctimensec;
  int64_t vst_birthtime, vst_birthtimensec, vst_size, vst_blocks;
  int32_t vst_blksize;
  uint32_t vst_flags;
  uint32_t vst_gen;
  uint32_t vst_rdev;
  int64_t vst_qspare[2];
};
struct shdw_vnode_info {
  struct shdw_vinfo_stat vi_stat;
  int vi_type;
  int vi_pad;
  uint32_t vi_fsid[2];
};
struct shdw_vnode_info_path {
  struct shdw_vnode_info vip_vi;
  char vip_path[PATH_MAX];
};
struct shdw_proc_fileinfo {
  uint32_t fi_openflags;
  uint32_t fi_status;
  off_t fi_offset;
  int32_t fi_type;
  uint32_t fi_guardflags;
};
struct shdw_vnode_fdinfowithpath {
  struct shdw_proc_fileinfo pfi;
  struct shdw_vnode_info_path pvip;
};
struct shdw_proc_regioninfo {
  uint32_t pri_protection, pri_max_protection, pri_inheritance, pri_flags;
  uint64_t pri_offset;
  uint32_t pri_behavior, pri_user_wired_count, pri_user_tag, pri_pages_resident,
      pri_pages_shared_now_private, pri_pages_swapped_out, pri_pages_dirtied,
      pri_ref_count, pri_shadow_depth, pri_share_mode,
      pri_private_pages_resident, pri_shared_pages_resident, pri_obj_id,
      pri_depth;
  uint64_t pri_address, pri_size;
};
struct shdw_proc_regionwithpathinfo {
  struct shdw_proc_regioninfo prp_prinfo;
  struct shdw_vnode_info_path prp_vip;
};
struct shdw_proc_regionpath {
  uint64_t prpo_addr;
  uint64_t prpo_regionlength;
  char prpo_path[PATH_MAX];
};
struct shdw_proc_vnodepathinfo {
  struct shdw_vnode_info_path pvi_cdir;
  struct shdw_vnode_info_path pvi_rdir;
};

void shdw_region_path_result_sanitize(int flavor, void *buffer,
                                      int buffersize) {
  if (!buffer || buffersize <= 0)
    return;

  // Locate the embedded backing-path field for the flavor's layout. An
  // anonymous (un-named) region legitimately has an empty path here, so
  // clearing a hidden image's name reshapes it into that stock anonymous
  // shape rather than an error.
  char *pathField = NULL;
  if (flavor == SHADOW_PROC_PIDREGIONPATHINFO ||
      flavor == SHADOW_PROC_PIDREGIONPATHINFO2 ||
      flavor == SHADOW_PROC_PIDREGIONPATHINFO3) {
    if ((size_t)buffersize < sizeof(struct shdw_proc_regionwithpathinfo))
      return;
    pathField =
        ((struct shdw_proc_regionwithpathinfo *)buffer)->prp_vip.vip_path;
  } else if (flavor == SHADOW_PROC_PIDREGIONPATH) {
    if ((size_t)buffersize < sizeof(struct shdw_proc_regionpath))
      return;
    pathField = ((struct shdw_proc_regionpath *)buffer)->prpo_path;
  } else {
    return; // non-path flavor (e.g. PROC_PIDREGIONINFO): nothing to clear
  }

  if (shdw_region_backing_path_hidden(pathField)) {
    pathField[0] = '\0';
  }
}

static BOOL shdw_vnodepath_hidden(const char *path) {
  if (!path || !path[0])
    return NO;
  @autoreleasepool {
    // Own bundle/container paths are the process's legitimate location;
    // only a path OUTSIDE that prefix is judged, through the same
    // predicate union the region-path view uses.
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    if (bundlePath &&
        ([@(path) isEqualToString:bundlePath] ||
         [@(path) hasPrefix:[bundlePath stringByAppendingString:@"/"]])) {
      return NO;
    }
    NSString *homePath = [_shadow homePath] ?: NSHomeDirectory();
    if (homePath.length &&
        ([@(path) isEqualToString:homePath] ||
         [@(path) hasPrefix:[homePath stringByAppendingString:@"/"]])) {
      return NO;
    }
    NSString *p = [NSString stringWithUTF8String:path];
    if (!p)
      return NO;
    return shdw_path_is_external_hidden(path) ||
           [_shadow isCPathRestricted:path] ||
           [_shadow isProtectedImagePath:p] ||
           shdw_path_contains_restricted_root_c(path);
  }
}

void shdw_vnodepath_result_sanitize(void *buffer, int buffersize) {
  if (!buffer || (size_t)buffersize < sizeof(struct shdw_proc_vnodepathinfo))
    return;

  struct shdw_proc_vnodepathinfo *info =
      (struct shdw_proc_vnodepathinfo *)buffer;
  char *fields[2] = {info->pvi_cdir.vip_path, info->pvi_rdir.vip_path};

  for (int i = 0; i < 2; i++) {
    char *vip_path = fields[i];
    vip_path[PATH_MAX - 1] = '\0';
    if (!shdw_vnodepath_hidden(vip_path))
      continue;

    // Stock container shape: the app container for cwd, "/" for root.
    // A replacement that is itself hidden (or missing) falls back to "/",
    // which is never a hidden path. The whole field is cleared first:
    // strlcpy alone leaves the longer original's tail behind, and the
    // kernel buffer is read as raw NUL-terminated strings.
    const char *replacement = "/";
    if (i == 0) {
      NSString *homePath = [_shadow homePath] ?: NSHomeDirectory();
      const char *home = homePath.fileSystemRepresentation;
      if (home && home[0] == '/' && !shdw_vnodepath_hidden(home) &&
          strlen(home) < (size_t)PATH_MAX) {
        replacement = home;
      }
    }
    memset(vip_path, 0, PATH_MAX);
    strlcpy(vip_path, replacement, PATH_MAX);
  }
}

void shdw_fdinfo_path_result_sanitize(void *buffer, int buffersize) {
  if (!buffer || (size_t)buffersize < sizeof(struct shdw_vnode_fdinfowithpath))
    return;

  struct shdw_vnode_fdinfowithpath *info =
      (struct shdw_vnode_fdinfowithpath *)buffer;
  char *path = info->pvip.vip_path;
  path[PATH_MAX - 1] = '\0';
  if (shdw_vnodepath_hidden(path)) {
    memset(path, 0, PATH_MAX);
  }
}

BOOL shdw_statfs_copy_rootfs(struct statfs *buf,
                             shdw_statfs_root_fn rootStatfs) {
  if (!buf || !rootStatfs)
    return NO;
  int saved_errno = errno;
  struct statfs root;
  memset(&root, 0, sizeof(root));
  if (rootStatfs(&root) != 0) {
    errno = saved_errno;
    return NO;
  }
  strlcpy(buf->f_mntonname, root.f_mntonname, sizeof(buf->f_mntonname));
  strlcpy(buf->f_mntfromname, root.f_mntfromname, sizeof(buf->f_mntfromname));
  strlcpy(buf->f_fstypename, root.f_fstypename, sizeof(buf->f_fstypename));
  buf->f_fssubtype = root.f_fssubtype;
  errno = saved_errno;
  return YES;
}

dev_t shdw_rootfs_dev(void) {
  static _Atomic(dev_t) cached = 0;
  dev_t d = atomic_load_explicit(&cached, memory_order_acquire);
  if (d != 0)
    return d;
  int saved_errno = errno;
  struct stat st;
  SHADOW_INTERNAL_SCOPE {
    if (stat("/", &st) == 0) {
      d = st.st_dev;
      atomic_store_explicit(&cached, d, memory_order_release);
    }
  }
  errno = saved_errno;
  return d;
}

// Shared dirfd→path resolution for the *at family. Classifies a dirfd+path
// pair without trusting the fd NUMBER: descriptors 0-2 can be closed and
// reused, so a hook that exempts them filters by identity, not number.
// Absolute paths ignore dirfd entirely; relative paths resolve against
// AT_FDCWD (process cwd) or the dirfd's own path via F_GETPATH. The caller
// replays the original call for descriptors it must not judge (the kernel
// reports the genuine EBADF/ENOTDIR), and fails closed with ENOENT for a
// valid directory vnode whose path cannot be resolved — EBADF on a valid
// dirfd is a fingerprint, ENOENT is what a stock device answers for a path
// query that must not succeed.
shdw_dirfd_status_t shdw_resolve_dirfd_path(int dirfd, const char *path,
                                            char *out, size_t outlen) {
  int saved_errno = errno;

  if (path == NULL || path[0] == '\0') {
    // No path semantics to classify here — EFAULT/EINVAL come from the kernel.
    errno = saved_errno;
    return SHADW_DIRFD_ORIGINAL;
  }

  if (path[0] == '/') {
    errno = saved_errno;
    return SHADW_DIRFD_ABSOLUTE;
  }

  if (dirfd == AT_FDCWD) {
    shdw_dirfd_status_t status =
        getcwd(out, outlen) ? SHADW_DIRFD_OK : SHADW_DIRFD_DENY;
    errno = saved_errno;
    return status;
  }

  if (fcntl(dirfd, F_GETPATH, out) != -1) {
    errno = saved_errno;
    return SHADW_DIRFD_OK;
  }

  struct stat st;

  if (fstat(dirfd, &st) == 0 && S_ISDIR(st.st_mode)) {
    errno = saved_errno;
    return SHADW_DIRFD_DENY;
  }

  // Invalid or non-directory descriptor: the kernel reports the genuine
  // error (EBADF/ENOTDIR) — never synthesize one here.
  errno = saved_errno;
  return SHADW_DIRFD_ORIGINAL;
}

int shdw_copy_path(const char *target, char *copy) {
  if (!target)
    return EFAULT;
  int saved_errno = errno;
  size_t offset = 0;
  int result = ENAMETOOLONG;
  while (offset < PATH_MAX) {
    uintptr_t address = (uintptr_t)target + offset;
    size_t size = vm_page_size - (address % vm_page_size);
    if (size > PATH_MAX - offset)
      size = PATH_MAX - offset;
    vm_size_t copied = 0;
    kern_return_t kr = vm_read_overwrite(
        mach_task_self(), (vm_address_t)address, (vm_size_t)size,
        (vm_address_t)(uintptr_t)(copy + offset), &copied);
    if (kr != KERN_SUCCESS || copied != size) {
      result = EFAULT;
      break;
    }
    if (memchr(copy + offset, '\0', size)) {
      result = 0;
      break;
    }
    offset += size;
  }
  errno = saved_errno;
  return result;
}

int shdw_symlink_target_error(const char *target) {
  char copy[PATH_MAX];
  return shdw_copy_path(target, copy);
}

BOOL shdw_create_path_overlong(const char *pathname) {
  if (!pathname)
    return NO;
  size_t units = 0;
  unsigned remaining = 0, scalar = 0, minimum = 0;
  BOOL valid = YES;
  for (size_t i = 0; i < PATH_MAX; i++) {
    unsigned char c = (unsigned char)pathname[i];
    if (c == '/' || !c) {
      if (valid && !remaining && units > NAME_MAX)
        return YES;
      if (!c)
        return NO;
      units = 0;
      remaining = 0;
      valid = YES;
    } else if (!valid) {
      continue;
    } else if (remaining) {
      if ((c & 0xc0) != 0x80) {
        valid = NO;
      } else {
        scalar = (scalar << 6) | (c & 0x3f);
        if (--remaining == 0) {
          if (scalar < minimum || scalar > 0x10ffff ||
              (scalar >= 0xd800 && scalar <= 0xdfff))
            valid = NO;
          else
            units += scalar > 0xffff ? 2 : 1;
        }
      }
    } else if (c < 0x80) {
      units++;
    } else if (c >= 0xc2 && c <= 0xf4) {
      remaining = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
      minimum = remaining == 1 ? 0x80 : remaining == 2 ? 0x800 : 0x10000;
      scalar = c & (remaining == 1 ? 0x1f : remaining == 2 ? 0x0f : 0x07);
    } else {
      valid = NO;
    }
  }
  return YES;
}

static BOOL shdw_at_path_create_denied_impl(int dirfd, const char *pathname,
                                            BOOL nofollow) {
  if (!pathname || !pathname[0])
    return NO;
  BOOL overlong = shdw_create_path_overlong(pathname);
  // copyinstr validates a PATH_MAX operand before any traversal. For a
  // shorter operand, a hidden non-directory prefix may stop traversal before
  // the overlong component, and still needs the absent-path denial.
  if (overlong && strnlen(pathname, PATH_MAX) == PATH_MAX)
    return NO;
  if (!overlong &&
      (nofollow ? shdw_at_path_denied_nofollow_positive(dirfd, pathname)
                : shdw_at_path_denied(dirfd, pathname)))
    return YES;
  if (shdw_at_path_bundle_exempt(dirfd, pathname))
    return NO;

  int saved_errno = errno;
  char full[PATH_MAX * 2];
  if (pathname[0] == '/') {
    if (strlcpy(full, pathname, sizeof(full)) >= sizeof(full))
      return NO;
  } else {
    char base[PATH_MAX];
    if (shdw_resolve_dirfd_path(dirfd, pathname, base, sizeof(base)) !=
        SHADW_DIRFD_OK)
      return NO;
    int n = snprintf(full, sizeof(full), "%s/%s", base, pathname);
    if (n <= 0 || (size_t)n >= sizeof(full))
      return NO;
  }

  BOOL denied = NO;
  SHADOW_INTERNAL_SCOPE {
    // Probe each actual traversal prefix in order, without lexical ".."
    // collapse. Stop at the first missing or non-directory component.
    for (char *p = full + 1; *p; p++) {
      if (*p != '/' || p[-1] == '/')
        continue;
      char *next = p + 1;
      while (*next == '/')
        next++;
      if (!*next)
        break;
      *p = '\0';
      struct stat st;
      int status = stat(full, &st);
      if (status == 0 && !S_ISDIR(st.st_mode)) {
        denied = shdw_path_is_external_hidden_metadata(full) ||
                 shdw_path_ruleset_denied_nofollow(full);
      }
      *p = '/';
      if (status != 0 || !S_ISDIR(st.st_mode))
        break;
    }
  }
  errno = denied ? ENOENT : saved_errno;
  return denied;
}

BOOL shdw_at_path_create_denied(int dirfd, const char *pathname) {
  return shdw_at_path_create_denied_impl(dirfd, pathname, NO);
}

BOOL shdw_at_path_create_denied_nofollow(int dirfd, const char *pathname) {
  return shdw_at_path_create_denied_impl(dirfd, pathname, YES);
}

static BOOL shdw_at_metadata_path_denied_impl(int dirfd, const char *pathname,
                                              int flags, BOOL nofollow_final) {
  if (!(flags & AT_SYMLINK_NOFOLLOW_ANY) || !pathname || !pathname[0])
    return nofollow_final ? shdw_at_path_create_denied_nofollow(dirfd, pathname)
                          : shdw_at_path_create_denied(dirfd, pathname);

  size_t length = strnlen(pathname, PATH_MAX);
  if (length == PATH_MAX)
    return NO;
  char prefix[PATH_MAX];
  memcpy(prefix, pathname, length + 1);
  int saved_errno = errno;
  BOOL symlink = NO, denied = NO;
  SHADOW_INTERNAL_SCOPE {
    for (char *p = prefix + 1; *p; p++) {
      if (*p != '/' || p[-1] == '/')
        continue;
      *p = '\0';
      struct stat st;
      int status = fstatat(dirfd, prefix, &st, AT_SYMLINK_NOFOLLOW);
      if (status == 0 && S_ISLNK(st.st_mode)) {
        symlink = YES;
        denied = shdw_at_path_denied_nofollow_positive(dirfd, prefix);
      }
      *p = '/';
      if (status != 0 || symlink)
        break;
      if (!S_ISDIR(st.st_mode))
        break;
    }
  }
  errno = denied ? ENOENT : saved_errno;
  return symlink ? denied
                 : (nofollow_final
                        ? shdw_at_path_create_denied_nofollow(dirfd, pathname)
                        : shdw_at_path_create_denied(dirfd, pathname));
}

BOOL shdw_at_metadata_path_denied(int dirfd, const char *pathname, int flags) {
  return shdw_at_metadata_path_denied_impl(dirfd, pathname, flags, NO);
}

BOOL shdw_at_attrlist_path_denied(int dirfd, const char *pathname,
                                  unsigned long options, BOOL bundle_exempt) {
  if (!pathname)
    return NO;
  char first;
  vm_size_t copied = 0;
  int saved_errno = errno;
  kern_return_t kr =
      vm_read_overwrite(mach_task_self(), (vm_address_t)(uintptr_t)pathname, 1,
                        (vm_address_t)(uintptr_t)&first, &copied);
  errno = saved_errno;
  if (kr != KERN_SUCCESS || copied != 1 || !first)
    return NO;
  shdw_dirfd_status_t status = SHADW_DIRFD_ABSOLUTE;
  if (first != '/') {
    char base[PATH_MAX];
    status = shdw_resolve_dirfd_path(dirfd, "x", base, sizeof(base));
    if (status == SHADW_DIRFD_ORIGINAL)
      return NO;
  }
  char copy[PATH_MAX];
  if (shdw_copy_path(pathname, copy))
    return NO;
  if (status == SHADW_DIRFD_DENY) {
    errno = ENOENT;
    return YES;
  }
  if (bundle_exempt && shdw_at_path_bundle_exempt(dirfd, copy))
    return NO;
  return shdw_at_metadata_path_denied_impl(
      dirfd, copy, (options & FSOPT_NOFOLLOW_ANY) ? AT_SYMLINK_NOFOLLOW_ANY : 0,
      (options & (FSOPT_NOFOLLOW | FSOPT_NOFOLLOW_ANY)) != 0);
}

const char *shdw_absent_operand(int dirfd, const char *pathname, char *out) {
  // "" is answered ENOENT before the parent mount is consulted, so a
  // read-only parent needs a real spelling under it.
  if (shdw_create_path_overlong(pathname) ||
      shdw_at_path_mkdir_denied_errno(dirfd, pathname) != EROFS)
    return "";

  // Swap the final component for one byte (never longer than the operand),
  // keeping any trailing slashes.
  size_t end = strlen(pathname);
  while (end && pathname[end - 1] == '/')
    end--;
  size_t start = end;
  while (start && pathname[start - 1] != '/')
    start--;
  size_t length = end - start;
  // "." and ".." would turn a hidden directory into the surrogate's parent.
  if (!length || (pathname[start] == '.' &&
                  (length == 1 || (length == 2 && pathname[start + 1] == '.'))))
    return "";
  memcpy(out, pathname, start);
  out[start] = '\1';
  memcpy(out + start + 1, pathname + end, strlen(pathname + end) + 1);
  return out;
}

const char *shdw_rename_submit_path(int dirfd, const char *pathname,
                                    BOOL destination, char *out) {
  if (shdw_at_path_create_denied_nofollow(dirfd, pathname) ||
      (destination && !shdw_create_path_overlong(pathname) &&
       shdw_detector_c_write_path_at_denied(dirfd, pathname)))
    return shdw_absent_operand(dirfd, pathname, out);
  return pathname;
}

const char *shdw_link_submit_destination(int dirfd, const char *pathname,
                                         char *out) {
  if (shdw_at_path_create_denied(dirfd, pathname) ||
      (!shdw_create_path_overlong(pathname) &&
       shdw_detector_c_write_path_at_denied(dirfd, pathname)))
    return shdw_absent_operand(dirfd, pathname, out);
  return pathname;
}

int shdw_at_create_path_length(int dirfd, const char *pathname) {
  if (!shdw_create_path_overlong(pathname))
    return 0;
  if (strnlen(pathname, PATH_MAX) == PATH_MAX)
    return 1;
  // The ancestor probe can enter cancellation points (including open) even
  // for a nocancel caller. Restore the original state without testing a
  // pending deferred cancellation.
  int cancel_state;
  pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
  int result = shdw_at_path_create_denied_impl(dirfd, pathname, NO) ? -1 : 1;
  int saved_errno = errno;
  pthread_setcancelstate(cancel_state, NULL);
  errno = saved_errno;
  return result;
}

BOOL shdw_at_path_denied_nofollow_positive(int dirfd, const char *pathname) {
  if (!pathname || !pathname[0] ||
      !shdw_path_is_terminal_directory_form(pathname))
    return shdw_at_path_denied_nofollow(dirfd, pathname);

  int saved_errno = errno;
  char full[PATH_MAX * 2];
  if (pathname[0] == '/') {
    if (strlcpy(full, pathname, sizeof(full)) >= sizeof(full))
      return NO;
  } else {
    char parent[PATH_MAX];
    if (shdw_resolve_dirfd_path(dirfd, pathname, parent, sizeof(parent)) !=
        SHADW_DIRFD_OK)
      return shdw_at_path_denied_nofollow(dirfd, pathname);
    int n = snprintf(full, sizeof(full), "%s/%s", parent, pathname);
    if (n <= 0 || (size_t)n >= sizeof(full))
      return NO;
  }

  char resolved[PATH_MAX];
  BOOL exists;
  SHADOW_INTERNAL_SCOPE {
    exists = shdw_path_terminal_directory_realpath(full, resolved);
  }
  if (exists) {
    errno = saved_errno;
    return shdw_at_path_denied_nofollow(dirfd, pathname);
  }

  BOOL hidden = shdw_path_is_external_hidden_metadata(full);
  if (!hidden) {
    @autoreleasepool {
      NSString *path = [NSString stringWithUTF8String:full];
      hidden = path && [_shadow isPathRestricted:path
                                         options:@{
                                           kShadowRestrictionNoFollow : @YES
                                         }];
    }
  }
  errno = hidden ? ENOENT : saved_errno;
  return hidden;
}

// Kernel-order errno for a denied mkdirat operand (contract in PathPolicy.h):
// resolve the destination parent (dirfd-aware, non-mutating) and inspect its
// mount flags inside SHADOW_INTERNAL_SCOPE. A read-only destination parent is
// the kernel's pre-existence validation error (EROFS); everything else keeps
// the hidden absent shape (ENOENT). Kept outside the verifier-extracted *at
// span.
int shdw_at_path_mkdir_denied_errno(int dirfd, const char *pathname) {
  if (pathname == NULL || pathname[0] == '\0') {
    return ENOENT;
  }
  int saved_errno = errno;
  int result = ENOENT;
  char full[PATH_MAX * 2];

  if (pathname[0] == '/') {
    int n = snprintf(full, sizeof(full), "%s", pathname);
    if (n <= 0 || (size_t)n >= sizeof(full)) {
      errno = saved_errno;
      return ENOENT;
    }
  } else {
    char parent[PATH_MAX];
    shdw_dirfd_status_t status =
        shdw_resolve_dirfd_path(dirfd, pathname, parent, sizeof(parent));
    if (status != SHADW_DIRFD_OK) {
      errno = saved_errno;
      return ENOENT;
    }
    int n = snprintf(full, sizeof(full), "%s/%s", parent, pathname);
    if (n <= 0 || (size_t)n >= sizeof(full)) {
      errno = saved_errno;
      return ENOENT;
    }
  }

  // Destination parent: drop trailing slashes and the final component.
  size_t len = strlen(full);
  while (len > 1 && full[len - 1] == '/')
    len--;
  while (len > 0 && full[len - 1] != '/')
    len--;
  if (len > 1)
    len--;
  full[len] = '\0';

  SHADOW_INTERNAL_SCOPE {
    struct stat pst;
    memset(&pst, 0, sizeof(pst));
    if (stat(full, &pst) == 0) {
      if (S_ISDIR(pst.st_mode)) {
        struct statfs sfs;
        memset(&sfs, 0, sizeof(sfs));
        if (statfs(full, &sfs) == 0 && (sfs.f_flags & MNT_RDONLY) != 0) {
          result = EROFS;
        }
      } else {
        // Preserve native ENOTDIR only for a visible non-directory parent
        // (e.g. a genuine regular-file dirfd). A hidden/ruleset-denied
        // parent's type must stay hidden: ENOENT.
        BOOL parentHidden = shdw_path_is_external_hidden_metadata(full) ||
                            shdw_path_ruleset_denied_nofollow(full);
        result = parentHidden ? ENOENT : ENOTDIR;
      }
    }
  }

  errno = saved_errno;
  return result;
}

// Applies the shared dirfd resolution to one *at path argument: returns YES
// when the query must be denied (errno = ENOENT already set). Each hook gates
// on isCallerExternal() first, keeping the return-address read inline at the
// hook site — this helper is never reached for Shadow-internal callers.
static BOOL shdw_at_path_denied_impl(int dirfd, const char *pathname,
                                     BOOL nofollow);

BOOL shdw_at_path_denied(int dirfd, const char *pathname) {
  return shdw_at_path_denied_impl(dirfd, pathname, NO);
}

BOOL shdw_at_path_bundle_exempt(int dirfd, const char *pathname) {
  if (!pathname || !pathname[0])
    return NO;
  if (pathname[0] == '/')
    return shdw_path_is_main_bundle_exempt(pathname);
  char joined[PATH_MAX * 2];
  return shdw_at_join(dirfd, pathname, joined, sizeof(joined)) &&
         shdw_path_is_main_bundle_exempt(joined);
}

// Entry-identity twin of shdw_at_path_denied (see the header contract).
BOOL shdw_at_path_denied_nofollow(int dirfd, const char *pathname) {
  return shdw_at_path_denied_impl(dirfd, pathname, YES);
}

static BOOL shdw_at_path_denied_impl(int dirfd, const char *pathname,
                                     BOOL nofollow) {
  if (pathname == NULL || pathname[0] == '\0') {
    return NO;
  }

  int saved_errno = errno;
  BOOL denied = NO;
  @autoreleasepool {
    char parent[PATH_MAX];
    shdw_dirfd_status_t status =
        shdw_resolve_dirfd_path(dirfd, pathname, parent, sizeof(parent));

    if (status == SHADW_DIRFD_ABSOLUTE) {
      if (nofollow) {
        denied = shdw_path_is_external_hidden_nofollow(pathname) ||
                 shdw_path_ruleset_denied_nofollow(pathname);
      } else {
        denied = shdw_path_is_external_hidden(pathname) ||
                 [_shadow isCPathRestricted:pathname];
      }
    } else if (status == SHADW_DIRFD_DENY) {
      denied = YES;
    } else if (status == SHADW_DIRFD_OK) {
      char joined[PATH_MAX * 2];
      int n = snprintf(joined, sizeof(joined), "%s/%s", parent, pathname);
      BOOL hidden = NO;
      if (n > 0 && n < (int)sizeof(joined)) {
        hidden = nofollow ? shdw_path_is_external_hidden_nofollow(joined)
                          : shdw_path_is_external_hidden(joined);
      }
      hidden = hidden || shdw_dir_leaf_external_hidden(parent, pathname);
      // The final entry is not followed, but intermediate symlinks still
      // resolve. Check that physical parent against the ruleset as for an
      // absolute nofollow operand.
      if (!hidden && nofollow && n > 0 && n < (int)sizeof(joined))
        hidden = shdw_path_ruleset_denied_nofollow(joined);

      if (hidden) {
        denied = YES;
      } else {
        NSString *path = [NSString stringWithUTF8String:pathname];
        NSString *workingDir = [NSString stringWithUTF8String:parent];

        if (!path || !workingDir) {
          denied = YES;
        } else {
          NSDictionary *options =
              nofollow ? @{
                kShadowRestrictionWorkingDir : workingDir,
                kShadowRestrictionNoFollow : @YES
              }
                       : @{kShadowRestrictionWorkingDir : workingDir};
          denied = [_shadow isPathRestricted:path options:options];
        }
      }
    }
  }

  if (denied) {
    errno = ENOENT;
  } else {
    errno = saved_errno;
  }
  return denied;
}

// fd→path classification for the fd-based hooks. F_GETPATH is deliberately
// resolved for every decision: an fd can be replaced by dup2 or renamed by a
// raw syscall without passing a cache-invalidation hook.
BOOL shdw_fd_path_restricted(int fd) {
  int saved_errno = errno;
  char pathname[PATH_MAX];
  BOOL restricted = fcntl(fd, F_GETPATH, pathname) != -1 &&
                    [_shadow isCPathRestricted:pathname];
  errno = saved_errno;
  return restricted;
}

BOOL shdw_fd_path_bundle_exempt(int fd) {
  int saved_errno = errno;
  char pathname[PATH_MAX];
  BOOL exempt = fcntl(fd, F_GETPATH, pathname) != -1 &&
                shdw_path_is_main_bundle_exempt(pathname);
  errno = saved_errno;
  return exempt;
}

// Returns a retained options dict for the DIR*'s parent path (caller must
// CFRelease), or NULL when no filtering applies. Sets *denied when the DIR*
// is a valid directory vnode whose path can't be resolved: entries must be
// hidden (fail closed). *denied is never set for an invalid DIR* — the
// original readdir fails on its own with the genuine EBADF.
NSDictionary *shdw_readdir_options(DIR *dirp, BOOL *denied) {
  int saved_errno = errno;
  *denied = NO;
  char pathname[PATH_MAX];
  shdw_dirfd_status_t status =
      shdw_resolve_dirfd_path(dirfd(dirp), ".", pathname, sizeof(pathname));

  if (status == SHADW_DIRFD_OK) {
    // A parent path that cannot be represented as a string cannot drive the
    // string-keyed engine, and a nil would raise inside the dictionary
    // literal. Same verdict as an unresolvable DIR*: entries are hidden.
    @autoreleasepool {
      NSString *workingDir = [NSString stringWithUTF8String:pathname];

      if (!workingDir) {
        *denied = YES;
        errno = ENOENT;
        return nil;
      }

      NSDictionary *options = @{kShadowRestrictionWorkingDir : workingDir};
      errno = saved_errno;
      return (__bridge NSDictionary *)CFRetain(
          (__bridge CFDictionaryRef)options);
    }
  }

  if (status == SHADW_DIRFD_DENY) {
    *denied = YES;
    errno = ENOENT;
  } else {
    errno = saved_errno;
  }

  return nil;
}

// Classifies a readlink result: absolute targets are checked directly;
// relative targets resolve against the directory CONTAINING the link (that's
// where the kernel resolves them from). A target whose parent directory can't
// be resolved is denied — never exposed unclassified.
BOOL shdw_readlink_target_restricted(int dirfd, const char *pathname,
                                     const char *target) {
  if (!target) {
    return YES;
  }

  @autoreleasepool {
    if (target[0] == '/') {
      return shdw_path_is_external_hidden(target) ||
             [_shadow isCPathRestricted:target];
    }

    if (!pathname || !pathname[0]) {
      return YES; // relative target without a link location: unclassifiable
    }

    NSString *linkPath = nil;

    if (pathname[0] == '/') {
      linkPath = [NSString stringWithUTF8String:pathname];
    } else {
      char parent[PATH_MAX];
      shdw_dirfd_status_t status =
          shdw_resolve_dirfd_path(dirfd, pathname, parent, sizeof(parent));

      if (status != SHADW_DIRFD_OK) {
        // The link's parent can't be resolved: fail closed. (The
        // unresolvable-dirfd case was already denied by the location
        // check before this helper ran.)
        return YES;
      }

      NSString *parentString = [NSString stringWithUTF8String:parent];
      NSString *leafString = [NSString stringWithUTF8String:pathname];

      if (!parentString || !leafString) {
        // Unrepresentable spelling: the join below would be nil and the verdict
        // would silently fall through to "not restricted". Fail closed, same as
        // an unresolvable parent.
        return YES;
      }

      linkPath = [parentString stringByAppendingPathComponent:leafString];
    }

    NSString *targetString = [NSString stringWithUTF8String:target];

    if (!linkPath || !targetString) {
      return YES; // unrepresentable join: never exposed unclassified
    }

    NSString *joined = [[[linkPath stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:targetString] stringByStandardizingPath];

    const char *joinedC = [joined fileSystemRepresentation];
    return (joinedC && (shdw_path_is_external_hidden(joinedC) ||
                        [_shadow isCPathRestricted:joinedC]));
  }
}

shdw_accessx_snapshot_status_t
shdw_accessx_snapshot(const void *entries, size_t size, void **snapshot) {
  if (!snapshot) {
    return SHDW_ACCESSX_SNAPSHOT_UNAVAILABLE;
  }
  *snapshot = NULL;
  if (size < 18 || size > 16 * 1024) {
    return SHDW_ACCESSX_SNAPSHOT_MALFORMED;
  }

  void *copy =
      mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (copy == MAP_FAILED) {
    return SHDW_ACCESSX_SNAPSHOT_UNAVAILABLE;
  }

  vm_size_t copied = 0;
  kern_return_t kr = vm_read_overwrite(
      mach_task_self(), (vm_address_t)(uintptr_t)entries, (vm_size_t)size,
      (vm_address_t)(uintptr_t)copy, &copied);
  if (kr != KERN_SUCCESS || copied != (vm_size_t)size) {
    munmap(copy, size);
    if (kr == KERN_INVALID_ADDRESS || kr == KERN_PROTECTION_FAILURE ||
        (kr == KERN_SUCCESS && copied != (vm_size_t)size)) {
      return SHDW_ACCESSX_SNAPSHOT_SOURCE_FAULT;
    }
    return SHDW_ACCESSX_SNAPSHOT_UNAVAILABLE;
  }
  *snapshot = copy;
  return SHDW_ACCESSX_SNAPSHOT_READY;
}

size_t shdw_accessx_filter(const void *entries, size_t size, int *results) {
  const size_t kDescSize = 16;
  const size_t kMaxTableSize = 16 * 1024;
  const size_t kMaxDescriptors = 100;

  if (!entries || !results || size < kDescSize + 2 || size > kMaxTableSize) {
    return 0;
  }

  const unsigned char *base = (const unsigned char *)entries;
  size_t desc_max = (size - 2) / kDescSize;
  size_t desc_actual = desc_max;

  // First pass: same validation and downward adjustment as the kernel, so
  // the slots this function touches are exactly the ones it answered.
  for (size_t i = 0; i < desc_actual; i++) {
    uint32_t offset;
    memcpy(&offset, base + i * kDescSize, sizeof(offset));
    size_t j = (size_t)offset / kDescSize;

    if (j > desc_max || (j != 0 && j <= i) || offset >= size) {
      return 0; // a shape the kernel would have rejected: nothing was written
    }
    if (j == 0) {
      if (i == 0) {
        return 0; // a first-slot chain is EINVAL
      }
      continue;
    }
    if (j < desc_actual) {
      desc_actual = j;
    }
  }

  if (desc_actual == 0 || desc_actual > kMaxDescriptors) {
    return 0; // the kernel caps this at ENOMEM; a success cannot exceed it
  }

  BOOL chain_external_hidden = NO;
  BOOL chain_ruleset_hidden = NO;

  for (size_t i = 0; i < desc_actual; i++) {
    uint32_t offset;
    memcpy(&offset, base + i * kDescSize, sizeof(offset));

    if (offset == 0) {
      int current_result;
      memcpy(&current_result, (unsigned char *)results + i * sizeof(int),
             sizeof(current_result));
      if (chain_external_hidden ||
          (chain_ruleset_hidden && current_result == 0)) {
        int err = ENOENT;
        memcpy((unsigned char *)results + i * sizeof(int), &err, sizeof(err));
      }
      continue;
    }

    if (offset >= size) {
      chain_external_hidden = NO;
      chain_ruleset_hidden = NO;
      continue;
    }

    // XNU NUL-terminates its private copy at size-1; bound the caller's
    // spelling there, then classify a NUL-terminated local copy. A name too
    // long to bound is left to the kernel's own answer (fail open; the
    // kernel's path limit already rejected it).
    size_t maxlen = size - 1 - (size_t)offset;
    const char *path = (const char *)(base + offset);
    size_t len = strnlen(path, maxlen);

    if (len >= PATH_MAX) {
      chain_external_hidden = NO;
      chain_ruleset_hidden = NO;
      continue;
    }

    char name[PATH_MAX];
    size_t copy = (len == maxlen) ? maxlen : len;
    memcpy(name, path, copy);
    name[copy] = '\0';

    if (shdw_path_is_main_bundle_exempt(name)) {
      chain_external_hidden = NO;
      chain_ruleset_hidden = NO;
      continue;
    }

    chain_external_hidden = shdw_path_is_external_hidden(name);
    chain_ruleset_hidden = [_shadow isCPathRestricted:name];

    int current_result;
    memcpy(&current_result, (unsigned char *)results + i * sizeof(int),
           sizeof(current_result));
    if (chain_external_hidden ||
        (chain_ruleset_hidden && current_result == 0)) {
      int err = ENOENT;
      memcpy((unsigned char *)results + i * sizeof(int), &err, sizeof(err));
    }
  }
  return desc_actual;
}

BOOL shdw_accessx_write_results(int *results, const int *private_results,
                                size_t count) {
  if (!results || !private_results || count == 0 || count > 100) {
    return NO;
  }

  size_t bytes = count * sizeof(*private_results);
  return vm_write(mach_task_self(), (vm_address_t)(uintptr_t)results,
                  (vm_offset_t)(uintptr_t)private_results,
                  (mach_msg_type_number_t)bytes) == KERN_SUCCESS;
}
