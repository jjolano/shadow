#import <Shadow/Core.h>
#import <Shadow/JBPath.h>

#import <dirent.h>
#import <limits.h>
#import <pthread.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <unistd.h>

#if !defined(SHADOW_ROOTHIDE) && !defined(SHADOW_TEST_HARNESS)

// Runtime jbroot probe with 1s TTL, SHADOW_INTERNAL_SCOPE for device file ops.
// Probe order: env JBROOT/SHADOW_JBROOT (bootstrap hint only, allowlisted),
// realpath /var/jb, scan /private/preboot/*/jb, fallback compile-time prefix.
// Finding 4: env is poisonable via in-app setenv (over-blocking oracle for up
// to the 1s TTL), so it is honored ONLY pre-first-resolve and ONLY when it
// points under /private/preboot or /var/jb (/private/var/jb) — never
// /var/mobile, containers, or app paths. Once a real prefix resolves, env is
// ignored on re-probes. 1s TTL retained (re-probe cost), now poison-proof.

static _Atomic(uintptr_t) sJBRoot = 0;
static _Atomic(int64_t) sJBRootExpiry = 0;
static BOOL sJBRootEverResolved = NO; // set once a non-empty prefix resolves
// Guards re-probes (os_unfair_lock is forbidden on the legacy lane).
// Recursive: the probe runs an internal-scope NSFileManager/stat walk while
// holding the lock, and an internal hook that resolves a JBPath() on this same
// thread must re-enter rather than self-deadlock.
static pthread_mutex_t sJBRootLock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER;

static int64_t shdw_monotonic_ns(void) {
  struct timeval tv;
  if (gettimeofday(&tv, NULL) != 0)
    return 0;
  return (int64_t)tv.tv_sec * 1000000000LL + (int64_t)tv.tv_usec * 1000LL;
}

// Allowlist for the env bootstrap hint, tested on the realpath()-resolved
// string so ".." and symlinks cannot escape it: real jbroots live under
// /private/preboot/<uuid>/jb (roothide/Dopamine) or /var/jb (legacy
// rootless). Anything else — /var/mobile, /var/containers, /tmp,
// app-container paths — is rejected even if it exists.
static BOOL shdw_env_jbroot_allowed(const char *env) {
  if (!env || !env[0])
    return NO;
  if (strncmp(env, "/private/preboot/", 17) == 0)
    return YES;
  if (strcmp(env, "/var/jb") == 0 || strncmp(env, "/var/jb/", 8) == 0)
    return YES;
  if (strcmp(env, "/private/var/jb") == 0 ||
      strncmp(env, "/private/var/jb/", 16) == 0)
    return YES;
  return NO;
}

static NSString *shdw_probe_jbroot(void) {
  // 1. env JBROOT / SHADOW_JBROOT — bootstrap hint only, allowlisted
  NSString *current = (__bridge NSString *)(void *)atomic_load_explicit(
      &sJBRoot, memory_order_acquire);
  if (!(sJBRootEverResolved && current && [current length] > 0)) {
    const char *env = getenv("JBROOT");
    if (!env || !env[0])
      env = getenv("SHADOW_JBROOT");
    char envResolved[PATH_MAX];
    BOOL ok = NO;
    if (env && env[0]) {
      SHADOW_INTERNAL_SCOPE { ok = realpath(env, envResolved) != NULL; }
    }
    if (ok && shdw_env_jbroot_allowed(envResolved))
      return [NSString stringWithUTF8String:envResolved];
  }

  // 2. realpath /var/jb
  char resolved[PATH_MAX];
  BOOL ok = NO;
  SHADOW_INTERNAL_SCOPE { ok = realpath("/var/jb", resolved) != NULL; }
  if (ok) {
    return [NSString stringWithUTF8String:resolved];
  }

  SHADOW_INTERNAL_SCOPE {
    if ([[NSFileManager defaultManager] fileExistsAtPath:@"/var/jb"]) {
      return @"/var/jb";
    }
  }

  // 3. scan /private/preboot/*/jb
  SHADOW_INTERNAL_SCOPE {
    NSString *preboot = @"/private/preboot";
    NSArray *entries =
        [[NSFileManager defaultManager] contentsOfDirectoryAtPath:preboot
                                                            error:nil];
    for (NSString *e in entries) {
      NSString *candidate = [[preboot stringByAppendingPathComponent:e]
          stringByAppendingPathComponent:@"jb"];
      BOOL isDir = NO;
      if ([[NSFileManager defaultManager] fileExistsAtPath:candidate
                                               isDirectory:&isDir] &&
          isDir) {
        char candResolved[PATH_MAX];
        if (realpath([candidate fileSystemRepresentation], candResolved)) {
          return [NSString stringWithUTF8String:candResolved];
        }
        return candidate;
      }
    }
  }

  // 4. fallback compile-time prefix
#ifndef THEOS_PACKAGE_INSTALL_PREFIX
#define THEOS_PACKAGE_INSTALL_PREFIX ""
#endif
  NSString *fallback = @THEOS_PACKAGE_INSTALL_PREFIX;
  if ([fallback length] > 0)
    return fallback;
  return @"";
}

NSString *shdw_jbroot_prefix(void) {
  int64_t now = shdw_monotonic_ns();
  int64_t expiry = atomic_load_explicit(&sJBRootExpiry, memory_order_acquire);
  if (expiry > now) {
    uintptr_t cached = atomic_load_explicit(&sJBRoot, memory_order_acquire);
    if (cached)
      return (__bridge NSString *)(void *)cached;
  }

  pthread_mutex_lock(&sJBRootLock);
  now = shdw_monotonic_ns();
  expiry = atomic_load_explicit(&sJBRootExpiry, memory_order_acquire);
  if (expiry <= now ||
      atomic_load_explicit(&sJBRoot, memory_order_acquire) == 0) {
    NSString *probed;
    @autoreleasepool {
      probed = [shdw_probe_jbroot() copy];
    }
    if (!probed)
      probed = @"";
    uintptr_t current = atomic_load_explicit(&sJBRoot, memory_order_acquire);
    if (!current ||
        ![(__bridge NSString *)(void *)current isEqualToString:probed]) {
      // Retain once and keep old roots alive: lock-free readers may still be
      // using a previous pointer across a refresh.
      uintptr_t retained = (uintptr_t)(__bridge_retained void *)probed;
      atomic_store_explicit(&sJBRoot, retained, memory_order_release);
    }
    atomic_store_explicit(&sJBRootExpiry, now + 1000000000LL,
                          memory_order_release);
    if ([probed length] > 0)
      sJBRootEverResolved = YES;
  }
  uintptr_t root = atomic_load_explicit(&sJBRoot, memory_order_acquire);
  pthread_mutex_unlock(&sJBRootLock);
  return (__bridge NSString *)(void *)root;
}

NSString *JBPath(NSString *path) {
  if (!path)
    return path;

  NSString *root = shdw_jbroot_prefix();
  BOOL isRootless = [root length] > 0;

  if (isRootless &&
      ([path hasPrefix:@"/Library/"] || [path hasPrefix:@"/usr/"] ||
       [path hasPrefix:@"/Applications/"] || [path hasPrefix:@"/var/lib/"])) {
    if ([path hasPrefix:root])
      return path;
    return [root stringByAppendingString:path];
  }

  return path;
}

BOOL JBIsRootless(void) { return [shdw_jbroot_prefix() length] > 0; }

BOOL shdw_is_restricted_root(const char *path) {
  if (!path || !path[0])
    return NO;
  // /private/preboot itself is present on stock iOS. Hide jailbreak
  // descendants, but let the stock directory reach the ruleset.
  if (strcmp(path, "/private/preboot") == 0 || strcmp(path, "/preboot") == 0)
    return NO;

  return shdw_is_restricted_root_with_prefix(path, NULL);
}

BOOL shdw_path_contains_restricted_root_c(const char *path) {
  if (!path || !path[0])
    return NO;

  if (strstr(path, "/var/jb") != NULL)
    return YES;
  if (strstr(path, "/private/preboot") != NULL)
    return YES;
  if (strstr(path, "/preboot") != NULL)
    return YES;
  if (strstr(path, "/cores/") != NULL)
    return YES;

  return NO;
}

BOOL shdw_is_path_in_restricted_root(NSString *path) {
  return path ? shdw_is_restricted_root([path fileSystemRepresentation]) : NO;
}

#endif
