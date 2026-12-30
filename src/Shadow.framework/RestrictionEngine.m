#import "RestrictionEngine.h"
#import "Ruleset.h"
#import "RulesetStore.h"
#import <Shadow/Core+Utilities.h>
#import <Shadow/Core.h>
#import <Shadow/JBPath.h>
#import <Shadow/WritePolicy.h>

#import "../common.h"

#import <dlfcn.h>
#import <limits.h>
#import <string.h>
#import <unistd.h>

// The flag lives in ShadowCore (PathPolicy.m); resolve it dynamically so
// builds omitting that translation unit can substitute their own flag.
static BOOL shdwDetectorWritePolicyEnabled(void) {
  static BOOL (*fn)(void) = NULL;
  static BOOL didLookup = NO;
  if (!didLookup) {
    didLookup = YES;
    fn = dlsym(RTLD_DEFAULT, "shdw_detector_write_policy_is_enabled");
  }
  return fn ? fn() : NO;
}

// Cached decision TTL. Ruleset reloads invalidate via the generation tag; this
// bounds the window in which a newly appearing jailbreak file can be served
// as allowed. Hit/miss latency is a timing side-channel, never a verdict leak.
static const NSTimeInterval kShadowDecisionCacheTTL = 0.5;

// realpath is hooked and can re-enter this engine on the same thread.
static _Thread_local BOOL shdw_resolving = NO;

static NSString *shdwExpandTilde(NSString *path) {
  path = [path stringByExpandingTildeInPath];
  return [path characterAtIndex:0] == '~' ? nil : path;
}

static NSString *shdwJoinWorkingDirectory(NSString *path, NSString *wd) {
  if (!wd || ![wd isAbsolutePath]) {
    wd = [[NSFileManager defaultManager] currentDirectoryPath];
  }

  return [wd stringByAppendingPathComponent:path];
}

// Group containers: exempt when inside any group container (central strict
// enforce helper)
static BOOL shdwIsGroupContainerPath(ShadowRestrictionContext context,
                                     NSString *path) {
  if (!context.hasAppSandbox)
    return NO;
  for (NSString *gc in context.groupContainerPaths) {
    if (SHDWPathIsWithin(path, gc))
      return YES;
  }
  return NO;
}

static BOOL shdwIsSandboxExempt(ShadowRestrictionContext context,
                                NSString *path) {
  if (!context.hasAppSandbox)
    return NO;
  if (SHDWPathIsWithin(path, context.bundlePath) ||
      SHDWPathIsWithin(path, context.homePath))
    return YES;
  return shdwIsGroupContainerPath(context, path);
}

// Stock present-but-sandbox-denied paths: hidden under an app sandbox only
// (a rootful/unsandboxed process legitimately reaches them).
static BOOL shdwIsSandboxHiddenExactPath(NSString *path) {
  return [path isEqualToString:@"/private/preboot"] ||
         [path isEqualToString:@"/Library/LaunchDaemons"] ||
         [path isEqualToString:@"/.file"] ||
         [path isEqualToString:@"/usr/sbin/cfprefsd"];
}

// An App Store binary is signed by Apple and ships no provisioning profile;
// its presence marks a dev/adhoc/sideloaded install.
static BOOL shdwIsProvisioningProfilePath(NSString *path) {
  return [path hasSuffix:@"/embedded.mobileprovision"];
}

static NSString *const kPseudoStockRoots[] = {
    @"/usr",     @"/bin",    @"/sbin", @"/Applications",
    @"/Library", @"/System", @"/dev"};

static BOOL shdwPseudoWouldDeny(ShadowRestrictionContext context,
                                NSString *path) {
  if (!context.hasAppSandbox || !path.length)
    return NO;
  if (shdwIsSandboxExempt(context, path))
    return NO;

  for (NSUInteger i = 0;
       i < sizeof(kPseudoStockRoots) / sizeof(kPseudoStockRoots[0]); i++) {
    if (SHDWPathIsWithin(path, kPseudoStockRoots[i]))
      return NO;
  }

  if ([path isEqualToString:@"/private/preboot"] ||
      [path isEqualToString:
                @"/var/mobile/Library/Preferences/.GlobalPreferences.plist"] ||
      [path hasPrefix:@"/var/mobile/Library/Preferences/com.apple."] ||
      [path
          hasPrefix:@"/var/mobile/Library/SplashBoard/Snapshots/com.apple."] ||
      [path hasPrefix:@"/tmp/com.apple."])
    return NO;

  return YES;
}

static NSString *shdwResolveTarget(NSString *path) {
  if (shdw_resolving) {
    return nil;
  }

  shdw_resolving = YES;
  char resolved[PATH_MAX];
  BOOL ok = realpath([path fileSystemRepresentation], resolved) != NULL;
  shdw_resolving = NO;
  return ok ? [NSString stringWithUTF8String:resolved] : nil;
}

// Ruleset precedence against one immutable snapshot: compliance (hard veto),
// then whitelist (wins over blacklist), then blacklist.
static BOOL shdwSnapshotDeniesPath(ShadowRulesetSnapshot *snapshot,
                                   NSString *path) {
  for (RulesetEngine *ruleset in snapshot.rulesets) {
    if (![ruleset isPathCompliant:path]) {
      return YES;
    }
  }

  for (RulesetEngine *ruleset in snapshot.rulesets) {
    if ([ruleset isPathWhitelisted:path]) {
      return NO;
    }
  }

  for (RulesetEngine *ruleset in snapshot.rulesets) {
    if ([ruleset isPathBlacklisted:path]) {
      return YES;
    }
  }

  return NO;
}

// Fixed-ring audit sink: newest first, bounded so a hot evaluate loop cannot
// grow memory.
static const NSUInteger kShadowAuditRingCapacity = 256;

@implementation ShadowRestrictionEngine {
  ShadowRulesetStore *store;
  ShadowRestrictionContext _context;
  ShadowPseudoSandboxMode pseudoSandboxMode;
  // Audit sink: in-memory and bounded (fixed ring, newest first). No file
  // and no default logging — a persistent artifact or a per-query log would
  // itself be a detection oracle. Silent unless audit mode is on.
  NSMutableArray<NSString *> *auditPaths;
  NSString *mountRoot;

  // Generation-aware decision caches, one entry shape for both tiers:
  // sharedCache keys top-level queries (raw path or length-prefixed wd+path);
  // rulesetCache keys normalized absolute paths for ruleset evaluation.
  NSCache *sharedCache;
  NSCache *rulesetCache;
}

- (instancetype)initWithContext:(ShadowRestrictionContext)context {
  if ((self = [super init])) {
    _context = context;
    // Captured during construction, before mount hooks are installed.
    mountRoot = [[Shadow getStandardizedPath:shdw_jbroot_prefix()] copy];
    pseudoSandboxMode = ShadowPseudoSandboxModeOff;
    auditPaths = [NSMutableArray arrayWithCapacity:kShadowAuditRingCapacity];
    store = [ShadowRulesetStore new];
    sharedCache = [NSCache new];
    [sharedCache setCountLimit:1024];
    rulesetCache = [NSCache new];
    [rulesetCache setCountLimit:1024];
  }

  return self;
}

- (void)configurePseudoSandboxMode:(NSInteger)mode {
  ShadowPseudoSandboxMode normalized;
  if (mode >= ShadowPseudoSandboxModeStrict) {
    normalized = ShadowPseudoSandboxModeStrict;
  } else if (mode == ShadowPseudoSandboxModeAudit) {
    normalized = ShadowPseudoSandboxModeAudit;
  } else {
    normalized = ShadowPseudoSandboxModeOff;
  }

  if (pseudoSandboxMode != normalized) {
    pseudoSandboxMode = normalized;
    @synchronized(auditPaths) {
      [auditPaths removeAllObjects];
    }
    [sharedCache removeAllObjects];
  }
}

// Records one would-be denial. Newest first, oldest dropped at the bound.
// @synchronized: hooks run on arbitrary threads; an unsynchronized mutable
// array under concurrent evaluate would corrupt the heap.
- (void)_recordAuditWouldDenyPath:(NSString *)path {
  if (!path.length) {
    return;
  }

  @synchronized(auditPaths) {
    if (auditPaths.count == kShadowAuditRingCapacity) {
      [auditPaths removeLastObject];
    }
    [auditPaths insertObject:path atIndex:0];
  }
}

- (NSArray<NSString *> *)auditWouldDenyPaths {
  @synchronized(auditPaths) {
    return [auditPaths copy];
  }
}

- (NSUInteger)auditWouldDenyCount {
  @synchronized(auditPaths) {
    return auditPaths.count;
  }
}

// ---------------------------------------------------------------------------
- (BOOL)isPathRestrictedQuery:(ShadowRestrictionQuery *)query {
  return [self _pathRestrictedQuery:query];
}

// Use the current snapshot; do not refresh or resolve while the platform's
// mount lock may be held. Rule predicates must be ordinary string matching.
- (BOOL)isMountPathRestricted:(NSString *)path {
  if (![path hasPrefix:@"/"] || [path isEqualToString:@"/"])
    return NO;
  if (shdw_is_restricted_root_with_prefix([path fileSystemRepresentation],
                                          NULL))
    return YES;

  NSMutableArray<NSString *> *components = [NSMutableArray new];
  for (NSString *component in [path componentsSeparatedByString:@"/"]) {
    if (!component.length || [component isEqualToString:@"."])
      continue;
    if ([component isEqualToString:@".."]) {
      if (components.count)
        [components removeLastObject];
    } else {
      [components addObject:component];
    }
  }
  // Lexical aliases only: no NSURL or filesystem work under the mount lock.
  path = SHDWPathApplyingRootAliases([@"/"
      stringByAppendingString:[components componentsJoinedByString:@"/"]]);
  if ([path isEqualToString:@"/"])
    return NO;
  if (shdw_is_restricted_root_with_prefix([path fileSystemRepresentation],
                                          NULL) ||
      SHDWPathIsWithin(path, mountRoot))
    return YES;
  if (_context.hasAppSandbox && (shdwIsSandboxHiddenExactPath(path) ||
                                 shdwIsProvisioningProfilePath(path)))
    return YES;
  if (pseudoSandboxMode != ShadowPseudoSandboxModeOff &&
      shdwPseudoWouldDeny(_context, path)) {
    if (pseudoSandboxMode == ShadowPseudoSandboxModeStrict)
      return YES;
    [self _recordAuditWouldDenyPath:path];
  }
  if (shdwIsSandboxExempt(_context, path))
    return NO;

  ShadowRulesetSnapshot *snapshot = [store currentSnapshot];
  while (path.length > 1) {
    if (shdwSnapshotDeniesPath(snapshot, path))
      return YES;
    path = [path stringByDeletingLastPathComponent];
  }
  return NO;
}

- (BOOL)isSchemeRestricted:(NSString *)scheme {
  if (!scheme || [scheme length] == 0) {
    return NO;
  }

  [store checkForChanges];

  // Compare case-insensitively — detectors probe case variants
  // ("Cydia", "SILEO") to dodge exact matches. The exceptions must stay
  // case-insensitive here (a "File" probe must never be denied); the
  // ruleset pass needs no lowercase at this level — Ruleset.m normalizes
  // the query itself (isSchemeRestricted:) against entries that are
  // lowercased at load, so lowercasing twice is redundant.
  if ([scheme caseInsensitiveCompare:@"file"] == NSOrderedSame ||
      [scheme caseInsensitiveCompare:@"http"] == NSOrderedSame ||
      [scheme caseInsensitiveCompare:@"https"] == NSOrderedSame) {
    return NO;
  }

  ShadowRulesetSnapshot *snapshot = [store currentSnapshot];

  for (RulesetEngine *ruleset in snapshot.rulesets) {
    if ([ruleset isSchemeRestricted:scheme]) {
      return YES;
    }
  }

  return NO;
}

// Ruleset-driven bundle-ID check (the static well-known list lives in
// -[Shadow isBundleIDRestricted:], which consults this for the user-extensible
// half). No lowercase here: Ruleset.m normalizes the query itself
// (isBundleIDRestricted:) against entries lowercased at load.
- (BOOL)isBundleIDRestricted:(NSString *)bundleID {
  if (!bundleID || [bundleID length] == 0) {
    return NO;
  }

  [store checkForChanges];

  ShadowRulesetSnapshot *snapshot = [store currentSnapshot];

  for (RulesetEngine *ruleset in snapshot.rulesets) {
    if ([ruleset isBundleIDRestricted:bundleID]) {
      return YES;
    }
  }

  return NO;
}

// Single-cache probe: -1 = miss (or stale), else the cached verdict (0/1).
// Both tiers use the same @[time, packed(generation << 1 | verdict)] entry
// shape; the packed NSNumber is decoded in place, so a hit allocates nothing.
- (NSInteger)_cachedVerdictForKey:(id)key
                       generation:(NSUInteger)gen
                            cache:(NSCache *)cache {
  NSArray *cached = [cache objectForKey:key];

  if (cached) {
    double age = [NSDate timeIntervalSinceReferenceDate] -
                 [[cached objectAtIndex:0] doubleValue];

    if (age >= 0 && age <= kShadowDecisionCacheTTL) {
      unsigned long long v = [[cached objectAtIndex:1] unsignedLongLongValue];

      if ((NSUInteger)(v >> 1) == gen) {
        return (NSInteger)(v & 1);
      }
    }
  }

  return -1;
}

- (void)_storeVerdict:(BOOL)verdict
               forKey:(id)key
           generation:(NSUInteger)gen
                cache:(NSCache *)cache {
  [cache setObject:@[
    @([NSDate timeIntervalSinceReferenceDate]),
    @(((unsigned long long)gen << 1) | (verdict ? 1 : 0))
  ]
            forKey:key];
}

// Top-level evaluation pipeline: resolution stages, sandbox exemption,
// alias resolution, write/existence gates and ruleset evaluation.
- (BOOL)_pathRestrictedQuery:(ShadowRestrictionQuery *)query {
  @autoreleasepool {
    if (!query) {
      return NO;
    }

    NSString *path = query.path;
    ShadowPseudoSandboxMode pseudoMode = pseudoSandboxMode;
    // ponytail: per-thread last-path cache for tight loops. Tagged with
    // engine/generation/mode so distinct engine contexts never share verdicts.
    static __thread char lastPathBuf[PATH_MAX] = {0};
    static __thread BOOL lastVerdict = NO;
    static __thread BOOL lastValid = NO;
    static __thread NSUInteger lastGen = 0;
    static __thread uintptr_t lastEngine = 0;
    static __thread NSTimeInterval lastTime = 0;
    static __thread ShadowPseudoSandboxMode lastPseudoMode =
        ShadowPseudoSandboxModeOff;
    NSUInteger gen = [store generation];

    // Single writer for the fast path. Only absolute, no-wd queries are
    // published (a wd-relative verdict belongs to one base directory); the
    // entry expires on the same TTL and is tagged with the generation observed
    // before evaluation so a concurrent reload cannot launder an old verdict.
    void (^publishTLS)(BOOL) = ^(BOOL verdict) {
      if (query.workingDirectory != nil) {
        return;
      }

      const char *cur = [query.path fileSystemRepresentation];

      if (!cur) {
        return;
      }

      strlcpy(lastPathBuf, cur, sizeof(lastPathBuf));
      lastVerdict = verdict;
      lastValid = YES;
      lastGen = gen;
      lastEngine = (uintptr_t)self;
      lastTime = [NSDate timeIntervalSinceReferenceDate];
      lastPseudoMode = pseudoMode;
    };
    if (lastValid && lastEngine == (uintptr_t)self && lastGen == gen &&
        lastPseudoMode == pseudoMode &&
        [NSDate timeIntervalSinceReferenceDate] - lastTime <=
            kShadowDecisionCacheTTL &&
        path && query.workingDirectory == nil &&
        query.operation == ShadowRestrictionOperationRead &&
        query.flags == ShadowRestrictionFlagResolve) {
      const char *cur = [path fileSystemRepresentation];
      if (cur && strcmp(cur, lastPathBuf) == 0)
        return lastVerdict;
    }

    if (!path || [path length] == 0 || [path isEqualToString:@"/"]) {
      return NO;
    }

    // Default-shaped (read, resolve-on) absolute queries cache under the raw
    // path; working-dir-relative queries use a length-prefixed key so they
    // cannot collide with an absolute-path key.
    BOOL defaultQuery = (query.operation == ShadowRestrictionOperationRead) &&
                        (query.flags == ShadowRestrictionFlagResolve);
    BOOL cacheable = defaultQuery && (query.workingDirectory == nil) &&
                     [path isAbsolutePath];
    id cacheKey = path;

    if (!cacheable && defaultQuery && query.workingDirectory &&
        [query.workingDirectory isAbsolutePath] && ![path isAbsolutePath] &&
        ![path hasPrefix:@"~"]) {
      cacheKey = [NSString
          stringWithFormat:@"%lu:%@%@",
                           (unsigned long)[query.workingDirectory length],
                           query.workingDirectory, path];
      cacheable = YES;
    }

    if (cacheable) {
      NSInteger cached = [self _cachedVerdictForKey:cacheKey
                                         generation:[store generation]
                                              cache:sharedCache];

      if (cached >= 0) {
        publishTLS((BOOL)cached);
        return (BOOL)cached;
      }
    }

    BOOL restricted = NO;
    BOOL pseudoWouldDeny = NO;
    NSString *expanded = nil;

    // An unresolvable user expansion yields nil and is not restricted.
    expanded = shdwExpandTilde(path);

    // An empty expansion (e.g. "~" with no home) makes Darwin's
    // fileSystemRepresentation throw further down.
    if (!expanded || [expanded length] == 0) {
      return NO;
    }

    path = expanded;

    if (![path isAbsolutePath]) {
      path = shdwJoinWorkingDirectory(path, query.workingDirectory);
    }

    path = [Shadow getStandardizedPath:path];

    if (pseudoMode != ShadowPseudoSandboxModeOff) {
      pseudoWouldDeny = shdwPseudoWouldDeny(_context, path);
    }

    // /private/preboot and /Library/LaunchDaemons are present on stock iOS
    // but denied to a stock third-party app sandbox. Modern detectors treat
    // *successful* access as jailbreak evidence, so hide them under a
    // sandbox. Internal JBPath resolution runs under SHADOW_INTERNAL_SCOPE
    // and never reaches this engine.
    if (_context.hasAppSandbox && (shdwIsSandboxHiddenExactPath(path) ||
                                   shdwIsProvisioningProfilePath(path))) {
      restricted = YES;
      goto done;
    }

    if (query.operation == ShadowRestrictionOperationWrite &&
        SHDWDetectorWritePathDenied(path, shdwDetectorWritePolicyEnabled(),
                                    _context.hasAppSandbox, _context.bundlePath,
                                    _context.homePath,
                                    _context.groupContainerPaths, nil)) {
      restricted = YES;
      goto done;
    }

    BOOL shouldCheckPath = !shdwIsSandboxExempt(_context, path);

    BOOL noFollow = (query.flags & ShadowRestrictionFlagNoFollow) != 0;

    // Strict mode must not let a container or stock-root symlink escape
    // the allowlist. The regular belt only needs this re-check for
    // sandbox-exempt paths, so preserve that cheaper off-mode behavior.
    if (!noFollow &&
        (pseudoMode != ShadowPseudoSandboxModeOff || !shouldCheckPath)) {
      NSString *resolved = shdwResolveTarget(path);

      if (resolved) {
        // realpath() resolves through host symlinks like macOS's
        // /var -> /private/var; re-standardize so exact-match rules
        // keyed on the un-resolved form still hit.
        resolved = [Shadow getStandardizedPath:resolved];

        if (pseudoMode != ShadowPseudoSandboxModeOff &&
            shdwPseudoWouldDeny(_context, resolved)) {
          pseudoWouldDeny = YES;
        }

        if (!shouldCheckPath) {
          // A sandbox-exempt query resolving into a sandbox-exempt
          // target stays exempt: the app's own bundle lives under
          // a restricted root on rootless installs, so a link the
          // app plants to its own bundle or container would
          // otherwise read as an escape into a restricted root.
          // Genuine escapes (a non-exempt target) still deny below.
          BOOL resolvedExempt = shdwIsSandboxExempt(_context, resolved);
          BOOL resolvedRestricted =
              !resolvedExempt && (shdw_is_path_in_restricted_root(resolved) ||
                                  [self _evaluatePathRestriction:resolved
                                                           query:query]);

          if (resolvedRestricted) {
            restricted = YES;
            goto done;
          }
        }
      }
    }

    if (shouldCheckPath) {
      if ([self _evaluatePathRestriction:path query:query]) {
        restricted = YES;
        goto done;
      }
    }

    // Resolve into full path and check again without the resolve flag.
    if (query.flags & ShadowRestrictionFlagResolve) {
      NSString *resolved_path = [path stringByStandardizingPath];

      if (![resolved_path isEqualToString:path]) {
        ShadowRestrictionQuery *sub =
            [ShadowRestrictionQuery queryWithPath:resolved_path];
        sub.workingDirectory = query.workingDirectory;
        sub.operation = query.operation;
        sub.flags = query.flags & ~ShadowRestrictionFlagResolve;

        if ([self _pathRestrictedQuery:sub]) {
          restricted = YES;
          goto done;
        }
      }
    }

  done:
    if (pseudoWouldDeny) {
      if (pseudoMode == ShadowPseudoSandboxModeStrict) {
        restricted = YES;
      } else {
        // Audit: record the would-be denial and still return the belt verdict.
        // ponytail: a cached belt verdict short-circuits above the pseudo
        // check, so the ring keeps the first would-deny per 0.5s cache
        // window, not every query. Bypass sharedCache in audit mode if
        // per-query history is ever needed.
        [self _recordAuditWouldDenyPath:path];
      }
    }

    if (cacheable) {
      [self _storeVerdict:restricted
                   forKey:cacheKey
               generation:gen
                    cache:sharedCache];
      publishTLS(restricted);
    }

    return restricted;
  }
}

// Rootless fast-paths and existence gates before ruleset evaluation.
- (BOOL)_evaluatePathRestriction:(NSString *)path
                           query:(ShadowRestrictionQuery *)query {
  BOOL isWrite = (query.operation == ShadowRestrictionOperationWrite);
  BOOL existenceGated = [path hasPrefix:@"/usr/lib"];

  if (_context.rootless) {
    if (shdw_is_path_in_restricted_root(path)) {
      return YES;
    }

    existenceGated =
        !([path hasPrefix:@"/var"] || [path hasPrefix:@"/private/preboot"]);
  }

  if (existenceGated && !isWrite) {
    NSString *check_path = path;

    if (_context.rootless) {
      // Not a literal "/var/jb": that is only the legacy-rootless
      // (Dopamine/palera1n) bootstrap. On roothide the jbroot is a
      // random-named dir under /private/preboot with no /var/jb at
      // all, so a hardcoded prefix would probe a nonexistent path and
      // wrongly report "not restricted". shdw_jbroot_prefix() resolves
      // the active jbroot for whatever jailbreak is installed.
      check_path = [shdw_jbroot_prefix() stringByAppendingString:path];
    }

    int errno_old = errno;
    BOOL exists = (access([check_path fileSystemRepresentation], F_OK) == 0);
    errno = errno_old;

    if (!exists) {
      return NO;
    }
  }

  if ([self _rulesetDeniesPath:path]) {
    NSLog(@"[Shadow] isPathRestricted: restricted path: %@", path);
    return YES;
  }

  return NO;
}

// Ruleset passes and parent recursion behind the tier-2 cache.
- (BOOL)_rulesetDeniesPath:(NSString *)path {
  if (!path || [path length] == 0 || [path isEqualToString:@"/"] ||
      ![path isAbsolutePath]) {
    return NO;
  }

  [store checkForChanges];

  ShadowRulesetSnapshot *snapshot = [store currentSnapshot];
  NSUInteger gen = snapshot.generation;

  NSInteger cached = [self _cachedVerdictForKey:path
                                     generation:gen
                                          cache:rulesetCache];

  if (cached >= 0) {
    return (BOOL)cached;
  }

  BOOL restricted = shdwSnapshotDeniesPath(snapshot, path);

  if (!restricted) {
    restricted =
        [self _rulesetDeniesPath:[path stringByDeletingLastPathComponent]];
  }

  [self _storeVerdict:restricted forKey:path generation:gen cache:rulesetCache];
  return restricted;
}
@end
