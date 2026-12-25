#import "RulesetStore.h"
#import "Ruleset.h"
#import "RulesetCompiler.h"
#import <Shadow/Core.h>

#import "../common.h"
#import <Shadow/JBPath.h>

#import <stdatomic.h>

// Last time the ruleset dir was scanned. Atomic so concurrent hook threads
// cannot both claim the same 1s gate interval; shared process-wide.
static _Atomic(double) lastRulesetCheck = 0.0;

// C0-5: the store's generation, mirrored where cross-binary readers can see it
// without an ObjC send (declared in Core.h). Starts at 0; _reloadRulesets bumps
// it in lockstep with the published snapshot's.
_Atomic(uint64_t) shdw_ruleset_generation = 0;

@implementation ShadowRulesetSnapshot

+ (instancetype)snapshotWithRulesets:(NSArray<RulesetEngine *> *)rulesets
                          generation:(NSUInteger)generation {
  ShadowRulesetSnapshot *snapshot = [self new];
  snapshot->_rulesets = [rulesets copy];
  snapshot->_generation = generation;
  return snapshot;
}
@end

@interface ShadowRulesetStoreState : NSObject
@property(nonatomic, copy) NSArray<RulesetEngine *> *rulesets;
// Set when the state is published.
@property(nonatomic, strong) ShadowRulesetSnapshot *snapshot;
@property(nonatomic, copy) NSDictionary<NSString *, NSNumber *> *fileMtimes;
@property(nonatomic, assign) double dirMtime;
@end

@implementation ShadowRulesetStoreState
@end

@implementation ShadowRulesetStore {
  // Published state: snapshot plus the mtime bookkeeping it was built from.
  // Replaced as a unit only after a reload is accepted, so a rejected empty
  // load never advances the change-detection baseline past the failed state.
  ShadowRulesetStoreState *_state;
}

- (instancetype)init {
  if ((self = [super init])) {
    _state = [self _loadState];
    _state.snapshot =
        [ShadowRulesetSnapshot snapshotWithRulesets:_state.rulesets
                                         generation:0];
  }

  return self;
}

- (double)_fileMtime:(NSString *)path {
  NSDictionary *attrs =
      [[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil];
  NSDate *mod_date = [attrs fileModificationDate];
  return mod_date ? [mod_date timeIntervalSince1970] * 1e9 : 0.0;
}

- (ShadowRulesetStoreState *)_loadState {
  ShadowRulesetStoreState *state = [ShadowRulesetStoreState new];
  NSMutableArray<RulesetEngine *> *result = [NSMutableArray new];
  NSMutableDictionary<NSString *, NSNumber *> *mtimes =
      [NSMutableDictionary new];

  SHADOW_INTERNAL_SCOPE {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dir = JBPath(@SHADOW_RULESETS);

    state.dirMtime = [self _fileMtime:dir];

    NSArray<NSURL *> *caches = nil;
    NSArray<NSURL *> *urls =
        [ShadowRulesetCompiler rulesetURLsInDirectory:dir caches:&caches];

    // A cache is named after its plist plus one extension.
    for (NSURL *cache in caches) {
      if (![fm fileExistsAtPath:[[cache path] stringByDeletingPathExtension]]) {
        [fm removeItemAtPath:[cache path] error:nil];
      }
    }

    for (NSURL *url in urls) {
      NSString *path = [url path];
      double mtime = [self _fileMtime:path];

      RulesetEngine *ruleset = [ShadowRulesetCompiler compileRulesetAtURL:url];

      if (ruleset) {
        NSDictionary *info =
            [[ruleset payloadDictionary] objectForKey:@"RulesetInfo"];

        if (info) {
          NSLog(@"[Shadow] loaded ruleset: '%@' by %@ (%@)",
                [info objectForKey:@"Name"], [info objectForKey:@"Author"],
                url);
        } else {
          NSLog(@"[Shadow] loaded ruleset: %@", url);
        }

        [result addObject:ruleset];
      } else {
        NSLog(@"[Shadow] failed to load ruleset: %@", url);
      }

      [mtimes setObject:@(mtime) forKey:path];
    }

    state.rulesets = result;
    state.fileMtimes = mtimes;

    atomic_store_explicit(&lastRulesetCheck,
                          [NSDate timeIntervalSinceReferenceDate],
                          memory_order_release);
  }

  return state;
}

- (void)_reloadRulesets {
  ShadowRulesetStoreState *previous;

  @synchronized(self) {
    previous = _state;
  }

  ShadowRulesetStoreState *fresh = [self _loadState];

  if ([fresh.rulesets count] == 0 && [previous.rulesets count] > 0) {
    NSLog(
        @"[Shadow] rulesets reload produced an empty set; keeping last-known-good snapshot");
    return;
  }

  NSUInteger generation;

  @synchronized(self) {
    generation = _state.snapshot.generation + 1;
    fresh.snapshot = [ShadowRulesetSnapshot snapshotWithRulesets:fresh.rulesets
                                                      generation:generation];
    _state = fresh;
  }

  atomic_store_explicit(&shdw_ruleset_generation, (uint64_t)generation,
                        memory_order_release);
}

- (ShadowRulesetSnapshot *)currentSnapshot {
  @synchronized(self) {
    return _state.snapshot;
  }
}

- (NSUInteger)generation {
  return [[self currentSnapshot] generation];
}

- (void)checkForChanges {
  SHADOW_INTERNAL_SCOPE {
    double now = [NSDate timeIntervalSinceReferenceDate];
    double last = atomic_load_explicit(&lastRulesetCheck, memory_order_acquire);

    if (now - last < 1.0) {
      return;
    }

    double expected = last;

    if (!atomic_compare_exchange_strong_explicit(&lastRulesetCheck, &expected,
                                                 now, memory_order_acq_rel,
                                                 memory_order_acquire)) {
      return;
    }

    NSString *dir = JBPath(@SHADOW_RULESETS);
    ShadowRulesetStoreState *state;

    @synchronized(self) {
      state = _state;
    }

    if ([self _fileMtime:dir] != state.dirMtime) {
      [self _reloadRulesets];
      return;
    }

    for (NSString *path in state.fileMtimes) {
      if ([self _fileMtime:path] !=
          [[state.fileMtimes objectForKey:path] doubleValue]) {
        [self _reloadRulesets];
        return;
      }
    }
  }
}
@end
