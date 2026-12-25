#ifndef shadow_ruleset_compiler_h
#define shadow_ruleset_compiler_h

#import <Foundation/Foundation.h>

@class RulesetEngine;
@class NSURL;

// Framework-internal: parse + validate + compile + persist pipeline for
// rulesets. RulesetEngine exposes matching only. Hidden visibility, not
// exported.
__attribute__((visibility("hidden")))
@interface ShadowRulesetCompiler : NSObject

// Ruleset files in dir (compiled caches excluded), sorted by name. The caches
// found alongside them go to outCaches when it is non-NULL.
+ (NSArray<NSURL *> *)rulesetURLsInDirectory:(NSString *)dir
                                      caches:(NSArray<NSURL *> **)outCaches;

// Full load path for one ruleset URL: compiled cache (while the plist's mtime
// stamp matches), else parse + compile + persist. Returns nil when the current
// file cannot be loaded.
+ (RulesetEngine *)compileRulesetAtURL:(NSURL *)url;
@end
#endif