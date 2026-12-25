#ifndef system_rules_generator_h
#define system_rules_generator_h

#import <Foundation/Foundation.h>

#define SHDWRulesetAuthor @"Shadow Service"

// Shared generator write-result contract: 1 = written, 0 = up to date,
// -1 = failure.
typedef NS_ENUM(NSInteger, SHDWRulesetWriteResult) {
  SHDWRulesetWriteFailed = -1,
  SHDWRulesetWriteUnchanged = 0,
  SHDWRulesetWriteWritten = 1,
};

// Shared by the generator sources; not exported.
// The string entries of an Info.plist's CFBundleURLSchemes, as written.
__attribute__((visibility("hidden"))) NSArray<NSString *> *
SHDWInfoPlistURLSchemes(NSDictionary *info);
// Atomically writes ruleset to path unless it equals previous.
__attribute__((visibility("hidden"))) SHDWRulesetWriteResult
SHDWWriteRulesetIfChanged(NSDictionary *ruleset, NSDictionary *previous,
                          NSString *path);

__attribute__((visibility("default")))
@interface SystemRulesGenerator : NSObject
+ (NSInteger)writeDpkgRuleset;
+ (double)dpkgInfoModificationTime;
@end

@interface SystemRulesGenerator (SystemRules)
+ (NSInteger)writeSystemRuleset;
+ (NSInteger)writeInstalledAppsRuleset;
@end
#endif
