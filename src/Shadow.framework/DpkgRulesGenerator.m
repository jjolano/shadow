#import <Shadow/Core+Utilities.h>
#import <Shadow/JBPath.h>
#import <Shadow/SHDWPlugin.h>
#import <Shadow/SystemRulesGenerator.h>

#import "../common.h"

static NSArray<NSString *> *shdw_dpkg_info_directories(void) {
  return @[ @"/Library/dpkg/info", @"/var/lib/dpkg/info" ];
}

NSArray<NSString *> *SHDWInfoPlistURLSchemes(NSDictionary *info) {
  NSMutableArray<NSString *> *schemes = [NSMutableArray new];
  id types = [info objectForKey:@"CFBundleURLTypes"];

  // A malicious/malformed app can put any class at any level; messaging the
  // wrong one would raise.
  if (![types isKindOfClass:[NSArray class]]) {
    return schemes;
  }

  for (id type in types) {
    if (![type isKindOfClass:[NSDictionary class]]) {
      continue;
    }

    id names = [type objectForKey:@"CFBundleURLSchemes"];

    if (![names isKindOfClass:[NSArray class]]) {
      continue;
    }

    for (id scheme in names) {
      if ([scheme isKindOfClass:[NSString class]]) {
        [schemes addObject:scheme];
      }
    }
  }

  return schemes;
}

SHDWRulesetWriteResult SHDWWriteRulesetIfChanged(NSDictionary *ruleset,
                                                 NSDictionary *previous,
                                                 NSString *path) {
  // Skip the write when content is unchanged: the store reloads on any
  // ruleset-file mtime change, so a no-op rewrite churns every process's
  // decision caches for nothing. The generators sort their set-derived arrays
  // so this comparison is stable.
  if ([previous isEqual:ruleset]) {
    return SHDWRulesetWriteUnchanged;
  }

  [[NSFileManager defaultManager]
            createDirectoryAtPath:[path stringByDeletingLastPathComponent]
      withIntermediateDirectories:YES
                       attributes:nil
                            error:nil];
  return [ruleset writeToFile:path atomically:YES] ? SHDWRulesetWriteWritten
                                                   : SHDWRulesetWriteFailed;
}

@implementation SystemRulesGenerator

+ (double)dpkgInfoModificationTime {
  double latest = 0;
  for (NSString *path in shdw_dpkg_info_directories()) {
    NSString *rooted = JBPath(path);
    NSDictionary *attrs =
        [[NSFileManager defaultManager] attributesOfItemAtPath:rooted
                                                         error:nil];
    double mtime =
        attrs ? [[attrs fileModificationDate] timeIntervalSinceReferenceDate]
              : 0;
    if (mtime > latest) {
      latest = mtime;
    }
  }
  return latest;
}

+ (NSDictionary *)_generateDpkgRuleset {
  NSDictionary *database = nil;

  SHADOW_INTERNAL_SCOPE {
    NSString *dpkgInfoPath = nil;

    for (NSString *path in shdw_dpkg_info_directories()) {
      NSString *rootedPath = JBPath(path);

      if ([[NSFileManager defaultManager] fileExistsAtPath:rootedPath]) {
        dpkgInfoPath = rootedPath;
        break;
      }
    }

    if (!dpkgInfoPath) {
      return nil;
    }

    NSSet *skippedLists =
        [NSSet setWithObjects:@"base.list", @"firmware-sbin.list", nil];
    NSMutableSet *installed = [NSMutableSet new];
    NSMutableSet *exceptions = [NSMutableSet new];
    NSMutableSet *schemes = [NSMutableSet new];
    NSArray *files = [[NSFileManager defaultManager]
          contentsOfDirectoryAtURL:[NSURL fileURLWithPath:dpkgInfoPath
                                              isDirectory:YES]
        includingPropertiesForKeys:@[]
                           options:0
                             error:nil];

    for (NSURL *file in files) {
      if (![[file pathExtension] isEqualToString:@"list"]) {
        continue;
      }

      // Per-file pool: the full file contents, the split line array and
      // every per-line standardized string are transient. Without this
      // they accumulate across the whole info dir alongside the growing
      // installed/exceptions/schemes sets (large generation-time peak).
      @autoreleasepool {
        NSString *content =
            [NSString stringWithContentsOfURL:file
                                     encoding:NSUTF8StringEncoding
                                        error:nil];

        for (NSString *line in
             [content componentsSeparatedByCharactersInSet:
                          [NSCharacterSet newlineCharacterSet]]) {
          NSString *path = [Shadow getStandardizedPath:line];

          if (!path || [path length] == 0 || [path isEqualToString:@"/"]) {
            continue;
          }

          if ([[path pathExtension] isEqualToString:@"app"]) {
            NSDictionary *plist =
                [[NSBundle bundleWithPath:JBPath(path)] infoDictionary];
            id bundleID = [plist objectForKey:@"CFBundleIdentifier"];

            if (![bundleID isKindOfClass:[NSString class]] ||
                !SHDWIsVerificationBundleID(bundleID)) {
              [schemes addObjectsFromArray:SHDWInfoPlistURLSchemes(plist)];
            }
          }

          [([skippedLists containsObject:[file lastPathComponent]]
                ? exceptions
                : installed) addObject:path];
        }
      }
    }

    [exceptions addObjectsFromArray:@[
      @"/.", @"/Library/Application Support", @"/usr/lib", @"/usr/libexec",
      @"/usr/lib/system", @"/var/mobile/Library/Caches", @"/var/mobile/Media",
      @"/System/Library/PrivateFrameworks/CoreEmoji.framework",
      @"/System/Library/PrivateFrameworks/CoreEmoji.framework/SearchEngineOverrideLists",
      @"/System/Library/PrivateFrameworks/CoreEmoji.framework/SearchModel-en",
      @"/System/Library/PrivateFrameworks/TextInput.framework"
    ]];
    [installed minusSet:exceptions];
    NSPredicate *emoji = [NSPredicate
        predicateWithFormat:
            @"SELF LIKE '/System/Library/PrivateFrameworks/CoreEmoji.framework/*.lproj'"];
    [installed filterUsingPredicate:[NSCompoundPredicate
                                        notPredicateWithSubpredicate:emoji]];

    // Sort the set-derived arrays: NSSet enumeration order is
    // nondeterministic, so unsorted output would differ run-to-run and
    // defeat the unchanged-content write gate below.
    database = @{
      @"RulesetInfo" :
          @{@"Name" : @"dpkg installed files", @"Author" : SHDWRulesetAuthor},
      @"BlacklistExactPaths" :
          [[installed allObjects] sortedArrayUsingSelector:@selector(compare:)],
      @"BlacklistURLSchemes" :
          [[schemes allObjects] sortedArrayUsingSelector:@selector(compare:)]
    };
  }

  return database;
}

+ (NSInteger)writeDpkgRuleset {
  NSDictionary *ruleset = [self _generateDpkgRuleset];

  if (!ruleset) {
    return SHDWRulesetWriteFailed;
  }

  NSInteger result = SHDWRulesetWriteFailed;

  SHADOW_INTERNAL_SCOPE {
    NSString *path = JBPath(@(SHADOW_DB_PLIST));

    result = SHDWWriteRulesetIfChanged(
        ruleset, [NSDictionary dictionaryWithContentsOfFile:path], path);

    if (result == SHDWRulesetWriteUnchanged) {
      printf("dpkg ruleset is current, skipping regeneration\n");
    }
  }

  return result;
}

@end
