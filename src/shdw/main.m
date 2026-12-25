#import <Foundation/Foundation.h>
#import <notify.h>
#import <stdatomic.h>
#import <stdio.h>
#import <unistd.h>

#import <Shadow.h>
#import <Shadow/SystemRulesGenerator.h>

// Watcher daemon (-d): regenerates the installed-apps ruleset when apps are
// installed or uninstalled. App installs arrive in bursts (restores), so each
// notification bumps a generation counter and only the event that stays idle
// for kWatcherDebounceNs actually regenerates. 2s (was 5s): short enough that
// a detector racing a fresh JB-app install still sees it, long enough to
// coalesce restore bursts.
static const int64_t kWatcherDebounceNs = 2 * NSEC_PER_SEC;

static double gLastDpkgMtime = 0;

static void setup_watcher(void) {
  static int32_t notify_tokens[2];
  static dispatch_queue_t queue = nil;
  static _Atomic(uint64_t) generation = 0;

  queue = dispatch_queue_create("me.jjolano.shadow.watcher", NULL);
  atomic_store_explicit(&generation, 0, memory_order_relaxed);

  // Coalescing handler: schedule a debounced regeneration; a newer event
  // (seen != generation at fire time) cancels it.
  void (^onChange)(void) = ^{
    uint64_t seen =
        atomic_fetch_add_explicit(&generation, 1, memory_order_relaxed) + 1;

    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, kWatcherDebounceNs), queue, ^{
          if (atomic_load_explicit(&generation, memory_order_relaxed) == seen) {
            // Regenerate dpkg first: the installed-apps harvest compiles each
            // ruleset, so running it after this write also refreshes the new
            // dpkg ruleset's compiled cache.
            double cur = [SystemRulesGenerator dpkgInfoModificationTime];
            if (cur != gLastDpkgMtime) {
              NSInteger dpkgResult = [SystemRulesGenerator writeDpkgRuleset];
              if (dpkgResult == SHDWRulesetWriteWritten) {
                fprintf(stderr, "dpkg ruleset regenerated (info changed)\n");
              } else if (dpkgResult == SHDWRulesetWriteFailed) {
                fprintf(stderr, "error: failed to regenerate dpkg ruleset\n");
              }
              if (dpkgResult != SHDWRulesetWriteFailed) {
                gLastDpkgMtime = cur;
              }
            }

            NSInteger result = [SystemRulesGenerator writeInstalledAppsRuleset];
            if (result == SHDWRulesetWriteWritten) {
              fprintf(stderr, "installed-apps ruleset regenerated\n");
            } else if (result == SHDWRulesetWriteFailed) {
              fprintf(stderr,
                      "error: failed to regenerate installed-apps ruleset\n");
            }
          }
        });
  };

  // Run once at startup: covers installs that happened while stopped and
  // the first-ever boot where postinst's -g already ran (harmless no-op).
  gLastDpkgMtime = [SystemRulesGenerator dpkgInfoModificationTime];
  onChange();

  notify_register_dispatch("com.apple.mobile.application_installed",
                           &notify_tokens[0], queue, ^(int token) {
                             (void)token;
                             onChange();
                           });
  notify_register_dispatch("com.apple.mobile.application_uninstalled",
                           &notify_tokens[1], queue, ^(int token) {
                             (void)token;
                             onChange();
                           });

  fprintf(stderr,
          "shadow-watcher: watching app install/uninstall notifications\n");
}

int main(int argc, char *argv[]) {
  @autoreleasepool {
    if (argc == 1) {
      printf("shdw - command line utility for Shadow\n");
      printf("usage: %s [-g] | <path> [path [...]]\n", argv[0]);
      printf("\tpath: check if path is restricted\n");
      printf(
          "\t-g: regenerate dpkg ruleset; system ruleset regenerated only when iOS version or snapshot changed\n");
      printf(
          "\t-d: watcher daemon - regenerate installed-apps ruleset on app install/uninstall\n");

      return 0;
    }

    bool regenerateDb = false;
    bool watcherMode = false;

    int opt;
    while ((opt = getopt(argc, argv, "gd")) != -1) {
      switch (opt) {
      case 'g':
        regenerateDb = true;
        break;

      case 'd':
        watcherMode = true;
        break;
      }
    }

    if (watcherMode) {
      setup_watcher();
      dispatch_main(); // never returns
    }

    if (regenerateDb) {
      NSInteger dpkg_result = [SystemRulesGenerator writeDpkgRuleset];

      if (dpkg_result == SHDWRulesetWriteWritten) {
        printf("successfully regenerated dpkg ruleset\n");
      } else if (dpkg_result == SHDWRulesetWriteFailed) {
        fprintf(stderr, "error: could not generate ruleset\n");
      }

      NSInteger system_result = [SystemRulesGenerator writeSystemRuleset];

      if (system_result == SHDWRulesetWriteWritten) {
        printf("successfully regenerated system ruleset\n");
      } else if (system_result == SHDWRulesetWriteFailed) {
        fprintf(stderr, "error: failed to generate system ruleset\n");
      }

      NSInteger apps_result = [SystemRulesGenerator writeInstalledAppsRuleset];

      if (apps_result == SHDWRulesetWriteWritten) {
        printf("successfully regenerated installed-apps ruleset\n");
      } else if (apps_result == SHDWRulesetWriteFailed) {
        fprintf(stderr, "error: failed to generate installed-apps ruleset\n");
      }

      // Fail-soft: exit status reflects the dpkg ruleset only; postinst
      // depends on -g succeeding even if SystemRules generation fails.
      return dpkg_result == SHDWRulesetWriteFailed ? -1 : 0;
    }

    Shadow *shadow = [Shadow sharedInstance];

    if (!shadow) {
      fprintf(stderr, "error: could not init Shadow\n");
      return -1;
    }

    for (int i = optind; i < argc; i++) {
      // ignore relative paths
      if (argv[i][0] != '/') {
        continue;
      }

      BOOL restricted = [shadow isCPathRestricted:argv[i]];
      printf("%s: %s\n", argv[i], restricted ? "restricted" : "allowed");
    }

    return 0;
  }
}
