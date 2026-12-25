#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#import "../common.h"
#import <Shadow/JBPath.h>
#import "hooks/hooks.h"
#import "hooks/UniversalHooks.h"
#import "hooks/AdapterHooks.h"
#import "policy/PathPolicy.h"

#import <Shadow.h>
#import <Shadow/Settings.h>
#import <libSandy.h>

#include <time.h>
#include <dlfcn.h>
#include <mach/mach.h>

#import "HookCoordinator.h"
#import "../../vendor/apple/dyld_priv.h"

// Emergency kill-switch for the dyld_all_image_infos memory-hiding patch.
BOOL shdw_memory_hiding_enabled = YES;

// User opt-in (global or per-app, resolved in getPreferencesForIdentifier:):
// when YES, adapters may run disable-style neutralizers that force a detector's
// check result rather than only shaping a stock-looking environment.
BOOL shdw_detector_aggressive = NO;

static BOOL _shdw_watcher_enabled = NO;
static BOOL _shdw_uikit_installed = NO;
static SHDWHookCoordinator* shdw_coordinator_instance = nil;

// UIKit may not exist when the payload is injected at process spawn. Install
// UIKit-class groups only after dyld reports that the framework is loaded.
static void shdw_early_image_add(const struct mach_header* mh, intptr_t vmaddr_slide) {
    (void) vmaddr_slide;

    [SHDWHookCoordinator shdw_requestPendingTargetDrain];

    if(!__atomic_load_n(&_shdw_watcher_enabled, __ATOMIC_ACQUIRE) ||
       __atomic_load_n(&_shdw_uikit_installed, __ATOMIC_ACQUIRE)) {
        return;
    }

    @autoreleasepool {
        const char* path = dyld_image_path_containing_address(mh);

        if(!path || !path[0]) {
            return;
        }

        NSString* image = [[NSString stringWithUTF8String:path] lowercaseString];

        if([image containsString:@"uikit.framework"] &&
           !__atomic_exchange_n(&_shdw_uikit_installed, YES, __ATOMIC_ACQ_REL)) {
            [shdw_coordinator_instance enqueueEvent:SHDWEventUIKitLoaded];
        }
    }
}

void shdw_detector_detected(const char* reason) {
    (void) reason;

    if(!shdw_coordinator_instance) {
        return;
    }

    shdw_detector_write_policy_set_enabled(YES);
    [shdw_coordinator_instance escalate];
}

// Any preference-enabled UIKit-phase registry row needs the image watcher;
// pref-less UIKit rows (passcode status) self-gate on aggressive mode.
static BOOL shdw_plan_has_uikit_row(NSDictionary<NSString*, id>* prefs) {
    NSUInteger count = 0;
    const SHDWPlugin* plugins = SHDWPluginRegistry(&count);
    for(NSUInteger i = 0; i < count; i++) {
        const SHDWPlugin* plugin = &plugins[i];
        if(plugin->phase == SHDWPhaseUIKit && plugin->prefKey && [prefs[plugin->prefKey] boolValue]) {
            return YES;
        }
    }
    return NO;
}

static void shdw_coord_envvars_c(SHDWHookSession* hooks) {
    setenv("SHELL", "/bin/sh", 1);
    shdw_universal_envvars_c(hooks);
}

static void shdw_coord_symlookup(SHDWHookSession* hooks) {
    shdw_universal_symlookup(hooks);
    shdw_universal_symaddrlookup(hooks);
}

static void shdw_coord_detector_integrity(SHDWHookSession* hooks) {
    [Shadow shdwEnterInternalRead];
    @try {
        shdw_universal_objc_methodimpl_detector(hooks);
        shdw_universal_import_slot_protection(hooks);
    } @finally {
        [Shadow shdwExitInternalRead];
    }
}

static void shdw_coord_filesystem_objc(SHDWHookSession* hooks) {
    shdw_universal_filesystem_objc(hooks);
    shdw_universal_nsfilehandle(hooks);
    shdw_universal_nsfileversion(hooks);
    shdw_universal_nsfilewrapper(hooks);
}

static void shdw_coord_foundation_objc(SHDWHookSession* hooks) {
    shdw_universal_nsarray(hooks);
    shdw_universal_nsdictionary(hooks);
    shdw_universal_nsbundle(hooks);
    shdw_universal_nsstring(hooks);
    shdw_universal_nsurl(hooks);
    shdw_universal_nsdata(hooks);
    shdw_universal_nsthread(hooks);
    shdw_universal_user_defaults(hooks);
    shdw_universal_nstask(hooks);
}

// Same ordered rows as SHDWPluginRegistry(); installer is NULL for
// metadata-only rows, which the planner never emits.
#define SHDW_PLUGIN(id, pref, phase, cap, ctor, installer) { id, installer },
static const SHDWPluginInstaller kSHDWPluginInstallers[] = {
#include <Shadow/SHDWPlugins.def>
};
#undef SHDW_PLUGIN

static void shdw_coordinator_ctor(NSDictionary<NSString*, id>* prefs) {
    shdw_coordinator_instance =
        [[SHDWHookCoordinator alloc] initWithInstallerTable:kSHDWPluginInstallers
                                                      count:sizeof(kSHDWPluginInstallers) / sizeof(kSHDWPluginInstallers[0])
                                                      prefs:prefs];

    if(!shdw_coordinator_instance) {
        NSLog(@"[Shadow][coordinator] init failed — continuing");
        return;
    }

    // Install synchronously: Shadow must be active before the app's main()
    // runs (the stub loader's whole point). The installers call into
    // ElleKit's substitutor, whose JIT-less exception-based hooking path
    // (brk #1) needs the exception handler up before any brk-patched hook
    // can fire. Pre-initialize it here so those hooks are handled instead of
    // trapping (observed: EXC_BREAKPOINT SIGTRAP during the dyld unit's
    // install when isPathRestricted re-enters a brk-patched function).
    void* ekLaunch = dlsym(RTLD_DEFAULT, "EKLaunchExceptionHandler");
    if(ekLaunch) {
        ((mach_port_t (*)(void))ekLaunch)();
    }

    [shdw_coordinator_instance installEvent:SHDWEventCtor];

    // Watcher replay runs after the install (it depends on the coordinator's
    // backends being resolved).
    // The UIKit event is also the only way the passcode-status unit can ever
    // be planned (its registry row is pref-less and self-gates on aggressive
    // mode), so aggressive mode alone must arm the watcher: with both
    // URL-scheme and Foundation hiding off, passcode probes would otherwise
    // read the real device state with no log.
    BOOL watcherEnabled = shdw_coordinator_instance
        && (shdw_coordinator_instance.backends.capabilities & SHDWCapMessage)
        && (shdw_plan_has_uikit_row(prefs) || shdw_detector_aggressive);
    __atomic_store_n(&_shdw_watcher_enabled, watcherEnabled, __ATOMIC_RELEASE);

    if(watcherEnabled) {
        uint32_t count = _dyld_image_count();

        for(uint32_t i = 0; i < count; i++) {
            shdw_early_image_add(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
        if(__atomic_load_n(&_shdw_uikit_installed, __ATOMIC_ACQUIRE)) {
            [shdw_coordinator_instance installEvent:SHDWEventUIKitLoaded];
        }
    }

    NSLog(@"completed hooks");
}

%ctor {
    @try {
        // Registration replays current images while the watcher is disabled;
        // they are replayed once more after preferences and hooks are ready.
        _dyld_register_func_for_add_image(shdw_early_image_add);

        NSString* bundleIdentifier = [NSBundle mainBundle].bundleIdentifier;

        if(kCFCoreFoundationVersionNumber >= kCFCoreFoundationVersionNumber_iOS_11_0) {
            libSandy_applyProfile("ShadowSettings");
        }

        NSDictionary* prefs = [[ShadowSettings sharedInstance] getPreferencesForIdentifier:bundleIdentifier];

        if(!prefs) {
            NSLog(@"[Shadow] warning: preferences not loaded");
            return;
        }

        NSLog(@"%@", prefs);

        if(![prefs[SHDWAppEnabledID] boolValue]) {
            return;
        }

        // Capture authorization independently of current target readiness.
        shdw_adapter_devicecheck_configure(prefs);
        prefs = shdw_adapter_resolve_preferences(prefs);
        // Behavioral prearm for image/class-linked detectors and the
        // DeviceCheck-family targets. Resolution already masks each target
        // preference with availability, so one availability scan covers both.
        // Harness baseline unaffected: its SDKFallback deferral is
        // planner-gated, not prearm-gated.
        BOOL hasActiveDetectorAdapter = shdw_adapter_has_known_detector();

        // The adapter's raw-syscall coverage is additive to the universal
        // groups and follows its own switch.
        {
            NSMutableDictionary* effectivePrefs = [prefs mutableCopy];
            if([effectivePrefs[SHDWAdapterFreeRASPID] boolValue]) {
                shdw_adapter_freerasp_prepare_preferences(effectivePrefs);
            }
            if(SHDWIsHarnessBundleID(bundleIdentifier)) {
                effectivePrefs[SHDWUniversalHarnessBaselineID] = @YES;
            }
            prefs = [effectivePrefs copy];
        }

        shdw_path_rewrite_configure([prefs[SHDWUniversalPathRewriteID] boolValue]);
        shdw_memory_hiding_enabled = [prefs[SHDWUniversalMemoryLevelHidingID] boolValue];
        shdw_detector_aggressive = [prefs[SHDWDetectorAggressiveID] boolValue];

        Shadow* shadow = [Shadow sharedInstance];
        [shadow shdwConfigurePseudoSandboxMode:[prefs[SHDWUniversalPseudoSandboxModeID] integerValue]];
        shdw_own_ranges_refresh();

        NSLog(@"starting hooks");
        [Shadow shdwEnterInternalRead];
        @try {
            shdw_coordinator_ctor(prefs);

            // Hide any suspicious LC_LOAD_DYLIB names baked into the main
            // executable at link time (e.g. an app linked against
            // Shadow.framework) from a raw Mach-O memory walk.
            shdw_hide_main_image_loadcmd_names();

            // Swift source builds and Talsec binaries have no stable direct
            // hook ABI. Prearm framework-independent Tier-2 coverage before
            // detector code can run. Production adapter switches install at
            // construction; the harness's SDKFallback deferral is
            // planner-gated, not prearm-gated. Embedded detectors (the
            // harness links these frameworks directly) count as an active
            // detector presence.
            BOOL embeddedDetectors = SHDWIsHarnessBundleID(bundleIdentifier);
            BOOL forcedPrearm = SHDWIsDetectorTestBundleID(bundleIdentifier) ||
                bundleIdentifier.length == 0;
            if(hasActiveDetectorAdapter || embeddedDetectors || forcedPrearm) {
                shdw_detector_write_policy_set_enabled(YES);
                [shdw_coordinator_instance prearmDetector];
            }
        } @finally {
            [Shadow shdwExitInternalRead];
        }
    } @catch (NSException* e) {
        NSLog(@"[Shadow] constructor failed: %@ — continuing", e);
        return;
    }
}
