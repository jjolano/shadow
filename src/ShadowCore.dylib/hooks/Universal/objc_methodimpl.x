#import "UniversalHooks.h"

#include <string.h>

IMP (*original_method_getImplementation)(Method m);

// Logos %hook bodies install through HookKit directly, so the session's
// original-IMP registry never sees them. The files that hook these selectors
// capture the original themselves.
IMP shdw_captured_original_for_selector(SEL sel) {
    if(!sel) return NULL;
    if(sel == sel_registerName("canOpenURL:")) return (IMP)SHDWCanOpenURLOriginal();
    if(sel == sel_registerName("fileExistsAtPath:")) return (IMP)shdw_universal_file_exists_original();
    if(sel == sel_registerName("isReadableFileAtPath:")) return (IMP)shdw_universal_readable_file_original();
    return NULL;
}

static IMP replaced_method_getImplementation_detector(Method method) {
    IMP current = original_method_getImplementation(method);
    if(!isCallerExternal()) return current;

    IMP original = SHDWOriginalImplementationForMethod(method);
    if (original) return original;

    original = shdw_captured_original_for_selector(method ? method_getName(method) : NULL);
    return original ?: current;
}

// Promoted to Always for swizzling stealth: every external caller sees the
// original IMP via SHDWOriginalImplementationForMethod, hiding HookKit's
// %hook replacements (UIApplication.canOpenURL etc.) from
// Adapter-side dladdr checks. Tier2 keeps the same hook for
// detector escalation symmetry.
void shdw_universal_objc_methodimpl(SHDWHookSession* hooks) {
    if(!original_method_getImplementation) {
        original_method_getImplementation = method_getImplementation;
    }
    [hooks hookRebindSymbol:@"method_getImplementation"
            withReplacement:replaced_method_getImplementation_detector
                   outOldPtr:NULL];
    if(original_method_getImplementation) {
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_method_getImplementation_detector,
            (const void *)original_method_getImplementation);
    }
}

void shdw_universal_objc_methodimpl_detector(SHDWHookSession* hooks) {
    // The ctor already installs this rebind. Repeating the same HookKit
    // request back-to-back can invalidate the existing import-slot plan.
    shdw_universal_objc_methodimpl(hooks);
}

// Rebind method_getImplementation in a specific (late-loaded) detector image so
// a framework dlopen'd after the ctor still sees the original IMP for hooked
// methods (swizzling stealth). Pairs with shdw_universal_objc_rebind_image.
void shdw_universal_objc_methodimpl_rebind_image(SHDWHookSession* hooks, const void* imageHeader) {
    if(!imageHeader) return;
    if(!original_method_getImplementation) {
        original_method_getImplementation = method_getImplementation;
    }
    [hooks hookRebindSymbol:@"method_getImplementation"
            withReplacement:replaced_method_getImplementation_detector
                   outOldPtr:NULL
              inCallerImage:imageHeader];
    if(original_method_getImplementation) {
        SHDWRememberHookedIMPRemap(
            (const void *)replaced_method_getImplementation_detector,
            (const void *)original_method_getImplementation);
    }
}

void* shdw_sym_policy_lookup_objc_methodimpl(const char* name) {
    if(!name) return NULL;
    if(strcmp(name, "method_getImplementation") == 0)
        return original_method_getImplementation
            ? (void*)replaced_method_getImplementation_detector : NULL;
    return NULL;
}
