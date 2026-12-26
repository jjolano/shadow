#ifndef shdw_hook_session_h
#define shdw_hook_session_h

#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <objc/runtime.h>

// Shadow's only HookKit boundary. Each request uses the native HK3 lifecycle;
// keeping it here avoids leaking HK3 request structs through every hook file.
@interface SHDWHookSession : NSObject

// The coordinator supplies its serial queue; plain init creates a private one.
- (instancetype)initWithLifecycleQueue:(dispatch_queue_t)queue;
// Attempts synchronously. Return NO only for an absent class/selector or
// incomplete target fingerprint BEFORE any backend call; YES and exceptions are
// terminal. Retained blocks must not capture transient targets or
// original-output slots. Returns the immediate block result, not hook success.
- (BOOL)performWhenTargetAvailable:(BOOL (^)(SHDWHookSession *session))attempt;
- (void)drainPendingTargets;

- (BOOL)hookMessageInClass:(Class)objcClass
              withSelector:(SEL)selector
           withReplacement:(void *)replacement
                 outOldPtr:(void **)oldPtr;
- (BOOL)hookFunction:(void *)function
     withReplacement:(void *)replacement
           outOldPtr:(void **)oldPtr;
- (BOOL)hookRebindSymbol:(NSString *)symbolName
         withReplacement:(void *)replacement
               outOldPtr:(void **)oldPtr;
- (BOOL)hookRebindSymbol:(NSString *)symbolName
         withReplacement:(void *)replacement
               outOldPtr:(void **)oldPtr
           inCallerImage:(const void *)imageHeader;
// No-journal variant for the repair loop (RebindRepair.x): replaying a
// journaled spec must not append to the journal it is iterating, or every
// image event would grow it by the full spec count.
- (BOOL)hookRebindSymbol:(NSString *)symbolName
         withReplacement:(void *)replacement
               outOldPtr:(void **)oldPtr
           inCallerImage:(const void *)imageHeader
                 journal:(BOOL)journal;

- (void *)findSymbolInImage:(NSString *)path symbolName:(NSString *)symbolName;

@end

// Restrict this process's function/memory hooks to one HookKit backend engine
// ID. "auto"/NULL/empty clears the override. Not driven by preferences — the
// harness's mutation-fault tool calls it directly, before hooks run. A strict
// override that cleanly refuses a function/memory hook retries automatic
// routing once; partial or unknown mutation never retries. The pinned HookKit
// exports the backend-override constructor, so this is live by default;
// ShadowCore resolves it dynamically because the hookkit dependency floor is
// only >= 3.0.0 and the package version does not bump across the export —
// against an older installed build the override is skipped and automatic
// routing stands.
FOUNDATION_EXPORT void SHDWSetProcessBackendOverride(const char *backendID);

// Map a hooked-method replacement/current IMP back to its original IMP, so a
// dladdr() on the hooked IMP can resolve to the genuine (system) image instead
// of ShadowCore. Returns NULL when the address is not a recorded hook IMP.
FOUNDATION_EXPORT const void *
SHDWOriginalIMPForReplacement(const void *address);
// Record a hooked replacement/current IMP -> original mapping for the dladdr
// swizzle-origin filter (used by satellites that capture originals directly).
FOUNDATION_EXPORT void SHDWRememberHookedIMPRemap(const void *replacement,
                                                  const void *original);
// Snapshot an instance method IMP before a %hook, then register the
// replacement->original mapping after, so a detector's dladdr on the hooked IMP
// resolves to the original's (system) image.
FOUNDATION_EXPORT void *SHDWSnapshotInstanceMethodIMP(Class cls, SEL sel);
FOUNDATION_EXPORT void SHDWRegisterHookedInstanceMethod(Class cls, SEL sel,
                                                        void *originalIMP);

FOUNDATION_EXPORT SHDWHookSession *
SHDWHookSessionSetCurrent(SHDWHookSession *session);
FOUNDATION_EXPORT IMP SHDWOriginalImplementationForMethod(Method method);
FOUNDATION_EXPORT BOOL SHDWRangeOverlapsProtectedImportSlots(uintptr_t address,
                                                             size_t size);

// Rebind journal + repair (anti-fishhook). Journal storage lives in
// RebindRepair.x; the slot table it pairs with lives in SHDWHookSession.m.
FOUNDATION_EXPORT void SHDWRebindJournalNote(const char *symbolName,
                                             void *replacement,
                                             void **originalCell);
// Record a slot Shadow rewrote outside HookKit's rebind artifact sink (the
// classic LC_DYLD_INFO fallback), so repair restores it after an undo.
FOUNDATION_EXPORT void SHDWRememberBoundSlot(uintptr_t start,
                                             uintptr_t expected);
// Rebind generic classic-bind saved-pointer slots (__DATA_CONST,__const) that
// HookKit's indirect-symbol-section walk misses.
FOUNDATION_EXPORT void SHDWRebindClassicBindSlots(const char *symbolName,
                                                  void *replacement,
                                                  const void *original);
// Protection-aware repair of one journaled slot (read-only classic bind
// pages); returns 1 if the expected pointer was restored.
FOUNDATION_EXPORT uint32_t SHDWRebindRepairOneSlot(uintptr_t address,
                                                   uintptr_t expected);
// Check-then-store repair over all journaled slots; returns repaired count.
FOUNDATION_EXPORT uint32_t SHDWRebindRepairSlots(void);
// HookKit replay of the spec journal scoped to one image header (late-loaded
// images). No-ops on a NULL session/header.
FOUNDATION_EXPORT void SHDWRebindRepairImage(SHDWHookSession *session,
                                             const void *imageHeader);
// Coalesced async repair requests (safe to call from inside hooks):
// slots-only, and slots + image replay for a fresh header.
FOUNDATION_EXPORT void SHDWRequestRebindRepair(void);
FOUNDATION_EXPORT void SHDWRequestRebindRepairImage(const void *imageHeader);
// Drop journaled slots owned by an unmapped address range, so repair never
// dereferences stale slot addresses after an image unloads.
FOUNDATION_EXPORT void SHDWRebindForgetRange(uintptr_t base, uintptr_t end);

#endif
