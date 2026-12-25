#import "../../SHDWHookSession.h"
#import <Foundation/Foundation.h>
#import <Shadow/SHDWPlugin.h>
#import <objc/runtime.h>

// Descriptor hook table.

// Result policy for accepted scalar encodings. (Object-returning rows always
// return nil.)
typedef NS_ENUM(uint8_t, DCHPolicy) {
  DCHPolicyFalse = 0,
  DCHPolicyTrue = 1,
  // Fail-closed forgery: async completion receives stock-shaped
  // DCErrorFeatureUnsupported (nil result). See shdw_devicecheck forge note.
  DCHPolicyForgeUnsupported = 2,
};

// Method kind: class (+) vs instance (-) method.
typedef NS_ENUM(uint8_t, DCHMethodKind) {
  DCHMethodInstance = 0,
  DCHMethodClass = 1,
};

typedef NS_OPTIONS(uint8_t, DCHTarget) {
  DCHTargetNone = 0,
  DCHTargetDTT = 1 << 0,
  DCHTargetSafeDevice = 1 << 1,
  DCHTargetJailMonkey = 1 << 2,
};

// One row per configurable DeviceCheck-family adapter. Configure, resolve and
// readiness all iterate this table, so a new target is one mapping row, one
// detector predicate, and one registry preference row.
typedef struct {
  NSString *prefKey;
  DCHTarget target;
  const char *classNames[3]; // classes whose hooks belong to this target
} SHDWDeviceCheckTargetMapping;

static const SHDWDeviceCheckTargetMapping kSHDWDeviceCheckTargets[] = {
    {SHDWAdapterDTTJailbreakDetectionID,
     DCHTargetDTT,
     {"DTTJailbreakDetection", NULL}},
    {SHDWAdapterSafeDeviceID,
     DCHTargetSafeDevice,
     {"SafeDeviceJailbreakDetection", "SafeDevicePlugin", NULL}},
    {SHDWAdapterJailMonkeyID, DCHTargetJailMonkey, {"JailMonkey", NULL}},
};
static const NSUInteger kSHDWDeviceCheckTargetCount =
    sizeof(kSHDWDeviceCheckTargets) / sizeof(kSHDWDeviceCheckTargets[0]);

DCHTarget shdw_devicecheck_target_for_class(const char *className);
BOOL shdw_devicecheck_target_available(DCHTarget target);

typedef struct {
  const char *className; // runtime class name (objc_getClass)
  const char *selector;  // selector name
  DCHMethodKind kind;    // class vs instance method
  char encoding;    // accepted return encoding: 'B', 'c'/'C', '@', '^', or 'v'
                    // (forge rows)
  uint8_t argCount; // args after self/_cmd: 0, 1, or 3 (forge rows use 1 or 3)
  DCHPolicy
      policy; // false/true for scalars; forge selector for 'v'; ignored for '@'
} DCHDescriptor;

// Table terminator: { NULL, NULL, 0, 0, 0, 0 }.
extern const DCHDescriptor shdw_devicecheck_descriptors[];

// Typed replacement IMPs.
static inline BOOL shdw_dch_imp0_bool_false(id self, SEL _cmd) { return NO; }
static inline BOOL shdw_dch_imp0_bool_true(id self, SEL _cmd) { return YES; }
static inline BOOL shdw_dch_imp1_bool_false(id self, SEL _cmd, id a0) {
  return NO;
}
static inline BOOL shdw_dch_imp1_bool_true(id self, SEL _cmd, id a0) {
  return YES;
}
static inline id shdw_dch_imp0_obj_nil(id self, SEL _cmd) { return nil; }
static inline void *shdw_dch_imp0_ptr_null(id self, SEL _cmd) { return NULL; }

// Installs matching descriptor rows. Returns the number installed.
NSUInteger shdw_devicecheck_install_hooks(SHDWHookSession *hooks,
                                          DCHTarget enabledTargets);
