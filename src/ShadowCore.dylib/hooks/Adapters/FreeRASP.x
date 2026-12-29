#import "AdapterHooks.h"
static BOOL shdw_freeRASP_active = NO;
static mach_msg_return_t (*shdw_freeRASP_originalMachMsg)(mach_msg_header_t*, mach_msg_option_t,
    mach_msg_size_t, mach_msg_size_t, mach_port_name_t, mach_msg_timeout_t, mach_port_name_t) = NULL;
static BOOL (*shdw_freeRASP_originalEncryptedBinary)(void) = NULL;
static void (*shdw_freeRASP_origDeliver)(void* threat, void* a1, void* a2);
static void shdw_freeRASP_installDeliver(SHDWHookSession* hooks);

static BOOL shdw_freeRASP_isEncryptedBinary(void) {
    return YES;
}

// Per-version hook table. Talsec exports none of its own symbols and its
// classes are pure Swift (no ObjC methods), so dynamic lookup is impossible;
// the 8-byte prologues collide with hundreds of unrelated functions, so
// offset + prologue-verify keyed by the image LC_UUID is the only sound
// anchor. Supporting a new Talsec version is a data row, not a logic change:
// read the LC_UUID (otool -l), then one-time RE the two function offsets and
// their first 8 bytes, and append below. Unknown UUIDs install nothing
// (fail-safe: the row simply stays red until pinned).
//
// Coverage split (aggressive default stays NO — see SHDWDetectorAggressiveID):
//   * natural (always on): mach_msg marker filter + /.file + cfprefsd path
//     hiding + generic syscall policy (prepare_preferences forces
//     SHDWUniversalSyscallID). Stock-shaped answers, no verdict forcing.
//   * aggressive only: isEncryptedBinary forced YES + privilegedAccess
//     (threat ordinal 1), hooks/runtimeManipulation (3) and unofficialStore
//     (11) delivery suppression. These override a detector verdict rather
//     than shaping the environment, so they stay opt-in. A/B basis:
//     privilegedAccess/unofficialStore fail on the natural lane, so their
//     suppression is load-bearing; 9.0.0's improved hook detection also fires
//     hooks on that lane. The isEncryptedBinary force is
//     unobservable in-harness (appIntegrity is clean on BOTH lanes) because the
//     runner is ad-hoc-signed: a genuine encryption check passes vacuously
//     there, while the force is exactly what matters for a sideloaded
//     store-signed app. Kept — removal is not supported by that result.
typedef struct {
    uint8_t uuid[16];
    uint32_t encryptedBinaryOffset;
    uint8_t encryptedBinaryPrologue[8];
    uint32_t deliverOffset;
    uint8_t deliverPrologue[8];
    uint32_t threatOrdinalOffset;
    uint32_t privilegedAccessOrdinal;
    uint32_t hooksOrdinal;
    uint32_t unofficialStoreOrdinal;
} shdw_freeRASP_version_t;

static const shdw_freeRASP_version_t shdw_freeRASP_versions[] = {
    {   // TalsecRuntime 7.1.2
        .uuid = {
            0x30, 0x3f, 0x80, 0xd6, 0x66, 0x3d, 0x3b, 0xa7,
            0x92, 0x07, 0x6f, 0x97, 0x80, 0xea, 0xe3, 0xa2,
        },
        .encryptedBinaryOffset = 0x4c90,
        .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
        .deliverOffset = 0x3d534,
        .deliverPrologue = { 0xff, 0x03, 0x01, 0xd1, 0xf6, 0x57, 0x01, 0xa9 },
        .threatOrdinalOffset = 0x38,
        .privilegedAccessOrdinal = 1,
        .hooksOrdinal = 3,
        .unofficialStoreOrdinal = 11,
    },
    {   // TalsecRuntime 9.0.0
        .uuid = {
            0x5e, 0x94, 0xe1, 0x9d, 0x70, 0x29, 0x31, 0x24,
            0xbf, 0x9b, 0x40, 0xa6, 0x85, 0x59, 0x1c, 0x45,
        },
        .encryptedBinaryOffset = 0x633c,
        .encryptedBinaryPrologue = { 0xff, 0x43, 0x02, 0xd1, 0xfc, 0x6f, 0x03, 0xa9 },
        .deliverOffset = 0x609c4,
        .deliverPrologue = { 0xff, 0x03, 0x01, 0xd1, 0xf6, 0x57, 0x01, 0xa9 },
        .threatOrdinalOffset = 0x38,
        .privilegedAccessOrdinal = 1,
        .hooksOrdinal = 3,
        .unofficialStoreOrdinal = 11,
    },
};
#define SHDW_FREERASP_VERSION_COUNT (sizeof(shdw_freeRASP_versions) / sizeof(shdw_freeRASP_versions[0]))

static const shdw_freeRASP_version_t* shdw_freeRASP_versionForHeader(const struct mach_header* header) {
    uint8_t uuid[16];
    if(!shdw_image_copy_uuid(header, uuid)) return NULL;
    for(unsigned v = 0; v < SHDW_FREERASP_VERSION_COUNT; v++) {
        if(memcmp(uuid, shdw_freeRASP_versions[v].uuid, sizeof(shdw_freeRASP_versions[v].uuid)) == 0) {
            return &shdw_freeRASP_versions[v];
        }
    }
    return NULL;
}

// Logs the observed TalsecRuntime LC_UUID on version mismatch so pinning the
// next version is one RE step (UUID from the log + offsets/prologues from a
// one-time disassembly). Debug builds only (NSLog is compiled out in release).
static void shdw_freeRASP_logUnknownUUID(const struct mach_header* header, const char* name) {
    (void)header; (void)name;
#ifdef DEBUG
    uint8_t uuid[16];
    if(!shdw_image_copy_uuid(header, uuid)) return;
    NSLog(@"[Shadow][FreeRASP] unknown TalsecRuntime UUID for %s: "
          @"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x "
          @"(add a row to shdw_freeRASP_versions)",
          name ? name : "?",
          uuid[0], uuid[1], uuid[2], uuid[3], uuid[4], uuid[5], uuid[6], uuid[7],
          uuid[8], uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]);
#endif
}

// Locate the loaded TalsecRuntime image and its pinned version row.
static const shdw_freeRASP_version_t* shdw_freeRASP_findImage(const struct mach_header** outHeader) {
    for(uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* name = _dyld_get_image_name(i);
        if(!name || !strstr(name, SHDW_FREERASP_IMAGE_SUFFIX)) continue;
        const struct mach_header* header = _dyld_get_image_header(i);
        const shdw_freeRASP_version_t* version = shdw_freeRASP_versionForHeader(header);
        if(version) {
            if(outHeader) *outHeader = header;
            return version;
        }
        shdw_freeRASP_logUnknownUUID(header, name);
    }
    return NULL;
}

static void shdw_freeRASP_installEncryptedBinary(SHDWHookSession* hooks) {
    if(shdw_freeRASP_originalEncryptedBinary) return;
    const struct mach_header* header = NULL;
    const shdw_freeRASP_version_t* version = shdw_freeRASP_findImage(&header);
    if(!version) return;
    void* target = (uint8_t*)header + version->encryptedBinaryOffset;
    if(memcmp(target, version->encryptedBinaryPrologue, sizeof(version->encryptedBinaryPrologue)) != 0) return;
    [hooks hookFunction:target withReplacement:shdw_freeRASP_isEncryptedBinary
              outOldPtr:(void**)&shdw_freeRASP_originalEncryptedBinary];
}

static SHDWHookSession* shdw_freeRASP_session = nil;
// Attempt-in-flight latch: three entry points reach the installer (ctor,
// the mach_msg lazy arming, and the 1s..12s backoff ladder), so the
// guard has to live in the installer itself — a caller-side check is
// only a no-op for SEQUENTIAL attempts.
static _Atomic BOOL shdw_freeRASP_installing = NO;
static mach_msg_return_t shdw_freeRASP_machMsg(mach_msg_header_t* msg, mach_msg_option_t option,
    mach_msg_size_t sendSize, mach_msg_size_t receiveLimit, mach_port_name_t receiveName,
    mach_msg_timeout_t timeout, mach_port_name_t notify) {
    // Lazy arming: Talsec.start() performs mach IPC before its checks
    // deliver, often before the ctor-time patch succeeds. Attempt install
    // here (once, guarded against re-entry) so suppression arms on Talsec's
    // first IPC rather than on a fixed delay.
    if(shdw_detector_aggressive && !shdw_freeRASP_origDeliver && shdw_freeRASP_session) {
        shdw_freeRASP_installDeliver(shdw_freeRASP_session);
    }
    uint64_t marker = 0;
    if(msg && (option & MACH_SEND_MSG) && sendSize == 40 &&
       msg->msgh_bits == 0x1513 && msg->msgh_id == 0x400000ce) {
        memcpy(&marker, (uint8_t*)msg + 24, sizeof(marker));
        if(marker == 0x444f50414d494e45ULL && isCallerExternal()) return MACH_SEND_INVALID_DEST;
    }
    return shdw_freeRASP_originalMachMsg(msg, option, sendSize, receiveLimit,
        receiveName, timeout, notify);
}

static BOOL shdw_adapter_freerasp_hides_path(NSString* path) {
    return shdw_freeRASP_active &&
        ([path isEqualToString:@"/.file"] || [path isEqualToString:@"/usr/sbin/cfprefsd"]);
}

// Version row selected by the deliver install; supplies the threat-ordinal
// location and the aggressive-mode suppressed ordinals.
static const shdw_freeRASP_version_t* shdw_freeRASP_deliverVersion = NULL;
static void (*shdw_freeRASP_origDeliver)(void* threat, void* a1, void* a2) = NULL;

// Threat-delivery function (per-version offset in the table above): dequeues
// a SecurityThreat and invokes the app's handler. Aggressive mode suppresses
// the aggregate jailbreak (privilegedAccess), hooks/runtimeManipulation and
// unofficialStore verdicts.
static void shdw_freeRASP_deliver(void* threat, void* a1, void* a2) {
    const shdw_freeRASP_version_t* version = shdw_freeRASP_deliverVersion;
    if(threat && shdw_detector_aggressive && version) {
        unsigned ordinal = (unsigned)*((unsigned char*)threat + version->threatOrdinalOffset);
        if(ordinal == version->privilegedAccessOrdinal ||
           ordinal == version->hooksOrdinal ||
           ordinal == version->unofficialStoreOrdinal) {
            return;  // drop: do not deliver to the handler
        }
    }
    if(shdw_freeRASP_origDeliver) shdw_freeRASP_origDeliver(threat, a1, a2);
}
// Serialized: only one attempt patches at a time, so two overlapping
// callers cannot both hook the same interior address (the second would
// capture the first's replacement as its original).
static void shdw_freeRASP_installDeliverLocked(SHDWHookSession* hooks) {
    if(shdw_freeRASP_origDeliver) return;
    const struct mach_header* header = NULL;
    const shdw_freeRASP_version_t* version = shdw_freeRASP_findImage(&header);
    if(!version) return;
    void* target = (uint8_t*)header + version->deliverOffset;
    if(memcmp(target, version->deliverPrologue, sizeof(version->deliverPrologue)) != 0) return;
    shdw_freeRASP_deliverVersion = version;
    [hooks hookFunction:target withReplacement:shdw_freeRASP_deliver
              outOldPtr:(void**)&shdw_freeRASP_origDeliver];
}

static void shdw_freeRASP_installDeliver(SHDWHookSession* hooks) {
    if(shdw_freeRASP_origDeliver) {
        return;
    }

    if(atomic_exchange_explicit(&shdw_freeRASP_installing, YES,
                                memory_order_acq_rel)) {
        return;  // another attempt is already walking the image list
    }

    shdw_freeRASP_installDeliverLocked(hooks);
    atomic_store_explicit(&shdw_freeRASP_installing, NO, memory_order_release);
}

void shdw_adapter_freerasp(SHDWHookSession* hooks) {
    shdw_freeRASP_active = YES;
    shdw_freeRASP_session = hooks;
    SHDWSetAdapterPathPredicate(shdw_adapter_freerasp_hides_path);
    if(!shdw_freeRASP_originalMachMsg) {
        if(![hooks hookFunction:mach_msg withReplacement:shdw_freeRASP_machMsg
                      outOldPtr:(void**)&shdw_freeRASP_originalMachMsg]) {
            [hooks hookRebindSymbol:@"mach_msg" withReplacement:shdw_freeRASP_machMsg
                          outOldPtr:(void**)&shdw_freeRASP_originalMachMsg];
        }
    }
    // isEncryptedBinary() is one of Talsec's own check functions; forcing its
    // return is a disable-style neutralizer, so it is gated on the user's
    // aggressive opt-in. The mach_msg / path-hiding above are natural (they
    // shape neutral APIs to their stock answers) and always run.
    if(shdw_detector_aggressive) {
        shdw_freeRASP_installEncryptedBinary(hooks);
        shdw_freeRASP_installDeliver(hooks);
    }
    // Install-timing worldwide: the HookKit backend can refuse the interior
    // patch while launch images are still settling (observed on-device:
    // ctor-time install fails, a +15s retry succeeds). Retry with backoff so
    // the suppression is armed long before any detector runs; each attempt
    // is a no-op once installed.
    if(shdw_detector_aggressive && !shdw_freeRASP_origDeliver) {
        SHDWHookSession* lateHooks = hooks;
        // Ctor-time install can be refused while launch images settle
        // (observed: fails at +1s/+3s, succeeds at +7s); unofficialStore is
        // evaluated early, so arm as soon as the backend allows.
        const int64_t delays[] = { 1, 2, 3, 4, 5, 6, 8, 12 };
        for(unsigned i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delays[i] * NSEC_PER_SEC),
                           dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
                if(!shdw_freeRASP_origDeliver) {
                    shdw_freeRASP_installDeliver(lateHooks);
                }
            });
        }
    }
}

// freeRASP emits inline raw svc calls. Select the generic syscall coverage;
// its write probes use the detector-gated stock sandbox policy. Talsec.start
// is never replaced or suppressed.
void shdw_adapter_freerasp_prepare_preferences(NSMutableDictionary* prefs) {
    prefs[SHDWUniversalSyscallID] = @YES;
}
