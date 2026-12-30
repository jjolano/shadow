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

// Per-version hook table. Talsec's detector methods are stripped of symbols
// and its classes are pure Swift (no ObjC methods), so dynamic lookup is
// impossible; the 8-byte prologues collide with hundreds of unrelated
// functions, so offset + prologue-verify keyed by the image LC_UUID is the
// only sound anchor for the encrypted-binary check. The threat-delivery thunk
// and its ordinal offset are located dynamically from their shared code shape
// in __TEXT; the unofficialStore ordinal is read from the image's exported
// SecurityThreat case symbol at runtime (2.x has no such symbol, so it never
// suppresses). Supporting a new Talsec version is a data row, not a logic
// change: read the LC_UUID (otool -l), then one-time RE the encryptedBinary
// offset and its first 8 bytes, and append below. Unknown UUIDs install
// nothing (fail-safe: the row simply stays red until pinned).
//
// Coverage split (aggressive default stays NO — see SHDWDetectorAggressiveID):
//   * natural (always on): mach_msg marker filter + /.file + cfprefsd path
//     hiding + generic syscall policy (prepare_preferences forces
//     SHDWUniversalSyscallID). Stock-shaped answers, no verdict forcing.
//   * aggressive only: isEncryptedBinary forced YES and unofficialStore
//     delivery suppression. These override a detector verdict rather than
//     shaping the environment, so they stay opt-in. privilegedAccess and
//     hooks pass naturally and are not suppressed.
typedef struct {
    uint8_t uuid[16];
    uint32_t encryptedBinaryOffset;
    uint8_t encryptedBinaryPrologue[8];
} shdw_freeRASP_version_t;

static const shdw_freeRASP_version_t shdw_freeRASP_versions[] = {
    {   // TalsecRuntime 2.0.0
        .uuid = { 0xcf, 0x50, 0x97, 0x55, 0x94, 0x37, 0x35, 0xfe,
                  0xbe, 0x27, 0xa8, 0x93, 0x95, 0x89, 0x00, 0x4b },
        .encryptedBinaryOffset = 0x6934, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 2.0.1
        .uuid = { 0x9c, 0x34, 0xca, 0xe2, 0xfe, 0xd4, 0x3f, 0x06,
                  0xa8, 0x0a, 0x19, 0x45, 0xef, 0x8f, 0x94, 0xfa },
        .encryptedBinaryOffset = 0x6990, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 2.1.0
        .uuid = { 0x84, 0xe8, 0x04, 0xb2, 0x31, 0x8f, 0x31, 0x83,
                  0x9b, 0x96, 0xaa, 0xdb, 0x81, 0x0c, 0xa8, 0xc8 },
        .encryptedBinaryOffset = 0x7e50, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 3.2.0
        .uuid = { 0x67, 0x9f, 0x31, 0x1f, 0x73, 0x31, 0x37, 0x75,
                  0xb3, 0x63, 0x4b, 0x52, 0x9f, 0x40, 0xc1, 0x72 },
        .encryptedBinaryOffset = 0x624c, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 4.2.0
        .uuid = { 0x87, 0x66, 0x9e, 0x34, 0xa6, 0x3f, 0x38, 0xa3,
                  0xa9, 0x5a, 0x62, 0x3f, 0x3d, 0x65, 0x83, 0x59 },
        .encryptedBinaryOffset = 0x6084, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 5.0.0
        .uuid = { 0xcd, 0xbd, 0x03, 0xb6, 0x59, 0xe8, 0x35, 0xda,
                  0xa5, 0x54, 0x1d, 0x34, 0xcf, 0x0e, 0x47, 0x3d },
        .encryptedBinaryOffset = 0x6b34, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 5.0.1
        .uuid = { 0xcb, 0xd4, 0x06, 0x57, 0x41, 0x3b, 0x31, 0x37,
                  0x8d, 0xef, 0x69, 0x48, 0xb6, 0x35, 0x4a, 0x88 },
        .encryptedBinaryOffset = 0x5c58, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 5.1.0
        .uuid = { 0xb2, 0x3c, 0xf4, 0xa8, 0xfd, 0x5c, 0x30, 0xe9,
                  0x9c, 0xab, 0x6b, 0xfb, 0xa3, 0x9a, 0xfe, 0x6b },
        .encryptedBinaryOffset = 0x5100, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.0.0
        .uuid = { 0x20, 0xe8, 0x38, 0xed, 0x42, 0x46, 0x3e, 0x97,
                  0x8d, 0x1e, 0x31, 0x53, 0x10, 0xaf, 0x05, 0xc2 },
        .encryptedBinaryOffset = 0x5894, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.1.2
        .uuid = { 0xf4, 0xb6, 0x78, 0x6c, 0x46, 0x37, 0x36, 0x2a,
                  0xa2, 0x16, 0x1d, 0xd7, 0xbd, 0x61, 0x8d, 0x3c },
        .encryptedBinaryOffset = 0x4cc4, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.4.0
        .uuid = { 0x48, 0xd0, 0x65, 0xa6, 0x44, 0x7f, 0x3e, 0xc6,
                  0x85, 0x37, 0xc9, 0xa4, 0xe9, 0x90, 0x09, 0x03 },
        .encryptedBinaryOffset = 0x5508, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.5.3
        .uuid = { 0x93, 0x7f, 0xc3, 0xd5, 0x98, 0x08, 0x3b, 0xc7,
                  0xb4, 0xaa, 0x55, 0xbc, 0xd6, 0xd0, 0x98, 0x61 },
        .encryptedBinaryOffset = 0x43c8, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.6.0
        .uuid = { 0xab, 0x73, 0x92, 0x39, 0x2a, 0xdb, 0x3f, 0xc2,
                  0xa6, 0xc3, 0x2b, 0xea, 0x3a, 0xf9, 0x51, 0x73 },
        .encryptedBinaryOffset = 0x43c8, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.6.1
        .uuid = { 0x49, 0x3f, 0x7b, 0xba, 0x91, 0xef, 0x36, 0x3e,
                  0xba, 0x50, 0x61, 0x44, 0x8d, 0x4d, 0x2c, 0x32 },
        .encryptedBinaryOffset = 0x43c8, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.6.2
        .uuid = { 0x18, 0x6f, 0x9e, 0x3a, 0x73, 0xd2, 0x3b, 0x4d,
                  0xa9, 0x2e, 0x0d, 0x53, 0x84, 0xa1, 0x71, 0x31 },
        .encryptedBinaryOffset = 0x853c, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.6.3
        .uuid = { 0xd2, 0x18, 0x3a, 0xed, 0x38, 0x22, 0x35, 0xf0,
                  0xb2, 0xc5, 0xcb, 0x2f, 0x50, 0x6a, 0xbb, 0x50 },
        .encryptedBinaryOffset = 0x853c, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.8.0
        .uuid = { 0x39, 0x10, 0x71, 0x6d, 0xe6, 0x2b, 0x32, 0x26,
                  0x8f, 0x46, 0x00, 0xc9, 0xc1, 0x52, 0x98, 0x49 },
        .encryptedBinaryOffset = 0x453c, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.9.0
        .uuid = { 0x0c, 0x8f, 0xe0, 0xc8, 0x1f, 0x85, 0x33, 0x85,
                  0xae, 0x69, 0x3e, 0x21, 0x20, 0x1c, 0xe2, 0x24 },
        .encryptedBinaryOffset = 0x853c, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.11.0
        .uuid = { 0xef, 0x23, 0x12, 0xf6, 0x6d, 0x71, 0x3a, 0x06,
                  0x88, 0x60, 0x62, 0x8f, 0x66, 0xe6, 0xb1, 0x7f },
        .encryptedBinaryOffset = 0x453c, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.12.1
        .uuid = { 0xd5, 0x5c, 0xd8, 0xcd, 0x8a, 0xa5, 0x3c, 0x7a,
                  0xb3, 0xc5, 0x3c, 0x45, 0xe0, 0x09, 0xd4, 0x85 },
        .encryptedBinaryOffset = 0x4b04, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.13.0
        .uuid = { 0xf6, 0x6a, 0xda, 0x40, 0xf1, 0x34, 0x37, 0x05,
                  0xb9, 0xc8, 0x7f, 0xd1, 0xd4, 0xcf, 0x12, 0x1e },
        .encryptedBinaryOffset = 0x4b04, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.14.0
        .uuid = { 0x1b, 0xff, 0xc6, 0x37, 0xcb, 0x84, 0x33, 0x01,
                  0x8f, 0x32, 0x26, 0xe1, 0x46, 0xf1, 0x45, 0xa2 },
        .encryptedBinaryOffset = 0x4ad0, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.14.1
        .uuid = { 0xe2, 0xe7, 0xba, 0xb9, 0x83, 0x75, 0x3d, 0xde,
                  0x87, 0xbd, 0x5d, 0xa4, 0xae, 0x83, 0x66, 0x7a },
        .encryptedBinaryOffset = 0x4b1c, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.14.2
        .uuid = { 0x2c, 0x76, 0xbc, 0xf9, 0xe5, 0x61, 0x34, 0x8e,
                  0x8a, 0x9e, 0x68, 0x62, 0xd1, 0x29, 0xea, 0x0f },
        .encryptedBinaryOffset = 0x4c90, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 6.14.5
        .uuid = { 0x0e, 0x5b, 0x6c, 0x01, 0xea, 0x0d, 0x39, 0x59,
                  0x89, 0x0f, 0xa3, 0xfe, 0x05, 0x08, 0xe0, 0xe0 },
        .encryptedBinaryOffset = 0x4c90, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 7.1.1
        .uuid = { 0x76, 0xc9, 0x9f, 0xff, 0x49, 0x73, 0x37, 0x10,
                  0xa4, 0x24, 0x25, 0xcd, 0xf9, 0xf6, 0xd4, 0x6f },
        .encryptedBinaryOffset = 0x4c90, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 7.1.2
        .uuid = { 0x30, 0x3f, 0x80, 0xd6, 0x66, 0x3d, 0x3b, 0xa7,
                  0x92, 0x07, 0x6f, 0x97, 0x80, 0xea, 0xe3, 0xa2 },
        .encryptedBinaryOffset = 0x4c90, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 7.1.4
        .uuid = { 0xa5, 0x34, 0x68, 0x50, 0x99, 0x4a, 0x37, 0xb0,
                  0x81, 0x64, 0x6d, 0x0f, 0x7b, 0x3a, 0x84, 0x7e },
        .encryptedBinaryOffset = 0x4c90, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 8.0.1
        .uuid = { 0x32, 0x8a, 0x9a, 0xe8, 0x82, 0x5e, 0x30, 0xe4,
                  0xad, 0x50, 0xc5, 0xb8, 0x7c, 0xb1, 0xe1, 0xd4 },
        .encryptedBinaryOffset = 0x4c90, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 8.1.0
        .uuid = { 0x7e, 0x6a, 0x1a, 0xae, 0x7b, 0xf2, 0x30, 0x8f,
                  0xa2, 0x76, 0xa3, 0xd9, 0x88, 0x80, 0x81, 0x25 },
        .encryptedBinaryOffset = 0x4c90, .encryptedBinaryPrologue = { 0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91 },
    },
    {   // TalsecRuntime 9.0.0
        .uuid = { 0x5e, 0x94, 0xe1, 0x9d, 0x70, 0x29, 0x31, 0x24,
                  0xbf, 0x9b, 0x40, 0xa6, 0x85, 0x59, 0x1c, 0x45 },
        .encryptedBinaryOffset = 0x633c, .encryptedBinaryPrologue = { 0xff, 0x43, 0x02, 0xd1, 0xfc, 0x6f, 0x03, 0xa9 },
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
static const shdw_freeRASP_version_t* shdw_freeRASP_findImage(
    const struct mach_header** outHeader, const char** outPath) {
    for(uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* name = _dyld_get_image_name(i);
        if(!name || !strstr(name, SHDW_FREERASP_IMAGE_SUFFIX)) continue;
        const struct mach_header* header = _dyld_get_image_header(i);
        const shdw_freeRASP_version_t* version = shdw_freeRASP_versionForHeader(header);
        if(version) {
            if(outHeader) *outHeader = header;
            if(outPath) *outPath = name;
            return version;
        }
        shdw_freeRASP_logUnknownUUID(header, name);
    }
    return NULL;
}

static void shdw_freeRASP_installEncryptedBinary(SHDWHookSession* hooks) {
    if(shdw_freeRASP_originalEncryptedBinary) return;
    const struct mach_header* header = NULL;
    const shdw_freeRASP_version_t* version = shdw_freeRASP_findImage(&header, NULL);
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

#define SHDW_FREERASP_TEXT_MAX_BYTES (64UL * 1024UL * 1024UL)
static const uint8_t shdw_freeRASP_deliverPrologue[20] = {
    0xff, 0x03, 0x01, 0xd1, 0xf6, 0x57, 0x01, 0xa9,
    0xf4, 0x4f, 0x02, 0xa9, 0xfd, 0x7b, 0x03, 0xa9,
    0xfd, 0xc3, 0x00, 0x91,
};

static BOOL shdw_freeRASP_textSize(const struct mach_header* header, size_t* outSize) {
    if(!header || header->magic != MH_MAGIC_64) return NO;
    const struct mach_header_64* mh = (const struct mach_header_64*)header;
    const struct load_command* command = (const void*)(mh + 1);
    const uint8_t* end = (const uint8_t*)command + mh->sizeofcmds;
    for(uint32_t i = 0; i < mh->ncmds; i++) {
        if((const uint8_t*)command + sizeof(*command) > end ||
           command->cmdsize < sizeof(*command) ||
           (const uint8_t*)command + command->cmdsize > end) return NO;
        if(command->cmd == LC_SEGMENT_64 &&
           command->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64* segment = (const void*)command;
            if(strncmp(segment->segname, "__TEXT", sizeof(segment->segname)) == 0) {
                if(segment->fileoff != 0 ||
                   segment->filesize < sizeof(struct mach_header_64) ||
                   segment->filesize > SHDW_FREERASP_TEXT_MAX_BYTES) return NO;
                *outSize = (size_t)segment->filesize;
                return YES;
            }
        }
        command = (const void*)((const uint8_t*)command + command->cmdsize);
    }
    return NO;
}

static void* shdw_freeRASP_findDeliver(const struct mach_header* header,
                                      uint32_t* outOrdinalOffset) {
    size_t size = 0;
    if(!header || !outOrdinalOffset || !shdw_freeRASP_textSize(header, &size)) return NULL;
    const uint8_t* base = (const uint8_t*)header;
    const uint8_t* found = NULL;
    uint32_t ordinalOffset = 0;
    for(size_t offset = 0; offset + 28 <= size; offset += 4) {
        const uint8_t* p = base + offset;
        if(memcmp(p, shdw_freeRASP_deliverPrologue, sizeof(shdw_freeRASP_deliverPrologue)) != 0) continue;
        const uint8_t* q = p + sizeof(shdw_freeRASP_deliverPrologue);
        uint32_t word = 0;
        memcpy(&word, q, sizeof(word));
        if(word == 0x91004280u) {  // add x0, x20, #0x10 (older layout)
            q += sizeof(word);
            memcpy(&word, q, sizeof(word));
        }
        if((word & 0xFFC00000u) != 0x39400000u) continue;  // LDRB (unsigned immediate)
        if(((word >> 5) & 31u) != 20u || (word & 31u) != 22u) continue;  // [x20], w22
        if(found) return NULL;  // ambiguous: refuse to guess
        found = p;
        ordinalOffset = (word >> 10) & 0xfffu;
    }
    if(!found || !ordinalOffset) return NULL;
    *outOrdinalOffset = ordinalOffset;
    return (void*)found;
}

static uint32_t shdw_freeRASP_unofficialStoreOrdinal(SHDWHookSession* hooks,
                                                      const char* imagePath) {
    if(!hooks || !imagePath) return 0xffffffffu;
    NSString* path = [NSString stringWithUTF8String:imagePath];
    if(!path) return 0xffffffffu;
    void* symbol = [hooks findSymbolInImage:path
                                 symbolName:@"$s13TalsecRuntime14SecurityThreatO15unofficialStoreyA2CmFWC"];
    if(!symbol) return 0xffffffffu;
    uint32_t ordinal = 0;
    memcpy(&ordinal, symbol, sizeof(ordinal));
    return ordinal <= 0xffu ? ordinal : 0xffffffffu;
}

static uint32_t shdw_freeRASP_deliverOrdinalOffset = 0;
static uint32_t shdw_freeRASP_deliverOrdinal = 0xffffffffu;
static void* shdw_freeRASP_deliverTarget = NULL;
static void (*shdw_freeRASP_origDeliver)(void* threat, void* a1, void* a2) = NULL;

// Threat-delivery function (located dynamically in __TEXT): dequeues a
// SecurityThreat and invokes the app's handler. Aggressive mode suppresses the
// unofficialStore verdict.
static void shdw_freeRASP_deliver(void* threat, void* a1, void* a2) {
    if(threat && shdw_detector_aggressive && shdw_freeRASP_deliverOrdinalOffset &&
       shdw_freeRASP_deliverOrdinal <= 0xffu) {
        unsigned ordinal = (unsigned)*((unsigned char*)threat + shdw_freeRASP_deliverOrdinalOffset);
        if(ordinal == shdw_freeRASP_deliverOrdinal) {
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
    if(!shdw_freeRASP_deliverTarget) {
        const struct mach_header* header = NULL;
        const char* imagePath = NULL;
        const shdw_freeRASP_version_t* version = shdw_freeRASP_findImage(&header, &imagePath);
        if(!version) return;
        uint32_t ordinalOffset = 0;
        void* target = shdw_freeRASP_findDeliver(header, &ordinalOffset);
        if(!target) return;
        uint32_t ordinal = shdw_freeRASP_unofficialStoreOrdinal(hooks, imagePath);
        // 2.x has no unofficialStore case (ordinal 0xffffffff): still cache the
        // target and install a pass-through hook so retries stop after one try.
        shdw_freeRASP_deliverOrdinalOffset = ordinalOffset;
        shdw_freeRASP_deliverOrdinal = ordinal;
        shdw_freeRASP_deliverTarget = target;
    }
    [hooks hookFunction:shdw_freeRASP_deliverTarget withReplacement:shdw_freeRASP_deliver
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
