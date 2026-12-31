"""Exercise the actual raw-SVC add-image admission and initialization bodies."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_common import anchor, anchor_pattern, brace_body


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/ShadowCore.dylib/hooks/Universal/svc_patch.x"


source = SOURCE.read_text()


shared_cache = brace_body(source, "static BOOL shdw_svc_image_in_shared_cache(")
prog_header = brace_body(source, "static const struct mach_header* shdw_svc_prog_header(")
prog_path = brace_body(source, "static const char* shdw_svc_prog_path(")
path_in_bundle = brace_body(source, "static BOOL shdw_svc_path_in_main_bundle(")
path_basename = brace_body(source, "static const char* shdw_svc_path_basename(")
dependency_match = brace_body(source, "static BOOL shdw_svc_dependency_matches_path(")
declared_by_main = brace_body(source, "static BOOL shdw_svc_image_declared_by_main(")
skip = brace_body(source, "static BOOL shdw_svc_skip_image(")
addr_in_data = brace_body(source, "static BOOL shdw_svc_addr_in_data(")
data_in_code = brace_body(source, "static BOOL shdw_svc_image_data_in_code(")
patch_image = brace_body(source, "static void shdw_svc_patch_image(")
callback = brace_body(source, "static void shdw_svc_image_add(")
install = brace_body(source, "void shdw_svc_patch_install(void)")

# System images are recognized dynamically by shared-cache range, and app
# images from the main image's dyld path; no jailbreak path allow/deny list.
assert anchor(skip, "shdw_svc_image_in_shared_cache(") < anchor(skip, "shdw_svc_path_in_main_bundle(")
assert "/System/" not in skip and "/usr/" not in skip and "procursus" not in skip
assert "weak_import" in source and "SHDW_SVC_SECTION_ISLANDS = 32" in source
assert "_NSGetMachExecuteHeader()" in prog_header and "shdw_svc_prog_path(" in prog_path
assert "shdw_svc_image_declared_by_main(" in skip
assert anchor(skip, "shdw_is_shadow_runtime_image(") < anchor(skip, "return replaying")
assert anchor(callback, "if(!mh || !shdw_svc_own_image || mh == shdw_svc_own_image)") < anchor(callback, "for(uint32_t")
assert anchor(install, "dladdr((const void*)shdw_svc_patch_install, &info)") < anchor(
    install, "_dyld_register_func_for_add_image"
)

prefix = r'''
#include <assert.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

typedef int BOOL;
#define NO 0
#define YES 1

typedef int vm_prot_t;
#define VM_PROT_READ 1
#define VM_PROT_EXECUTE 4
#define MH_MAGIC_64 0xfeedfacf
#define CPU_TYPE_ARM64 0x0100000c
#define LC_SEGMENT_64 0x19
#define LC_DATA_IN_CODE 0x29
#define S_ATTR_PURE_INSTRUCTIONS 0x80000000
#define S_ATTR_SOME_INSTRUCTIONS 0x00000400
#define DICE_KIND_DATA 1
#define SVC 0xd4001001
#define BRANCH 0x14000000

struct mach_header {
    uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags;
};
struct mach_header_64 { struct mach_header prefix; uint32_t reserved; };
struct load_command { uint32_t cmd, cmdsize; };
struct segment_command_64 {
    uint32_t cmd, cmdsize;
    char segname[16];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    vm_prot_t maxprot, initprot;
    uint32_t nsects, flags;
};
struct section_64 {
    char sectname[16], segname[16];
    uint64_t addr, size;
    uint32_t offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3;
};
struct linkedit_data_command { uint32_t cmd, cmdsize, dataoff, datasize; };
struct data_in_code_entry { uint32_t offset; uint16_t length, kind; };
typedef struct { const char *dli_fname; void *dli_fbase; } Dl_info;

struct fixture_image {
    struct mach_header_64 header;
    struct segment_command_64 text;
    struct section_64 sections[5];
    struct segment_command_64 data;
    struct section_64 data_section;
    struct segment_command_64 linkedit;
    struct linkedit_data_command data_code;
    struct data_in_code_entry dice[1];
    uint32_t words[6];
};

static const intptr_t slide = 0x4000;
static const struct mach_header *shdw_svc_own_image = NULL;
static struct fixture_image self_image, app_image;
#define self_header self_image.header.prefix
#define app_header app_image.header.prefix
static const struct mach_header *images[2];
static const char *paths[2];
static uint32_t image_count;
static int image_count_calls, registrations, preexisting_scans;
static const struct mach_header *main_header_override;
static const struct mach_header *replay_header;
static int dladdr_ok;
static const struct mach_header *dladdr_header;
static _Atomic BOOL shdw_svc_jit_transitions_enabled;
static BOOL shdw_svc_replaying_images = NO;
static const void *shared_cache_base;
static size_t shared_cache_length;

static uint32_t _dyld_image_count(void) {
    image_count_calls++;
    return image_count;
}

static const struct mach_header *_dyld_get_image_header(uint32_t index) {
    if(index == 0 && main_header_override) return main_header_override;
    return images[index];
}

static const char *_dyld_get_image_name(uint32_t index) {
    return index < image_count ? paths[index] : NULL;
}

static const void *_dyld_get_shared_cache_range(size_t *length) {
    if(length) *length = shared_cache_length;
    return shared_cache_base;
}

static BOOL shdw_is_shadow_runtime_image(const char *path) {
    return path && strstr(path, "ShadowCore") != NULL;
}

static BOOL shdw_svc_skip_image(const struct mach_header *mh, const char *path,
                                BOOL replaying);

static void shdw_svc_patch_memory(uintptr_t addr, size_t size,
                                  const struct data_in_code_entry *data,
                                  size_t data_count, uintptr_t data_origin,
                                  const char *path) {
    (void)path;
    uint32_t *words = (uint32_t *)addr;
    for(size_t i = 0; i < size / sizeof(*words); i++) {
        uintptr_t site = addr + i * sizeof(*words);
        int in_data = 0;
        for(size_t j = 0; data && j < data_count; j++) {
            uint64_t start = data_origin + data[j].offset;
            uint64_t end = start + data[j].length;
            if(site >= start && site < end) in_data = 1;
        }
        if(!in_data && words[i] == SVC) words[i] = BRANCH;
    }
    (void)data_count;
}

static void shdw_svc_scan_preexisting(void) {
    preexisting_scans++;
}

static int dladdr(const void *address, Dl_info *info) {
    (void)address;
    if(!dladdr_ok) return 0;
    info->dli_fbase = (void *)dladdr_header;
    return 1;
}

static void shdw_svc_image_add(const struct mach_header *mh, intptr_t slide);
static void _dyld_register_func_for_add_image(
    void (*callback)(const struct mach_header *, intptr_t)) {
    registrations++;
    callback(replay_header, slide);
}

static void set_image(const struct mach_header *mh, const char *path) {
    image_count = 1;
    images[0] = mh;
    paths[0] = path;
}

static void set_app_image(const struct mach_header *mh, const char *path) {
    image_count = 2;
    images[0] = &self_header;
    paths[0] = "/bundle/App.app/PlugIns/Ext.appex/Ext";
    images[1] = mh;
    paths[1] = path;
}

struct main_dylib_fixture {
    struct mach_header_64 header;
    uint32_t cmd, cmdsize, name_offset, timestamp;
    uint32_t current_version, compatibility_version;
    char name[96];
};

static struct main_dylib_fixture main_dylib_load;

static void set_main_dependency(const char *name) {
    (void)memset(&main_dylib_load, 0, sizeof(main_dylib_load));
    main_dylib_load.header.prefix.magic = MH_MAGIC_64;
    main_dylib_load.header.prefix.cputype = CPU_TYPE_ARM64;
    main_dylib_load.header.prefix.ncmds = 1;
    main_dylib_load.cmd = 0x0c;  // LC_LOAD_DYLIB
    main_dylib_load.name_offset = 24;
    size_t length = strlen(name);
    if(length >= sizeof(main_dylib_load.name)) length = sizeof(main_dylib_load.name) - 1;
    memcpy(main_dylib_load.name, name, length);
    main_dylib_load.name[length] = '\0';
    main_dylib_load.cmdsize = 24 + (uint32_t)length + 1;
    main_dylib_load.header.prefix.sizeofcmds = main_dylib_load.cmdsize;
    main_header_override = &main_dylib_load.header.prefix;
}
'''

suffix = r'''
static void init_image(struct fixture_image *image) {
    const uint64_t base = (uintptr_t)image - slide;
    const uint64_t word_base = (uintptr_t)&image->words[0] - slide;
    (void)memset(image, 0, sizeof(*image));
    image->header.prefix = (struct mach_header){
        .magic = MH_MAGIC_64, .cputype = CPU_TYPE_ARM64, .ncmds = 4,
        .sizeofcmds = offsetof(struct fixture_image, dice) - sizeof(image->header),
    };
    uint64_t text_size = offsetof(struct fixture_image, words) + 5 * sizeof(uint32_t);
    image->text = (struct segment_command_64){
        .cmd = LC_SEGMENT_64, .cmdsize = sizeof(image->text) + sizeof(image->sections),
        .segname = "__TEXT", .vmaddr = base, .vmsize = text_size, .filesize = text_size,
        .initprot = VM_PROT_READ | VM_PROT_EXECUTE, .nsects = 5,
    };
    image->sections[0] = (struct section_64){
        .addr = word_base, .size = sizeof(uint32_t),
        .flags = S_ATTR_PURE_INSTRUCTIONS,
    };
    image->sections[1] = (struct section_64){
        .addr = word_base + sizeof(uint32_t), .size = sizeof(uint32_t), .flags = 0,
    };
    image->sections[2] = (struct section_64){
        .addr = word_base + 2 * sizeof(uint32_t), .size = 2 * sizeof(uint32_t),
        .flags = S_ATTR_SOME_INSTRUCTIONS,
    };
    image->sections[3] = (struct section_64){
        .addr = word_base + 4 * sizeof(uint32_t), .size = sizeof(uint32_t),
        .flags = S_ATTR_PURE_INSTRUCTIONS,
    };
    image->sections[4] = (struct section_64){
        .addr = word_base + 5 * sizeof(uint32_t), .size = sizeof(uint32_t),
        .flags = S_ATTR_PURE_INSTRUCTIONS,
    };
    image->data = (struct segment_command_64){
        .cmd = LC_SEGMENT_64, .cmdsize = sizeof(image->data) + sizeof(image->data_section),
        .segname = "__DATA", .vmaddr = word_base + 5 * sizeof(uint32_t),
        .vmsize = sizeof(uint32_t), .filesize = sizeof(uint32_t),
        .initprot = VM_PROT_READ, .nsects = 1,
    };
    image->data_section = image->sections[4];
    image->linkedit = (struct segment_command_64){
        .cmd = LC_SEGMENT_64, .cmdsize = sizeof(image->linkedit), .segname = "__LINKEDIT",
        .vmaddr = (uint64_t)((uintptr_t)&image->dice - slide),
        .vmsize = sizeof(image->dice), .fileoff = offsetof(struct fixture_image, dice),
        .filesize = sizeof(image->dice), .initprot = VM_PROT_READ,
    };
    image->data_code = (struct linkedit_data_command){
        .cmd = LC_DATA_IN_CODE, .cmdsize = sizeof(struct linkedit_data_command),
        .dataoff = offsetof(struct fixture_image, dice),
        .datasize = sizeof(image->dice),
    };
    image->dice[0] = (struct data_in_code_entry){
        .offset = offsetof(struct fixture_image, words) + 2 * sizeof(uint32_t),
        .length = sizeof(uint32_t), .kind = DICE_KIND_DATA,
    };
    for(size_t i = 0; i < sizeof(image->words) / sizeof(image->words[0]); i++) {
        image->words[i] = SVC;
    }
}

int main(void) {
    init_image(&self_image);
    init_image(&app_image);
    assert(shdw_svc_addr_in_data((uintptr_t)&app_image.words[2], app_image.dice,
                                1, (uintptr_t)&app_image.header));
    assert(!shdw_svc_addr_in_data((uintptr_t)&app_image.words[3], app_image.dice,
                                  1, (uintptr_t)&app_image.header));
    set_image(&self_header, "/bundle/ShadowCore.dylib");
    replay_header = &self_header;

    /* Resolve failure must not register a replay callback or scan anything. */
    dladdr_ok = 0;
    shdw_svc_patch_install();
    assert(registrations == 0);
    assert(image_count_calls == 0);
    assert(self_image.words[0] == SVC);
    assert(preexisting_scans == 0);
    assert(shdw_svc_own_image == NULL);

    /* A resolved self header is excluded before image/path admission.
       Pre-existing executable regions are snapshotted after image replay. */
    dladdr_ok = 1;
    dladdr_header = &self_header;
    shdw_svc_patch_install();
    assert(registrations == 1);
    assert(shdw_svc_own_image == &self_header);
    assert(image_count_calls == 0);
    assert(self_image.words[0] == SVC);
    assert(preexisting_scans == 1);
    assert(shdw_svc_jit_transitions_enabled == YES);

    /* Defensive callback behavior is safe even if identity becomes unavailable. */
    shdw_svc_own_image = NULL;
    shdw_svc_image_add(&self_header, slide);
    assert(image_count_calls == 0);
    assert(self_image.words[0] == SVC);

    /* A pre-existing image in the app bundle remains admitted during replay. */
    shdw_svc_own_image = &self_header;
    shdw_svc_replaying_images = YES;
    set_app_image(&app_header, "/bundle/App.app/Frameworks/Detector.dylib");
    shdw_svc_image_add(&app_header, slide);
    assert(image_count_calls > 0);
    assert(app_image.words[0] == BRANCH && app_image.words[3] == BRANCH);
    assert(app_image.words[4] == BRANCH);
    assert(app_image.words[1] == SVC && app_image.words[2] == SVC);
    assert(app_image.words[5] == SVC);

    /* A new standalone detector image is admitted regardless of filesystem
       location, including jailbreak Library/Frameworks paths. */
    init_image(&app_image);
    shdw_svc_replaying_images = NO;
    set_app_image(&app_header, "/var/jb/Library/Frameworks/Detector.dylib");
    shdw_svc_image_add(&app_header, slide);
    assert(app_image.words[0] == BRANCH);

    /* A pre-existing standalone image is launch-chain/platform code. */
    init_image(&app_image);
    shdw_svc_replaying_images = YES;
    set_app_image(&app_header, "/var/jb/Library/Frameworks/Detector.dylib");
    shdw_svc_image_add(&app_header, slide);
    assert(app_image.words[0] == SVC);

    /* A pre-existing standalone image declared by the main executable is
       detector code and remains admitted during replay. */
    init_image(&app_image);
    shdw_svc_replaying_images = YES;
    set_main_dependency("/var/jb/Library/Frameworks/Detector.dylib");
    set_app_image(&app_header, "/var/jb/Library/Frameworks/Detector.dylib");
    shdw_svc_image_add(&app_header, slide);
    main_header_override = NULL;
    assert(app_image.words[0] == BRANCH);

    /* Shared-cache image headers are skipped even when newly registered. */
    init_image(&app_image);
    shdw_svc_replaying_images = NO;
    shared_cache_base = &app_header;
    shared_cache_length = 1;
    set_app_image(&app_header, "/var/jb/Library/Frameworks/Detector.dylib");
    shdw_svc_image_add(&app_header, slide);
    shared_cache_base = NULL;
    shared_cache_length = 0;
    assert(app_image.words[0] == SVC);

    /* Shadow runtime images remain excluded by identity. */
    init_image(&app_image);
    set_app_image(&app_header, "/var/jb/Library/Frameworks/ShadowCore.dylib");
    shdw_svc_image_add(&app_header, slide);
    assert(app_image.words[0] == SVC);

    /* A pathless new image still reaches the scanner. */
    init_image(&app_image);
    set_image(&app_header, NULL);
    shdw_svc_image_add(&app_header, slide);
    assert(app_image.words[0] == BRANCH);

    init_image(&app_image);
    app_image.header.prefix.ncmds = 3;  // no LC_DATA_IN_CODE
    shdw_svc_patch_image(&app_header, slide, "/bundle/Detector.dylib");
    assert(app_image.words[0] == BRANCH && app_image.words[3] == SVC);
    assert(app_image.words[4] == BRANCH && app_image.words[2] == SVC);

    init_image(&app_image);
    app_image.data_code.datasize = 7;  // malformed metadata
    shdw_svc_patch_image(&app_header, slide, "/bundle/Detector.dylib");
    assert(app_image.words[0] == BRANCH && app_image.words[3] == SVC);

    init_image(&app_image);
    app_image.data_code.datasize = 0;  // empty table must not enable SOME-only scans
    shdw_svc_patch_image(&app_header, slide, "/bundle/Detector.dylib");
    assert(app_image.words[0] == BRANCH && app_image.words[4] == BRANCH);
    assert(app_image.words[3] == SVC);

    init_image(&app_image);
    app_image.text.nsects++;
    shdw_svc_patch_image(&app_header, slide, "/bundle/Detector.dylib");
    assert(app_image.words[0] == SVC);
    app_image.text.nsects--;
    app_header.sizeofcmds = app_image.text.cmdsize - 8;
    shdw_svc_patch_image(&app_header, slide, "/bundle/Detector.dylib");
    assert(app_image.words[0] == SVC);

    puts("verify-svc-self-image: scanner admission and data-in-code checks passed");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="shadow-svc-self-image-") as tmp:
    test = Path(tmp) / "test.c"
    executable = Path(tmp) / "test"
    test.write_text("\n".join([prefix, shared_cache, prog_header, prog_path,
                               path_in_bundle, path_basename, dependency_match,
                               declared_by_main, skip, addr_in_data, data_in_code,
                               patch_image, callback, install, suffix]))
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
        str(test), "-o", str(executable),
    ], check=True)
    subprocess.run([str(executable)], check=True)
