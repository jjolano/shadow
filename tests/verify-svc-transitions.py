"""Exercise protection-transition range normalization, multi-region walking,
and file-backed sharing admission with host VM-region doubles."""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_common import brace_body


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/ShadowCore.dylib/hooks/Universal/svc_patch.x"
source = SOURCE.read_text()

normalize_range = brace_body(
    source, "static BOOL shdw_svc_jit_normalize_range(")
file_backed_private = brace_body(
    source, "static BOOL shdw_svc_file_backed_is_private(")
probe_region = brace_body(
    source, "static BOOL shdw_svc_jit_probe_region(")
decision = brace_body(
    source, "static shdw_svc_jit_decision_t shdw_svc_jit_protect_decision(")
protect_before = brace_body(
    source,
    "shdw_svc_jit_transition_t shdw_svc_jit_protect_before(void *address, size_t size,")
protect_after = brace_body(
    source,
    "void shdw_svc_jit_protect_after(void *address, size_t size,")
region_type = re.search(
    r"typedef struct \{[^}]*\} shdw_svc_jit_region_t;",
    source, re.S).group(0)
decision_type = re.search(
    r"typedef enum \{[^}]*\} shdw_svc_jit_decision_t;",
    source, re.S).group(0)

assert "shdw_svc_jit_probe_region(" in protect_before
assert "shdw_svc_jit_probe_region(" in protect_after
assert "while(cursor < range_end)" in protect_before
assert "while(cursor < range_end)" in protect_after

PRELUDE = r"""
#include <assert.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int BOOL;
#define YES 1
#define NO 0
#define TRUE 1
#define FALSE 0
typedef uintptr_t vm_address_t;
typedef size_t vm_size_t;
typedef int vm_prot_t;
typedef uint32_t mach_port_t;
typedef uint32_t mach_msg_type_number_t;
typedef int kern_return_t;

#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define MACH_PORT_NULL 0
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define VM_REGION_BASIC_INFO_64 1
#define VM_REGION_EXTENDED_INFO 2
#define VM_REGION_BASIC_INFO_COUNT_64 1
#define VM_REGION_EXTENDED_INFO_COUNT 1
#define SM_COW 1
#define SM_PRIVATE 2
#define SM_SHARED 4

typedef struct {
    vm_prot_t protection;
} vm_region_basic_info_data_64_t;

typedef struct {
    vm_prot_t protection;
    unsigned char share_mode;
} vm_region_extended_info_data_t;

typedef void* vm_region_info_t;

__REGION_TYPE__

__DECISION_TYPE__

typedef struct {
    uintptr_t base;
    size_t size;
    vm_prot_t protection;
    BOOL anonymous;
    unsigned char share_mode;
    BOOL has_site;
} mock_region_t;

static mock_region_t g_regions[8];
static size_t g_region_count;

static uintptr_t g_image_base;
static size_t g_image_size;
static uintptr_t g_shared_base;
static size_t g_shared_size;

static mach_port_t g_fake_object;

static mach_port_t mach_task_self(void) { return 1; }
static size_t shdw_svc_page_size(void) { return 0x1000; }

static void shdw_svc_dispose_object(mach_port_t* object_name) {
    if(object_name) {
        *object_name = MACH_PORT_NULL;
    }
}

static BOOL shdw_svc_range_overlaps_image(uintptr_t addr, size_t size) {
    if(!g_image_size || !size || addr > UINTPTR_MAX - size) return NO;
    uintptr_t end = addr + size;
    return addr < g_image_base + g_image_size && end > g_image_base;
}

static BOOL shdw_svc_range_overlaps_island(uintptr_t addr, size_t size) {
    (void)addr;
    (void)size;
    return NO;
}

static BOOL shdw_svc_range_in_shared_cache(uintptr_t addr, size_t size) {
    if(!g_shared_size || !size || addr > UINTPTR_MAX - size) return NO;
    uintptr_t end = addr + size;
    return addr < g_shared_base + g_shared_size && end > g_shared_base;
}

static mock_region_t* find_region(uintptr_t address) {
    for(size_t i = 0; i < g_region_count; i++) {
        mock_region_t* r = &g_regions[i];
        if(address >= r->base && address - r->base < r->size) return r;
    }
    return NULL;
}

static kern_return_t vm_region_64(mach_port_t task, vm_address_t* address,
                                  vm_size_t* size, int flavor, void* info,
                                  mach_msg_type_number_t* count,
                                  mach_port_t* object_name) {
    (void)task;
    (void)count;
    mock_region_t* r = find_region(*address);
    if(!r) return KERN_INVALID_ADDRESS;

    *address = (vm_address_t)r->base;
    *size = (vm_size_t)r->size;
    *object_name = r->anonymous ? MACH_PORT_NULL : g_fake_object;

    if(flavor == VM_REGION_EXTENDED_INFO) {
        vm_region_extended_info_data_t* extended =
            (vm_region_extended_info_data_t*)info;
        memset(extended, 0, sizeof(*extended));
        extended->protection = r->protection;
        extended->share_mode = r->share_mode;
    } else {
        vm_region_basic_info_data_64_t* basic =
            (vm_region_basic_info_data_64_t*)info;
        memset(basic, 0, sizeof(*basic));
        basic->protection = r->protection;
    }
    return KERN_SUCCESS;
}

__NORMALIZE_RANGE__

__FILE_BACKED_PRIVATE__

static uintptr_t g_tracked[8];
static size_t g_tracked_count;
static void shdw_svc_jit_track_range(void* address, size_t size) {
    (void)size;
    if(g_tracked_count < 8) {
        g_tracked[g_tracked_count++] = (uintptr_t)address;
    }
}

__PROBE_REGION__

typedef enum {
    SHDW_SVC_PREFLIGHT_NONE = 0,
    SHDW_SVC_PREFLIGHT_HIT,
    SHDW_SVC_PREFLIGHT_FAULT
} shdw_svc_preflight_result_t;

static shdw_svc_preflight_result_t shdw_svc_preflight_has_site(
    uintptr_t address, size_t size) {
    mock_region_t* r = find_region(address);
    if(!r || size == 0) return SHDW_SVC_PREFLIGHT_FAULT;
    return r->has_site ? SHDW_SVC_PREFLIGHT_HIT : SHDW_SVC_PREFLIGHT_NONE;
}

static _Atomic unsigned int shdw_svc_jit_skipped;
static _Atomic BOOL g_transitions_enabled = YES;
static BOOL shdw_svc_jit_transitions_ready(void) {
    return atomic_load_explicit(&g_transitions_enabled, memory_order_acquire);
}

__DECISION__

typedef enum {
    SHDW_SVC_JIT_TRANSITION_NONE = 0,
    SHDW_SVC_JIT_TRANSITION_SCAN_AFTER,
} shdw_svc_jit_transition_t;

typedef struct {
    uintptr_t addr;
    size_t size;
    uintptr_t base;
    size_t region_size;
    vm_prot_t protection;
    BOOL pre_publish;
} mock_patch_t;

static mock_patch_t g_patches[16];
static size_t g_patch_count;

static void shdw_svc_patch_jit_chunk(uintptr_t addr, size_t size,
                                     uintptr_t base, size_t region_size,
                                     vm_prot_t protection, BOOL pre_publish) {
    assert(g_patch_count < 16);
    g_patches[g_patch_count++] = (mock_patch_t){
        addr, size, base, region_size, protection, pre_publish
    };
}

__PROTECT_BEFORE__

__PROTECT_AFTER__
"""

TESTS = r"""
static void reset_mock(void) {
    memset(g_regions, 0, sizeof(g_regions));
    g_region_count = 0;
    g_image_base = 0;
    g_image_size = 0;
    g_shared_base = 0;
    g_shared_size = 0;
    g_tracked_count = 0;
    g_patch_count = 0;
    atomic_store(&shdw_svc_jit_skipped, 0);
    atomic_store(&g_transitions_enabled, YES);
    g_fake_object = 42;
}

static mock_region_t* add_region(uintptr_t base, size_t size, vm_prot_t prot,
                                 BOOL anonymous, unsigned char share_mode,
                                 BOOL has_site) {
    assert(g_region_count < 8);
    mock_region_t* r = &g_regions[g_region_count++];
    *r = (mock_region_t){base, size, prot, anonymous, share_mode, has_site};
    return r;
}

static void test_normalize_range(void) {
    uintptr_t start = 0, end = 0;

    assert(shdw_svc_jit_normalize_range((void*)0x1000, 1, &start, &end) == YES);
    assert(start == 0x1000 && end == 0x2000);
    assert(shdw_svc_jit_normalize_range((void*)0x1000, 0x1000, &start, &end) == YES);
    assert(start == 0x1000 && end == 0x2000);
    assert(shdw_svc_jit_normalize_range((void*)0x1000, 0x1001, &start, &end) == YES);
    assert(start == 0x1000 && end == 0x3000);
    assert(shdw_svc_jit_normalize_range((void*)0x1234, 0x1000, &start, &end) == NO);
    assert(shdw_svc_jit_normalize_range((void*)0x1000, 0, &start, &end) == NO);
    assert(shdw_svc_jit_normalize_range(NULL, 0x1000, &start, &end) == NO);
    assert(shdw_svc_jit_normalize_range((void*)(UINTPTR_MAX - 0x10), 0x100,
                                        &start, &end) == NO);
}

static void test_multiregion_and_nonpage_size(void) {
    reset_mock();
    add_region(0x10000, 0x1000, VM_PROT_READ | VM_PROT_WRITE, YES, 0, YES);
    add_region(0x11000, 0x2000, VM_PROT_READ, YES, 0, YES);
    add_region(0x13000, 0x1000, VM_PROT_READ, YES, 0, YES);

    shdw_svc_jit_transition_t t =
        shdw_svc_jit_protect_before((void*)0x10000, 0x3005,
                                    VM_PROT_READ | VM_PROT_EXECUTE);
    assert(t == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER);
    assert(g_patch_count == 1);
    assert(g_patches[0].addr == 0x10000);
    assert(g_patches[0].size == 0x1000);
    assert(g_patches[0].pre_publish == YES);
    assert(g_tracked_count == 0);

    for(size_t i = 0; i < g_region_count; i++) {
        g_regions[i].protection = VM_PROT_READ | VM_PROT_EXECUTE;
    }

    g_patch_count = 0;
    shdw_svc_jit_protect_after((void*)0x10000, 0x3005,
                               VM_PROT_READ | VM_PROT_EXECUTE);
    assert(g_patch_count == 3);
    assert(g_patches[0].addr == 0x10000 && g_patches[0].size == 0x1000);
    assert(g_patches[1].addr == 0x11000 && g_patches[1].size == 0x2000);
    assert(g_patches[2].addr == 0x13000 && g_patches[2].size == 0x1000);
    assert(g_patches[0].pre_publish == NO);
    assert(g_tracked_count == 3);

    /* A non-page-multiple single-page transition scans the rounded page. */
    reset_mock();
    add_region(0x20000, 0x1000, VM_PROT_READ | VM_PROT_WRITE, YES, 0, YES);
    t = shdw_svc_jit_protect_before((void*)0x20000, 4,
                                    VM_PROT_READ | VM_PROT_EXECUTE);
    assert(t == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER);
    assert(g_patch_count == 1 && g_patches[0].size == 0x1000);
}

static void test_rejected_region_skipped(void) {
    reset_mock();
    g_image_base = 0x30000;
    g_image_size = 0x1000;
    add_region(0x30000, 0x1000, VM_PROT_READ | VM_PROT_EXECUTE | VM_PROT_WRITE,
               YES, 0, YES);
    add_region(0x31000, 0x1000, VM_PROT_READ | VM_PROT_WRITE, YES, 0, YES);

    shdw_svc_jit_transition_t t =
        shdw_svc_jit_protect_before((void*)0x30000, 0x2000,
                                    VM_PROT_READ | VM_PROT_EXECUTE);
    assert(t == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER);
    assert(g_patch_count == 1 && g_patches[0].addr == 0x31000);

    g_regions[1].protection = VM_PROT_READ | VM_PROT_EXECUTE;
    g_patch_count = 0;
    shdw_svc_jit_protect_after((void*)0x30000, 0x2000,
                               VM_PROT_READ | VM_PROT_EXECUTE);
    assert(g_patch_count == 1 && g_patches[0].addr == 0x31000);
}

static void test_private_and_shared_file_mappings(void) {
    /* Private file-backed RWX is admitted and patched after publication. */
    reset_mock();
    add_region(0x40000, 0x1000,
               VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
               NO, SM_COW, YES);
    assert(shdw_svc_file_backed_is_private(0x40000, 0x1000) == YES);
    shdw_svc_jit_transition_t t =
        shdw_svc_jit_protect_before((void*)0x40000, 0x1000,
                                    VM_PROT_READ | VM_PROT_EXECUTE);
    assert(t == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER);
    assert(g_patch_count == 0);
    shdw_svc_jit_protect_after((void*)0x40000, 0x1000,
                               VM_PROT_READ | VM_PROT_EXECUTE);
    assert(g_patch_count == 1 && g_patches[0].addr == 0x40000);

    /* Shared RW -> RX still returns SCAN_AFTER; chunk rejects writable
       shared mappings and accepts the post-transition read-only mapping. */
    reset_mock();
    add_region(0x50000, 0x1000, VM_PROT_READ | VM_PROT_WRITE,
               NO, SM_SHARED, YES);
    assert(shdw_svc_file_backed_is_private(0x50000, 0x1000) == NO);
    t = shdw_svc_jit_protect_before((void*)0x50000, 0x1000,
                                    VM_PROT_READ | VM_PROT_EXECUTE);
    assert(t == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER);
    assert(g_patch_count == 0);
    g_regions[0].protection = VM_PROT_READ | VM_PROT_EXECUTE;
    shdw_svc_jit_protect_after((void*)0x50000, 0x1000,
                               VM_PROT_READ | VM_PROT_EXECUTE);
    assert(g_patch_count == 1 && g_patches[0].addr == 0x50000);

    /* A read-only shared file mapping is still patched via COW. */
    reset_mock();
    add_region(0x60000, 0x1000, VM_PROT_READ | VM_PROT_EXECUTE,
               NO, SM_SHARED, YES);
    shdw_svc_jit_protect_after((void*)0x60000, 0x1000,
                               VM_PROT_READ | VM_PROT_EXECUTE);
    assert(g_patch_count == 1 && g_patches[0].addr == 0x60000);
    assert(g_tracked_count == 0);
}

int main(void) {
    test_normalize_range();
    test_multiregion_and_nonpage_size();
    test_rejected_region_skipped();
    test_private_and_shared_file_mappings();
    puts("verify-svc-transitions: range, region-walk and sharing checks passed");
    return 0;
}
"""

harness = (
    PRELUDE.replace("__REGION_TYPE__", region_type)
    .replace("__DECISION_TYPE__", decision_type)
    .replace("__NORMALIZE_RANGE__", normalize_range)
    .replace("__FILE_BACKED_PRIVATE__", file_backed_private)
    .replace("__PROBE_REGION__", probe_region)
    .replace("__DECISION__", decision)
    .replace("__PROTECT_BEFORE__", protect_before)
    .replace("__PROTECT_AFTER__", protect_after)
    + "\n"
    + TESTS
)

with tempfile.TemporaryDirectory(prefix="shadow-svc-transitions-") as tmp:
    test = Path(tmp) / "test.c"
    executable = Path(tmp) / "test"
    test.write_text(harness)
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
        str(test), "-o", str(executable),
    ], check=True)
    subprocess.run([str(executable)], check=True)
