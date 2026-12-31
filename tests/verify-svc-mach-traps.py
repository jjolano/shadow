"""Exercise the raw Mach VM trap emulation helpers with host VM doubles."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_common import brace_body


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/ShadowCore.dylib/hooks/Universal/svc_patch.x"
source = SOURCE.read_text()

helpers = "\n\n".join(
    brace_body(source, signature)
    for signature in (
        "static int shdw_svc_raw_mach_vm_map(",
        "static int shdw_svc_raw_mach_vm_protect(",
        "static int shdw_svc_raw_mach_vm_deallocate(",
    )
)

PRELUDE = r"""
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int BOOL;
#define YES 1
#define NO 0
#define TRUE 1
#define FALSE 0
typedef uint32_t mach_port_name_t;
typedef uint32_t task_t;
typedef uint32_t vm_map_t;
typedef uint32_t mem_entry_name_port_t;
typedef uint32_t vm_inherit_t;
typedef uint64_t mach_vm_address_t;
typedef uint64_t mach_vm_size_t;
typedef uint64_t mach_vm_offset_t;
typedef uint64_t memory_object_offset_t;
typedef int kern_return_t;
typedef int boolean_t;
typedef uint32_t vm_prot_t;

#define MACH_PORT_NULL 0
#define KERN_SUCCESS 0
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_PROTECTION_FAILURE 6
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define VM_PROT_ALL 7
#define VM_INHERIT_DEFAULT 2

typedef enum {
    SHDW_SVC_JIT_TRANSITION_NONE = 0,
    SHDW_SVC_JIT_TRANSITION_SCAN_AFTER,
} shdw_svc_jit_transition_t;

static mach_port_name_t mach_task_self(void) { return 7; }

static int g_enter_calls;
static int g_leave_calls;
static int g_depth;
BOOL shdw_svc_jit_dispatch_enter(void) {
    g_enter_calls++;
    g_depth++;
    return g_depth == 1 ? YES : NO;
}
void shdw_svc_jit_dispatch_leave(void) {
    g_leave_calls++;
    assert(g_depth > 0);
    g_depth--;
}

static size_t shdw_svc_raw_page_round(size_t size) {
    const size_t page = 0x4000;
    if(!size || size > SIZE_MAX - (page - 1)) return 0;
    return (size + page - 1) & ~(page - 1);
}

static kern_return_t g_guard_result;
static int g_guard_calls;
static mach_port_name_t g_guard_task;
static uint64_t g_guard_address;
static uint64_t g_guard_size;
static boolean_t g_guard_maximum;
static vm_prot_t g_guard_protection;
kern_return_t shdw_import_slot_guard(BOOL external, task_t task,
                                     uint64_t address, uint64_t size,
                                     boolean_t setMaximum, vm_prot_t protection) {
    assert(external == YES);
    g_guard_calls++;
    g_guard_task = task;
    g_guard_address = address;
    g_guard_size = size;
    g_guard_maximum = setMaximum;
    g_guard_protection = protection;
    return g_guard_result;
}

static shdw_svc_jit_transition_t g_before_result;
static int g_before_calls;
static void *g_before_address;
static size_t g_before_size;
static vm_prot_t g_before_protection;
shdw_svc_jit_transition_t shdw_svc_jit_protect_before(void *address,
                                                      size_t size,
                                                      vm_prot_t protection) {
    g_before_calls++;
    g_before_address = address;
    g_before_size = size;
    g_before_protection = protection;
    return g_before_result;
}

static int g_after_calls;
static void *g_after_address;
static size_t g_after_size;
static vm_prot_t g_after_protection;
void shdw_svc_jit_protect_after(void *address, size_t size,
                                vm_prot_t protection) {
    g_after_calls++;
    g_after_address = address;
    g_after_size = size;
    g_after_protection = protection;
}

static int g_untrack_calls;
static void *g_untrack_address;
static size_t g_untrack_size;
void shdw_svc_jit_untrack_range(void *address, size_t size) {
    g_untrack_calls++;
    g_untrack_address = address;
    g_untrack_size = size;
}

static kern_return_t g_map_result;
static int g_map_calls;
static vm_map_t g_map_target;
static mach_vm_address_t g_map_address;
static mach_vm_size_t g_map_size;
static mach_vm_offset_t g_map_mask;
static int g_map_flags;
static mem_entry_name_port_t g_map_object;
static memory_object_offset_t g_map_offset;
static boolean_t g_map_copy;
static vm_prot_t g_map_cur;
static vm_prot_t g_map_max;
static vm_inherit_t g_map_inherit;
kern_return_t mach_vm_map(vm_map_t target_task, mach_vm_address_t *address,
                          mach_vm_size_t size, mach_vm_offset_t mask,
                          int flags, mem_entry_name_port_t object,
                          memory_object_offset_t offset, boolean_t copy,
                          vm_prot_t cur_protection, vm_prot_t max_protection,
                          vm_inherit_t inheritance) {
    g_map_calls++;
    g_map_target = target_task;
    g_map_address = 0x12345;
    g_map_size = size;
    g_map_mask = mask;
    g_map_flags = flags;
    g_map_object = object;
    g_map_offset = offset;
    g_map_copy = copy;
    g_map_cur = cur_protection;
    g_map_max = max_protection;
    g_map_inherit = inheritance;
    if(g_map_result == KERN_SUCCESS && address) *address = g_map_address;
    return g_map_result;
}

static kern_return_t g_protect_result;
static int g_protect_calls;
static vm_map_t g_protect_task;
static mach_vm_address_t g_protect_address;
static mach_vm_size_t g_protect_size;
static boolean_t g_protect_maximum;
static vm_prot_t g_protect_protection;
kern_return_t mach_vm_protect(vm_map_t target_task,
                              mach_vm_address_t address, mach_vm_size_t size,
                              boolean_t set_maximum, vm_prot_t protection) {
    g_protect_calls++;
    g_protect_task = target_task;
    g_protect_address = address;
    g_protect_size = size;
    g_protect_maximum = set_maximum;
    g_protect_protection = protection;
    return g_protect_result;
}

static kern_return_t g_deallocate_result;
static int g_deallocate_calls;
static vm_map_t g_deallocate_task;
static mach_vm_address_t g_deallocate_address;
static mach_vm_size_t g_deallocate_size;
kern_return_t mach_vm_deallocate(vm_map_t target_task,
                                 mach_vm_address_t address,
                                 mach_vm_size_t size) {
    g_deallocate_calls++;
    g_deallocate_task = target_task;
    g_deallocate_address = address;
    g_deallocate_size = size;
    return g_deallocate_result;
}
"""

TESTS = r"""
static void reset_counts(void) {
    g_enter_calls = g_leave_calls = g_depth = 0;
    g_guard_calls = g_before_calls = g_after_calls = g_untrack_calls = 0;
    g_map_calls = g_protect_calls = g_deallocate_calls = 0;
    g_guard_result = KERN_SUCCESS;
    g_before_result = SHDW_SVC_JIT_TRANSITION_NONE;
    g_map_result = KERN_SUCCESS;
    g_protect_result = KERN_SUCCESS;
    g_deallocate_result = KERN_SUCCESS;
    errno = 77;
}

static void test_map(void) {
    uint64_t saved[6];
    mach_vm_address_t out = 0;
    reset_counts();
    saved[0] = 7;
    saved[1] = (uint64_t)(uintptr_t)&out;
    saved[2] = 0x1000;
    saved[3] = 0x4000;
    saved[4] = 0x123;
    saved[5] = VM_PROT_READ | VM_PROT_EXECUTE;
    assert(shdw_svc_raw_mach_vm_map(saved) == -2);
    assert(saved[0] == KERN_SUCCESS);
    assert(out == 0x12345 && errno == 77);
    assert(g_map_calls == 1 && g_map_target == 7 && g_map_size == 0x1000 &&
           g_map_mask == 0x4000 && g_map_flags == 0x123 &&
           g_map_object == MACH_PORT_NULL && g_map_offset == 0 &&
           g_map_copy == FALSE && g_map_cur == (VM_PROT_READ | VM_PROT_EXECUTE) &&
           g_map_max == VM_PROT_ALL && g_map_inherit == VM_INHERIT_DEFAULT);
    assert(g_after_calls == 1 && g_after_address == (void *)0x12345 &&
           g_after_size == 0x4000 &&
           g_after_protection == (VM_PROT_READ | VM_PROT_EXECUTE));

    /* Non-executable mappings and other tasks never scan. */
    reset_counts();
    saved[0] = 7;
    saved[5] = VM_PROT_READ | VM_PROT_WRITE;
    assert(shdw_svc_raw_mach_vm_map(saved) == -2);
    assert(g_map_calls == 1 && g_map_target == 7 && g_after_calls == 0);

    reset_counts();
    saved[0] = 8;
    saved[5] = VM_PROT_READ | VM_PROT_EXECUTE;
    assert(shdw_svc_raw_mach_vm_map(saved) == -2);
    assert(g_after_calls == 0);

    /* Kernel failure is returned even if the mapping address is unchanged. */
    reset_counts();
    saved[0] = 7;
    g_map_result = KERN_INVALID_ARGUMENT;
    assert(shdw_svc_raw_mach_vm_map(saved) == -2);
    assert(saved[0] == KERN_INVALID_ARGUMENT && g_after_calls == 0);
}

static void test_protect(void) {
    uint64_t saved[5];
    reset_counts();
    saved[0] = 7;
    saved[1] = 0x2000;
    saved[2] = 0x1000;
    saved[3] = FALSE;
    saved[4] = VM_PROT_READ | VM_PROT_EXECUTE;
    g_before_result = SHDW_SVC_JIT_TRANSITION_SCAN_AFTER;
    assert(shdw_svc_raw_mach_vm_protect(saved) == -2);
    assert(saved[0] == KERN_SUCCESS && errno == 77);
    assert(g_guard_calls == 1 && g_guard_task == 7 &&
           g_guard_address == 0x2000 && g_guard_size == 0x1000 &&
           g_guard_maximum == FALSE &&
           g_guard_protection == (VM_PROT_READ | VM_PROT_EXECUTE));
    assert(g_before_calls == 1 && g_before_address == (void *)0x2000 &&
           g_before_size == 0x1000 &&
           g_before_protection == (VM_PROT_READ | VM_PROT_EXECUTE));
    assert(g_protect_calls == 1 && g_protect_task == 7 &&
           g_protect_address == 0x2000 && g_protect_size == 0x1000 &&
           g_protect_maximum == FALSE &&
           g_protect_protection == (VM_PROT_READ | VM_PROT_EXECUTE));
    assert(g_after_calls == 1 && g_after_address == (void *)0x2000 &&
           g_after_size == 0x1000);
    assert(g_enter_calls == 1 && g_leave_calls == 1 && g_depth == 0);

    /* Guard refusal short-circuits the VM call and transition. */
    reset_counts();
    saved[0] = 7;
    g_guard_result = KERN_PROTECTION_FAILURE;
    g_before_result = SHDW_SVC_JIT_TRANSITION_SCAN_AFTER;
    assert(shdw_svc_raw_mach_vm_protect(saved) == -2);
    assert(saved[0] == KERN_PROTECTION_FAILURE);
    assert(g_guard_calls == 1 && g_guard_task == 7 &&
           g_before_calls == 0 && g_protect_calls == 0 && g_after_calls == 0);
    assert(g_enter_calls == 1 && g_leave_calls == 1 && g_depth == 0);

    /* Maximum-protection and foreign-task calls skip transition scans. */
    reset_counts();
    saved[0] = 7;
    saved[3] = TRUE;
    g_before_result = SHDW_SVC_JIT_TRANSITION_SCAN_AFTER;
    assert(shdw_svc_raw_mach_vm_protect(saved) == -2);
    assert(g_guard_task == 7 && g_protect_task == 7 &&
           g_guard_maximum == TRUE && g_protect_maximum == TRUE &&
           g_before_calls == 0 && g_protect_calls == 1 && g_after_calls == 0);

    reset_counts();
    saved[0] = 8;
    saved[3] = FALSE;
    assert(shdw_svc_raw_mach_vm_protect(saved) == -2);
    assert(g_guard_task == 8 && g_protect_task == 8 &&
           g_before_calls == 0 && g_protect_calls == 1 && g_after_calls == 0);

    /* Nested dispatch skips transitions but still forwards the trap. */
    reset_counts();
    saved[0] = 7;
    g_depth = 1;
    assert(shdw_svc_raw_mach_vm_protect(saved) == -2);
    assert(g_guard_calls == 0 && g_before_calls == 0 &&
           g_protect_calls == 1 && g_after_calls == 0);
    assert(g_leave_calls == 1 && g_depth == 1);

    /* VM failure suppresses the post-transition scan. */
    reset_counts();
    saved[0] = 7;
    saved[3] = FALSE;
    g_protect_result = KERN_FAILURE;
    g_before_result = SHDW_SVC_JIT_TRANSITION_SCAN_AFTER;
    assert(shdw_svc_raw_mach_vm_protect(saved) == -2);
    assert(saved[0] == KERN_FAILURE && g_guard_task == 7 &&
           g_before_calls == 1 && g_protect_calls == 1 && g_after_calls == 0);
}

static void test_deallocate(void) {
    uint64_t saved[3] = {7, 0x3000, 0x2000};
    reset_counts();
    assert(shdw_svc_raw_mach_vm_deallocate(saved) == -2);
    assert(saved[0] == KERN_SUCCESS && errno == 77);
    assert(g_deallocate_calls == 1 && g_deallocate_task == 7 &&
           g_deallocate_address == 0x3000 && g_deallocate_size == 0x2000);
    assert(g_untrack_calls == 1 && g_untrack_address == (void *)0x3000 &&
           g_untrack_size == 0x2000);

    reset_counts();
    saved[0] = 8;
    assert(shdw_svc_raw_mach_vm_deallocate(saved) == -2);
    assert(g_untrack_calls == 0);

    reset_counts();
    saved[0] = 7;
    g_deallocate_result = KERN_INVALID_ARGUMENT;
    assert(shdw_svc_raw_mach_vm_deallocate(saved) == -2);
    assert(saved[0] == KERN_INVALID_ARGUMENT && g_untrack_calls == 0);
}

int main(void) {
    test_map();
    test_protect();
    test_deallocate();
    puts("verify-svc-mach-traps: raw Mach VM trap emulation checks passed");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="shadow-svc-mach-traps-") as tmp:
    test = Path(tmp) / "test.c"
    executable = test.with_suffix("")
    test.write_text(PRELUDE + "\n" + helpers + "\n" + TESTS)
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
        str(test), "-o", str(executable),
    ], check=True)
    subprocess.run([str(executable)], check=True)
