"""Exercise the import-slot write guard decision with host VM doubles."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_common import brace_body


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/ShadowCore.dylib/hooks/Universal/ImportSlotProtection.x"
source = SOURCE.read_text()

writable = brace_body(source, "static BOOL shdw_import_slot_page_is_writable(")
rewrite = brace_body(source, "static BOOL shdw_is_import_slot_rewrite(")
guard = brace_body(source, "kern_return_t shdw_import_slot_guard(")

fixture = r'''
#include <assert.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef bool BOOL;
#define YES true
#define NO false
typedef int kern_return_t;
typedef int boolean_t;
#define KERN_SUCCESS 0
#define KERN_PROTECTION_FAILURE 5
typedef uint64_t vm_address_t;
typedef size_t vm_size_t;
typedef int vm_prot_t;
typedef int mach_port_t;
typedef int mach_msg_type_number_t;
typedef unsigned task_t;
typedef void *vm_region_info_t;

#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_COPY 16
#define VM_REGION_BASIC_INFO_64 9
#define VM_REGION_BASIC_INFO_COUNT_64 1
#define MACH_PORT_NULL 0

typedef struct { vm_prot_t protection; } vm_region_basic_info_data_64_t;

static task_t self_task = 7;
static task_t mach_task_self(void) { return self_task; }
static vm_prot_t current_prot;
static int overlap;
static kern_return_t region_kr;
static int tripped;
static int repairs;
static _Atomic BOOL shdw_import_guard_active;

static void mach_port_deallocate(task_t task, mach_port_t port) {
    (void)task;
    (void)port;
}

static kern_return_t vm_region_64(task_t task, vm_address_t *address,
                                  vm_size_t *size, int flavor,
                                  vm_region_info_t info,
                                  mach_msg_type_number_t *count,
                                  mach_port_t *object) {
    (void)task;
    (void)address;
    (void)size;
    (void)flavor;
    (void)count;
    *object = MACH_PORT_NULL;
    ((vm_region_basic_info_data_64_t *)info)->protection = current_prot;
    return region_kr;
}

static BOOL SHDWRangeOverlapsProtectedImportSlots(uintptr_t address,
                                                    size_t size) {
    (void)address;
    (void)size;
    return overlap ? YES : NO;
}

static void shdw_detector_detected(const char *reason) {
    (void)reason;
    tripped++;
}

static void SHDWRequestRebindRepair(void) { repairs++; }
'''

suffix = r'''
static void reset(vm_prot_t prot) {
    current_prot = prot;
    overlap = 1;
    region_kr = KERN_SUCCESS;
    tripped = 0;
    repairs = 0;
    atomic_store(&shdw_import_guard_active, YES);
}

int main(void) {
    const vm_prot_t write = VM_PROT_READ | VM_PROT_WRITE;
    const vm_prot_t copy_write = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY;
    const uint64_t addr = 0x1000;
    const uint64_t size = 8;

    /* Canonical fishhook RW|COPY unlock on a read-only slot page is refused
       and trips escalation + repair. */
    reset(VM_PROT_READ);
    assert(shdw_import_slot_guard(YES, self_task, addr, size, NO, copy_write) ==
           KERN_PROTECTION_FAILURE);
    assert(tripped == 1 && repairs == 1);

    /* Plain RW and setMaximum write bumps on a read-only slot page refuse too. */
    reset(VM_PROT_READ);
    assert(shdw_import_slot_guard(YES, self_task, addr, size, NO, write) ==
           KERN_PROTECTION_FAILURE);
    reset(VM_PROT_READ);
    assert(shdw_import_slot_guard(YES, self_task, addr, size, YES, write) ==
           KERN_PROTECTION_FAILURE);

    /* Already-writable pages, non-write changes, no overlap, and non-self
       tasks keep native behavior without escalation. */
    reset(VM_PROT_READ | VM_PROT_WRITE);
    assert(shdw_import_slot_guard(YES, self_task, addr, size, NO, copy_write) ==
           KERN_SUCCESS);
    assert(tripped == 0 && repairs == 0);
    reset(VM_PROT_READ);
    assert(shdw_import_slot_guard(YES, self_task, addr, size, NO, VM_PROT_READ) ==
           KERN_SUCCESS);
    reset(VM_PROT_READ);
    overlap = 0;
    assert(shdw_import_slot_guard(YES, self_task, addr, size, NO, write) ==
           KERN_SUCCESS);
    reset(VM_PROT_READ);
    assert(shdw_import_slot_guard(YES, self_task + 1, addr, size, NO, write) ==
           KERN_SUCCESS);
    reset(VM_PROT_READ);
    atomic_store(&shdw_import_guard_active, NO);
    assert(shdw_import_slot_guard(YES, self_task, addr, size, NO, write) ==
           KERN_SUCCESS);
    assert(tripped == 0 && repairs == 0);

    /* An unanswerable protection query never opens the unlock path. */
    reset(VM_PROT_READ);
    region_kr = 1;
    assert(shdw_import_slot_guard(YES, self_task, addr, size, NO, write) ==
           KERN_PROTECTION_FAILURE);

    puts("verify-import-slot-guard: write-guard decisions passed");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="shadow-import-guard-") as tmp:
    test = Path(tmp) / "test.c"
    executable = Path(tmp) / "test"
    test.write_text("\n".join([fixture, writable, rewrite, guard, suffix]))
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
        str(test), "-o", str(executable),
    ], check=True)
    subprocess.run([str(executable)], check=True)
