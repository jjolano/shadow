"""Run the static arena and text protection transaction with host VM doubles."""

import os
from pathlib import Path
import signal
import subprocess
import tempfile

from verify_common import brace_body


source = (Path(__file__).resolve().parents[1] /
          "src/ShadowCore.dylib/hooks/Universal/svc_patch.x").read_text()

fixture = r'''
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

#define YES true
#define NO false
#define FALSE false
#define NSLog(...) fprintf(stderr, __VA_ARGS__)
#define SHDW_SVC_STUB_ARENA_BYTES 4096
#define SYS_ptrace 26
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define VM_PROT_COPY 16
#define VM_REGION_BASIC_INFO_COUNT_64 1
#define VM_REGION_BASIC_INFO_64 1
#define MACH_PORT_NULL 0
#define KERN_SUCCESS 0

typedef bool BOOL;
struct data_in_code_entry { uint32_t offset; uint16_t length, kind; };
static uint8_t far_template_storage[64];
static const uint8_t *const shdw_svc_far_stub_template = &far_template_storage[0];
static const uint8_t *const shdw_svc_far_stub_template_site = &far_template_storage[8];
static const uint8_t *const shdw_svc_far_stub_template_insn = &far_template_storage[24];
static const uint8_t *const shdw_svc_far_stub_template_end = &far_template_storage[32];
static uint8_t island_mem[4096], island_mem2[4096];
static int island_published, island_discarded, island_prepare_calls;
typedef struct {
    uint8_t *base;
    size_t size;
    size_t used;
    _Atomic bool active;
    BOOL map_jit;
    BOOL mach_allocated;
} shdw_svc_jit_island_t;
static shdw_svc_jit_island_t island, island2;
typedef void (*shdw_svc_jit_write_protect_fn)(int);
static shdw_svc_jit_write_protect_fn shdw_svc_jit_write_protect;
static size_t shdw_svc_stub_used;
static _Atomic uint32_t shdw_svc_stub_placed, shdw_svc_stub_skipped;

typedef int kern_return_t, mach_port_t, vm_prot_t;
typedef unsigned mach_msg_type_number_t;
typedef uintptr_t vm_address_t;
typedef size_t vm_size_t;
typedef void *vm_region_info_t;
typedef int *thread_act_array_t;
typedef struct { vm_prot_t protection; } vm_region_basic_info_data_64_t;

enum { RX = VM_PROT_READ | VM_PROT_EXECUTE, EXACT = RX | 8 };
enum { OK, OPEN_FAIL, ARENA_RX_FAIL, TEXT_RX_FALLBACK, TEXT_RX_FAIL,
       ISLAND_CAPACITY, ISLAND_FAR, MULTI_ISLAND };
static int scenario, arena_prot = RX, text_prot = EXACT, resumes;
static uint32_t site = 1;
static uint32_t multi_sites[2] = {1, 1};
static uint8_t shdw_svc_stub_arena[SHDW_SVC_STUB_ARENA_BYTES];
static pthread_mutex_t shdw_svc_patch_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic BOOL shdw_svc_far_site_seen;
static unsigned SHDWSVCPatchStubSkips(void) { return shdw_svc_stub_skipped; }
static unsigned SHDWSVCPatchStubPlacements(void) { return shdw_svc_stub_placed; }
static mach_port_t mach_task_self(void) { return 0; }
static void mach_port_deallocate(mach_port_t task, mach_port_t port) {
    (void)task; (void)port;
}
static kern_return_t vm_region_64(mach_port_t task, vm_address_t *base,
    vm_size_t *size, int flavor, vm_region_info_t info,
    mach_msg_type_number_t *count, mach_port_t *object) {
    (void)task; (void)base; (void)size; (void)flavor; (void)count; (void)object;
    ((vm_region_basic_info_data_64_t *)info)->protection = text_prot;
    return KERN_SUCCESS;
}
static kern_return_t vm_protect(mach_port_t task, vm_address_t base,
    vm_size_t size, BOOL max, vm_prot_t prot) {
    (void)task; (void)size; (void)max;
    if(base == (uintptr_t)shdw_svc_stub_arena) {
        if(scenario == OPEN_FAIL || (scenario == ARENA_RX_FAIL && prot == RX)) return 1;
        arena_prot = prot;
    } else {
        assert(base == (uintptr_t)&site || base == (uintptr_t)multi_sites);
        if((prot & VM_PROT_EXECUTE) && (scenario == TEXT_RX_FAIL ||
           (scenario == TEXT_RX_FALLBACK && prot == EXACT))) return 1;
        text_prot = prot;
    }
    return KERN_SUCCESS;
}
static size_t shdw_svc_range_site_count(uintptr_t addr, size_t size,
    const struct data_in_code_entry *data, size_t count, uintptr_t origin) {
    (void)data; (void)count; (void)origin;
    if(scenario == MULTI_ISLAND) return size >= 8 ? 2 : 0;
    return size >= 4 && *(uint32_t *)addr == 1;
}
static BOOL shdw_svc_section_reaches_static(uintptr_t addr, size_t size) {
    (void)addr; (void)size; return scenario != ISLAND_FAR;
}
static size_t shdw_svc_static_stub_stride(void) { return 32; }
static BOOL shdw_svc_addr_in_data(uintptr_t addr, const struct data_in_code_entry *data,
    size_t count, uintptr_t origin) {
    (void)addr; (void)data; (void)count; (void)origin; return NO;
}
static void shdw_svc_resolve_jit_write_protect(void) {}
static shdw_svc_jit_island_t *shdw_svc_island_prepare_near(uintptr_t start, uintptr_t end) {
    (void)start; (void)end;
    if(scenario == MULTI_ISLAND) {
        if(island_prepare_calls++ == 0) {
            memset(&island, 0, sizeof(island));
            island.base = island_mem;
            island.size = 32;
            island.active = true;
            return &island;
        }
        memset(&island2, 0, sizeof(island2));
        island2.base = island_mem2;
        island2.size = 32;
        island2.active = true;
        return &island2;
    }
    if(scenario != ISLAND_CAPACITY && scenario != ISLAND_FAR) return NULL;
    memset(&island, 0, sizeof(island));
    island.base = island_mem;
    island.size = sizeof(island_mem);
    island.active = true;
    return &island;
}
static uintptr_t shdw_svc_island_add_stub(shdw_svc_jit_island_t *target,
    uintptr_t site, uint32_t insn) {
    if(!target || target->used + 32 > target->size) return 0;
    uintptr_t slot = (uintptr_t)target->base + target->used;
    memcpy((void *)(slot + 8), &site, sizeof(site));
    memcpy((void *)(slot + 24), &insn, sizeof(insn));
    target->used += 32;
    return slot;
}
static BOOL shdw_svc_island_publish(shdw_svc_jit_island_t *target) {
    if(!target) return NO;
    island_published++;
    return YES;
}
static void shdw_svc_island_discard(shdw_svc_jit_island_t *target) {
    if(target) target->active = false;
    island_discarded++;
}
static BOOL shdw_svc_patch_site_to_island(uintptr_t site, uintptr_t stub,
    uint32_t insn) {
    (void)stub;
    assert(insn == 1);
    *(uint32_t *)site = 2;
    return YES;
}
static BOOL shdw_svc_suspend_others(thread_act_array_t *t, mach_msg_type_number_t *n,
    mach_port_t *p) { (void)t; (void)n; (void)p; return YES; }
static void shdw_svc_dispose_thread_list(thread_act_array_t t,
    mach_msg_type_number_t n, mach_port_t p) { (void)t; (void)n; (void)p; }
static void shdw_svc_resume_others(thread_act_array_t t,
    mach_msg_type_number_t n, mach_port_t p) {
    (void)t; (void)n; (void)p;
    assert((text_prot & RX) == RX && (arena_prot & RX) == RX);
    resumes++;
}
static BOOL shdw_svc_is_instruction(uint32_t insn) { return insn == 1; }
static int shdw_svc_site_const_sysno(const uint32_t *words, size_t count, size_t idx) {
    (void)words; (void)count; (void)idx; return 0;
}
typedef enum {
    SHDW_SVC_TRY_PATCHED = 0,
    SHDW_SVC_TRY_ISLAND,
    SHDW_SVC_TRY_FAILED
} shdw_svc_try_result_t;
static shdw_svc_try_result_t shdw_svc_try_patch_site(uintptr_t addr,
    uint32_t insn, uint32_t fallthrough) {
    (void)insn; (void)fallthrough;
    assert(arena_prot & VM_PROT_WRITE);
    assert(text_prot & VM_PROT_WRITE);
    if(scenario == ISLAND_CAPACITY || scenario == ISLAND_FAR ||
       scenario == MULTI_ISLAND)
        return SHDW_SVC_TRY_ISLAND;
    *(uint32_t *)addr = 2;
    return SHDW_SVC_TRY_PATCHED;
}
'''

main = r'''
int main(int argc, char **argv) {
    assert(argc == 2);
    scenario = atoi(argv[1]);
    assert(setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) == 0);
    if(scenario == ISLAND_CAPACITY)
        shdw_svc_stub_used = SHDW_SVC_STUB_ARENA_BYTES;
    if(scenario == MULTI_ISLAND) {
        shdw_svc_patch_memory((uintptr_t)multi_sites, sizeof(multi_sites),
                              NULL, 0, 0, "fixture");
        assert(resumes == 1);
        assert(multi_sites[0] == 2 && multi_sites[1] == 2);
        assert(island_published == 2 && island_discarded == 0);
        assert(island.used == 32 && island2.used == 32);
        return 0;
    }
    shdw_svc_patch_memory((uintptr_t)&site, sizeof(site), NULL, 0, 0, "fixture");
    assert(resumes == 1);
    assert(site == (scenario == OPEN_FAIL ? 1u : 2u));
    assert(text_prot == (scenario == TEXT_RX_FALLBACK ? RX : EXACT));
    if(scenario == ISLAND_CAPACITY || scenario == ISLAND_FAR) {
        assert(island_published == 1 && island_discarded == 0);
        assert(island.used == 32);
    } else {
        assert(island_published == 0 && island_discarded == 0);
    }
    return 0;
}
'''

bodies = [brace_body(source, signature).replace('@"', '"') for signature in (
    "static BOOL shdw_svc_stub_arena_protect(", "static BOOL shdw_svc_stub_arena_open(",
    "static void shdw_svc_stub_arena_close(", "static void shdw_svc_patch_memory(",
)]
with tempfile.TemporaryDirectory(prefix="shadow-svc-arena-") as tmp:
    test = Path(tmp) / "test.c"
    executable = Path(tmp) / "test"
    test.write_text("\n".join([fixture, *bodies, main]))
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra",
                    "-Werror", "-pthread", str(test), "-o", str(executable)], check=True)
    for scenario in ("0", "1", "3", "5", "6", "7"):
        subprocess.run([str(executable), scenario], check=True)
    for scenario in ("2", "4"):
        result = subprocess.run([str(executable), scenario])
        assert result.returncode in (-signal.SIGILL, -signal.SIGTRAP), result.returncode
print("verify-svc-arena: static arena, island fallback and protection checks passed")
