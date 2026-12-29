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
typedef int kern_return_t, mach_port_t, vm_prot_t;
typedef unsigned mach_msg_type_number_t;
typedef uintptr_t vm_address_t;
typedef size_t vm_size_t;
typedef void *vm_region_info_t;
typedef int *thread_act_array_t;
typedef struct { vm_prot_t protection; } vm_region_basic_info_data_64_t;

enum { RX = VM_PROT_READ | VM_PROT_EXECUTE, EXACT = RX | 8 };
enum { OK, OPEN_FAIL, ARENA_RX_FAIL, TEXT_RX_FALLBACK, TEXT_RX_FAIL };
static int scenario, arena_prot = RX, text_prot = EXACT, resumes;
static uint32_t site = 1;
static uint8_t shdw_svc_stub_arena[SHDW_SVC_STUB_ARENA_BYTES];
static pthread_mutex_t shdw_svc_patch_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic BOOL shdw_svc_far_site_seen;
static unsigned SHDWSVCPatchStubSkips(void) { return 0; }
static unsigned SHDWSVCPatchStubPlacements(void) { return 0; }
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
        assert(base == (uintptr_t)&site);
        if((prot & VM_PROT_EXECUTE) && (scenario == TEXT_RX_FAIL ||
           (scenario == TEXT_RX_FALLBACK && prot == EXACT))) return 1;
        text_prot = prot;
    }
    return KERN_SUCCESS;
}
static BOOL shdw_svc_range_has_site(uintptr_t addr, size_t size) {
    return size >= 4 && *(uint32_t *)addr == 1;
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
static void shdw_svc_try_patch_site(uintptr_t addr, uint32_t insn, uint32_t fallthrough) {
    (void)insn; (void)fallthrough;
    assert(arena_prot & VM_PROT_WRITE);
    assert(text_prot & VM_PROT_WRITE);
    *(uint32_t *)addr = 2;
}
'''

main = r'''
int main(int argc, char **argv) {
    assert(argc == 2);
    scenario = atoi(argv[1]);
    assert(setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) == 0);
    shdw_svc_patch_memory((uintptr_t)&site, sizeof(site), "fixture");
    assert(resumes == 1);
    assert(site == (scenario == OPEN_FAIL ? 1u : 2u));
    assert(text_prot == (scenario == TEXT_RX_FALLBACK ? RX : EXACT));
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
    for scenario in ("0", "1", "3"):
        subprocess.run([str(executable), scenario], check=True)
    for scenario in ("2", "4"):
        result = subprocess.run([str(executable), scenario])
        assert result.returncode in (-signal.SIGILL, -signal.SIGTRAP), result.returncode
print("verify-svc-arena: refused writes and execute-restore failures passed")
