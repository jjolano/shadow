"""Exercise direct and indirect BSD calls at the trampoline's C entry."""

import os
from pathlib import Path
import subprocess
import tempfile

from verify_common import brace_body


source = (Path(__file__).resolve().parents[1] /
          "src/ShadowCore.dylib/hooks/Universal/svc_patch.x").read_text()
entry = brace_body(source, "shdw_svc_should_deny(uint64_t *saved, uintptr_t caller)")

prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int BOOL;
static const uintptr_t external_caller = 1;
static const uint64_t argument_base = UINT64_C(0xa00000000);
static const uint64_t result = UINT64_C(0xb00000000);

enum { EMULATE = 12, REWRITE = 13 };

static BOOL shdw_caller_is_external(const void *caller) {
    return (uintptr_t)caller == external_caller;
}

static int shdw_svc_raw_mach_vm_map(uint64_t *saved) {
    saved[0] = UINT64_C(0x111);
    return -2;
}
static int shdw_svc_raw_mach_vm_protect(uint64_t *saved) {
    saved[0] = UINT64_C(0x222);
    return -2;
}
static int shdw_svc_raw_mach_vm_deallocate(uint64_t *saved) {
    saved[0] = UINT64_C(0x333);
    return -2;
}

static int shdw_svc_apply_policy(int number, uint64_t *args, uint64_t *out_result) {
    if(number == EMULATE) {
        for(unsigned i = 0; i < 8; i++) {
            assert(args[i] == argument_base + i);
        }
        *out_result = result;
        return -2;
    }
    if(number == REWRITE) {
        args[0] = 0;
        args[1] = 1;
    }
    return 0;
}

static int
'''

suffix = r'''
static void test_bsd(BOOL indirect) {
    uint64_t saved[20] = {0};
    unsigned selector = indirect ? 0 : 16;
    for(unsigned i = 0; i < 8; i++) saved[i + indirect] = argument_base + i;
    saved[selector] = 0x10000 | EMULATE;  // XNU uses the low 16 bits.
    assert(shdw_svc_should_deny(saved, external_caller) == -2);
    assert(saved[0] == result);

    saved[selector] = REWRITE;
    assert(shdw_svc_should_deny(saved, external_caller) == 0);
    assert(saved[selector] == REWRITE);
    assert(saved[indirect] == 0 && saved[indirect + 1] == 1);
}

static void test_passthrough(uint64_t x16, uint64_t x0, uintptr_t caller) {
    uint64_t saved[20] = {[0] = x0, [1] = argument_base, [16] = x16};
    uint64_t original[20];
    memcpy(original, saved, sizeof(saved));
    assert(shdw_svc_should_deny(saved, caller) == 0);
    assert(memcmp(saved, original, sizeof(saved)) == 0);
}

static void test_mach_trap(uint32_t selector, uint64_t result) {
    uint64_t saved[20] = {[0] = 0xdead, [16] = selector};
    assert(shdw_svc_should_deny(saved, external_caller) == -2);
    assert(saved[0] == result);
}

int main(void) {
    test_bsd(0);
    test_bsd(1);
    test_passthrough(0, REWRITE, 0);  // Internal indirect call.
    test_passthrough(0, 1023, external_caller);  // No matching policy.
    test_passthrough(0xffff0000 | REWRITE, 0, external_caller);  // Mach trap.
    test_passthrough(UINT64_C(1) << 32, REWRITE, external_caller);  // Nonzero x16.
    test_mach_trap((uint32_t)-15, UINT64_C(0x111));
    test_mach_trap((uint32_t)-14, UINT64_C(0x222));
    test_mach_trap((uint32_t)-12, UINT64_C(0x333));
    test_passthrough((uint32_t)-13, UINT64_C(0xdead), external_caller);
    test_passthrough((uint32_t)-15, UINT64_C(0xdead), 0);  // Internal raw trap.
    puts("verify-svc-dispatch: BSD and raw Mach trap dispatch checks passed");
}
'''

with tempfile.TemporaryDirectory(prefix="shadow-svc-dispatch-") as tmp:
    test = Path(tmp) / "test.c"
    executable = test.with_suffix("")
    test.write_text(prefix + entry + "\n" + suffix)
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
        str(test), "-o", str(executable),
    ], check=True)
    subprocess.run([str(executable)], check=True)
