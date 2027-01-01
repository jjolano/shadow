"""Exercise the pre-existing JIT snapshot helpers and their ordering contract.

The preflight body is extracted and run against a host mach_vm_read_overwrite
double, including short reads and a failing second chunk. The image-overlap
body is driven with synthetic Mach-O headers. Source pins cover the
stop-the-world ordering and allocation flags that the host harness cannot
observe directly.
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_common import anchor, brace_body


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/ShadowCore.dylib/hooks/Universal/svc_patch.x"
MEM = ROOT / "src/ShadowCore.dylib/hooks/Universal/mem.x"
SYSCALL = ROOT / "src/ShadowCore.dylib/hooks/Universal/syscall.x"
IMPORT_GUARD = ROOT / "src/ShadowCore.dylib/hooks/Universal/ImportSlotProtection.x"
source = SOURCE.read_text()
memory_hooks = MEM.read_text()
syscall_source = SYSCALL.read_text()
import_guard_source = IMPORT_GUARD.read_text()


def define(name):
    match = re.search(rf"^#define\s+{re.escape(name)}\s+(.*)$", source, re.M)
    if match is None:
        raise ValueError(f"#define {name} not found")
    return match.group(0)


mask_def = define("SHDW_SVC_OPCODE_MASK")
opcode_def = define("SHDW_SVC_OPCODE")
chunk_def = define("SHDW_SVC_PREFLIGHT_CHUNK")
is_instruction = brace_body(source, "static inline BOOL shdw_svc_is_instruction(")
preflight = brace_body(source, "static shdw_svc_preflight_result_t shdw_svc_preflight_has_site(")
overlap = brace_body(source, "static BOOL shdw_svc_range_overlaps_image(")
scan = brace_body(source, "static void shdw_svc_scan_preexisting(void)")
chunk = brace_body(source, "static void shdw_svc_patch_jit_chunk_internal(")
patch_chunk = brace_body(source, "static void shdw_svc_patch_jit_chunk(")
publish_island = brace_body(source, "static BOOL shdw_svc_island_publish(")
install = brace_body(source, "void shdw_svc_patch_install(void)")
decision = brace_body(source, "static shdw_svc_jit_decision_t shdw_svc_jit_protect_decision(")
snapshot_admit = brace_body(
    source, "static BOOL shdw_svc_snapshot_region_admitted(")
untrack = brace_body(source, "void shdw_svc_jit_untrack_range(")
scan_icache = brace_body(source, "void shdw_svc_scan_icache_range(")

assert "mach_vm_read_overwrite" in preflight, \
    "JIT preflight must read through mach_vm_read_overwrite"
assert "shdw_svc_range_has_site" not in preflight, \
    "JIT preflight must not direct-dereference an enumerated region"
assert "mach_vm_read_overwrite(" in scan or "shdw_svc_preflight_has_site(" in scan
assert anchor(scan, "shdw_svc_preflight_has_site(") < anchor(scan, "shdw_svc_patch_jit_chunk(")
assert anchor(chunk, "shdw_svc_suspend_others(") < anchor(chunk, "vm_region_64("), \
    "JIT chunk must suspend others before re-querying the region"
assert anchor(chunk, "vm_region_64(") < anchor(chunk, "shdw_svc_island_add_stub("), \
    "JIT chunk must revalidate under stop-the-world before scanning/patching"
assert anchor(chunk, "shdw_svc_range_overlaps_island(") < anchor(chunk, "shdw_svc_island_add_stub(")
assert "writable |= VM_PROT_COPY" in chunk and \
       "if(!anonymous)" in chunk and \
       "if(write_kr != KERN_SUCCESS && anonymous)" in chunk, \
    "file-backed pages must use a private COW patch without COW-breaking JIT pages"
assert "file_backed_admitted" in chunk and \
       "shdw_svc_file_backed_is_private(" in chunk and \
       "!(info.protection & VM_PROT_WRITE)" in chunk and \
       "!pre_publish" in chunk, \
    "writable file-backed chunks must be admitted only when private"
assert "MAP_FIXED" not in source and "VM_FLAGS_OVERWRITE" not in source, \
    "island allocation must use non-overwriting fixed placement"
assert anchor(install, "_dyld_register_func_for_add_image(") < anchor(install, "shdw_svc_scan_preexisting(")
assert "shdw_svc_addr_in_island" in source
assert memory_hooks.count("shdw_svc_addr_in_island(") == 4, \
    "all vm_region flavors must hide JIT islands from external enumeration"
assert scan.count("object_name == MACH_PORT_NULL") == 1, \
    "snapshot admission must distinguish region provenance"
assert "shdw_svc_snapshot_region_admitted(" in scan and \
       "file_backed_snapshot" in scan and \
       "shdw_svc_shared_cache_range_known()" in scan and \
       "shdw_svc_range_in_shared_cache(" in scan and \
       "shdw_svc_range_overlaps_image(" in scan and \
       "shdw_svc_file_backed_is_private(" in scan, \
    "snapshot may admit only private or read-only file-backed mappings outside a known shared cache"
assert "!(protection & VM_PROT_WRITE)" in snapshot_admit and \
       "private_file_backed" in snapshot_admit and \
       "shared_cache_known" in snapshot_admit, \
    "snapshot admission must reject shared writable or unknown-cache mappings"
assert "if(anonymous)" in scan and \
       anchor(scan, "if(anonymous)") < anchor(scan, "shdw_svc_jit_track_range(") and \
       anchor(scan, "shdw_svc_jit_track_range(") < anchor(scan, "shdw_svc_patch_jit_chunk("), \
    "only anonymous executable ranges may consume tracked JIT range slots"
assert chunk.count("object_name == MACH_PORT_NULL") == 1, \
    "stop-the-world revalidation must re-check region provenance"
assert "BOOL pre_publish" in chunk, "JIT chunk must support pre-publication patching"
assert '"mprotect"' in syscall_source and "replaced_mprotect" in syscall_source, \
    "syscall.x must install the mprotect transition hook"
assert "replaced_munmap" in syscall_source and '"munmap"' in syscall_source and \
       '"_munmap"' in syscall_source, \
    "syscall.x must install the munmap range-untracking hook"
munmap_hook = brace_body(
    syscall_source, "static int replaced_munmap(void *address, size_t size)")
assert "original_munmap(" in munmap_hook and \
       "shdw_svc_jit_untrack_range(" in munmap_hook and \
       "isCallerExternal()" in munmap_hook and \
       "result == 0" in munmap_hook, \
    "munmap must untrack external callers' successfully unmapped ranges"
assert 'if(strcmp(name, "munmap") == 0)' in syscall_source, \
    "dlsym policy must expose the munmap replacement"
assert "SHADW_RAWSYSCALL(SYS_munmap, MUNMAP, MUNMAP, 0, 0)" in Path(
    ROOT / "src/ShadowCore.dylib/hooks/Universal/RawSyscalls.def"
).read_text(), \
    "raw SYS_munmap must share the untracking policy"
raw_munmap = brace_body(
    syscall_source, "static long shdw_fwd_MUNMAP(int number, va_list args)")
assert "original_syscall(" in raw_munmap and "a2" in raw_munmap
assert 'case SHADW_RAW_CAT_MUNMAP:' in syscall_source
assert '"__mprotect"' in syscall_source and "replaced___mprotect" in syscall_source, \
    "syscall.x must install the __mprotect raw-stub hook"
assert len(re.findall(r"hookFunction:\s*sym___mprotect", syscall_source)) == 1, \
    "__mprotect must be entrypoint-hooked for internal direct callers"
assert "shdw_universal_vm_protect_transition_install" in syscall_source, \
    "syscall.x must install the early vm_protect transition hook"
assert "shdw_svc_jit_protect_before" in syscall_source and \
       "shdw_svc_jit_protect_after" in syscall_source, \
    "mprotect wrapper must use the before/after transition lanes"
assert "shdw_svc_jit_protect_before" in import_guard_source and \
       "shdw_svc_jit_protect_after" in import_guard_source, \
    "vm_protect replacement must use the before/after transition lanes"
assert "replaced_mach_vm_protect_imports" in import_guard_source and \
       "hookFunction:" in import_guard_source and \
       'shdw_mach_vm_protect_replacement' in syscall_source, \
    "mach_vm_protect must be entrypoint-hooked, rebound, and exposed to dlsym"
assert "replaced_kernelrpc_mach_vm_protect_trap_imports" in import_guard_source and \
       'shdw_kernelrpc_mach_vm_protect_trap_replacement' in syscall_source, \
    "raw kernelrpc mach_vm_protect trap must be hooked and exposed to dlsym"
assert "replaced_kernelrpc_mach_vm_protect_imports" in import_guard_source and \
       'shdw_kernelrpc_mach_vm_protect_replacement' in syscall_source, \
    "raw kernelrpc mach_vm_protect fallback must be hooked and exposed to dlsym"
assert "SHDW_IMPORT_MACH_GUARD_SYMBOL" in Path(
    ROOT / "src/ShadowCore.dylib/hooks/Universal/RebindRepair.x"
).read_text() and "SHDW_IMPORT_KERNELRPC_GUARD_SYMBOL" in Path(
    ROOT / "src/ShadowCore.dylib/hooks/Universal/RebindRepair.x"
).read_text() and "SHDW_IMPORT_KERNELRPC_PROTECT_GUARD_SYMBOL" in Path(
    ROOT / "src/ShadowCore.dylib/hooks/Universal/RebindRepair.x"
).read_text(), \
    "repair pass 1 must prioritize all import-slot guard symbols"
assert "shdw_import_guard_active" in import_guard_source, \
    "early vm_protect hook must keep anti-fishhook guard gated"
assert "shdw_svc_jit_dispatch_enter" in import_guard_source and \
       "shdw_svc_jit_dispatch_enter" in syscall_source, \
    "protection wrappers must share the transition reentrancy guard"
assert "replaced_mmap" in syscall_source and '"mmap"' in syscall_source, \
    "syscall.x must install the mmap direct-map hook"
assert '"__mmap"' in syscall_source and "replaced___mmap" in syscall_source, \
    "syscall.x must install the __mmap raw-stub hook"
assert len(re.findall(r"hookFunction:\s*sym___mmap", syscall_source)) == 1, \
    "__mmap must be entrypoint-hooked for internal direct callers"
assert len(re.findall(r"outOldPtr:\s*entrypointInstalled", syscall_source)) >= 2, \
    "raw-stub rebind fallback must not overwrite an entrypoint-hook original"
assert len(re.findall(r"if\s*\(\s*shdw_jit_mmap_in_progress\s*\)", syscall_source)) >= 2, \
    "mmap and __mmap wrappers must forward nested calls directly to the original"
assert len(re.findall(r"shdw_svc_jit_dispatch_enter\s*\(", syscall_source)) >= 2, \
    "mprotect and __mprotect wrappers must use the shared transition guard"
assert "replaced_mach_vm_map" in syscall_source and '"mach_vm_map"' in syscall_source, \
    "syscall.x must install the mach_vm_map direct-map hook"
assert "replaced_kernelrpc_mach_vm_map_trap" in syscall_source and \
       '"_kernelrpc_mach_vm_map_trap"' in syscall_source, \
    "syscall.x must install the raw kernelrpc mach_vm_map trap hook"
assert "replaced_mach_vm_remap" in syscall_source and \
       '"mach_vm_remap"' in syscall_source, \
    "syscall.x must install the mach_vm_remap publication hook"
assert "replaced_kernelrpc_mach_vm_remap" in syscall_source and \
       '"__kernelrpc_mach_vm_remap"' in syscall_source and \
       '"_kernelrpc_mach_vm_remap"' in syscall_source, \
    "syscall.x must install the raw kernelrpc mach_vm_remap trap hook"
assert len(re.findall(r"hookFunction:\s*sym_mach_vm_remap_trap", syscall_source)) == 1, \
    "kernelrpc mach_vm_remap trap must be entrypoint-hooked for direct callers"
for remap_new_symbol, remap_new_signature in (
    ("mach_vm_remap_new",
     "static kern_return_t replaced_mach_vm_remap_new(\n    mach_port_name_t target"),
    ("vm_remap_new",
     "static kern_return_t replaced_vm_remap_new(\n    vm_map_t target_task"),
):
    assert f"replaced_{remap_new_symbol}" in syscall_source and \
           f'"{remap_new_symbol}"' in syscall_source and \
           f'"_{remap_new_symbol}"' in syscall_source, \
        f"syscall.x must install the {remap_new_symbol} publication hook"
    assert f'if(strcmp(name, "{remap_new_symbol}") == 0)' in syscall_source, \
        f"dlsym policy must expose the {remap_new_symbol} replacement"
    remap_new_hook = brace_body(syscall_source, remap_new_signature)
    assert f"original_{remap_new_symbol}(" in remap_new_hook and \
           "shdw_svc_scan_remap_result(" in remap_new_hook, \
        f"{remap_new_symbol} must route through the remap publication scanner"
for raw_remap_new in ("_kernelrpc_mach_vm_remap_new",
                      "_kernelrpc_vm_remap_new"):
    assert f"replaced{raw_remap_new}" in syscall_source and \
           f'"{raw_remap_new}"' in syscall_source and \
           f'"_{raw_remap_new}"' in syscall_source, \
        f"syscall.x must install the raw {raw_remap_new} publication hook"
    assert f'if(strcmp(name, "{raw_remap_new}") == 0)' in syscall_source, \
        f"dlsym policy must expose the {raw_remap_new} replacement"
assert len(re.findall(r"hookFunction:\s*sym_mach_vm_remap_new_trap",
                      syscall_source)) == 1 and \
       len(re.findall(r"hookFunction:\s*sym_vm_remap_new_trap",
                      syscall_source)) == 1, \
    "remap_new raw traps must be entrypoint-hooked for direct callers"
remap_scan = brace_body(syscall_source, "static void shdw_svc_scan_remap_result(")
assert "shdw_svc_jit_track_range(" in remap_scan and \
       "shdw_svc_jit_protect_after(" in remap_scan, \
    "remap publication must track and scan executable remapped ranges"
assert 'if(strcmp(name, "mach_vm_remap") == 0)' in syscall_source and \
       'if(strcmp(name, "_kernelrpc_mach_vm_remap") == 0)' in syscall_source, \
    "dlsym policy must expose the mach_vm_remap replacements"
assert "replaced_mach_vm_copy" in syscall_source and \
       '"mach_vm_copy"' in syscall_source and '"_mach_vm_copy"' in syscall_source, \
    "syscall.x must install the mach_vm_copy publication hook"
copy_hook = brace_body(syscall_source, "static kern_return_t replaced_mach_vm_copy(\n    vm_map_t target_task")
assert "shdw_svc_scan_icache_range(" in copy_hook and \
       "original_mach_vm_copy(target_task, source_address, size, dest_address)" in copy_hook and \
       "dest_address" in copy_hook, \
    "mach_vm_copy must copy source->dest and scan the destination range"
assert 'if(strcmp(name, "mach_vm_copy") == 0)' in syscall_source, \
    "dlsym policy must expose the mach_vm_copy replacement"
for write_symbol, write_signature in (
    ("mach_vm_write",
     "static kern_return_t replaced_mach_vm_write(\n"
     "    vm_map_t target_task, mach_vm_address_t address, vm_offset_t data,\n"
     "    mach_msg_type_number_t dataCnt)"),
    ("vm_write",
     "static kern_return_t replaced_vm_write(vm_map_t target_task,\n"
     "                                       vm_address_t address, vm_offset_t data,\n"
     "                                       mach_msg_type_number_t dataCnt)"),
):
    write_hook = brace_body(syscall_source, write_signature)
    assert f"original_{write_symbol}(" in write_hook and \
           "shdw_svc_scan_icache_range(" in write_hook and \
           "target_task == mach_task_self()" in write_hook and \
           "dataCnt" in write_hook, \
        f"{write_symbol} must scan the written destination range"
    assert f'if(strcmp(name, "{write_symbol}") == 0)' in syscall_source, \
        f"dlsym policy must expose the {write_symbol} replacement"
for vm_symbol in ("mach_vm_allocate", "mach_vm_deallocate", "vm_map",
                  "vm_remap", "vm_copy", "vm_allocate",
                  "vm_deallocate", "mach_vm_write", "vm_write"):
    assert f"replaced_{vm_symbol}" in syscall_source and \
           f'"{vm_symbol}"' in syscall_source and \
           f'"_{vm_symbol}"' in syscall_source, \
        f"syscall.x must install the {vm_symbol} publication hook"
    assert f'if(strcmp(name, "{vm_symbol}") == 0)' in syscall_source, \
        f"dlsym policy must expose the {vm_symbol} replacement"
for raw_vm_symbol in ("_kernelrpc_mach_vm_map", "_kernelrpc_vm_map",
                      "_kernelrpc_vm_remap", "_kernelrpc_mach_vm_allocate",
                      "_kernelrpc_mach_vm_deallocate"):
    assert f"replaced{raw_vm_symbol}" in syscall_source and \
           f'"{raw_vm_symbol}"' in syscall_source and \
           f'"_{raw_vm_symbol}"' in syscall_source, \
        f"syscall.x must install the raw {raw_vm_symbol} publication hook"
    assert f'if(strcmp(name, "{raw_vm_symbol}") == 0)' in syscall_source, \
        f"dlsym policy must expose the {raw_vm_symbol} replacement"
    assert f"hookFunction:sym{raw_vm_symbol}" in syscall_source, \
        f"{raw_vm_symbol} must be entrypoint-hooked for direct callers"
for raw_map_symbol, raw_map_hook in (
    ("_kernelrpc_vm_map",
     "static kern_return_t replaced_kernelrpc_vm_map(\n    vm_map_t target_task"),
    ("_kernelrpc_mach_vm_map",
     "static kern_return_t replaced_kernelrpc_mach_vm_map(\n    vm_map_t target_task"),
):
    body = brace_body(syscall_source, raw_map_hook)
    assert f"original{raw_map_symbol}(" in body and \
           "shdw_svc_scan_remap_result(" in body, \
        f"{raw_map_symbol} must track and scan executable mapped ranges"
raw_vm_remap_hook = brace_body(
    syscall_source,
    "static kern_return_t replaced_kernelrpc_vm_remap(\n    vm_map_t target_task")
assert "original_kernelrpc_vm_remap(" in raw_vm_remap_hook and \
       "shdw_svc_scan_remap_result(" in raw_vm_remap_hook, \
    "_kernelrpc_vm_remap must track and scan executable remapped ranges"
for raw_alloc_symbol in ("_kernelrpc_mach_vm_allocate",
                         "_kernelrpc_mach_vm_deallocate"):
    raw_body = brace_body(
        syscall_source,
        f"static kern_return_t replaced{raw_alloc_symbol}(\n"
        "    mach_port_name_t target")
    if raw_alloc_symbol.endswith("_deallocate"):
        assert "shdw_svc_untrack_result(" in raw_body and \
               "isCallerExternal()" in raw_body, \
            f"{raw_alloc_symbol} must untrack external callers' freed JIT ranges"
    else:
        assert "shdw_jit_mmap_in_progress++" in raw_body and \
               "shdw_jit_mmap_in_progress--" in raw_body, \
            f"{raw_alloc_symbol} must keep nested mapping hooks deduped"
vm_map_hook = brace_body(syscall_source,
                         "static kern_return_t replaced_vm_map(\n    vm_map_t target_task")
assert "original_vm_map(" in vm_map_hook and \
       "shdw_svc_jit_protect_after(" in vm_map_hook and \
       "cur_protection & VM_PROT_EXECUTE" in vm_map_hook, \
    "vm_map must scan executable mapped ranges after return"
vm_remap_hook = brace_body(
    syscall_source,
    "static kern_return_t replaced_vm_remap(\n    vm_map_t target_task")
assert "original_vm_remap(" in vm_remap_hook and \
       "shdw_svc_scan_remap_result(" in vm_remap_hook, \
    "vm_remap must track and scan executable remapped ranges"
vm_copy_hook = brace_body(
    syscall_source,
    "static kern_return_t replaced_vm_copy(\n    vm_map_t target_task")
assert "original_vm_copy(" in vm_copy_hook and \
       "shdw_svc_scan_icache_range(" in vm_copy_hook and \
       "dest_address" in vm_copy_hook, \
    "vm_copy must scan the copied target range"
for dealloc_symbol, hook in (
    ("mach_vm_deallocate",
     "static kern_return_t replaced_mach_vm_deallocate(\n    vm_map_t target_task"),
    ("vm_deallocate",
     "static kern_return_t replaced_vm_deallocate(\n    vm_map_t target_task"),
):
    dealloc_hook = brace_body(syscall_source, hook)
    assert "shdw_svc_untrack_result(" in dealloc_hook and \
           "isCallerExternal()" in dealloc_hook, \
        f"{dealloc_symbol} must untrack external callers' freed JIT ranges"
for alloc_symbol, hook in (
    ("mach_vm_allocate",
     "static kern_return_t replaced_mach_vm_allocate(\n    vm_map_t target_task"),
    ("vm_allocate",
     "static kern_return_t replaced_vm_allocate(\n    vm_map_t target_task"),
):
    alloc_hook = brace_body(syscall_source, hook)
    assert "shdw_jit_mmap_in_progress++" in alloc_hook and \
           "shdw_jit_mmap_in_progress--" in alloc_hook, \
        f"{alloc_symbol} must keep nested mapping hooks deduped"
assert len(re.findall(r"hookFunction:\s*sym_mach_vm_map_trap", syscall_source)) == 1, \
    "kernelrpc mach_vm_map trap must be entrypoint-hooked for direct callers"
assert "replaced_kernelrpc_mach_vm_allocate_trap" in syscall_source and \
       '"__kernelrpc_mach_vm_allocate_trap"' in syscall_source and \
       '"_kernelrpc_mach_vm_allocate_trap"' in syscall_source, \
    "syscall.x must install the raw kernelrpc mach_vm_allocate trap hook"
assert "replaced_kernelrpc_mach_vm_deallocate_trap" in syscall_source and \
       '"__kernelrpc_mach_vm_deallocate_trap"' in syscall_source and \
       '"_kernelrpc_mach_vm_deallocate_trap"' in syscall_source, \
    "syscall.x must install the raw kernelrpc mach_vm_deallocate trap hook"
assert len(re.findall(r"hookFunction:\s*sym_mach_vm_allocate_trap",
                      syscall_source)) == 1 and \
       len(re.findall(r"hookFunction:\s*sym_mach_vm_deallocate_trap",
                      syscall_source)) == 1, \
    "allocate/deallocate traps must be entrypoint-hooked for direct callers"
assert "shdw_svc_jit_untrack_range" in source and \
       "shdw_svc_jit_untrack_range" in syscall_source, \
    "deallocate must drop freed JIT ranges from the tracking table"
assert "shdw_jit_mmap_in_progress" in syscall_source, \
    "mmap->mach_vm_map internal path must be deduped"
assert "replaced_pthread_jit_write_protect_np" in syscall_source and \
       '"pthread_jit_write_protect_np"' in syscall_source, \
    "syscall.x must install the MAP_JIT write-protect publication hook"
assert "replaced_pthread_jit_write_with_callback_np" in syscall_source and \
       '"pthread_jit_write_with_callback_np"' in syscall_source, \
    "syscall.x must install the MAP_JIT callback publication hook"
assert "shdw_svc_jit_track_range" in source and \
       "shdw_svc_jit_track_range" in syscall_source, \
    "MAP_JIT mappings must be tracked for toggle-time rescanning"
assert "shdw_svc_scan_icache_range" in source and \
       "shdw_svc_scan_icache_range" in syscall_source, \
    "sys_icache_invalidate hook must scan the flushed page range"
assert "shdw_svc_jit_protect_after(" in scan_icache, \
    "cache-range scan must reuse the post-transition JIT scanner"
icache_hook = brace_body(
    syscall_source,
    "static void replaced_sys_icache_invalidate(void *address, size_t length) {",
)
assert "isCallerExternal()" in icache_hook, \
    "sys_icache_invalidate hook must ignore Shadow-internal flushes"
assert "shdw_svc_jit_dispatch_enter(" in icache_hook and \
       "shdw_svc_jit_dispatch_leave(" in icache_hook, \
    "sys_icache_invalidate hook must share the scanner recursion guard"
assert anchor(icache_hook, "original_sys_icache_invalidate(") < \
       anchor(icache_hook, "shdw_svc_scan_icache_range("), \
    "sys_icache_invalidate must flush before rescanning the range"
assert '"sys_icache_invalidate"' in syscall_source and \
       '"_sys_icache_invalidate"' in syscall_source, \
    "syscall.x must resolve and hook the exported sys_icache_invalidate"
assert 'if(strcmp(name, "sys_icache_invalidate") == 0)' in syscall_source, \
    "dlsym policy must expose the sys_icache_invalidate replacement"
probe_region = brace_body(source, "static BOOL shdw_svc_jit_probe_region(")
normalize_range = brace_body(
    source, "static BOOL shdw_svc_jit_normalize_range(")
assert "shdw_svc_jit_track_range(" in probe_region, \
    "executable transition regions must enter the tracked JIT range table"
assert "info.protection & VM_PROT_EXECUTE" in probe_region and \
       anchor(probe_region, "info.protection & VM_PROT_EXECUTE") < \
       anchor(probe_region, "shdw_svc_jit_track_range("), \
    "non-executable copies must not pollute the tracked JIT range table"
assert "shdw_svc_range_in_shared_cache(" in probe_region and \
       "shdw_svc_range_overlaps_image(" in probe_region, \
    "probe_region must reject image and shared-cache file-backed mappings"
assert "shdw_svc_file_backed_is_private(" not in probe_region, \
    "probe_region must leave file-sharing admission to the chunk revalidation"
assert "shdw_svc_file_backed_is_private(" in chunk, \
    "chunk revalidation must gate writable file mappings on share mode"
assert "end + (page - 1)" in normalize_range and \
       "page - 1" in normalize_range, \
    "protection range normalization must round a non-page-multiple size up"
assert len(re.findall(r"while\(cursor < range_end\)", source)) == 2, \
    "protection transitions must walk every region in the requested range"
raw_map = brace_body(source, "static int shdw_svc_raw_mach_vm_map(")
raw_protect = brace_body(source, "static int shdw_svc_raw_mach_vm_protect(")
raw_deallocate = brace_body(source, "static int shdw_svc_raw_mach_vm_deallocate(")
assert "mach_vm_map(" in raw_map and \
       "shdw_svc_jit_protect_after(" in raw_map, \
    "raw mach_vm_map trap must scan executable mapped ranges"
assert "shdw_import_slot_guard(" in raw_protect and \
       "shdw_svc_jit_protect_before(" in raw_protect and \
       "shdw_svc_jit_protect_after(" in raw_protect, \
    "raw mach_vm_protect trap must guard and run transition scans"
assert "mach_vm_deallocate(" in raw_deallocate and \
       "shdw_svc_jit_untrack_range(" in raw_deallocate, \
    "raw mach_vm_deallocate trap must untrack freed JIT ranges"
assert "case -15:" in source and "case -14:" in source and "case -12:" in source, \
    "svc dispatch must route raw Mach VM traps"
jit_hook = brace_body(
    syscall_source,
    "static void replaced_pthread_jit_write_protect_np(int enabled) {",
)
assert anchor(jit_hook, "original_pthread_jit_write_protect_np(") < \
       anchor(jit_hook, "shdw_svc_scan_map_jit_pages("), \
    "MAP_JIT rescan must run after re-enabling execution protection"
jit_cb_hook = brace_body(
    syscall_source,
    "static int replaced_pthread_jit_write_with_callback_np(\n"
    "    shdw_jit_write_callback_fn callback, void *context) {",
)
assert anchor(jit_cb_hook, "original_pthread_jit_write_with_callback_np(") < \
       anchor(jit_cb_hook, "shdw_svc_scan_map_jit_pages("), \
    "callback publication must rescan after the original restores execution"
map_jit_scan = brace_body(source, "void shdw_svc_scan_map_jit_pages(void)")
assert "object_name == MACH_PORT_NULL" in map_jit_scan, \
    "MAP_JIT rescan must require anonymous mappings"
assert "shdw_svc_range_overlaps_image(" in map_jit_scan and \
       "shdw_svc_range_overlaps_island(" in map_jit_scan
assert anchor(map_jit_scan, "shdw_svc_preflight_has_site(") < \
       anchor(map_jit_scan, "shdw_svc_patch_jit_chunk("), \
    "MAP_JIT rescan must preflight before stop-the-world patching"
assert "RawSyscalls.def" in syscall_source
assert "shdw_svc_raw_mprotect" in source and "shdw_svc_raw_mmap" in source, \
    "raw svc SYS_mmap/SYS_mprotect emulation must be present"
assert "SHDW_SVC_JIT_TRANSITION_SCAN_AFTER" in source
before = brace_body(source, "shdw_svc_jit_transition_t shdw_svc_jit_protect_before(")
before_hit = before[before.index("shdw_svc_patch_jit_chunk("):]
assert "SHDW_SVC_JIT_TRANSITION_SCAN_AFTER" in before_hit.split("}", 1)[0], \
    "a HIT prepatch attempt must still request a post-transition rescan"
assert anchor(before, "if(decision == SHDW_SVC_JIT_DECISION_PREPATCH)") < \
       anchor(before, "if(!anonymous)") < \
       anchor(before, "shdw_svc_patch_jit_chunk("), \
    "file-backed writable mappings must defer to post-transition COW scanning"


HARNESS = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int BOOL;
#define YES 1
#define NO 0
typedef uint64_t mach_vm_address_t;
typedef uint64_t mach_vm_size_t;
typedef int kern_return_t;
#define KERN_SUCCESS 0
#define KERN_FAILURE 5
#define KERN_INVALID_ADDRESS 1
typedef int vm_map_read_t;

#define MH_MAGIC_64 0xfeedfacf
#define LC_SEGMENT_64 0x19

struct mach_header {
    uint32_t magic;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
};
struct mach_header_64 { struct mach_header h; };
struct load_command { uint32_t cmd; uint32_t cmdsize; };
struct segment_command_64 {
    uint32_t cmd;
    uint32_t cmdsize;
    char segname[16];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t maxprot;
    uint32_t initprot;
    uint32_t nsects;
    uint32_t flags;
};

__MASK__
__OPCODE__
__CHUNK__

static int mach_task_self(void) { return 1; }

static const uint8_t *g_read_buf;
static size_t g_read_len;
static int g_fail_chunk;
static int g_short_read;
static int g_read_calls;

static kern_return_t mach_vm_read_overwrite(vm_map_read_t target_task,
                                            mach_vm_address_t address,
                                            mach_vm_size_t size,
                                            mach_vm_address_t data,
                                            mach_vm_size_t *outsize) {
    (void)target_task;
    g_read_calls++;
    if(address < (uintptr_t)g_read_buf ||
       address - (uintptr_t)g_read_buf > g_read_len ||
       size > g_read_len - (address - (uintptr_t)g_read_buf)) {
        return KERN_INVALID_ADDRESS;
    }
    size_t offset = (size_t)(address - (uintptr_t)g_read_buf);
    if(g_fail_chunk && offset >= (size_t)g_fail_chunk * __CHUNK_SIZE__) {
        return KERN_FAILURE;
    }
    if(g_short_read) {
        if(size == 0) {
            *outsize = 0;
            return KERN_SUCCESS;
        }
        size -= 1;
    }
    memcpy((void *)(uintptr_t)data, g_read_buf + offset, (size_t)size);
    *outsize = size;
    return KERN_SUCCESS;
}

typedef enum {
    SHDW_SVC_PREFLIGHT_NONE = 0,
    SHDW_SVC_PREFLIGHT_HIT,
    SHDW_SVC_PREFLIGHT_FAULT
} shdw_svc_preflight_result_t;

typedef int vm_prot_t;
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4

typedef enum {
    SHDW_SVC_JIT_DECISION_NONE = 0,
    SHDW_SVC_JIT_DECISION_PREPATCH,
    SHDW_SVC_JIT_DECISION_SCAN_AFTER
} shdw_svc_jit_decision_t;

__DECISION__

__SNAPSHOT_ADMIT__

__IS_INSTRUCTION__

__PREFLIGHT__

static const struct mach_header *g_images[2];
static intptr_t g_slides[2];
static uint32_t g_image_count;

static uint32_t _dyld_image_count(void) { return g_image_count; }
static const struct mach_header *_dyld_get_image_header(uint32_t index) {
    return index < g_image_count ? g_images[index] : NULL;
}
static intptr_t _dyld_get_image_vmaddr_slide(uint32_t index) {
    return index < g_image_count ? g_slides[index] : 0;
}

__OVERLAP__

typedef struct {
    uintptr_t base;
    uintptr_t end;
} shdw_svc_jit_range_t;

static shdw_svc_jit_range_t shdw_svc_jit_ranges[8];
static size_t shdw_svc_jit_range_count;
typedef int pthread_mutex_t;
static pthread_mutex_t shdw_svc_jit_range_lock;
static int pthread_mutex_lock(pthread_mutex_t *m) { (void)m; return 0; }
static int pthread_mutex_unlock(pthread_mutex_t *m) { (void)m; return 0; }
static size_t shdw_svc_page_size(void) { return 0x1000; }

__UNTRACK__

static void *g_scan_address;
static size_t g_scan_size;
static vm_prot_t g_scan_prot;
static int g_scan_calls;

static void shdw_svc_jit_protect_after(void *address, size_t size,
                                       vm_prot_t protection) {
    g_scan_address = address;
    g_scan_size = size;
    g_scan_prot = protection;
    g_scan_calls++;
}

__SCAN_ICACHE__

typedef uintptr_t vm_address_t;
typedef size_t vm_size_t;
#define FALSE 0
typedef struct {
    uint8_t *base;
    size_t size;
    _Atomic BOOL active;
    BOOL map_jit;
} shdw_svc_jit_island_t;

static shdw_svc_jit_island_t g_island = {(uint8_t *)0x8000, 0x1000, YES, NO};
static vm_prot_t g_island_prot = VM_PROT_READ | VM_PROT_WRITE;
static unsigned g_internal_depth;
static BOOL g_published;

#define SHADOW_INTERNAL_SCOPE \
    for (BOOL once = (++g_internal_depth, YES); once; once = NO, --g_internal_depth)

static kern_return_t vm_protect(int task, vm_address_t addr, vm_size_t size,
                                BOOL maximum, vm_prot_t prot) {
    if(task != mach_task_self() || addr != (uintptr_t)g_island.base ||
       size != g_island.size || maximum) {
        return KERN_FAILURE;
    }
    g_island_prot = prot;
    return KERN_SUCCESS;
}

static BOOL shdw_svc_region_executable(uintptr_t addr, size_t size) {
    // External queries skip active islands, even after the VM grants RX.
    return g_internal_depth && addr == (uintptr_t)g_island.base &&
           size == g_island.size && (g_island_prot & VM_PROT_EXECUTE);
}

__PUBLISH_ISLAND__

static void shdw_svc_patch_jit_chunk_internal(uintptr_t addr, size_t size,
                                              uintptr_t base, size_t span,
                                              vm_prot_t prot, BOOL before) {
    (void)addr; (void)size; (void)base; (void)span; (void)prot; (void)before;
    g_published = shdw_svc_island_publish(&g_island);
}

__PATCH_CHUNK__

static void test_jit_island_publication(void) {
    shdw_svc_patch_jit_chunk(0x4000, 0x1000, 0x4000, 0x1000,
                             VM_PROT_READ | VM_PROT_WRITE, YES);
    assert(g_published);
    assert(g_island_prot == (VM_PROT_READ | VM_PROT_EXECUTE));
    assert(!shdw_svc_region_executable((uintptr_t)g_island.base, g_island.size));
}

static void put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static void test_preflight(void) {
    const size_t chunk = __CHUNK_SIZE__;
    uint8_t *buf = (uint8_t *)calloc(1, chunk * 2 + 64);
    const uint32_t svc = 0xD4000001u;
    assert(buf != NULL);

    g_read_buf = buf;
    g_read_len = chunk * 2 + 64;
    g_fail_chunk = 0;
    g_short_read = 0;
    g_read_calls = 0;

    assert(shdw_svc_preflight_has_site((uintptr_t)buf, chunk) == SHDW_SVC_PREFLIGHT_NONE);
    assert(g_read_calls == 1);

    /* A site in the second 16 KiB chunk proves chunked reads continue. */
    put_u32(buf + chunk + 8, svc);
    g_read_calls = 0;
    assert(shdw_svc_preflight_has_site((uintptr_t)buf, chunk * 2) == SHDW_SVC_PREFLIGHT_HIT);
    assert(g_read_calls >= 2);

    /* Clear the site; a failed second read must be reported, never trusted. */
    memset(buf + chunk + 8, 0, 4);
    g_fail_chunk = 1;
    assert(shdw_svc_preflight_has_site((uintptr_t)buf, chunk * 2) == SHDW_SVC_PREFLIGHT_FAULT);
    g_fail_chunk = 0;

    /* A short read is a fault for the chunk. */
    g_short_read = 1;
    assert(shdw_svc_preflight_has_site((uintptr_t)buf, chunk) == SHDW_SVC_PREFLIGHT_FAULT);
    g_short_read = 0;

    assert(shdw_svc_preflight_has_site((uintptr_t)buf, 3) == SHDW_SVC_PREFLIGHT_FAULT);
    assert(shdw_svc_preflight_has_site(UINTPTR_MAX - 4, 16) == SHDW_SVC_PREFLIGHT_FAULT);

    free(buf);
}

static struct mach_header *make_image(const char *name,
                                      uint64_t base, uint64_t size) {
    size_t need = sizeof(struct mach_header) + sizeof(struct segment_command_64);
    char *raw = (char *)calloc(1, need);
    struct mach_header *mh = (struct mach_header *)raw;
    struct segment_command_64 *seg =
        (struct segment_command_64 *)(raw + sizeof(struct mach_header));
    assert(raw != NULL);
    mh->magic = MH_MAGIC_64;
    mh->ncmds = 1;
    mh->sizeofcmds = sizeof(*seg);
    seg->cmd = LC_SEGMENT_64;
    seg->cmdsize = sizeof(*seg);
    snprintf(seg->segname, sizeof(seg->segname), "%s", name);
    seg->vmaddr = base;
    seg->vmsize = size;
    return mh;
}

static void test_protection_decision(void) {
    const vm_prot_t R = VM_PROT_READ;
    const vm_prot_t W = VM_PROT_WRITE;
    const vm_prot_t X = VM_PROT_EXECUTE;

    assert(shdw_svc_jit_protect_decision(R | W, R | W) == SHDW_SVC_JIT_DECISION_NONE);
    assert(shdw_svc_jit_protect_decision(R | W, R | W | X) ==
           SHDW_SVC_JIT_DECISION_PREPATCH);
    assert(shdw_svc_jit_protect_decision(R, R | X) == SHDW_SVC_JIT_DECISION_SCAN_AFTER);
    assert(shdw_svc_jit_protect_decision(R | X, R | X) == SHDW_SVC_JIT_DECISION_NONE);
    assert(shdw_svc_jit_protect_decision(R | W | X, R | X) ==
           SHDW_SVC_JIT_DECISION_SCAN_AFTER);
    assert(shdw_svc_jit_protect_decision(R | W | X, R | W | X) ==
           SHDW_SVC_JIT_DECISION_NONE);
    assert(shdw_svc_jit_protect_decision(R | X, R | W | X) == SHDW_SVC_JIT_DECISION_NONE);
}

static void test_snapshot_admission(void) {
    const vm_prot_t R = VM_PROT_READ;
    const vm_prot_t W = VM_PROT_WRITE;
    const vm_prot_t X = VM_PROT_EXECUTE;

    assert(shdw_svc_snapshot_region_admitted(YES, R | X, NO, NO) == YES);
    assert(shdw_svc_snapshot_region_admitted(YES, R | W | X, NO, NO) == YES);
    assert(shdw_svc_snapshot_region_admitted(YES, R | W, NO, NO) == NO);
    assert(shdw_svc_snapshot_region_admitted(NO, R | X, YES, NO) == YES);
    assert(shdw_svc_snapshot_region_admitted(NO, R | W | X, YES, NO) == NO);
    assert(shdw_svc_snapshot_region_admitted(NO, R | W | X, YES, YES) == YES);
    assert(shdw_svc_snapshot_region_admitted(NO, R | X, NO, NO) == NO);
    assert(shdw_svc_snapshot_region_admitted(NO, R, YES, NO) == NO);
    assert(shdw_svc_snapshot_region_admitted(NO, R | W, YES, NO) == NO);
}

static void test_untrack_range(void) {
    shdw_svc_jit_ranges[0] = (shdw_svc_jit_range_t){0x100000, 0x108000};
    shdw_svc_jit_ranges[1] = (shdw_svc_jit_range_t){0x200000, 0x204000};
    shdw_svc_jit_range_count = 2;

    /* Interior deallocate is kept conservatively. */
    shdw_svc_jit_untrack_range((void *)0x102000, 0x2000);
    assert(shdw_svc_jit_range_count == 2);
    assert(shdw_svc_jit_ranges[0].base == 0x100000 &&
           shdw_svc_jit_ranges[0].end == 0x108000);

    /* Left and right trims keep the remaining part of the range. */
    shdw_svc_jit_untrack_range((void *)0x100000, 0x2000);
    assert(shdw_svc_jit_range_count == 2);
    assert(shdw_svc_jit_ranges[0].base == 0x102000 &&
           shdw_svc_jit_ranges[0].end == 0x108000);
    shdw_svc_jit_untrack_range((void *)0x106000, 0x2000);
    assert(shdw_svc_jit_range_count == 2);
    assert(shdw_svc_jit_ranges[0].base == 0x102000 &&
           shdw_svc_jit_ranges[0].end == 0x106000);

    /* Fully covered entries are removed; the unrelated range survives. */
    shdw_svc_jit_untrack_range((void *)0x200000, 0x4000);
    assert(shdw_svc_jit_range_count == 1);
    assert(shdw_svc_jit_ranges[0].base == 0x102000 &&
           shdw_svc_jit_ranges[0].end == 0x106000);
    shdw_svc_jit_untrack_range((void *)0x102000, 0x4000);
    assert(shdw_svc_jit_range_count == 0);
}

static void test_scan_icache_range(void) {
    g_scan_address = NULL;
    g_scan_size = 0;
    g_scan_prot = 0;
    g_scan_calls = 0;

    shdw_svc_scan_icache_range((void *)0x1234, 1);
    assert(g_scan_calls == 1);
    assert(g_scan_address == (void *)0x1000);
    assert(g_scan_size == 0x1000);
    assert((g_scan_prot & VM_PROT_READ) != 0);
    assert((g_scan_prot & VM_PROT_EXECUTE) != 0);

    g_scan_calls = 0;
    shdw_svc_scan_icache_range((void *)0x2000, 0x1000);
    assert(g_scan_calls == 1);
    assert(g_scan_address == (void *)0x2000);
    assert(g_scan_size == 0x1000);

    g_scan_calls = 0;
    shdw_svc_scan_icache_range((void *)0x2ffc, 8);
    assert(g_scan_calls == 1);
    assert(g_scan_address == (void *)0x2000);
    assert(g_scan_size == 0x2000);

    g_scan_calls = 0;
    shdw_svc_scan_icache_range(NULL, 0x1000);
    shdw_svc_scan_icache_range((void *)0x1000, 0);
    shdw_svc_scan_icache_range((void *)(UINTPTR_MAX - 0x10), 0x100);
    shdw_svc_scan_icache_range((void *)(UINTPTR_MAX - 0xfff), 1);
    assert(g_scan_calls == 0);
}

static void test_image_overlap(void) {
    struct mach_header *mh = make_image("__TEXT", 0x100000000ull, 0x8000);
    g_images[0] = mh;
    g_slides[0] = 0;
    g_image_count = 1;

    assert(shdw_svc_range_overlaps_image(0x100000000ull, 4) == YES);
    assert(shdw_svc_range_overlaps_image(0x100007ffcull, 16) == YES);
    assert(shdw_svc_range_overlaps_image(0xffffffffull, 16) == YES);
    assert(shdw_svc_range_overlaps_image(0x100008000ull, 0x4000) == NO);
    assert(shdw_svc_range_overlaps_image(0x0ffffffull, 1) == NO);
    assert(shdw_svc_range_overlaps_image(0x100000000ull, 0) == YES);

    /* A slide moves the span. */
    g_slides[0] = 0x200000000;
    assert(shdw_svc_range_overlaps_image(0x300000000ull, 4) == YES);
    assert(shdw_svc_range_overlaps_image(0x100000000ull, 4) == NO);

    free(mh);
    g_image_count = 0;
}

int main(void) {
    test_preflight();
    test_protection_decision();
    test_snapshot_admission();
    test_untrack_range();
    test_scan_icache_range();
    test_image_overlap();
    test_jit_island_publication();
    puts("verify-svc-jit: preflight, image overlap and island publication passed");
    return 0;
}
"""


harness = (
    HARNESS.replace("__MASK__", mask_def)
    .replace("__OPCODE__", opcode_def)
    .replace("__CHUNK__", chunk_def)
    .replace("__CHUNK_SIZE__", "(16UL * 1024UL)")
    .replace("__DECISION__", decision)
    .replace("__SNAPSHOT_ADMIT__", snapshot_admit)
    .replace("__IS_INSTRUCTION__", is_instruction)
    .replace("__PREFLIGHT__", preflight)
    .replace("__OVERLAP__", overlap)
    .replace("__UNTRACK__", untrack)
    .replace("__SCAN_ICACHE__", scan_icache)
    .replace("__PUBLISH_ISLAND__", publish_island)
    .replace("__PATCH_CHUNK__", patch_chunk)
)

with tempfile.TemporaryDirectory(prefix="shadow-svc-jit-") as tmp:
    test = Path(tmp) / "test.c"
    executable = Path(tmp) / "test"
    test.write_text(harness)
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
        str(test), "-o", str(executable),
    ], check=True)
    subprocess.run([str(executable)], check=True)
