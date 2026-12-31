#import "UniversalHooks.h"

// The SDK ships mach_vm.h as an error stub; declare the 64-bit Mach VM
// protection trap explicitly (same ABI used by mach_vm_map in syscall.x).
extern kern_return_t mach_vm_protect(vm_map_t target_task,
                                     mach_vm_address_t address,
                                     mach_vm_size_t size,
                                     boolean_t set_maximum,
                                     vm_prot_t new_protection);
extern kern_return_t _kernelrpc_mach_vm_protect(
    mach_port_name_t target, mach_vm_address_t address, mach_vm_size_t size,
    boolean_t set_maximum, vm_prot_t new_protection);
extern kern_return_t _kernelrpc_mach_vm_protect_trap(
    mach_port_name_t target, mach_vm_address_t address, mach_vm_size_t size,
    boolean_t set_maximum, vm_prot_t new_protection);

static _Atomic BOOL shdw_import_guard_active;
static _Atomic BOOL shdw_vm_protect_hook_installed;
static _Atomic BOOL shdw_mach_vm_protect_hook_installed;
static _Atomic BOOL shdw_kernelrpc_mach_vm_protect_trap_hook_installed;
static _Atomic BOOL shdw_kernelrpc_mach_vm_protect_hook_installed;

// Slot cells live on pages that are writable at install time or made
// copy-on-write temporarily; at rest __DATA_CONST slots are read-only. A
// write grant against a slot page that is already writable is an ordinary
// permission change, not an attempt to unlock the slot.
static BOOL shdw_import_slot_page_is_writable(uintptr_t address) {
    vm_address_t region = (vm_address_t)address;
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(
        mach_task_self(), &region, &region_size, VM_REGION_BASIC_INFO_64,
        (vm_region_info_t)&info, &info_count, &object_name);
    if(object_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), object_name);
    }
    return kr == KERN_SUCCESS && (info.protection & VM_PROT_WRITE);
}

// Anti-fishhook writes unlock a read-only import-slot page before replacing a
// lazy/non-lazy slot. Refuse any write-granting change — including the
// canonical VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY fishhook shape and
// setMaximum bumps — when the range overlaps a slot Shadow rebound and the
// containing page is still read-only; ordinary writes to writable pages keep
// native behavior.
static BOOL shdw_is_import_slot_rewrite(task_t task, uint64_t address,
                                        uint64_t size, boolean_t setMaximum,
                                        vm_prot_t protection) {
    (void)setMaximum;
    if(task != mach_task_self() || address > UINTPTR_MAX ||
       size > SIZE_MAX || !(protection & VM_PROT_WRITE)) {
        return NO;
    }
    if(!SHDWRangeOverlapsProtectedImportSlots((uintptr_t)address,
                                              (size_t)size)) {
        return NO;
    }
    return !shdw_import_slot_page_is_writable((uintptr_t)address);
}

kern_return_t shdw_import_slot_guard(BOOL external, task_t task,
                                     uint64_t address, uint64_t size,
                                     boolean_t setMaximum,
                                     vm_prot_t protection) {
    if(!external ||
       !atomic_load_explicit(&shdw_import_guard_active, memory_order_acquire) ||
       !shdw_is_import_slot_rewrite(task, address, size, setMaximum,
                                    protection)) {
        return KERN_SUCCESS;
    }

    // Only the PROTECTION CHANGE is refused: a caller that ignores the
    // return value (the fishhook idiom usually checks it) writes into a
    // still-read-only page and faults in its own frame. The attempt proves
    // an unhooker is active, so trip detector escalation (Tier-2) and queue
    // a slot repair for the direct-store undos this guard cannot see.
    // SHDWRequestRebindRepair is async; shdw_detector_detected is NOT when
    // this runs on the main thread — escalate() installs Tier-2
    // synchronously there so a just-returned verdict cannot race it (see
    // HookCoordinator.m), which means this frame can block for the install.
    shdw_detector_detected("import_slot");
    SHDWRequestRebindRepair();
    return KERN_PROTECTION_FAILURE;
}

static kern_return_t (*original_vm_protect_imports)(vm_map_t, vm_address_t,
                                                     vm_size_t, boolean_t,
                                                     vm_prot_t);
static kern_return_t (*original_mach_vm_protect_imports)(
    vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);
static kern_return_t (*original_kernelrpc_mach_vm_protect_trap_imports)(
    mach_port_name_t, mach_vm_address_t, mach_vm_size_t, boolean_t,
    vm_prot_t);
static kern_return_t (*original_kernelrpc_mach_vm_protect_imports)(
    mach_port_name_t, mach_vm_address_t, mach_vm_size_t, boolean_t,
    vm_prot_t);

#if defined(__arm64__)
static shdw_svc_jit_transition_t shdw_vm_protect_transition_before(
    BOOL external, task_t task, uint64_t address, uint64_t size,
    boolean_t setMaximum, vm_prot_t protection) {
    if(!external || task != mach_task_self() || setMaximum || !size ||
       !(protection & VM_PROT_EXECUTE) ||
       address > UINTPTR_MAX || size > SIZE_MAX) {
        return SHDW_SVC_JIT_TRANSITION_NONE;
    }
    int saved_errno = errno;
    shdw_svc_jit_transition_t transition =
        shdw_svc_jit_protect_before((void *)(uintptr_t)address, (size_t)size,
                                    protection);
    errno = saved_errno;
    return transition;
}

static void shdw_vm_protect_transition_after(uint64_t address, uint64_t size,
                                             vm_prot_t protection) {
    if(address > UINTPTR_MAX || size > SIZE_MAX) {
        return;
    }
    int saved_errno = errno;
    shdw_svc_jit_protect_after((void *)(uintptr_t)address, (size_t)size,
                               protection);
    errno = saved_errno;
}
#endif

static kern_return_t replaced_vm_protect_imports(vm_map_t task,
                                                   vm_address_t address,
                                                   vm_size_t size,
                                                   boolean_t setMaximum,
                                                   vm_prot_t protection) {
    BOOL outer = shdw_svc_jit_dispatch_enter();

    if(!outer) {
        kern_return_t result = original_vm_protect_imports
            ? original_vm_protect_imports(task, address, size, setMaximum,
                                          protection)
            : KERN_FAILURE;
        shdw_svc_jit_dispatch_leave();
        return result;
    }

    BOOL external = isCallerExternal();
    kern_return_t guard = shdw_import_slot_guard(
        external, task, (uint64_t)address, (uint64_t)size, setMaximum,
        protection);
    if(guard != KERN_SUCCESS) {
        shdw_svc_jit_dispatch_leave();
        return guard;
    }

#if defined(__arm64__)
    shdw_svc_jit_transition_t transition = shdw_vm_protect_transition_before(
        external, task, (uint64_t)address, (uint64_t)size, setMaximum,
        protection);
#endif

    kern_return_t result = original_vm_protect_imports
        ? original_vm_protect_imports(task, address, size, setMaximum,
                                      protection)
        : KERN_FAILURE;

#if defined(__arm64__)
    if(result == KERN_SUCCESS &&
       transition == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER) {
        shdw_vm_protect_transition_after((uint64_t)address, (uint64_t)size,
                                         protection);
    }
#endif

    shdw_svc_jit_dispatch_leave();
    return result;
}

static kern_return_t replaced_mach_vm_protect_imports(
    vm_map_t task, mach_vm_address_t address, mach_vm_size_t size,
    boolean_t setMaximum, vm_prot_t protection) {
    BOOL outer = shdw_svc_jit_dispatch_enter();

    if(!outer) {
        kern_return_t result = original_mach_vm_protect_imports
            ? original_mach_vm_protect_imports(task, address, size,
                                               setMaximum, protection)
            : KERN_FAILURE;
        shdw_svc_jit_dispatch_leave();
        return result;
    }

    BOOL external = isCallerExternal();
    kern_return_t guard = shdw_import_slot_guard(
        external, task, (uint64_t)address, (uint64_t)size, setMaximum,
        protection);
    if(guard != KERN_SUCCESS) {
        shdw_svc_jit_dispatch_leave();
        return guard;
    }

#if defined(__arm64__)
    shdw_svc_jit_transition_t transition = shdw_vm_protect_transition_before(
        external, task, (uint64_t)address, (uint64_t)size, setMaximum,
        protection);
#endif

    kern_return_t result = original_mach_vm_protect_imports
        ? original_mach_vm_protect_imports(task, address, size, setMaximum,
                                           protection)
        : KERN_FAILURE;

#if defined(__arm64__)
    if(result == KERN_SUCCESS &&
       transition == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER) {
        shdw_vm_protect_transition_after((uint64_t)address, (uint64_t)size,
                                         protection);
    }
#endif

    shdw_svc_jit_dispatch_leave();
    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_protect_trap_imports(
    mach_port_name_t target, mach_vm_address_t address, mach_vm_size_t size,
    boolean_t setMaximum, vm_prot_t protection) {
    BOOL outer = shdw_svc_jit_dispatch_enter();

    if(!outer) {
        kern_return_t result = original_kernelrpc_mach_vm_protect_trap_imports
            ? original_kernelrpc_mach_vm_protect_trap_imports(
                  target, address, size, setMaximum, protection)
            : KERN_FAILURE;
        shdw_svc_jit_dispatch_leave();
        return result;
    }

    BOOL external = isCallerExternal();
    kern_return_t guard = shdw_import_slot_guard(
        external, (task_t)target, (uint64_t)address, (uint64_t)size,
        setMaximum, protection);
    if(guard != KERN_SUCCESS) {
        shdw_svc_jit_dispatch_leave();
        return guard;
    }

#if defined(__arm64__)
    shdw_svc_jit_transition_t transition = shdw_vm_protect_transition_before(
        external, (task_t)target, (uint64_t)address, (uint64_t)size,
        setMaximum, protection);
#endif

    kern_return_t result =
        original_kernelrpc_mach_vm_protect_trap_imports
        ? original_kernelrpc_mach_vm_protect_trap_imports(
              target, address, size, setMaximum, protection)
        : KERN_FAILURE;

#if defined(__arm64__)
    if(result == KERN_SUCCESS &&
       transition == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER) {
        shdw_vm_protect_transition_after((uint64_t)address, (uint64_t)size,
                                         protection);
    }
#endif

    shdw_svc_jit_dispatch_leave();
    return result;
}

static kern_return_t replaced_kernelrpc_mach_vm_protect_imports(
    mach_port_name_t target, mach_vm_address_t address, mach_vm_size_t size,
    boolean_t setMaximum, vm_prot_t protection) {
    BOOL outer = shdw_svc_jit_dispatch_enter();

    if(!outer) {
        kern_return_t result = original_kernelrpc_mach_vm_protect_imports
            ? original_kernelrpc_mach_vm_protect_imports(
                  target, address, size, setMaximum, protection)
            : KERN_FAILURE;
        shdw_svc_jit_dispatch_leave();
        return result;
    }

    BOOL external = isCallerExternal();
    kern_return_t guard = shdw_import_slot_guard(
        external, (task_t)target, (uint64_t)address, (uint64_t)size,
        setMaximum, protection);
    if(guard != KERN_SUCCESS) {
        shdw_svc_jit_dispatch_leave();
        return guard;
    }

#if defined(__arm64__)
    shdw_svc_jit_transition_t transition = shdw_vm_protect_transition_before(
        external, (task_t)target, (uint64_t)address, (uint64_t)size,
        setMaximum, protection);
#endif

    kern_return_t result =
        original_kernelrpc_mach_vm_protect_imports
        ? original_kernelrpc_mach_vm_protect_imports(
              target, address, size, setMaximum, protection)
        : KERN_FAILURE;

#if defined(__arm64__)
    if(result == KERN_SUCCESS &&
       transition == SHDW_SVC_JIT_TRANSITION_SCAN_AFTER) {
        shdw_vm_protect_transition_after((uint64_t)address, (uint64_t)size,
                                         protection);
    }
#endif

    shdw_svc_jit_dispatch_leave();
    return result;
}

static BOOL shdw_install_vm_protect_hook(SHDWHookSession* hooks) {
    if(atomic_load_explicit(&shdw_vm_protect_hook_installed,
                            memory_order_acquire)) {
        return YES;
    }

    // Resolve the export itself, not this image's import stub: that stub is
    // exactly what the rebinder replaces and would recurse after installation.
    if(!original_vm_protect_imports) {
        original_vm_protect_imports = (kern_return_t (*)(
            vm_map_t, vm_address_t, vm_size_t, boolean_t, vm_prot_t
        ))dlsym(RTLD_DEFAULT, SHDW_IMPORT_GUARD_SYMBOL);
    }
    if(!original_vm_protect_imports) return NO;
    SHDWRememberHookedIMPRemap((const void *)replaced_vm_protect_imports,
                               (const void *)original_vm_protect_imports);

    BOOL installed =
        [hooks hookRebindSymbol:[NSString stringWithUTF8String:SHDW_IMPORT_GUARD_SYMBOL]
                withReplacement:replaced_vm_protect_imports
                       outOldPtr:NULL];
    if(installed) {
        atomic_store_explicit(&shdw_vm_protect_hook_installed, YES,
                              memory_order_release);
    }
    return installed;
}

static BOOL shdw_install_mach_protect_export(SHDWHookSession* hooks,
                                             const char* symbol,
                                             void* replacement,
                                             void** original,
                                             _Atomic BOOL* installed) {
    if(atomic_load_explicit(installed, memory_order_acquire)) {
        return YES;
    }

    void* sym = dlsym(RTLD_DEFAULT, symbol);
    if(!sym) return NO;

    BOOL entrypointInstalled =
        [hooks hookFunction:sym
              withReplacement:replacement
                     outOldPtr:original];
    BOOL rebound =
        [hooks hookRebindSymbol:[NSString stringWithUTF8String:symbol]
                withReplacement:replacement
                       outOldPtr:entrypointInstalled ? NULL : original];

    if(!entrypointInstalled && !*original) {
        *original = sym;
    }

    if(entrypointInstalled || rebound) {
        atomic_store_explicit(installed, YES, memory_order_release);
        return YES;
    }
    return NO;
}

static BOOL shdw_install_mach_vm_protect_hook(SHDWHookSession* hooks) {
    return shdw_install_mach_protect_export(
        hooks, SHDW_IMPORT_MACH_GUARD_SYMBOL,
        (void *)replaced_mach_vm_protect_imports,
        (void **)&original_mach_vm_protect_imports,
        &shdw_mach_vm_protect_hook_installed);
}

static BOOL shdw_install_kernelrpc_mach_vm_protect_trap_hook(
    SHDWHookSession* hooks) {
    return shdw_install_mach_protect_export(
        hooks, SHDW_IMPORT_KERNELRPC_GUARD_SYMBOL,
        (void *)replaced_kernelrpc_mach_vm_protect_trap_imports,
        (void **)&original_kernelrpc_mach_vm_protect_trap_imports,
        &shdw_kernelrpc_mach_vm_protect_trap_hook_installed);
}

static BOOL shdw_install_kernelrpc_mach_vm_protect_hook(
    SHDWHookSession* hooks) {
    return shdw_install_mach_protect_export(
        hooks, SHDW_IMPORT_KERNELRPC_PROTECT_GUARD_SYMBOL,
        (void *)replaced_kernelrpc_mach_vm_protect_imports,
        (void **)&original_kernelrpc_mach_vm_protect_imports,
        &shdw_kernelrpc_mach_vm_protect_hook_installed);
}

void shdw_universal_vm_protect_transition_install(SHDWHookSession* hooks) {
#if defined(__arm64__)
    if(hooks) {
        (void)shdw_install_vm_protect_hook(hooks);
        (void)shdw_install_mach_vm_protect_hook(hooks);
        (void)shdw_install_kernelrpc_mach_vm_protect_trap_hook(hooks);
        (void)shdw_install_kernelrpc_mach_vm_protect_hook(hooks);
    }
#else
    (void)hooks;
#endif
}

void shdw_universal_import_slot_protection(SHDWHookSession* hooks) {
    atomic_store_explicit(&shdw_import_guard_active, YES, memory_order_release);
    (void)shdw_install_vm_protect_hook(hooks);
    (void)shdw_install_mach_vm_protect_hook(hooks);
    (void)shdw_install_kernelrpc_mach_vm_protect_trap_hook(hooks);
    (void)shdw_install_kernelrpc_mach_vm_protect_hook(hooks);
}

void *shdw_vm_protect_replacement(void) {
    return atomic_load_explicit(&shdw_vm_protect_hook_installed,
                                memory_order_acquire)
        ? (void *)replaced_vm_protect_imports
        : NULL;
}

void *shdw_mach_vm_protect_replacement(void) {
    return atomic_load_explicit(&shdw_mach_vm_protect_hook_installed,
                                memory_order_acquire)
        ? (void *)replaced_mach_vm_protect_imports
        : NULL;
}

void *shdw_kernelrpc_mach_vm_protect_trap_replacement(void) {
    return atomic_load_explicit(&shdw_kernelrpc_mach_vm_protect_trap_hook_installed,
                                memory_order_acquire)
        ? (void *)replaced_kernelrpc_mach_vm_protect_trap_imports
        : NULL;
}

void *shdw_kernelrpc_mach_vm_protect_replacement(void) {
    return atomic_load_explicit(&shdw_kernelrpc_mach_vm_protect_hook_installed,
                                memory_order_acquire)
        ? (void *)replaced_kernelrpc_mach_vm_protect_imports
        : NULL;
}
