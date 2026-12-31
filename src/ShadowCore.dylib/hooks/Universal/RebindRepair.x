#import "UniversalHooks.h"
#import "../HookCoordinator.h"
#import "classic_bind_slots.h"

#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <string.h>
#include <stdlib.h>

// Rebind-spec journal + event-driven repair (anti-fishhook).
//
// Two journals work together:
//   * the SLOT journal (SHDWHookSession.m, rebind_slots.h core) records every
//     import-slot address a rebind wrote, with the expected replacement.
//     Repair is check-then-store — no HookKit involvement, so it cannot hit
//     the "repeat request invalidates the plan" hazard and needs no session.
//   * this SPEC journal records every (symbol, replacement) pair installers
//     requested. It exists for late-loaded images: a global rebind only
//     covers imports bound at install time, so a detector framework dlopen'd
//     afterwards gets a scoped HookKit replay of the full journal.
//
// Both journals only grow on installer paths. Repair replays use the
// no-journal HookKit variant, so an image event never feeds the journal it
// is repairing (75 specs x N images would otherwise explode it).
//
// Triggers (event-only, no timer): dyld add-image (slots sync, image replay
// async on main when a detector is engaged), detector escalation entry
// (slots sync), vm_protect-guard deny (trip + coalesced async slots repair).

#define SHDW_REBIND_SPECS_MAX 320

typedef struct {
    char* name;
    void* replacement;
    // Caller-owned original cell, or NULL. Must be process-lifetime: replay
    // dereferences it on later image loads, after the installer returned.
    void** originalCell;
} shdw_rebind_spec_t;

static shdw_rebind_spec_t gSHDWRebindSpecs[SHDW_REBIND_SPECS_MAX];
static uint32_t gSHDWRebindSpecCount;
static uint32_t gSHDWRebindSpecOverflowed;

void SHDWRebindJournalNote(const char* symbolName, void* replacement, void** originalCell) {
    if(!symbolName || !symbolName[0] || !replacement) {
        return;
    }
    uint32_t count = __atomic_load_n(&gSHDWRebindSpecCount, __ATOMIC_ACQUIRE);
    for(uint32_t i = 0; i < count; i++) {
        if(gSHDWRebindSpecs[i].replacement == replacement &&
           strcmp(gSHDWRebindSpecs[i].name, symbolName) == 0) {
            return;
        }
    }
    if(count >= SHDW_REBIND_SPECS_MAX) {
        if(!__atomic_exchange_n(&gSHDWRebindSpecOverflowed, 1, __ATOMIC_ACQ_REL)) {
            NSLog(@"[Shadow] rebind spec journal full (%u) — new-image replay will miss %s",
                  count, symbolName);
        }
        return;
    }
    char* copy = strdup(symbolName);
    if(!copy) {
        return;
    }
    gSHDWRebindSpecs[count] = (shdw_rebind_spec_t){ copy, replacement, originalCell };
    __atomic_store_n(&gSHDWRebindSpecCount, count + 1, __ATOMIC_RELEASE);
}

// --- Classic LC_DYLD_INFO bind slots -------------------------------------
// HookKit's classic-image rebind walk only visits indirect-symbol pointer
// sections (__la_symbol_ptr / __got). A saved function pointer initialized at
// file scope is a generic bind in __DATA_CONST,__const; those slots keep the
// pre-rebind address unless we walk the bind stream ourselves. This is the
// fallback lane for symbols whose shared-cache entrypoint cannot be
// inline-patched.

static BOOL shdw_rebind_symbol_matches(const char* symbol, size_t length,
                                       const char* wanted) {
    if(!symbol || !wanted) {
        return NO;
    }
    size_t n = strlen(wanted);
    if(length == n && memcmp(symbol, wanted, n) == 0) {
        return YES;
    }
    return length == n + 1 && symbol[0] == '_' &&
           memcmp(symbol + 1, wanted, n) == 0;
}

static BOOL shdw_rebind_prepare_slot_write(uintptr_t address,
                                           uintptr_t *page_start,
                                           uintptr_t *page_span,
                                           vm_prot_t *restore_prot) {
    if(!address || (address & (sizeof(uintptr_t) - 1))) {
        return NO;
    }
    vm_size_t page = vm_page_size;
    if(page < 4096) {
        page = 4096;
    }
    uintptr_t start = address & ~(uintptr_t)(page - 1);
    uintptr_t end = address + sizeof(uintptr_t);
    uintptr_t span = ((end - start) + page - 1) & ~(uintptr_t)(page - 1);

    vm_prot_t original_prot = VM_PROT_READ;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    vm_address_t region = (vm_address_t)start;
    vm_size_t region_size = 0;
    mach_port_t object_name = MACH_PORT_NULL;
    if(vm_region_64(mach_task_self(), &region, &region_size,
                    VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
                    &info_count, &object_name) == KERN_SUCCESS) {
        original_prot = info.protection;
    }
    if(object_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), object_name);
    }

    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)start,
                                  (vm_size_t)span, FALSE,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if(kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), (vm_address_t)start,
                        (vm_size_t)span, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE);
    }
    if(kr != KERN_SUCCESS) {
        return NO;
    }
    *page_start = start;
    *page_span = span;
    *restore_prot = original_prot;
    return YES;
}

static void shdw_rebind_write_pointer_slot(uintptr_t address,
                                           uintptr_t expected,
                                           uintptr_t replacement) {
    uintptr_t start = 0;
    uintptr_t span = 0;
    vm_prot_t original_prot = VM_PROT_READ;
    if(!shdw_rebind_prepare_slot_write(address, &start, &span,
                                       &original_prot)) {
        return;
    }
    if(__atomic_load_n((uintptr_t*)address, __ATOMIC_ACQUIRE) == expected) {
        __atomic_store_n((uintptr_t*)address, replacement, __ATOMIC_RELEASE);
    }
    vm_protect(mach_task_self(), (vm_address_t)start, (vm_size_t)span,
               FALSE, original_prot);
    if(__atomic_load_n((uintptr_t*)address, __ATOMIC_ACQUIRE) == replacement) {
        SHDWRememberBoundSlot(address, replacement);
    }
}

static void shdw_rebind_force_pointer_slot(uintptr_t address,
                                           uintptr_t replacement) {
    uintptr_t start = 0;
    uintptr_t span = 0;
    vm_prot_t original_prot = VM_PROT_READ;
    if(!shdw_rebind_prepare_slot_write(address, &start, &span,
                                       &original_prot)) {
        return;
    }
    if(__atomic_load_n((uintptr_t*)address, __ATOMIC_ACQUIRE) != replacement) {
        __atomic_store_n((uintptr_t*)address, replacement, __ATOMIC_RELEASE);
    }
    vm_protect(mach_task_self(), (vm_address_t)start, (vm_size_t)span,
               FALSE, original_prot);
    if(__atomic_load_n((uintptr_t*)address, __ATOMIC_ACQUIRE) == replacement) {
        SHDWRememberBoundSlot(address, replacement);
    }
}

// Repair one journaled slot with the same page-protection handling as the
// install-time writer: __DATA_CONST,__const slots stay read-only at rest, so
// a raw atomic store would fault when an undo attempt is repaired.
uint32_t SHDWRebindRepairOneSlot(uintptr_t address, uintptr_t expected) {
    if(!address || !expected) {
        return 0;
    }
    uintptr_t start = 0;
    uintptr_t span = 0;
    vm_prot_t original_prot = VM_PROT_READ;
    if(!shdw_rebind_prepare_slot_write(address, &start, &span,
                                       &original_prot)) {
        return 0;
    }
    uint32_t repaired = 0;
    if(__atomic_load_n((uintptr_t*)address, __ATOMIC_ACQUIRE) != expected) {
        __atomic_store_n((uintptr_t*)address, expected, __ATOMIC_RELEASE);
        repaired = __atomic_load_n((uintptr_t*)address, __ATOMIC_ACQUIRE) ==
                           expected
                       ? 1
                       : 0;
    }
    vm_protect(mach_task_self(), (vm_address_t)start, (vm_size_t)span,
               FALSE, original_prot);
    return repaired;
}

typedef struct {
    const char* wanted;
    const void* original;
    void* replacement;
} shdw_classic_slot_ctx_t;

static void shdw_classic_slot_visit(void* opaque, const char* symbol,
                                    size_t symbol_len, uintptr_t address,
                                    int64_t addend) {
    shdw_classic_slot_ctx_t* ctx = opaque;
    if(!ctx || addend != 0 ||
       !shdw_rebind_symbol_matches(symbol, symbol_len, ctx->wanted)) {
        return;
    }
    shdw_rebind_write_pointer_slot(address, (uintptr_t)ctx->original,
                                   (uintptr_t)ctx->replacement);
}

static void shdw_rebind_classic_image(const struct mach_header* header,
                                      intptr_t slide, const char* symbol,
                                      void* replacement, const void* original) {
    if(!header || header->magic != MH_MAGIC_64 || !symbol || !*symbol ||
       !replacement || !original || replacement == original) {
        return;
    }
    const struct mach_header_64* mh = (const struct mach_header_64*)header;
    const struct load_command* lc =
        (const struct load_command*)((const char*)mh + sizeof(*mh));
    shdw_classic_segment_t segments[64];
    size_t segment_count = 0;
    typedef struct {
        uint64_t addr;
        uint64_t size;
        uint32_t flags;
        uint32_t reserved1;
    } shdw_ptr_section_t;
    shdw_ptr_section_t sections[64];
    size_t section_count = 0;
    const struct segment_command_64* linkedit = NULL;
    uint32_t bind_off = 0;
    uint32_t bind_size = 0;
    uint32_t symoff = 0;
    uint32_t nsyms = 0;
    uint32_t stroff = 0;
    uint32_t strsize = 0;
    uint32_t indirectsymoff = 0;
    uint32_t indirectsymcount = 0;

    for(uint32_t i = 0; i < mh->ncmds; i++) {
        if(lc->cmdsize < sizeof(*lc)) {
            return;
        }
        if(lc->cmd == LC_SEGMENT_64 &&
           lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64* segment =
                (const struct segment_command_64*)lc;
            if(segment_count >= sizeof(segments) / sizeof(segments[0])) {
                return;
            }
            segments[segment_count].vmaddr = segment->vmaddr;
            segments[segment_count].vmsize = segment->vmsize;
            segment_count++;
            if(strncmp(segment->segname, "__LINKEDIT", 10) == 0) {
                linkedit = segment;
            }
            uint32_t nsects = segment->nsects;
            if(nsects &&
               sizeof(*segment) + (size_t)nsects * sizeof(struct section_64) >
                   lc->cmdsize) {
                return;
            }
            const struct section_64* sect =
                (const struct section_64*)(segment + 1);
            for(uint32_t j = 0; j < nsects && section_count < sizeof(sections) / sizeof(sections[0]); j++, sect++) {
                uint32_t type = sect->flags & SECTION_TYPE;
                if(type != S_LAZY_SYMBOL_POINTERS &&
                   type != S_NON_LAZY_SYMBOL_POINTERS) {
                    continue;
                }
                sections[section_count++] = (shdw_ptr_section_t){
                    .addr = sect->addr,
                    .size = sect->size,
                    .flags = sect->flags,
                    .reserved1 = sect->reserved1,
                };
            }
        } else if((lc->cmd == LC_DYLD_INFO_ONLY || lc->cmd == LC_DYLD_INFO) &&
                  lc->cmdsize >= sizeof(struct dyld_info_command)) {
            const struct dyld_info_command* info =
                (const struct dyld_info_command*)lc;
            bind_off = info->bind_off;
            bind_size = info->bind_size;
        } else if(lc->cmd == LC_SYMTAB &&
                  lc->cmdsize >= sizeof(struct symtab_command)) {
            const struct symtab_command* info =
                (const struct symtab_command*)lc;
            symoff = info->symoff;
            nsyms = info->nsyms;
            stroff = info->stroff;
            strsize = info->strsize;
        } else if(lc->cmd == LC_DYSYMTAB &&
                  lc->cmdsize >= sizeof(struct dysymtab_command)) {
            const struct dysymtab_command* info =
                (const struct dysymtab_command*)lc;
            indirectsymoff = info->indirectsymoff;
            indirectsymcount = info->nindirectsyms;
        }
        lc = (const struct load_command*)((const char*)lc + lc->cmdsize);
    }

    if(!linkedit) {
        return;
    }
    const uint8_t* linkedit_base =
        (const uint8_t*)(uintptr_t)((uint64_t)linkedit->vmaddr +
                                    (uint64_t)(intptr_t)slide);
    shdw_classic_slot_ctx_t ctx = {
        .wanted = symbol,
        .original = original,
        .replacement = replacement,
    };

    if(bind_off && bind_size &&
       bind_off >= linkedit->fileoff &&
       (uint64_t)(bind_off - linkedit->fileoff) + bind_size <=
           linkedit->filesize) {
        const uint8_t* bind = linkedit_base + (bind_off - linkedit->fileoff);
        shdw_classic_bind_iterate(bind, bind_size, segments, segment_count,
                                  (uintptr_t)slide, shdw_classic_slot_visit, &ctx);
    }

    // HookKit's rebind plan is all-or-nothing: lazy __la_symbol_ptr slots
    // still holding their resolver and eager __data binds holding the real
    // target can disagree, rejecting the whole plan. Walk the indirect
    // symbol pointer sections ourselves and force matching slots so those
    // imports reach the same replacement as the classic bind stream.
    if(section_count && nsyms && strsize && indirectsymcount &&
       symoff >= linkedit->fileoff && stroff >= linkedit->fileoff &&
       indirectsymoff >= linkedit->fileoff &&
       (uint64_t)(symoff - linkedit->fileoff) +
               (uint64_t)nsyms * sizeof(struct nlist_64) <= linkedit->filesize &&
       (uint64_t)(stroff - linkedit->fileoff) + strsize <= linkedit->filesize &&
       (uint64_t)(indirectsymoff - linkedit->fileoff) +
               (uint64_t)indirectsymcount * sizeof(uint32_t) <= linkedit->filesize) {
        const struct nlist_64* symtab =
            (const struct nlist_64*)(linkedit_base +
                                     (symoff - linkedit->fileoff));
        const char* strtab =
            (const char*)(linkedit_base + (stroff - linkedit->fileoff));
        const uint32_t* indirect =
            (const uint32_t*)(linkedit_base +
                              (indirectsymoff - linkedit->fileoff));
        for(size_t s = 0; s < section_count; s++) {
            const shdw_ptr_section_t* sec = &sections[s];
            if(!sec->size || sec->size % sizeof(uintptr_t)) {
                continue;
            }
            uint64_t slots = sec->size / sizeof(uintptr_t);
            for(uint64_t j = 0; j < slots; j++) {
                uint64_t idx = (uint64_t)sec->reserved1 + j;
                if(idx >= indirectsymcount) {
                    break;
                }
                uint32_t symidx = indirect[idx];
                if((symidx & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) ||
                   symidx >= nsyms) {
                    continue;
                }
                uint32_t strx = symtab[symidx].n_un.n_strx;
                if(strx >= strsize) {
                    continue;
                }
                const char* name = strtab + strx;
                size_t maxlen = strsize - strx;
                size_t len = strnlen(name, maxlen);
                if(len == maxlen ||
                   !shdw_rebind_symbol_matches(name, len, ctx.wanted)) {
                    continue;
                }
                uintptr_t slot = (uintptr_t)(sec->addr +
                                             j * sizeof(uintptr_t) +
                                             (uint64_t)(intptr_t)slide);
                shdw_rebind_force_pointer_slot(slot, (uintptr_t)ctx.replacement);
            }
        }
    }
}

void SHDWRebindClassicBindSlots(const char* symbolName, void* replacement,
                                const void* original) {
    if(!symbolName || !symbolName[0] || !replacement || !original ||
       replacement == original) {
        return;
    }
    uint32_t count = _dyld_image_count();
    for(uint32_t i = 0; i < count; i++) {
        const struct mach_header* header = _dyld_get_image_header(i);
        if(!header || header->magic != MH_MAGIC_64) {
            continue;
        }
        shdw_rebind_classic_image(header, _dyld_get_image_vmaddr_slide(i),
                                  symbolName, replacement, original);
    }
}

static void shdw_rebind_classic_image_header(const void* imageHeader,
                                             const char* symbolName,
                                             void* replacement,
                                             const void* original) {
    if(!imageHeader || !symbolName || !symbolName[0] || !replacement ||
       !original) {
        return;
    }
    uint32_t count = _dyld_image_count();
    for(uint32_t i = 0; i < count; i++) {
        if(_dyld_get_image_header(i) == (const struct mach_header*)imageHeader) {
            shdw_rebind_classic_image((const struct mach_header*)imageHeader,
                                      _dyld_get_image_vmaddr_slide(i),
                                      symbolName, replacement, original);
            return;
        }
    }
}

// Scoped replay of one journal entry. Failures are routine (the image does
// not import the symbol) and stay silent; the global verify pass already
// covers install-time failures. When no install has established an original,
// the caller's cell is passed so this first import captures its predecessor;
// a cell that already holds a live original is left alone.
static void shdw_rebind_replay_one(SHDWHookSession* session,
                                   const shdw_rebind_spec_t* spec,
                                   const void* imageHeader) {
    NSString* name = [NSString stringWithUTF8String:spec->name];
    if(!name) {
        return;
    }
    void** cell = spec->originalCell;
    [session hookRebindSymbol:name
              withReplacement:spec->replacement
                     outOldPtr:(cell && *cell == NULL) ? cell : NULL
                 inCallerImage:imageHeader
                       journal:NO];
    if(cell && *cell) {
        shdw_rebind_classic_image_header(imageHeader, spec->name,
                                         spec->replacement, *cell);
    }
}

// Exported (like the header declares): late-image validation and the
// detector-gated loader path both resolve it from outside this image.
__attribute__((visibility("default")))
void SHDWRebindRepairImage(SHDWHookSession* session, const void* imageHeader) {
    if(!session || !imageHeader) {
        return;
    }
    uint32_t count = __atomic_load_n(&gSHDWRebindSpecCount, __ATOMIC_ACQUIRE);
    // Pass 1: the vm_protect import-slot guard first, so the remaining
    // replay is itself protected against a concurrent unhook. Pass 2:
    // everything else. (The guard is one symbol; the string compare is free
    // next to a HookKit commit.)
    for(uint32_t pass = 0; pass < 2; pass++) {
        for(uint32_t i = 0; i < count; i++) {
            BOOL isGuard =
                strcmp(gSHDWRebindSpecs[i].name, SHDW_IMPORT_GUARD_SYMBOL) == 0 ||
                strcmp(gSHDWRebindSpecs[i].name,
                       SHDW_IMPORT_MACH_GUARD_SYMBOL) == 0 ||
                strcmp(gSHDWRebindSpecs[i].name,
                       SHDW_IMPORT_KERNELRPC_GUARD_SYMBOL) == 0 ||
                strcmp(gSHDWRebindSpecs[i].name,
                       SHDW_IMPORT_KERNELRPC_PROTECT_GUARD_SYMBOL) == 0;
            if((pass == 0) != isGuard) {
                continue;
            }
            shdw_rebind_replay_one(session, &gSHDWRebindSpecs[i], imageHeader);
        }
    }
}

static uint32_t gSHDWRepairPending;

void SHDWRequestRebindRepair(void) {
    // Coalesced: at most one repair block queued. Runs on main, like the
    // detector escalation, so it never executes on a hook's stack or inside
    // the coordinator's lifecycle queue (whose re-entrancy guard would eat
    // a nested install).
    if(__atomic_exchange_n(&gSHDWRepairPending, 1, __ATOMIC_ACQ_REL)) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        __atomic_store_n(&gSHDWRepairPending, 0, __ATOMIC_RELEASE);
        SHDWRebindRepairSlots();
    });
}

void SHDWRequestRebindRepairImage(const void* imageHeader) {
    if(!imageHeader) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        // The image may have unloaded while queued; HookKit on a stale
        // EXACT_HEADER is at best a refusal, so re-resolve first.
        BOOL stillMapped = NO;
        uint32_t n = _dyld_image_count();
        for(uint32_t i = 0; i < n; i++) {
            if(_dyld_get_image_header(i) == (const struct mach_header*)imageHeader) {
                stillMapped = YES;
                break;
            }
        }
        if(!stillMapped) {
            return;
        }
        SHDWHookSession* session = [SHDWHookCoordinator shdw_sharedHookSession];
        SHDWRebindRepairImage(session, imageHeader);
    });
}
