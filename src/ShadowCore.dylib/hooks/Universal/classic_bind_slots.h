#ifndef shadow_hooks_classic_bind_slots_h
#define shadow_hooks_classic_bind_slots_h

// Pure-C walker over a classic (non-chained) LC_DYLD_INFO bind stream.
//
// HookKit's classic-image rebind path walks only the indirect-symbol pointer
// sections (__la_symbol_ptr / __got). A file-scope saved pointer such as a
// static function-pointer initializer is a generic bind in __DATA_CONST,__const
// and never appears in those sections. This walker reports every bind site so
// Shadow can update those saved pointers for symbols whose entrypoint cannot
// be inline-patched (iOS 15 shared-cache stubs). Malformed or threaded streams
// stop the walk without touching anything.

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t vmaddr;
    uint64_t vmsize;
} shdw_classic_segment_t;

typedef void (*shdw_classic_bind_fn)(void *ctx, const char *symbol,
                                     size_t symbol_len, uintptr_t address,
                                     int64_t addend);

static inline uint64_t shdw_classic_uleb(const uint8_t *buf, size_t *at,
                                         size_t end, int *ok) {
    uint64_t value = 0;
    unsigned shift = 0;
    while(*at < end) {
        uint8_t byte = buf[(*at)++];
        if(shift >= 64) {
            *ok = 0;
            return 0;
        }
        value |= (uint64_t)(byte & 0x7f) << shift;
        if(!(byte & 0x80)) {
            return value;
        }
        shift += 7;
    }
    *ok = 0;
    return 0;
}

static inline int64_t shdw_classic_sleb(const uint8_t *buf, size_t *at,
                                        size_t end, int *ok) {
    uint64_t value = 0;
    unsigned shift = 0;
    uint8_t byte = 0;
    while(*at < end) {
        byte = buf[(*at)++];
        if(shift >= 64) {
            *ok = 0;
            return 0;
        }
        value |= (uint64_t)(byte & 0x7f) << shift;
        shift += 7;
        if(!(byte & 0x80)) {
            if(shift < 64 && (byte & 0x40)) {
                value |= ~(uint64_t)0 << shift;
            }
            return (int64_t)value;
        }
    }
    *ok = 0;
    return 0;
}

static inline void shdw_classic_bind_iterate(
    const uint8_t *bind, size_t bind_size,
    const shdw_classic_segment_t *segments, size_t segment_count,
    uintptr_t slide, shdw_classic_bind_fn visit, void *ctx) {
    if(!bind || !visit) {
        return;
    }

    size_t at = 0;
    uint32_t seg = 0;
    uint64_t off = 0;
    int64_t addend = 0;
    const char *symbol = NULL;
    size_t symbol_len = 0;
    int ok = 1;

#define SHDW_CLASSIC_EMIT()                                                   \
    do {                                                                      \
        if(ok && symbol && seg < segment_count &&                             \
           off <= segments[seg].vmsize &&                                     \
           segments[seg].vmsize - off >= sizeof(uintptr_t)) {                 \
            uint64_t raw = slide + segments[seg].vmaddr;                       \
            if(raw >= slide && raw <= UINT64_MAX - off) {                      \
                visit(ctx, symbol, symbol_len, (uintptr_t)(raw + off),         \
                      addend);                                                 \
            } else {                                                           \
                ok = 0;                                                        \
            }                                                                  \
        } else {                                                               \
            ok = 0;                                                            \
        }                                                                      \
    } while(0)

    while(at < bind_size && ok) {
        uint8_t opcode = bind[at++];
        uint8_t imm = opcode & 0x0f;

        switch(opcode & 0xf0) {
            case 0x00:  // DONE
                if(opcode == 0x00) {
                    return;
                }
                ok = 0;
                break;
            case 0x10:  // SET_DYLIB_ORDINAL_IMM
                break;
            case 0x20: {  // SET_DYLIB_ORDINAL_ULEB
                (void)shdw_classic_uleb(bind, &at, bind_size, &ok);
                break;
            }
            case 0x30:  // SET_DYLIB_SPECIAL_IMM
                break;
            case 0x40: {  // SET_SYMBOL_TRAILING_FLAGS_IMM
                size_t start = at;
                while(at < bind_size && bind[at] != 0) {
                    at++;
                }
                if(at >= bind_size) {
                    ok = 0;
                    break;
                }
                symbol = (const char *)(bind + start);
                symbol_len = at - start;
                at++;
                break;
            }
            case 0x50:  // SET_TYPE_IMM
                break;
            case 0x60:  // SET_ADDEND_SLEB
                addend = shdw_classic_sleb(bind, &at, bind_size, &ok);
                break;
            case 0x70:  // SET_SEGMENT_AND_OFFSET_ULEB
                seg = imm;
                off = shdw_classic_uleb(bind, &at, bind_size, &ok);
                break;
            case 0x80: {  // ADD_ADDR_ULEB (signed two's-complement delta)
                uint64_t delta = shdw_classic_uleb(bind, &at, bind_size, &ok);
                if(ok) {
                    off += delta;
                }
                break;
            }
            case 0x90:  // DO_BIND
                SHDW_CLASSIC_EMIT();
                if(ok && off > UINT64_MAX - sizeof(uintptr_t)) {
                    ok = 0;
                } else if(ok) {
                    off += sizeof(uintptr_t);
                }
                break;
            case 0xa0: {  // DO_BIND_ADD_ADDR_ULEB
                SHDW_CLASSIC_EMIT();
                uint64_t delta = shdw_classic_uleb(bind, &at, bind_size, &ok);
                if(ok) {
                    off += sizeof(uintptr_t) + delta;
                }
                break;
            }
            case 0xb0: {  // DO_BIND_ADD_ADDR_IMM_SCALED
                SHDW_CLASSIC_EMIT();
                uint64_t step = sizeof(uintptr_t) + (uint64_t)imm * 8;
                if(ok && off > UINT64_MAX - step) {
                    ok = 0;
                } else if(ok) {
                    off += step;
                }
                break;
            }
            case 0xc0: {  // DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                uint64_t count = shdw_classic_uleb(bind, &at, bind_size, &ok);
                uint64_t skip = shdw_classic_uleb(bind, &at, bind_size, &ok);
                uint64_t step = sizeof(uintptr_t);
                if(ok && skip <= UINT64_MAX - step) {
                    step += skip;
                } else if(ok) {
                    ok = 0;
                }
                for(uint64_t i = 0; ok && i < count; i++) {
                    SHDW_CLASSIC_EMIT();
                    if(ok && off > UINT64_MAX - step) {
                        ok = 0;
                    } else if(ok) {
                        off += step;
                    }
                }
                break;
            }
            default:  // 0xd0 (threaded) and unknown opcodes
                ok = 0;
                break;
        }
    }

#undef SHDW_CLASSIC_EMIT
}

#endif  // shadow_hooks_classic_bind_slots_h
