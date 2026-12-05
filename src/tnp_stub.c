/* ============================================================
 * P.A.S.S. TNP вЂ” РіРµРЅРµСЂР°С‚РѕСЂ СЃС‚Р°Р±РѕРІ Рё Р»Р°С‚Р°РЅРёРµ СЃР°Р№С‚РѕРІ.
 * ------------------------------------------------------------
 * Р”РІР° РєР»Р°СЃСЃР° СЃС‚Р°Р±РѕРІ:
 *  1. РќРђРўРР’РќР«Р• (Р±РµР· РІС‹Р·РѕРІР° C) РґР»СЏ РїСЂРѕСЃС‚С‹С… С„РѕСЂРј: TZCNT/LZCNT
 *     (bsf/bsr + С„Р»Р°РіРѕРІС‹Р№ С„РёРєСЃ lahf/sahf), POPCNT (SWAR),
 *     MOVBE (mov+bswap), CRC32 (С‚Р°Р±Р»РёС†Р°). Р¤Р»Р°РіРё вЂ” СЂРѕРІРЅРѕ РєР°Рє Сѓ
 *     Р¶РµР»РµР·Р° (РїСЂРѕР±Р° scripts/flags_probe.c: ZF=(res==0),
 *     CF=(src==0), PF=AF=SF=OF=0).
 *  2. GENERIC C-СЃС‚Р°Р±: РєР°РґСЂ = tnp_regs (rbp-РѕС‚РЅРѕСЃРёС‚РµР»СЊРЅС‹Р№),
 *     РІС‹Р·РѕРІ tnp_stub_c_entry(regs, insn). Р”Р»СЏ СЃС‚СЂРѕРє/AES/PCLMUL/
 *     16-Р±РёС‚РЅС‹С… С„РѕСЂРј.
 *
 * Р›Р°С‚Р°РЅРёРµ СЃР°Р№С‚Р° (len>=5) вЂ” Р°С‚РѕРјР°СЂРЅС‹Р№ РїСЂРѕС‚РѕРєРѕР»:
 *   Р±Р°Р№С‚0 = CC (int3, Р°С‚РѕРјР°СЂРЅР°СЏ Р·Р°РїРёСЃСЊ) в†’ С…РІРѕСЃС‚ rel32 в†’ Р±Р°Р№С‚0 = E9
 *   в†’ РѕСЃС‚Р°С‚РѕРє РІ nop. Р›СЋР±РѕР№ РїРѕС‚РѕРє РІ РѕРєРЅРµ РІРёРґРёС‚ Р»РёР±Рѕ РѕСЂРёРіРёРЅР°Р»+Р»РѕРІСѓС€РєСѓ
 *   (int3 в†’ СЌРјСѓР»СЏС†РёСЏ РїРѕ len РѕСЂРёРіРёРЅР°Р»Р°), Р»РёР±Рѕ РіРѕС‚РѕРІС‹Р№ jmp.
 *   x86-TSO: СЃС‚РѕСЂРё РІРёРґРЅС‹ РІ РїРѕСЂСЏРґРєРµ РїСЂРѕРіСЂР°РјРјС‹ (РЅСѓР¶РµРЅ Р»РёС€СЊ
 *   РєРѕРјРїРёР»СЏС‚РѕСЂРЅС‹Р№ Р±Р°СЂСЊРµСЂ).
 * ============================================================ */
#include "tnp_core.h"
#include "tnp_stub.h"
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER)
  #define TNP_NOINLINE __declspec(noinline)
  #define TNP_BARRIER() _ReadWriteBarrier()
#else
  #define TNP_NOINLINE __attribute__((noinline))
  #define TNP_BARRIER() __asm__ __volatile__("" ::: "memory")
#endif

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ РїСѓР»С‹ СЃС‚Р°Р±РѕРІ в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ */
#define TNP_POOL_SIZE   (4u * 1024u * 1024u)
#define TNP_STUB_MAX    2048            /* СЂРµР·РµСЂРІ РЅР° СЃС‚Р°Р±+РґРµСЃРєСЂРёРїС‚РѕСЂ */

static tnp_pool *tnp_pools;

/* РґРѕСЃС‚СѓРї Рє Р°РґР°РїС‚РµСЂСѓ СЏРґСЂР°: tnp_core_init РїСЂРёРІСЏР·С‹РІР°РµС‚ РµРіРѕ */
tnp_os_t tnp__os;

void tnp_stub_bind_os(const tnp_os_t *os)
{
    tnp__os = *os;
}

/* СЂРµР·РµСЂРІРёСЂСѓРµС‚ РґРѕ max_size Р±Р°Р№С‚ РІ РїСѓР»Рµ РЅРµ РґР°Р»РµРµ 2 Р“Р‘ РѕС‚ near_to */
static uint8_t *tnp_pool_reserve(uintptr_t near_to, size_t max_size)
{
    tnp_os_t *os = &tnp__os;
    for (tnp_pool *p = tnp_pools; p != NULL; p = p->next) {
        if (p->used + max_size > p->size) continue;
        uintptr_t lo = (uintptr_t)p->base, hi = lo + p->used;
        uint64_t d1 = (lo > near_to) ? lo - near_to : near_to - lo;
        uint64_t d2 = (hi > near_to) ? hi - near_to : near_to - hi;
        if (d1 < 0x7F000000ull && d2 < 0x7F000000ull)
            return p->base + p->used;
    }
    void *b = os->pool_alloc(os, TNP_POOL_SIZE, near_to);
    if (b == NULL) return NULL;
    tnp_pool *p = (tnp_pool *)malloc(sizeof(tnp_pool));
    if (p == NULL) return NULL;
    p->base = (uint8_t *)b; p->size = TNP_POOL_SIZE; p->used = 0;
    p->next = tnp_pools; tnp_pools = p;
    return p->base;
}

void *tnp_pool_alloc_for(uintptr_t near_to, size_t size)
{
    uint8_t *r = tnp_pool_reserve(near_to, size);
    if (r == NULL) return NULL;
    /* РєРѕРјРјРёС‚ СЃСЂР°Р·Сѓ: РёСЃРїРѕР»СЊР·СѓРµС‚СЃСЏ С‚РѕР»СЊРєРѕ РґРµСЃРєСЂРёРїС‚РѕСЂР°РјРё */
    for (tnp_pool *p = tnp_pools; p; p = p->next)
        if (r >= p->base && r < p->base + p->size) {
            p->used += (size + 15) & ~(size_t)15;
            break;
        }
    return r;
}

static void tnp_pool_commit(uint8_t *at, size_t used)
{
    for (tnp_pool *p = tnp_pools; p; p = p->next)
        if (at >= p->base && at < p->base + p->size) {
            size_t want = (uintptr_t)at - (uintptr_t)p->base + used;
            if (want > p->used) p->used = want;
            return;
        }
}

void tnp_stub_commit(uint8_t *at, size_t used)
{
    tnp_pool_commit(at, used);
}

void tnp_stub_reset(void)
{
    /* С‚РµСЃС‚С‹: РїСѓР» РЅРµ РѕСЃРІРѕР±РѕР¶РґР°РµРј (СЃС‚Р°Р±С‹ РјРѕРіСѓС‚ Р±С‹С‚СЊ Р¶РёРІС‹) */
}

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ РїРёСЃР°С‚РµР»СЊ Р±Р°Р№С‚РѕРІ в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ */
typedef struct { uint8_t *b; size_t n; } wr_t;
static void e8(wr_t *w, uint8_t v)  { w->b[w->n++] = v; }
static void e32(wr_t *w, uint32_t v){ memcpy(w->b + w->n, &v, 4); w->n += 4; }
static void e64(wr_t *w, uint64_t v){ memcpy(w->b + w->n, &v, 8); w->n += 8; }

static uint8_t rex(int W, int R, int X, int B)
{
    int r = (W ? 8 : 0) | (R ? 4 : 0) | (X ? 2 : 0) | (B ? 1 : 0);
    return (uint8_t)(r ? 0x40 + r : 0);
}

/* в”Ђв”Ђ РїРµСЂРµ-РєРѕРґРёСЂРѕРІР°РЅРёРµ rm-РѕРїРµСЂР°РЅРґР° в”Ђв”Ђ
 * Р”РІРµ С„Р°Р·С‹: emit_rm_rex (REX вЂ” Р”Рћ РѕРїРєРѕРґР°), Р·Р°С‚РµРј emit_rm_operand
 * (modrm/sib/disp вЂ” РїРѕСЃР»Рµ РѕРїРєРѕРґР°). reg_field вЂ” РїРѕР»Рµ reg.          */
static void emit_rm_rex(wr_t *w, const tnp_insn *d, uint8_t reg_field,
                        uint8_t rexbits)
{
    int W = (rexbits & 8) != 0;
    if (d->rm_is_reg) {
        uint8_t r = rex(W, reg_field >= 8, 0, d->rm_reg >= 8);
        if (r) e8(w, r);
        return;
    }
    if (d->mem_riprel) {
        uint8_t r = rex(W, reg_field >= 8, 0, 0);
        if (r) e8(w, r);
        return;
    }
    if (d->mem_base == 0xFF) {                 /* [index*scale+disp32] */
        uint8_t r = rex(W, reg_field >= 8,
                        d->mem_index != 0xFF && d->mem_index >= 8, 0);
        if (r) e8(w, r);
        return;
    }
    uint8_t r = rex(W, reg_field >= 8,
                    d->mem_index != 0xFF && d->mem_index >= 8,
                    d->mem_base >= 8);
    if (r) e8(w, r);
}

static void emit_rm_operand(wr_t *w, const tnp_insn *d, uint8_t reg_field,
                            uint64_t stub_base)
{
    if (d->rm_is_reg) {
        e8(w, 0xC0 | ((reg_field & 7) << 3) | (d->rm_reg & 7));
        return;
    }
    int64_t disp = d->mem_disp;
    if (d->mem_riprel) {
        uint64_t target = d->next_ip + (int64_t)d->mem_disp;
        e8(w, 0x05 | ((reg_field & 7) << 3));   /* mod=00 rm=101 riprel */
        uint64_t end = stub_base + w->n + 4;
        e32(w, (uint32_t)(int64_t)(target - end));
        return;
    }
    if (d->mem_base == 0xFF) {                  /* [index*scale + disp32] */
        e8(w, 0x04 | ((reg_field & 7) << 3));   /* mod=00 rm=100 SIB */
        uint8_t idx = (d->mem_index == 0xFF) ? 4 : (d->mem_index & 7);
        e8(w, (uint8_t)((d->mem_scale << 6) | (idx << 3) | 5));
        e32(w, (uint32_t)disp);
        return;
    }
    uint8_t base_enc = d->mem_base;
    int mod;
    if (disp == 0 && (base_enc & 7) != 5) mod = 0;
    else if (disp >= -128 && disp <= 127) mod = 1;
    else mod = 2;
    int use_sib = (d->mem_index != 0xFF) || ((base_enc & 7) == 4);
    if (use_sib) {
        e8(w, (uint8_t)((mod << 6) | ((reg_field & 7) << 3) | 4));
        uint8_t idx = (d->mem_index == 0xFF) ? 4 : (d->mem_index & 7);
        e8(w, (uint8_t)((d->mem_scale << 6) | (idx << 3) | (base_enc & 7)));
    } else {
        e8(w, (uint8_t)((mod << 6) | ((reg_field & 7) << 3) | (base_enc & 7)));
    }
    if (mod == 1) e8(w, (uint8_t)(int8_t)disp);
    else if (mod == 2) e32(w, (uint32_t)disp);
}

/* MOV reg, rm  (size 1/2/4/8; 1/2 в†’ movzx).
 * REX РєРѕРґРёСЂСѓРµС‚ РўРћР›Р¬РљРћ emit_rm (РѕРґРёРЅ СЂР°Р·!), С‚СѓС‚ вЂ” С‚РѕР»СЊРєРѕ РѕРїРєРѕРґ. */
static void emit_load(wr_t *w, int dst, const tnp_insn *d, int size,
                      uint64_t stub_base)
{
    uint8_t rexb = (uint8_t)(size == 8 ? 8 : 0);
    if (size == 1) {
        if (d->rm_is_reg) {
            /* Р±Р°Р№С‚РѕРІС‹Рµ rsp..rdi/r8-15 С‚СЂРµР±СѓСЋС‚ REX (РёРЅР°С‡Рµ AH..BH) */
            if (dst >= 8 || d->rm_reg >= 4) {
                uint8_t r = (uint8_t)(0x40 | (dst >= 8 ? 4 : 0) |
                                      (d->rm_reg >= 8 ? 1 : 0));
                e8(w, r);
            }
            e8(w, 0x0F); e8(w, 0xB6);
            e8(w, 0xC0 | ((dst & 7) << 3) | (d->rm_reg & 7));
            return;
        }
        emit_rm_rex(w, d, (uint8_t)(dst & 15), 0);
        e8(w, 0x0F); e8(w, 0xB6);
        emit_rm_operand(w, d, (uint8_t)(dst & 15), stub_base);
        return;
    }
    if (size == 2) {
        emit_rm_rex(w, d, (uint8_t)(dst & 15), 0);
        e8(w, 0x0F); e8(w, 0xB7);
        emit_rm_operand(w, d, (uint8_t)(dst & 15), stub_base);
        return;
    }
    /* 32/64: MOV reg, r/m (8B) */
    emit_rm_rex(w, d, (uint8_t)(dst & 15), rexb);
    e8(w, 0x8B);
    emit_rm_operand(w, d, (uint8_t)(dst & 15), stub_base);
}

/* MOV rm, reg (size 4/8; 2 в†’ 66 89). REX вЂ” РІ emit_rm. */
static void emit_store(wr_t *w, int src, const tnp_insn *d, int size,
                       uint64_t stub_base)
{
    uint8_t rexb = (uint8_t)(size == 8 ? 8 : 0);
    if (size == 2) e8(w, 0x66);
    emit_rm_rex(w, d, (uint8_t)(src & 15), rexb);
    e8(w, 0x89);
    emit_rm_operand(w, d, (uint8_t)(src & 15), stub_base);
}

/* mov reg, reg (89-С„РѕСЂРјР°: reg=РёСЃС‚РѕС‡РЅРёРє) */
static void emit_mov_rr(wr_t *w, int dst, int src, int size)
{
    uint8_t r = rex(size == 8, src >= 8, 0, dst >= 8);
    if (r) e8(w, r);
    e8(w, 0x89);
    e8(w, 0xC0 | ((src & 7) << 3) | (dst & 7));
}

static void emit_bswap(wr_t *w, int r_, int size)
{
    if (size == 2) e8(w, 0x66);
    uint8_t r = rex(size == 8, 0, 0, r_ >= 8);
    if (r) e8(w, r);
    e8(w, 0x0F); e8(w, (uint8_t)(0xC8 + (r_ & 7)));
}

/* bsf/bsr reg, reg */
static void emit_bsf(wr_t *w, int dst, int src, int size, int is_bsr)
{
    uint8_t r = rex(size == 8, dst >= 8, 0, src >= 8);
    if (r) e8(w, r);
    e8(w, 0x0F); e8(w, is_bsr ? 0xBD : 0xBC);
    e8(w, 0xC0 | ((dst & 7) << 3) | (src & 7));
}

/* movzx r32, r8-Р±Р°Р№С‚ СЂРµРіРёСЃС‚СЂР° (СѓС‡С‘С‚ SPL/BPL/SIL/DIL в†’ REX) */
static void emit_movzx_r8(wr_t *w, int dst, int srcb)
{
    uint8_t r = rex(0, dst >= 8, 0, srcb >= 4);
    if (r) e8(w, r);
    e8(w, 0x0F); e8(w, 0xB6);
    e8(w, 0xC0 | ((dst & 7) << 3) | (srcb & 7));
}

static void emit_push(wr_t *w, int r_)
{
    if (r_ >= 8) e8(w, 0x41);
    e8(w, (uint8_t)(0x50 + (r_ & 7)));
}
static void emit_pop(wr_t *w, int r_)
{
    if (r_ >= 8) e8(w, 0x41);
    e8(w, (uint8_t)(0x58 + (r_ & 7)));
}

/* mov r, imm32 (C7 /0 id); size 8 в†’ sign-extend (Р·РЅР°С‡РµРЅРёСЏ РјР°Р»С‹) */
static void emit_mov_imm(wr_t *w, int r_, int size, uint32_t v)
{
    /* C7 /0 В«mov r/m, imm32В»: РїСЂРёС‘РјРЅРёРє вЂ” RM-РїРѕР»Рµ ModRM в†’ СЂР°СЃС€РёСЂСЏРµС‚СЃСЏ
     * REX.B (Р° РЅРµ REX.R: reg-РїРѕР»Рµ Сѓ C7 /0 вЂ” СЂР°СЃС€РёСЂРµРЅРёРµ РѕРїРєРѕРґР°, РѕРЅРѕ
 * СЂР°РІРЅРѕ 0 Рё REX.R РёРіРЅРѕСЂРёСЂСѓРµС‚СЃСЏ). Р‘Р°Рі B-2046: РґР»СЏ dst=r8..r15 СЃС‚Р°Р±
     * РїРёСЃР°Р» РІ rax/rdi/... (rm&7) РІРјРµСЃС‚Рѕ dst вЂ” tzcnt %r11d,%r15d РєР»Р°Р»
     * 0x20 (С€РёСЂРёРЅСѓ) РІ EDI в†’ SIGSEGV opencode РЅР° mov 0x20(%rdi).   */
    uint8_t r = rex(size == 8, 0, 0, r_ >= 8);
    if (r) e8(w, r);
    e8(w, 0xC7);
    e8(w, (uint8_t)(0xC0 + (r_ & 7)));
    e32(w, v);
}

/* РІС…РѕРґ/РІС‹С…РѕРґ СЃС‚Р°Р±Р°: РѕР±РѕР№С‚Рё RED ZONE (128 Р‘ РїРѕРґ rsp) вЂ” РїСѓС€Рё СЃС‚Р°Р±Р°
 * РѕР±СЏР·Р°РЅС‹ РїРёСЃР°С‚СЊ РќРР–Р• [rsp-128]. sub/add rsp вЂ” СЂРµРіРёСЃС‚СЂРѕРІС‹Рµ РѕРї-С†РёРё,
 * РїР°РјСЏС‚Рё РЅРµ С‚СЂРѕРіР°СЋС‚.                                                          */
static void emit_sub_rsp(wr_t *w)
{
    e8(w, 0x48); e8(w, 0x81); e8(w, 0xEC); e32(w, 0x88);
}
static void emit_add_rsp(wr_t *w)
{
    /* lea rsp,[rsp+0x88]: РІРѕР·РІСЂР°С‚ rsp Р‘Р•Р— РёР·РјРµРЅРµРЅРёСЏ С„Р»Р°РіРѕРІ (add Р±С‹
     * Р·Р°С‚С‘СЂ СЂРµР·СѓР»СЊС‚Р°С‚ С„Р»Р°РіРѕРІРѕРіРѕ С„РёРєСЃР° lahf/sahf)                    */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0xA4); e8(w, 0x24); e32(w, 0x88);
}

static void emit_jmp_rel32(wr_t *w, uint64_t stub_base, uint64_t target)
{
    e8(w, 0xE9);
    uint64_t end = stub_base + w->n + 4;
    e32(w, (uint32_t)(int64_t)((int64_t)target - (int64_t)end));
}

/* jcc rel8 СЃ Р±СЌРјРїР°С‚С‡РµРј: РІРѕР·РІСЂР°С‰Р°РµС‚ СЃРјРµС‰РµРЅРёРµ rel8 РІ СЃС‚Р°Р±Рµ */
static size_t emit_jcc_rel8(wr_t *w, int cond /*0=O..7=BE*/)
{
    e8(w, (uint8_t)(0x70 + cond));
    size_t off = w->n;
    e8(w, 0);                                   /* placeholder */
    return off;
}
/* jmp rel8 (Р±РµР·СѓСЃР»РѕРІРЅС‹Р№) СЃ Р±СЌРјРїР°С‚С‡РµРј */
static size_t emit_jmp_rel8(wr_t *w)
{
    e8(w, 0xEB);
    size_t off = w->n;
    e8(w, 0);
    return off;
}
static void patch_rel8(wr_t *w, size_t off, uint64_t stub_base, uint64_t target)
{
    int8_t rel = (int8_t)((int64_t)target - (int64_t)(stub_base + off + 1));
    w->b[off] = (uint8_t)rel;
}

/* С„Р»Р°РіРѕРІС‹Р№ С„РёРєСЃ: СЃРѕС…СЂР°РЅРёС‚СЊ ZF, РѕР±РЅСѓР»РёС‚СЊ SF/AF/PF/CF (keepZF: РјР°СЃРєР° 0x42,
 * РёРЅР°С‡Рµ 0x02), РѕРїС†РёРѕРЅР°Р»СЊРЅРѕ СѓСЃС‚Р°РЅРѕРІРёС‚СЊ CF (0x01). lahf/sahf РЅРµ С‚СЂРѕРіР°СЋС‚ OF;
 * OF РѕР±РЅСѓР»С‘РЅ РїСЂРµРґС‹РґСѓС‰РёРј bsf (СЌРјРїРёСЂРёРєР°: bsf РіР°СЃРёС‚ РІСЃРµ С€РµСЃС‚СЊ).           */
static void emit_flag_fix(wr_t *w, int keep_zf, int set_cf)
{
    e8(w, 0x50);                                /* push rax          */
    e8(w, 0x9F);                                /* lahf              */
    e8(w, 0x80); e8(w, 0xE4); e8(w, keep_zf ? 0x42 : 0x02);  /* and ah */
    if (set_cf) { e8(w, 0x80); e8(w, 0xCC); e8(w, 0x01); }   /* or ah,1 */
    e8(w, 0x9E);                                /* sahf              */
    e8(w, 0x58);                                /* pop rax           */
}

/* shr r, imm8 */
static void emit_shr(wr_t *w, int r_, int size, uint8_t v)
{
    uint8_t r = rex(size == 8, 0, 0, r_ >= 8);
    if (r) e8(w, r);
    e8(w, 0xC1);
    e8(w, 0xE8 | (r_ & 7));
    e8(w, v);
}

/* xor r32, r32 */
static void emit_xor32(wr_t *w, int a, int b)
{
    uint8_t r = rex(0, a >= 8, 0, b >= 8);
    if (r) e8(w, r);
    e8(w, 0x31);
    e8(w, 0xC0 | ((a & 7) << 3) | (b & 7));
}

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ generic C-СЃС‚Р°Р± в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * rbp-РѕС‚РЅРѕСЃРёС‚РµР»СЊРЅС‹Р№ РєР°РґСЂ, СЃРѕРІРїР°РґР°СЋС‰РёР№ СЃ tnp_regs (base = rbp-0x188):
 *   gpr[i]  @ rbp-0x188+i*8,  xmm[i] @ rbp-0x108+i*16,  flags @ rbp-0x08 */
TNP_NOINLINE void tnp_stub_c_entry(tnp_regs *r, const tnp_insn *d)
{
    tnp_emulate_regs(r, d);
}

static void emit_generic_stub(wr_t *w, tnp_site *s, uint64_t stub_base)
{
    const int64_t FR = -0x188;                  /* Р±Р°Р·Р° tnp_regs РѕС‚ rbp */
    emit_sub_rsp(w);                            /* РѕР±РѕР№С‚Рё red zone    */
    e8(w, 0x55);                                /* push rbp           */
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xE5);      /* mov rbp, rsp       */
    e8(w, 0x48); e8(w, 0x81); e8(w, 0xEC); e32(w, 0x188); /* sub rsp */
    /* СЃРѕС…СЂР°РЅРёС‚СЊ 16 GPR: mov [rbp+d32], reg.
     * NB: rbp СѓР¶Рµ СЏРєРѕСЂСЊ вЂ” app-rbp Р»РµР¶РёС‚ РЅР° СЃС‚РµРєРµ [rbp]; app-rsp = rbp+8
     * (РґРѕ push rbp). РћР±Р° СЃР»РѕС‚Р° С‡РёРЅРёРј РѕС‚РґРµР»СЊРЅС‹РјРё РёРЅСЃС‚СЂСѓРєС†РёСЏРјРё РЅРёР¶Рµ.   */
    for (int i = 0; i < 16; i++) {
        uint8_t r = rex(1, i >= 8, 0, 0);
        e8(w, r); e8(w, 0x89);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + i * 8));
    }
    /* gpr[5] (rbp) = app-rbp: mov rax,[rbp]; mov [rbp-0x160],rax */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0x45); e8(w, 0x00);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0x85); e32(w, (uint32_t)(FR + 5 * 8));
    /* gpr[4] (rsp) = app-rsp = rbp+0x90 (0x88 sub + СЃР»РѕС‚ push rbp) */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0x85); e32(w, 0x90);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0x85); e32(w, (uint32_t)(FR + 4 * 8));
    /* СЃРѕС…СЂР°РЅРёС‚СЊ 16 XMM: movdqu [rbp+d32], xmm */
    for (int i = 0; i < 16; i++) {
        e8(w, 0xF3);
        if (i >= 8) e8(w, 0x44);                 /* REX СЃС‚СЂРѕРіРѕ РїРѕСЃР»РµРґРЅРёРј */
        e8(w, 0x0F); e8(w, 0x7F);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + 0x80 + i * 16));
    }
    /* С„Р»Р°РіРё: pushfq; pop [rbp-8] */
    e8(w, 0x9C);
    e8(w, 0x8F); e8(w, 0x85); e32(w, (uint32_t)(FR + 0x180));
    /* РІС‹СЂР°РІРЅРёРІР°РЅРёРµ СЃС‚РµРєР° РїРѕРґ РІС‹Р·РѕРІ + cld (DF РјРѕРі Р±С‹С‚СЊ 1 Сѓ РїСЂРёР»РѕР¶РµРЅРёСЏ) */
    e8(w, 0x48); e8(w, 0x83); e8(w, 0xE4); e8(w, 0xF0); /* and rsp,-16 */
    e8(w, 0xFC);                                /* cld                */
    /* РґРµСЃРєСЂРёРїС‚РѕСЂ С„РѕСЂРјС‹ вЂ” СЃСЂР°Р·Сѓ РїРѕСЃР»Рµ РєРѕРґР° (РІС‹СЂР°РІРЅРµРЅ РЅР° 8); Р°РґСЂРµСЃ
     * РґРѕРїРёСЃС‹РІР°РµРј Р±СЌРјРїР°С‚С‡РµРј РїРѕСЃР»Рµ С‚РѕРіРѕ, РєР°Рє РєРѕРґ РґРѕРїРёСЃР°РЅ                */
    /* Р°СЂРіСѓРјРµРЅС‚С‹ (imm64 Р°РґСЂРµСЃР° РґРµСЃРєСЂРёРїС‚РѕСЂР° вЂ” Р±СЌРјРїР°С‚С‡) */
    size_t imm_off;
#if defined(_WIN32)
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0x8D); e32(w, (uint32_t)FR);   /* lea rcx */
    e8(w, 0x48); e8(w, 0xBA); imm_off = w->n; e64(w, 0);            /* mov rdx */
#else
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0xBD); e32(w, (uint32_t)FR);   /* lea rdi */
    e8(w, 0x48); e8(w, 0xBE); imm_off = w->n; e64(w, 0);            /* mov rsi */
#endif
    e8(w, 0x48); e8(w, 0xB8); e64(w, (uint64_t)(uintptr_t)tnp_stub_c_entry);
    e8(w, 0xFF); e8(w, 0xD0);                   /* call rax          */
    /* РІРѕСЃСЃС‚Р°РЅРѕРІРёС‚СЊ GPR (РєСЂРѕРјРµ rsp Р rbp: СЏРєРѕСЂСЊ РµС‰С‘ РЅСѓР¶РµРЅ!) */
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 5) continue;
        uint8_t r = rex(1, i >= 8, 0, 0);
        e8(w, r); e8(w, 0x8B);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + i * 8));
    }
    /* РІРѕСЃСЃС‚Р°РЅРѕРІРёС‚СЊ XMM */
    for (int i = 0; i < 16; i++) {
        e8(w, 0xF3);
        if (i >= 8) e8(w, 0x44);                 /* REX СЃС‚СЂРѕРіРѕ РїРѕСЃР»РµРґРЅРёРј */
        e8(w, 0x0F); e8(w, 0x6F);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + 0x80 + i * 16));
    }
    /* С„Р»Р°РіРё: push [rbp-8]; popfq */
    e8(w, 0xFF); e8(w, 0xB5); e32(w, (uint32_t)(FR + 0x180));
    e8(w, 0x9D);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xEC);      /* mov rsp, rbp       */
    /* app-rbp вЂ” РџРћРЎР›Р•Р”РќРРњ: mov rbp,[rbp-0x160] (С‡С‚РµРЅРёРµ РґРѕ Р·Р°РїРёСЃРё) */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0xAD); e32(w, (uint32_t)(FR + 5 * 8));
    /* РІРµСЂРЅСѓС‚СЊ rsp: sub 0x88 + Р±СЂРѕС€РµРЅРЅС‹Р№ СЃР»РѕС‚ push rbp = +0x90 */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0xA4); e8(w, 0x24); e32(w, 0x90);
    emit_jmp_rel32(w, stub_base, s->pc + s->d.len);
    /* РґРµСЃРєСЂРёРїС‚РѕСЂ С„РѕСЂРјС‹ вЂ” Р·Р° РєРѕРґРѕРј, РІС‹СЂР°РІРЅРµРЅ РЅР° 8 */
    uint64_t insn_addr = (stub_base + w->n + 7) & ~(uint64_t)7;
    memcpy(w->b + imm_off, &insn_addr, 8);      /* Р±СЌРјРїР°С‚С‡ mov-imm64  */
    memcpy(w->b + (size_t)(insn_addr - stub_base), &s->d, sizeof(tnp_insn));
    size_t end_off = (size_t)(insn_addr - stub_base) + sizeof(tnp_insn);
    if (w->n < end_off) w->n = end_off;
}

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ РЅР°С‚РёРІРЅС‹Рµ СЃС‚Р°Р±С‹ в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ */

/* TZCNT/LZCNT; РІРѕР·РІСЂР°С‰Р°РµС‚ СЃРјРµС‰РµРЅРёРµ С‚РѕС‡РєРё РІС…РѕРґР° (0) */
static int emit_cnt_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    int dst = s->d.reg;
    if (s->d.opsize == 2) return -1;
    if (dst == 4) return -1;                     /* rsp вЂ” РїР°С‚РѕР»РѕРіРёСЏ */
    int scratch = (dst == 10) ? 11 : 10;
    int size = s->d.opsize;                      /* Р±Р°Р№С‚С‹ 4/8 */
    int wb = size * 8;                           /* Р±РёС‚С‹ */
    emit_sub_rsp(w);
    emit_push(w, scratch);
    emit_load(w, scratch, &s->d, size, base);   /* scratch = src    */
    emit_bsf(w, dst, scratch, size, s->d.form == TNP_F_LZCNT);
    size_t jnz = emit_jcc_rel8(w, 5 /*NZ*/);
    /* cold: src==0 в†’ dst = width(РІ Р±РёС‚Р°С…); ZF=0, CF=1 */
    emit_mov_imm(w, dst, size, (uint32_t)wb);
    emit_bsf(w, scratch, dst, size, 0);         /* ZF=0, С„Р»Р°РіРё РѕР±РЅСѓР»РµРЅС‹ */
    emit_flag_fix(w, 0, 1);
    size_t jdone = emit_jmp_rel8(w);           /* jmp done */
    /* hot */
    size_t hot = w->n;
    if (s->d.form == TNP_F_LZCNT) {
        /* dst = -(bsr) + (width-1): neg Рё add СЃ REX.W РїСЂРё 64 Р±РёС‚ */
        uint8_t r = rex(size == 8, 0, 0, dst >= 8);
        if (r) e8(w, r);
        e8(w, 0xF7); e8(w, 0xD8 | (dst & 7));   /* neg dst */
        if (r) e8(w, r);
        e8(w, 0x83); e8(w, 0xC0 | (dst & 7)); e8(w, (uint8_t)(wb - 1)); /* add dst,wb-1 */
    }
    emit_bsf(w, scratch, dst, size, 0);         /* ZF=(dst==0) */
    emit_flag_fix(w, 1, 0);
    size_t done = w->n;
    emit_pop(w, scratch);
    emit_add_rsp(w);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    patch_rel8(w, jnz, base, base + hot);
    patch_rel8(w, jdone, base, base + done);
    return 0;
}

/* POPCNT: SWAR + С„Р»Р°РіРѕРІС‹Р№ С„РёРєСЃ; РІС…РѕРґ = +0x20 (РєРѕРЅСЃС‚Р°РЅС‚С‹ РІ РЅР°С‡Р°Р»Рµ) */
static int emit_popcnt_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    int dst = s->d.reg;
    if (s->d.opsize == 2) return -1;
    if (dst == 4 || dst == 10 || dst == 11) return -1;
    int size = s->d.opsize;
    /* РєРѕРЅСЃС‚Р°РЅС‚С‹ вЂ” РІ РЅР°С‡Р°Р»Рµ СЃС‚Р°Р±Р° (rip-rel) */
    size_t k55 = w->n; e64(w, 0x5555555555555555ull);
    size_t k33 = w->n; e64(w, 0x3333333333333333ull);
    size_t k0f = w->n; e64(w, 0x0F0F0F0F0F0F0F0Full);
    size_t k01 = w->n; e64(w, 0x0101010101010101ull);
    size_t entry = w->n;                         /* С‚РѕС‡РєР° РІС…РѕРґР°    */
    emit_sub_rsp(w);                             /* red zone РѕР±С…РѕРґ */
    emit_push(w, 10); emit_push(w, 11);
    emit_load(w, 10, &s->d, size, base);        /* r10 = v */
    emit_mov_rr(w, 11, 10, 8);
    emit_shr(w, 11, 8, 1);
    /* and r11, [rip+k55] */
    e8(w, 0x4C); e8(w, 0x23); e8(w, 0x1D);
    e32(w, (uint32_t)((int64_t)(base + k55) - (int64_t)(base + w->n + 4)));
    /* sub r10, r11 (REX.W|R|B) */
    e8(w, 0x4D); e8(w, 0x29); e8(w, 0xDA);
    emit_mov_rr(w, 11, 10, 8);
    emit_shr(w, 11, 8, 2);
    e8(w, 0x4C); e8(w, 0x23); e8(w, 0x1D);
    e32(w, (uint32_t)((int64_t)(base + k33) - (int64_t)(base + w->n + 4)));
    e8(w, 0x4C); e8(w, 0x23); e8(w, 0x15);
    e32(w, (uint32_t)((int64_t)(base + k33) - (int64_t)(base + w->n + 4)));
    /* add r10, r11 (REX.W|R|B) */
    e8(w, 0x4D); e8(w, 0x01); e8(w, 0xDA);
    emit_mov_rr(w, 11, 10, 8);
    emit_shr(w, 11, 8, 4);
    e8(w, 0x4D); e8(w, 0x01); e8(w, 0xDA);
    e8(w, 0x4C); e8(w, 0x23); e8(w, 0x15);
    e32(w, (uint32_t)((int64_t)(base + k0f) - (int64_t)(base + w->n + 4)));
    /* imul r10, [rip+k01] */
    e8(w, 0x4C); e8(w, 0x0F); e8(w, 0xAF); e8(w, 0x15);
    e32(w, (uint32_t)((int64_t)(base + k01) - (int64_t)(base + w->n + 4)));
    emit_shr(w, 10, 8, 56);
    emit_mov_rr(w, dst, 10, size);              /* 32-Р±РёС‚: РЅСѓР»-СЂР°СЃС€РёСЂ. */
    emit_bsf(w, 11, dst, size, 0);              /* ZF=(dst==0) */
    emit_flag_fix(w, 1, 0);
    emit_pop(w, 11); emit_pop(w, 10);
    emit_add_rsp(w);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    return (int)entry;
}

/* MOVBE */
static int emit_movbe_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    if (s->d.opsize == 2) return -1;
    int size = s->d.opsize;
    if (s->d.form == TNP_F_MOVBE_LD) {
        emit_load(w, s->d.reg, &s->d, size, base);
        emit_bswap(w, s->d.reg, size);
        emit_jmp_rel32(w, base, s->pc + s->d.len);
        return -1;
    }
    /* store: РЅСѓР¶РµРЅ СЃРєСЂСЌС‡ РЅРµ РёР· {src, base, index} */
    int src = s->d.reg;
    if (src == 4) return -1;
    int scratch = -1;
    for (int c = 10; c <= 11; c++) {
        if (c == src) continue;
        if (s->d.mem_base == c || s->d.mem_index == c) continue;
        scratch = c; break;
    }
    if (scratch < 0) return -1;
    emit_sub_rsp(w);
    emit_push(w, scratch);
    emit_mov_rr(w, scratch, src, size);
    emit_bswap(w, scratch, size);
    emit_store(w, scratch, &s->d, size, base);
    emit_pop(w, scratch);
    emit_add_rsp(w);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    return 0;
}

/* CRC32: С‚Р°Р±Р»РёС‡РЅРѕ, С„Р»Р°РіРё РїРѕР»РЅРѕСЃС‚СЊСЋ СЃРѕС…СЂР°РЅРµРЅС‹ (pushfq/popfq) */
static int emit_crc32_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    int dst = s->d.reg;
    int sb = s->d.srcsize;
    if (dst == 0 || dst == 4 || dst == 10 || dst == 11) return -1;
    if (s->d.rm_is_reg && s->d.rm_reg == 0) return -1;   /* rax = С‚Р°Р±Р»РёС†Р° */
    emit_sub_rsp(w);
    e8(w, 0x9C);                                /* pushfq */
    emit_push(w, 0); emit_push(w, 10); emit_push(w, 11);
    /* rax = С‚Р°Р±Р»РёС†Р° */
    e8(w, 0x48); e8(w, 0xB8);
    e64(w, (uint64_t)(uintptr_t)tnp_crc32c_table());
    emit_load(w, 11, &s->d, sb, base);          /* r11 = src */
    for (int k = 0; k < sb; k++) {
        emit_movzx_r8(w, 10, 11);               /* r10d = Р±Р°Р№С‚ k */
        /* r10 = r10 ^ crc: РџР РРЃРњРќРРљ r10 (reg=dst, rm=r10) вЂ”
         * Р°РєРєСѓРјСѓР»СЏС‚РѕСЂ dst РЅРµ С‚СЂРѕРіР°РµРј РґРѕ shr!                     */
        emit_xor32(w, dst, 10);
        emit_movzx_r8(w, 10, 10);               /* РёРЅРґРµРєСЃ */
        /* mov r10d, [rax + r10*4] */
        e8(w, 0x46); e8(w, 0x8B); e8(w, 0x14); e8(w, 0x90);
        emit_shr(w, dst, 4, 8);                 /* crc >>= 8 (32-Р±РёС‚ С€Р°Рі) */
        /* xor dstd, r10d */
        {
            uint8_t r = rex(0, 10 >= 8, 0, dst >= 8);
            if (r) e8(w, r);
            e8(w, 0x31);
            e8(w, 0xC0 | ((10 & 7) << 3) | (dst & 7));
        }
        if (k + 1 < sb) emit_shr(w, 11, 8, 8);  /* СЃР»РµРґСѓСЋС‰РёР№ Р±Р°Р№С‚ */
    }
    emit_pop(w, 11); emit_pop(w, 10); emit_pop(w, 0);
    e8(w, 0x9D);                                /* popfq */
    emit_add_rsp(w);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    return 0;
}

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ CPUID-С‚СЂР°РјРїР»РёРЅ (B-2051) в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * Р—Р°РјРµРЅСЏРµС‚ in-context-СЌРјСѓР»СЏС†РёСЋ CPUID РІ VEH (РґРёР°РіРЅРѕР· B-2050: РїСЂР°РІРєР°
 * CONTEXT РґРµСЂР¶Р°С‚РµР»СЏ Zig GPA-РјСѓС‚РµРєСЃР° в†’ СЃР°РјРѕРґРµРґР»РѕРє bun 1.4.x; NOCPUID
 * С‡РёСЃС‚, 13.8K TZCNT-СЃС‚Р°Р±РѕРІ OK). Р’С…РѕРґ вЂ” RIP-redirect РёР· Р»РѕРІСѓС€РєРё:
 * РѕР±СЂР°Р±РѕС‚С‡РёРє СЃС‚Р°РІРёС‚ Rip = СЃС‚Р°Р± Рё Р’РЎР• СЂРµРіРёСЃС‚СЂС‹ РѕСЃС‚Р°СЋС‚СЃСЏ
 * РїСЂРёРєР»Р°РґРЅС‹РјРё. РЎС‚Р°Р±:
 *   1) РѕР±С…РѕРґРёС‚ red zone (sub 0x88), СЃС‚СЂРѕРёС‚ rbp-РєР°РґСЂ (РєР°Рє generic),
 *      СЃРѕС…СЂР°РЅСЏРµС‚ Р’РЎР• 16 GPR + 16 XMM + С„Р»Р°РіРё;
 *   2) РІС‹СЂР°РІРЅРёРІР°РµС‚ RSP РїРѕ ABI (and -16), cld, СЃРЅРёРјР°РµС‚ 0x30
 *      (С‚РµРЅСЊ Win 0x20 + Р±СѓС„РµСЂ out[4] 0x10);
 *   3) РіСЂСѓР·РёС‚ Р°СЂРіСѓРјРµРЅС‚С‹ РР— РєР°РґСЂР° (leaf = app-RAX, sub = app-RCX),
 *      РІС‹Р·С‹РІР°РµС‚ tnp_cpuid_trap_helper(buf);
 *   4) СЂР°Р·РіСЂСѓР¶Р°РµС‚ buf РІ RAX/RBX/RCX/RDX (РЅСѓР»СЊ-СЂР°СЃС€РёСЂРµРЅРёРµ 32 Р±РёС‚ вЂ”
 *      С‚РѕС‡РЅР°СЏ СЃРµРјР°РЅС‚РёРєР° CPUID), РІРѕСЃСЃС‚Р°РЅР°РІР»РёРІР°РµС‚ РІСЃС‘ РѕСЃС‚Р°Р»СЊРЅРѕРµ,
 *      jmp РЅР° site+2.
 * РќРµСЃРѕС…СЂР°РЅС‘РЅРЅС‹Рµ СЂРµРіРёСЃС‚СЂС‹: С‚РѕР»СЊРєРѕ С‡РµС‚С‹СЂРµ РІС‹С…РѕРґР° CPUID. Р¤Р»Р°РіРё вЂ”
 * pushfq/popfq: СЂРµР°Р»СЊРЅС‹Р№ CPUID С„Р»Р°РіРё РЅРµ РјРµРЅСЏРµС‚.                  */
static int emit_cpu_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    const int64_t FR = -0x188;                  /* Р±Р°Р·Р° РєР°РґСЂР° РѕС‚ rbp  */
    emit_sub_rsp(w);                            /* РѕР±РѕР№С‚Рё red zone    */
    e8(w, 0x55);                                /* push rbp           */
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xE5);      /* mov rbp, rsp       */
    e8(w, 0x48); e8(w, 0x81); e8(w, 0xEC); e32(w, 0x188); /* sub rsp */
    /* СЃРѕС…СЂР°РЅРёС‚СЊ 16 GPR: mov [rbp+d32], reg (rax/rcx вЂ” РІС…РѕРґС‹, С‡РёС‚Р°РµРј
     * РёС… РїРѕС‚РѕРј РёР· РєР°РґСЂР°; rbx/rdx вЂ” РІС‹С…РѕРґС‹, РєР°РґСЂ РґР»СЏ РЅРёС… РЅРµ РЅСѓР¶РµРЅ,
     * СЃРѕС…СЂР°РЅСЏРµРј РµРґРёРЅРѕРѕР±СЂР°Р·РЅРѕ)                                      */
    for (int i = 0; i < 16; i++) {
        uint8_t r = rex(1, i >= 8, 0, 0);
        e8(w, r); e8(w, 0x89);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + i * 8));
    }
    /* gpr[5] (rbp) = app-rbp: mov rax,[rbp]; mov [rbp-0x160],rax */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0x45); e8(w, 0x00);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0x85); e32(w, (uint32_t)(FR + 5 * 8));
    /* gpr[4] (rsp) = app-rsp = rbp+0x90 (0x88 sub + СЃР»РѕС‚ push rbp) */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0x85); e32(w, 0x90);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0x85); e32(w, (uint32_t)(FR + 4 * 8));
    /* СЃРѕС…СЂР°РЅРёС‚СЊ 16 XMM: movdqu [rbp+d32], xmm (C-С…РµР»РїРµСЂ РІРѕР»РµРЅ
     * РёСЃРїРѕР»СЊР·РѕРІР°С‚СЊ xmm: memcpy/СЃРїРёР»Р»С‹ РєРѕРјРїРёР»СЏС‚РѕСЂР°)                 */
    for (int i = 0; i < 16; i++) {
        e8(w, 0xF3);
        if (i >= 8) e8(w, 0x44);                 /* REX СЃС‚СЂРѕРіРѕ РїРѕСЃР»РµРґРЅРёРј */
        e8(w, 0x0F); e8(w, 0x7F);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + 0x80 + i * 16));
    }
    /* С„Р»Р°РіРё: pushfq; pop [rbp-8] вЂ” СЂРµР°Р»СЊРЅС‹Р№ CPUID С„Р»Р°РіРё РЅРµ РјРµРЅСЏРµС‚,
     * РЅРѕ call/Р°СЂРі-Р·Р°РіСЂСѓР·РєР° СЃС‚Р°Р±Р° РѕР±СЏР·Р°РЅС‹ РёС… РЅРµ С‚СЂРѕРіР°С‚СЊ              */
    e8(w, 0x9C);
    e8(w, 0x8F); e8(w, 0x85); e32(w, (uint32_t)(FR + 0x180));
    /* РІС‹СЂР°РІРЅРёРІР°РЅРёРµ РїРѕРґ ABI + cld (DF РјРѕРі Р±С‹С‚СЊ 1 Сѓ РїСЂРёР»РѕР¶РµРЅРёСЏ)      */
    e8(w, 0x48); e8(w, 0x83); e8(w, 0xE4); e8(w, 0xF0); /* and rsp,-16 */
    e8(w, 0xFC);                                /* cld                */
    e8(w, 0x48); e8(w, 0x83); e8(w, 0xEC); e8(w, 0x30); /* sub rsp,0x30:
                                                   buf 0x10 + С‚РµРЅСЊ 0x20 */
    /* Р°СЂРіСѓРјРµРЅС‚С‹ РёР· РєР°РґСЂР° (rbp-РѕС‚РЅРѕСЃРёС‚РµР»СЊРЅРѕ вЂ” rsp СѓР¶Рµ СЃРґРІРёРЅСѓС‚):
     *   leaf = app-RAX = [rbp+FR+0], sub = app-RCX = [rbp+FR+8]     */
#if defined(_WIN32)
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0x8D); e32(w, (uint32_t)FR);        /* mov rcx,[..] */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0x95); e32(w, (uint32_t)(FR + 8));  /* mov rdx,[..] */
    e8(w, 0x49); e8(w, 0x89); e8(w, 0xE0);                              /* mov r8,rsp   */
#else
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0xBD); e32(w, (uint32_t)FR);        /* mov rdi,[..] */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0xB5); e32(w, (uint32_t)(FR + 8));  /* mov rsi,[..] */
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xE2);                              /* mov rdx,rsp  */
#endif
    e8(w, 0x48); e8(w, 0xB8); e64(w, (uint64_t)(uintptr_t)tnp_cpuid_trap_helper);
    e8(w, 0xFF); e8(w, 0xD0);                   /* call rax          */
    /* РІС‹С…РѕРґС‹ РёР· buf (rsp-relative, Р”Рћ СЃРЅСЏС‚РёСЏ): РЅСѓР»СЊ-СЂР°СЃС€РёСЂРµРЅРёРµ 32 вЂ”
     * С‚РѕС‡РЅР°СЏ СЃРµРјР°РЅС‚РёРєР° Р·Р°РїРёСЃРё CPUID РІ RAX/RBX/RCX/RDX              */
    e8(w, 0x8B); e8(w, 0x04); e8(w, 0x24);                          /* mov eax,[rsp]   */
    e8(w, 0x8B); e8(w, 0x5C); e8(w, 0x24); e8(w, 0x04);             /* mov ebx,[rsp+4] */
    e8(w, 0x8B); e8(w, 0x4C); e8(w, 0x24); e8(w, 0x08);             /* mov ecx,[rsp+8] */
    e8(w, 0x8B); e8(w, 0x54); e8(w, 0x24); e8(w, 0x0C);             /* mov edx,[rsp+12]*/
    e8(w, 0x48); e8(w, 0x83); e8(w, 0xC4); e8(w, 0x30); /* add rsp,0x30 */
    /* РІРѕСЃСЃС‚Р°РЅРѕРІРёС‚СЊ GPR РљР РћРњР• РІС‹С…РѕРґРѕРІ CPUID (0=rax 1=rcx 2=rdx 3=rbx)
     * Рё rsp/rbp (4/5 вЂ” РєР°Рє generic: СЏРєРѕСЂСЊ РЅСѓР¶РµРЅ РґРѕ РєРѕРЅС†Р°)          */
    for (int i = 6; i < 16; i++) {
        uint8_t r = rex(1, i >= 8, 0, 0);
        e8(w, r); e8(w, 0x8B);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + i * 8));
    }
    /* РІРѕСЃСЃС‚Р°РЅРѕРІРёС‚СЊ XMM */
    for (int i = 0; i < 16; i++) {
        e8(w, 0xF3);
        if (i >= 8) e8(w, 0x44);                 /* REX СЃС‚СЂРѕРіРѕ РїРѕСЃР»РµРґРЅРёРј */
        e8(w, 0x0F); e8(w, 0x6F);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + 0x80 + i * 16));
    }
    /* С„Р»Р°РіРё: push [rbp-8]; popfq */
    e8(w, 0xFF); e8(w, 0xB5); e32(w, (uint32_t)(FR + 0x180));
    e8(w, 0x9D);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xEC);      /* mov rsp, rbp       */
    /* app-rbp вЂ” РџРћРЎР›Р•Р”РќРРњ: mov rbp,[rbp-0x160] (С‡С‚РµРЅРёРµ РґРѕ Р·Р°РїРёСЃРё) */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0xAD); e32(w, (uint32_t)(FR + 5 * 8));
    /* РІРµСЂРЅСѓС‚СЊ rsp: sub 0x88 + Р±СЂРѕС€РµРЅРЅС‹Р№ СЃР»РѕС‚ push rbp = +0x90 */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0xA4); e8(w, 0x24); e32(w, 0x90);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    return 0;
}

/* РґР°РјРї СЃС‚Р°Р±Р° РІ РјРѕРјРµРЅС‚ РіРµРЅРµСЂР°С†РёРё (PASS_TNP_DUMP=С„Р°Р№Р»): РґРѕРїРёСЃС‹РІР°РµС‚
 * [32-Р±Р°Р№С‚РЅС‹Р№ Р·Р°РіРѕР»РѕРІРѕРє: pc, stub, form, len][Р±Р°Р№С‚С‹ СЃС‚Р°Р±Р°].
 * РўРѕР»СЊРєРѕ СЃРёСЃРєРѕР»Р»С‹ open/write вЂ” Р±РµР·РѕРїР°СЃРЅРѕ РІРЅСѓС‚СЂРё Р»РѕРІСѓС€РєРё.          */
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
static int tnp_dump_fd = -2;             /* -2 = РЅРµ РїСЂРѕРІРµСЂСЏР»Рё */
static void tnp_dump_stub(uintptr_t pc, uintptr_t stub, int form,
                          const uint8_t *bytes, size_t n)
{
    if (tnp_dump_fd == -2) {
        const char *p = getenv("PASS_TNP_DUMP");
        tnp_dump_fd = (p && p[0]) ? open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644) : -1;
    }
    if (tnp_dump_fd < 0) return;
    uint64_t hdr[4] = { pc, stub, (uint64_t)(unsigned)form, (uint64_t)n };
    ssize_t w1 = write(tnp_dump_fd, hdr, 32);
    ssize_t w2 = write(tnp_dump_fd, bytes, n);
    (void)w1; (void)w2;
}
#else
static void tnp_dump_stub(uintptr_t pc, uintptr_t stub, int form,
                          const uint8_t *bytes, size_t n) { (void)pc; (void)stub; (void)form; (void)bytes; (void)n; }
#endif

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ РґРёСЃРїРµС‚С‡РµСЂ РіРµРЅРµСЂР°С†РёРё в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ */
extern const tnp_cfg_t *tnp_cfg_ptr(void);      /* РёР· tnp_core.c */
extern void tnp_stat_add_native(void);
extern void tnp_stat_add_generic(void);

/* РєР»Р°СЃСЃ relocated-РёРЅСЃС‚СЂСѓРєС†РёРё: 0 = РєР°Рє РµСЃС‚СЊ; 1 = РІРµС‚РІР»РµРЅРёРµ (РїРµСЂРµРєРѕРґРёСЂРѕРІР°С‚СЊ
 * РІ rel32 СЃ РЅРѕРІС‹Рј СЃРјРµС‰РµРЅРёРµРј); -1 = СЂРµР»РѕРєР°С†РёСЏ РЅРµРІРѕР·РјРѕР¶РЅР° (rip-relative,
 * РЅРµСЂР°СЃРїРѕР·РЅР°РЅРЅР°СЏ С„РѕСЂРјР°)                                                  */
static int tnp_reloc_classify(const uint8_t *ins, int l)
{
    int i = 0;
    while (i < l && (ins[i] == 0x66 || ins[i] == 0xF2 || ins[i] == 0xF3 ||
           ins[i] == 0x2E || ins[i] == 0x3E || ins[i] == 0x26 ||
           ins[i] == 0x36 || ins[i] == 0x64 || ins[i] == 0x65 ||
           ins[i] == 0x67 || (ins[i] >= 0x40 && ins[i] <= 0x4F))) i++;
    if (i >= l) return -1;
    uint8_t op = ins[i];
    if (op == 0x0F) {
        if (i + 1 >= l) return -1;
        uint8_t op2 = ins[i + 1];
        if (op2 >= 0x80 && op2 <= 0x8F) return 1;        /* jcc rel32     */
        if (op2 == 0x0B || op2 == 0xA2 || op2 == 0x77 ||
            op2 == 0x31 || op2 == 0x32 || op2 == 0x33 ||
            op2 == 0xA0 || op2 == 0xA1 || op2 == 0xA2 ||
            op2 == 0xA3 || op2 == 0xA8 || op2 == 0xA9 ||
            op2 == 0xAA) return 0;                        /* Р±РµР· ModRM    */
        int m = i + 2;
        if (m >= l) return -1;
        uint8_t mm = ins[m];
        if ((mm >> 6) == 0 && (mm & 7) == 5) return -1;   /* rip-rel      */
        return 0;
    }
    if (op >= 0x70 && op <= 0x7F) return 1;                  /* jcc rel8     */
    if (op == 0xEB || op == 0xE8 || op == 0xE9) return 1;    /* jmp/call     */
    if (op >= 0xB8 && op <= 0xBF) return 0;                  /* mov reg,imm  */
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90 || op == 0x98 ||
        op == 0x99 || op == 0x9C || op == 0x9D || op == 0xFC ||
        op == 0xF8 || op == 0xF9 || op == 0xC3) return 0;
    int m = i + 1;
    if (m >= l) return -1;
    uint8_t mm = ins[m];
    if ((mm >> 6) == 0 && (mm & 7) == 5) return -1;          /* rip-rel      */
    return 0;
}

/* РЅРѕРІР°СЏ РїРѕР·РёС†РёСЏ relocated-РёРЅСЃС‚СЂСѓРєС†РёРё idx: РІРѕР·РІСЂР°С‰Р°РµС‚ СЃРјРµС‰РµРЅРёРµ РІ С‚СЂР°РјРїР»РёРЅРµ,
 * РїРµСЂРµРєРѕРґРёСЂСѓСЏ РІРµС‚РІР»РµРЅРёСЏ. orig_addr вЂ” Р°РґСЂРµСЃ РёРЅСЃС‚СЂСѓРєС†РёРё РІ РёСЃС…РѕРґРЅРѕРј РѕР±СЂР°Р·Рµ.  */
static void emit_reloc_insn(wr_t *w, const uint8_t *ins, int l, int cls,
                            uint64_t orig_addr, uint64_t tramp_base)
{
    if (cls == 0) { for (int i = 0; i < l; i++) e8(w, ins[i]); return; }
    uint64_t target;
    int opc_i = 0;
    while (ins[opc_i] == 0x66 || ins[opc_i] == 0xF2 || ins[opc_i] == 0xF3 ||
           ins[opc_i] == 0x2E || ins[opc_i] == 0x3E || ins[opc_i] == 0x26 ||
           ins[opc_i] == 0x36 || ins[opc_i] == 0x64 || ins[opc_i] == 0x65 ||
           ins[opc_i] == 0x67 || (ins[opc_i] >= 0x40 && ins[opc_i] <= 0x4F))
        opc_i++;
    uint8_t op = ins[opc_i];
    if (op == 0x0F) {                       /* 0F 8x rel32: РґР»РёРЅР° С‚Р° Р¶Рµ     */
        for (int i = 0; i < l; i++) e8(w, ins[i]);
        uint32_t disp;
        memcpy(&disp, ins + l - 4, 4);
        target = orig_addr + (uint64_t)l + (int64_t)(int32_t)disp;
        uint32_t nd = (uint32_t)(int64_t)(target - (tramp_base + w->n));
        memcpy(w->b + w->n - 4, &nd, 4);
        return;
    }
    if (op == 0xE8 || op == 0xE9) {         /* rel32: РґР»РёРЅР° С‚Р° Р¶Рµ           */
        for (int i = 0; i < l; i++) e8(w, ins[i]);
        uint32_t disp;
        memcpy(&disp, ins + l - 4, 4);
        target = orig_addr + (uint64_t)l + (int64_t)(int32_t)disp;
        uint32_t nd = (uint32_t)(int64_t)(target - (tramp_base + w->n));
        memcpy(w->b + w->n - 4, &nd, 4);
        return;
    }
    /* jcc rel8 (70..7F, EB) в†’ РїРµСЂРµРєРѕРґРёСЂРѕРІР°С‚СЊ РІ rel32                   */
    if (op >= 0x70 && op <= 0x7F) {
        int64_t disp8 = (int8_t)ins[l - 1];
        target = orig_addr + (uint64_t)l + disp8;
        e8(w, 0x0F); e8(w, (uint8_t)(0x80 + (op & 15)));
        uint32_t nd = (uint32_t)(int64_t)(target - (tramp_base + w->n + 4));
        e32(w, nd);
        return;
    }
    if (op == 0xEB) {                       /* jmp rel8 в†’ jmp rel32         */
        int64_t disp8 = (int8_t)ins[l - 1];
        target = orig_addr + (uint64_t)l + disp8;
        e8(w, 0xE9);
        uint32_t nd = (uint32_t)(int64_t)(target - (tramp_base + w->n + 4));
        e32(w, nd);
        return;
    }
    for (int i = 0; i < l; i++) e8(w, ins[i]);   /* РЅРµРїРѕРЅСЏС‚РЅРѕРµ вЂ” РєР°Рє РµСЃС‚СЊ  */
}

static int emit_cpuid_e9(wr_t *w, tnp_site *s, uint64_t base, int *window)
{
    uint8_t reloc[16];
    int rcls[8], roff[8], rlen[8], rcount = 0;
    const uint8_t *p = (const uint8_t *)(s->pc + 2);
    /* СЃРѕСЃРµРґРЅРёР№ СЃР°Р№С‚ РІРЅСѓС‚СЂРё РѕРєРЅР° в†’ РѕС‚РєР°Р· (СЂРµР»РѕРєР°С†РёСЏ С‡СѓР¶РѕРіРѕ ud2)         */
    for (uintptr_t q = s->pc + 2; q < s->pc + 6; q++)
        if (tnp_site_lookup(q) != NULL) return 0;
    /* РЅР°РєРѕРїРёС‚СЊ Р¦Р•Р›Р«Р• РёРЅСЃС‚СЂСѓРєС†РёРё, РїРѕРєР° РѕРєРЅРѕ (2+total) РЅРµ СЃС‚Р°РЅРµС‚ в‰Ґ5      */
    int total = 2, rn = 0;
    while (total < 5 && rcount < 8) {
        int l = tnp_insn_len(p + rn, p + rn + 16);
        if (l <= 0 || l > 15 || rn + l > 15) return 0;
        int cls = tnp_reloc_classify(p + rn, l);
        if (cls < 0) return 0;
        memcpy(reloc + rn, p + rn, l);
        rcls[rcount] = cls; roff[rcount] = rn; rlen[rcount] = l;
        rcount++; rn += l; total += l;
    }
    if (total > 15) return 0;
    *window = total;

    e8(w, 0x41); e8(w, 0x52);            /* push r10                     */
    e8(w, 0x41); e8(w, 0x89); e8(w, 0xC2);     /* mov r10d,eax (Р›Р•РђР¤ вЂ”
                                     * РґРѕ cpuid: cpuid Р·Р°С‚РёСЂР°РµС‚ EAX!)  */
    e8(w, 0x9C);                         /* pushfq вЂ” Р Р•РђР›Р¬РќР«Р™ CPUID РЎРћРҐР Рђ-
                                     * РќРЇР•Рў EFLAGS (РЅРµСЃРјРѕС‚СЂСЏ РЅР° В«unde-
                                     * finedВ»), РєРѕРјРїРёР»СЏС‚РѕСЂС‹ (Zig) РєР»Р°РґСѓС‚
                                     * cmov/cmovs РџРћРЎР›Р• cpuid СЃ С„Р»Р°РіР°РјРё
                                     * Р”Рћ РЅРµРіРѕ вЂ” РґРёСЃРїРµС‚С‡РµСЂ Рё РјР°СЃРєРё РЅРёР¶Рµ
                                     * РѕР±СЏР·Р°РЅС‹ РЅРµ РјРµРЅСЏС‚СЊ С„Р»Р°РіРё РїСЂРёР»РѕР¶РµРЅРёСЏ */
    e8(w, 0x0F); e8(w, 0xA2);            /* cpuid (С‡РµСЃС‚РЅС‹Р№, РІ РїСѓР»Рµ)      */
    /* РґРёСЃРїРµС‚С‡РµСЂ Р»РёСЃС‚СЊРµРІ РџРћ РљРћРџРР leaf (r10d), РЅРµ РїРѕ РІС‹С…РѕРґСѓ cpuid       */
    e8(w, 0x41); e8(w, 0x81); e8(w, 0xFA); e32(w, 1);   /* cmp r10d,1   */
    size_t j1 = w->n; e8(w, 0x74); e8(w, 0);   /* je L1                  */
    e8(w, 0x41); e8(w, 0x81); e8(w, 0xFA); e32(w, 7);   /* cmp r10d,7   */
    size_t j7 = w->n; e8(w, 0x74); e8(w, 0);   /* je L7                  */
    e8(w, 0x41); e8(w, 0x81); e8(w, 0xFA); e32(w, 0x80000001);
    size_t j81 = w->n; e8(w, 0x74); e8(w, 0);  /* je L81                 */
    e8(w, 0x41); e8(w, 0x81); e8(w, 0xFA); e32(w, 0xD); /* cmp r10d,0xD */
    size_t jD = w->n; e8(w, 0x74); e8(w, 0);   /* je LD                  */
    size_t d1 = w->n; e8(w, 0xE9); e32(w, 0);  /* jmp Ldone              */

    size_t L1 = w->n;                    /* L1: ecx = (ecx&KEEP)|EMU     */
    e8(w, 0x81); e8(w, 0xE1); e32(w, TNP_L1_ECX_KEEP);
    e8(w, 0x81); e8(w, 0xC9); e32(w, TNP_L1_ECX_EMU);
    size_t d2 = w->n; e8(w, 0xE9); e32(w, 0);

    size_t L7 = w->n;                    /* L7: subleaf0 в†’ РЅСѓР»Рё          */
    e8(w, 0x85); e8(w, 0xC9);            /* test ecx,ecx                 */
    size_t jnz7 = w->n; e8(w, 0x75); e8(w, 0); /* jnz Ldone              */
    e8(w, 0x31); e8(w, 0xDB);            /* xor ebx,ebx                  */
    e8(w, 0x31); e8(w, 0xC9);            /* xor ecx,ecx                  */
    e8(w, 0x31); e8(w, 0xD2);            /* xor edx,edx                  */
    size_t d3 = w->n; e8(w, 0xE9); e32(w, 0);

    size_t L81 = w->n;                   /* L81: LZCNT on, EDX 16..31 =0 */
    e8(w, 0x83); e8(w, 0xC9); e8(w, 0x20);     /* or ecx,0x20            */
    /* скретч через EBX (без REX — исключаем класс энкодинг-ошибок):
     * leaf 0x80000001 EBX = резерв (0 на хосте, DR проходит raw) —
     * после маски восстанавливаем xor'ом для бит-в-байт паритета      */
    e8(w, 0xBB); e32(w, 0xFFFF0000);     /* mov ebx,0xFFFF0000           */
    e8(w, 0xF7); e8(w, 0xD3);            /* not ebx                      */
    e8(w, 0x21); e8(w, 0xDA);            /* and edx,ebx                  */
    e8(w, 0x31); e8(w, 0xDB);            /* xor ebx,ebx (= DR raw EBX)   */
    size_t d4 = w->n; e8(w, 0xE9); e32(w, 0);

    size_t LD = w->n;                    /* LD: XSAVE СЃРєСЂС‹С‚              */
    e8(w, 0x31); e8(w, 0xC0);
    e8(w, 0x31); e8(w, 0xDB);
    e8(w, 0x31); e8(w, 0xC9);
    e8(w, 0x31); e8(w, 0xD2);

    size_t Ldone = w->n;
    e8(w, 0x9D);                         /* popfq вЂ” РёСЃС…РѕРґРЅС‹Рµ С„Р»Р°РіРё РїСЂРёР»РѕР¶РµРЅРёСЏ */
    e8(w, 0x41); e8(w, 0x5A);            /* pop r10                      */
    /* СЂРµР»РѕРєР°С†РёСЏ РЅР°РєРѕРїР»РµРЅРЅС‹С… РёРЅСЃС‚СЂСѓРєС†РёР№ (РІРµС‚РІР»РµРЅРёСЏ РїРµСЂРµРєРѕРґРёСЂСѓСЋС‚СЃСЏ)      */
    for (int i = 0; i < rcount; i++)
        emit_reloc_insn(w, reloc + roff[i], rlen[i], rcls[i],
                        (uint64_t)(uintptr_t)(s->pc + 2) + roff[i], base);
    e8(w, 0xE9);                         /* jmp site+total (total СѓР¶Рµ
                                         * РІРєР»СЋС‡Р°РµС‚ cpuid: 2+reloc)      */
    int64_t back = (int64_t)(s->pc + total) -
                   (int64_t)(base + w->n + 4);
    if (back > 0x7FFFFFFFll || back < -0x7FFFFFFFll) return 0;
    e32(w, (uint32_t)back);

    /* С„РёРєСЃРїС‹ */
    w->b[j1 + 1] = (uint8_t)(L1 - (j1 + 2));
    w->b[j7 + 1] = (uint8_t)(L7 - (j7 + 2));
    w->b[j81 + 1] = (uint8_t)(L81 - (j81 + 2));
    w->b[jD + 1] = (uint8_t)(LD - (jD + 2));
    w->b[jnz7 + 1] = (uint8_t)(Ldone - (jnz7 + 2));
    *(uint32_t *)(w->b + d1 + 1) = (uint32_t)(Ldone - (d1 + 5));
    *(uint32_t *)(w->b + d2 + 1) = (uint32_t)(Ldone - (d2 + 5));
    *(uint32_t *)(w->b + d3 + 1) = (uint32_t)(Ldone - (d3 + 5));
    *(uint32_t *)(w->b + d4 + 1) = (uint32_t)(Ldone - (d4 + 5));
    return 1;
}

int tnp_write_cpuid_jmp_patch(tnp_site *s, int window)
{
    if (s->stub == 0 || s->d.form != TNP_F_CPUID ||
        s->patch_kind == TNP_PK_JMP) return 0;
    if (window < 5 || window > 15) return 0;
    int64_t delta = (int64_t)s->stub - (int64_t)(s->pc + 5);
    if (delta > 0x7FFFFFFFll || delta < -0x7FFFFFFFll) return 0;
    tnp_os_t *os = &tnp__os;
    volatile uint8_t *p = (volatile uint8_t *)s->pc;
    if (!os->code_writable(os, (void *)s->pc, window, 1)) return 0;
    p[0] = 0xCC;                                /* Р°С‚РѕРјР°СЂРЅС‹Р№ int3       */
    TNP_BARRIER();
    memcpy((void *)(s->pc + 1), &(uint32_t){ (uint32_t)delta }, 4);
    TNP_BARRIER();
    p[0] = 0xE9;                                /* РїРѕР»РЅС‹Р№ jmp           */
    TNP_BARRIER();
    for (int i = 5; i < window; i++) p[i] = 0x90;   /* NOP-С…РІРѕСЃС‚        */
    os->flush_icache(os, (void *)s->pc, window);
    os->code_writable(os, (void *)s->pc, window, 0);
    s->patch_kind = TNP_PK_JMP;
    s->patch_len = (uint8_t)window;
    return 1;
}

/* B-2053: CPUID-С‚СЂР°РјРїР»РёРЅ Р±РµР· РёСЃРєР»СЋС‡РµРЅРёР№: РіРµРЅРµСЂР°С†РёСЏ + E9-РїР°С‚С‡.
 * 1 = СЃР°Р№С‚ Р·Р°РїР°С‚С‡РµРЅ E9 (Р»РѕРІСѓС€РєР° РЅРµ РЅСѓР¶РЅР°); 0 = РѕС‚РєР°С‚ РЅР° ud2-РїСѓС‚СЊ.    */
static int tnp_emit_cpuid_e9(tnp_site *s)
{
    /* env-РІР°СЂРёР°РЅС‚С‹ СЃРїСѓС„Р° РјРµРЅСЏСЋС‚ РјР°СЃРєРё вЂ” С‚СЂР°РјРїР»РёРЅ С‚РѕР»СЊРєРѕ РґР»СЏ РґРµС„РѕР»С‚Р° */
    if (getenv("PASS_TNP_LZCNT_LEAF") != NULL ||
        getenv("PASS_TNP_LEAF7") != NULL ||
        getenv("PASS_TNP_LEAFD") != NULL ||
        getenv("PASS_TNP_CPUID_UD2") != NULL) return 0;
    uint8_t *mem = tnp_pool_reserve(s->pc, TNP_STUB_MAX);
    if (mem == NULL) return 0;
    wr_t w; w.b = mem; w.n = 0;
    int window = 0;
    if (!emit_cpuid_e9(&w, s, (uint64_t)(uintptr_t)mem, &window)) {
        tnp_stub_commit(mem, 0);
        return 0;
    }
    tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
    uintptr_t old = s->stub;
    s->stub = (uintptr_t)mem;
    if (!tnp_write_cpuid_jmp_patch(s, window)) { s->stub = old; return 0; }
    /* РІСЂРµРјРµРЅРЅС‹Р№ РґР°РјРї С‚СЂР°РјРїР»РёРЅР° (B-2053 РѕС‚Р»Р°РґРєР°) */
    {
        char hex[1024];
        int k = _snprintf(hex, sizeof(hex) - 1, "TNP: E9tramp site=%p stub=%p len=%zu:",
                          (void *)(uintptr_t)s->pc, (void *)(uintptr_t)mem, w.n);
        for (size_t i = 0; i < w.n && k > 0 && k < (int)sizeof(hex) - 3; i++)
            k += _snprintf(hex + k, sizeof(hex) - (size_t)k - 1, " %02x", mem[i]);
        if (k > 0) { hex[k] = 0; tnp__os.log(&tnp__os, hex); }
    }
    tnp_dump_stub(s->pc, s->stub, s->d.form, mem, w.n);
    tnp_stat_add_native();
    return 1;
}

int tnp_emit_stub(tnp_site *s)
{
    uint8_t *mem;
    wr_t w;
    uint64_t base;
    int native_ok = -1;
    const tnp_cfg_t *cfg;
    /* B-2053: CPUID (len=2) вЂ” СЃРЅР°С‡Р°Р»Р° РїРѕРїС‹С‚РєР° E9-С‚СЂР°РјРїР»РёРЅР° Р‘Р•Р— РёСЃРєР»СЋС‡РµРЅРёР№:
     * РїРµСЂРµР·Р°РїРёСЃС‹РІР°РµС‚СЃСЏ cpuid+3 СЃР»РµРґСѓСЋС‰РёС… Р±Р°Р№С‚Р° (РѕРЅРё СЂРµР»РѕС†РёСЂСѓСЋС‚СЃСЏ РІ СЃС‚Р°Р±).
     * Р’С…РѕРґ С‚СЂР°РјРїР»РёРЅР°: RAX=leaf, RCX=sub вЂ” setup-РёРЅСЃС‚СЂСѓРєС†РёРё РїРµСЂРµРґ СЃР°Р№С‚РѕРј
     * РёСЃРїРѕР»РЅРёР»РёСЃСЊ РєР°Рє РѕР±С‹С‡РЅРѕ. Р’РЅСѓС‚СЂРё вЂ” С‡РµСЃС‚РЅС‹Р№ cpuid + РёРЅР»Р°Р№РЅ-РјР°СЃРєРё
     * (РґРµС„РѕР»С‚РЅС‹Р№ РїСЂРѕС„РёР»СЊ, РєРѕРЅСЃС‚Р°РЅС‚С‹ = tnp_cpuid_spoof). РћР¶РёРґР°РЅРёРµ B-2052:
     * СЃР°РјРѕРґРµРґР»РѕРє bun 1.4.x РІС‹Р·С‹РІР°РµС‚ VEH-РґРёСЃРїРµС‚С‡ вЂ” Р·РґРµСЃСЊ РµРіРѕ РЅРµС‚ РІРѕРІСЃРµ. */
    if (s->d.form == TNP_F_CPUID) {
        if (tnp_emit_cpuid_e9(s)) return 1;
        /* B-2054: emit_cpu_stub (спец-кадр) на bun 1.4.5 даёт дикий
         * прыжок в середину стаба (AV W->0 / #UD на 0x25EC) — пробуем
         * генерик-стаб (тот же путь, что у popcnt/tzcnt, баттл-тест)  */
        mem = tnp_pool_reserve(s->pc, TNP_STUB_MAX);
        if (mem == NULL) return 0;
        w.b = mem; w.n = 0;
        base = (uint64_t)(uintptr_t)mem;
        emit_generic_stub(&w, s, base);
        if (w.n == 0 || w.n + 64 > TNP_STUB_MAX) return 0;
        tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
        s->stub = (uintptr_t)mem;
        tnp_stat_add_generic();
        return 1;
    }
    if (s->d.len < 5) return 0;                 /* jmp РЅРµ РІР»РµР·РµС‚ */
    mem = tnp_pool_reserve(s->pc, TNP_STUB_MAX);
    if (mem == NULL) return 0;
    w.b = mem; w.n = 0;
    base = (uint64_t)(uintptr_t)mem;
    native_ok = -1;
    cfg = tnp_cfg_ptr();
    if (cfg->stub_native) {
        switch (s->d.form) {
        case TNP_F_TZCNT: case TNP_F_LZCNT:
            native_ok = emit_cnt_stub(&w, s, base); break;
        case TNP_F_POPCNT:
            native_ok = emit_popcnt_stub(&w, s, base); break;
        case TNP_F_MOVBE_LD: case TNP_F_MOVBE_ST:
            native_ok = emit_movbe_stub(&w, s, base); break;
        case TNP_F_CRC32:
            native_ok = emit_crc32_stub(&w, s, base); break;
        default: break;
        }
        if (native_ok >= 0) {
            tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
            s->stub = (uintptr_t)mem + (size_t)native_ok;   /* С‚РѕС‡РєР° РІС…РѕРґР° */
            tnp_dump_stub(s->pc, s->stub, s->d.form, mem, w.n);
            tnp_stat_add_native();
            return 1;
        }
    }
    w.n = 0;
    emit_generic_stub(&w, s, base);
    if (w.n == 0 || w.n + 64 > TNP_STUB_MAX) return 0;
    tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
    s->stub = (uintptr_t)mem;
    tnp_dump_stub(s->pc, s->stub, s->d.form, mem, w.n);
    tnp_stat_add_generic();
    return 1;
}

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ Р»Р°С‚Р°РЅРёРµ СЃР°Р№С‚РѕРІ в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ */
int tnp_write_jmp_patch(tnp_site *s)
{
    if (s->stub == 0 || s->d.len < 5) return 0;
    int64_t delta = (int64_t)s->stub - (int64_t)(s->pc + 5);
    if (delta > 0x7FFFFFFFll || delta < -0x7FFFFFFFll) return 0;
    tnp_os_t *os = &tnp__os;
    volatile uint8_t *p = (volatile uint8_t *)s->pc;
    if (!os->code_writable(os, (void *)s->pc, s->d.len, 1)) return 0;
    p[0] = 0xCC;                                /* 1) Р°С‚РѕРјР°СЂРЅС‹Р№ int3  */
    TNP_BARRIER();
    memcpy((void *)(s->pc + 1), &(uint32_t){ (uint32_t)delta }, 4);
    TNP_BARRIER();
    p[0] = 0xE9;                                /* 3) РїРѕР»РЅС‹Р№ jmp      */
    TNP_BARRIER();
    for (int i = 5; i < s->d.len; i++) p[i] = 0x90;
    os->flush_icache(os, (void *)s->pc, s->d.len);
    os->code_writable(os, (void *)s->pc, s->d.len, 0);
    s->patch_kind = TNP_PK_JMP;
    return 1;
}

int tnp_write_int3_patch(tnp_site *s)
{
    if (s->patch_kind == TNP_PK_JMP) return 0;
    tnp_os_t *os = &tnp__os;
    volatile uint8_t *p = (volatile uint8_t *)s->pc;
    if (!os->code_writable(os, (void *)s->pc, 1, 1)) return 0;
    p[0] = 0xCC;
    TNP_BARRIER();
    os->flush_icache(os, (void *)s->pc, 1);
    os->code_writable(os, (void *)s->pc, 1, 0);
    s->patch_kind = TNP_PK_INT3;
    return 1;
}

/* РґРѕСЃС‚СѓРї Рє СЃРїРёСЃРєСѓ РїСѓР»РѕРІ РґР»СЏ РґРёР°РіРЅРѕСЃС‚РёРєРё (PASS_TNP_DUMP) */
tnp_pool *tnp_pools_debug(void) { return tnp_pools; }


