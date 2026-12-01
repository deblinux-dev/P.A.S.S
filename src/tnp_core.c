/* ============================================================
 * P.A.S.S. TNP-core — портативное ядро режима trap-and-patch.
 * ------------------------------------------------------------
 * Декодер форм, эмуляторы (эталонная модель флагов из src/emu.c,
 * сверенная KAT-тестами на железе), таблица сайтов, eager-сканер,
 * CPUID-спуф, протокол ловушек и латания. ОС — через tnp_os_t.
 *
 * Модель флагов (эмпирика Xeon + SDM + emu.c, проба scripts/flags_probe.c):
 *   POPCNT        ZF=(res==0); CF=PF=AF=SF=OF=0
 *   TZCNT/LZCNT   ZF=(res==0); CF=(src==0); PF=AF=SF=OF=0
 *   MOVBE/CRC32/AES/PCLMUL  флаги не трогают
 *   Строка SSE4.2 CF=IntRes2!=0; OF=IntRes2[0]; AF=PF=0;
 *                 ESTR: ZF=|EDX|<ne SF=|EAX|<ne; ISTR: ZF=NUL в
 *                 SRC2, SF=NUL в SRC1
 * ============================================================ */
#include "tnp_core.h"
#include "tnp_stub.h"
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>

#if defined(_MSC_VER)
  #define TNP_NOINLINE __declspec(noinline)
  #define TNP_BARRIER() _ReadWriteBarrier()
#else
  #define TNP_NOINLINE __attribute__((noinline))
  #define TNP_BARRIER() __asm__ __volatile__("" ::: "memory")
#endif

/* ──────────── глобальное состояние ядра ──────────── */
static tnp_os_t   tnp_os;
static tnp_cfg_t  tnp_cfg;
static int        tnp_inited = 0;
static tnp_stat_t tnp_stat;

void tnp_reset_stats(void) { memset(&tnp_stat, 0, sizeof(tnp_stat)); }
const tnp_stat_t *tnp_stats(void) { return &tnp_stat; }

static void tnp_logf(const char *fmt, ...)
{
    if (tnp_os.log == NULL) return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    tnp_os.log(&tnp_os, buf);
}

void tnp_core_init(const tnp_os_t *os, const tnp_cfg_t *cfg)
{
    if (tnp_inited) return;
    tnp_os = *os;
    memset(&tnp_stat, 0, sizeof(tnp_stat));
    tnp_cfg = *cfg;
    if (tnp_cfg.patch_thresh <= 0) tnp_cfg.patch_thresh = 1;
    tnp_stub_bind_os(os);                 /* стабам нужен адаптер    */
    tnp_crc32c_init();
    tnp_inited = 1;
    tnp_logf("TNP core init: eager_all=%d thresh=%d native=%d\n",
             tnp_cfg.eager_all, tnp_cfg.patch_thresh, tnp_cfg.stub_native);
}

/* для генератора стабов (tnp_stub.c) */
const tnp_cfg_t *tnp_cfg_ptr(void) { return &tnp_cfg; }
void tnp_stat_add_native(void)  { tnp_stat.n_stub_native++; }
void tnp_stat_add_generic(void) { tnp_stat.n_stub_generic++; }

/* ──────────── CRC-32C таблица (полином 0x82F63B78 reflected) ──────────── */
static uint32_t tnp_crc32c_tbl[256];
void tnp_crc32c_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t crc = i;
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1)));
        tnp_crc32c_tbl[i] = crc;
    }
}
const uint32_t *tnp_crc32c_table(void) { return tnp_crc32c_tbl; }

/* ──────────── CPUID-спуф (модель DR-режима P.A.S.S) ──────────── */
static void tnp_raw_cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
#if defined(_MSC_VER)
    __cpuidex((int *)r, (int)leaf, (int)sub);
#else
    __asm__ volatile("cpuid"
                     : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                     : "a"(leaf), "c"(sub));
#endif
}

void tnp_cpuid_spoof(uint32_t leaf, uint32_t sub,
                     uint32_t *pa, uint32_t *pb, uint32_t *pc, uint32_t *pd)
{
    uint32_t r[4];
    tnp_raw_cpuid(leaf, sub, r);
    if (leaf == 1) {
        r[2] |= (1u << 19) | (1u << 20) | (1u << 23) | (1u << 25)  /* SSE4.1/4.2/POPCNT/AES */
              | (1u << 1)   /* PCLMUL */
              | (1u << 22); /* MOVBE */
        r[2] &= ~((1u << 28) | (1u << 27) | (1u << 26));           /* AVX/XSAVE/OSXSAVE off */
    } else if (leaf == 7 && sub == 0) {
        r[1] &= ~((1u << 3) | (1u << 5) | (1u << 8));              /* BMI1/AVX2/BMI2 off */
    } else if (leaf == 0x80000001u) {
        r[2] |= (1u << 5);                                         /* LZCNT on */
    }
    *pa = r[0]; *pb = r[1]; *pc = r[2]; *pd = r[3];
}

/* ──────────── декодер ────────────
 * Префиксы (66/F2/F3/seg/67) в любом порядке (66 НЕ затирает simd-
 * признак F2/F3), REX — последним. Декодируются ТОЛЬКО эмулируемые
 * формы. ud2 (0F 0B) НЕ декодируется: собственный ud2 приложения
 * (Zig/bun-проба) обязан уйти в app-обработчик, а наши eager-сайты
 * опознаются по таблице сайтов, а не по байтам.                    */
enum { PFX_NONE = 0, PFX_F3 = 2, PFX_F2 = 3 };

static const uint8_t *tnp_modrm(tnp_insn *d, const uint8_t *q, uint8_t rex)
{
    uint8_t modrm = *q++;
    d->reg = ((rex & 4) ? 8 : 0) | ((modrm >> 3) & 7);
    uint8_t mod = modrm >> 6, rm = modrm & 7;
    if (mod == 3) {
        d->rm_is_reg = 1;
        d->rm_reg = ((rex & 1) ? 8 : 0) | rm;
        return q;
    }
    d->rm_is_reg = 0;
    if (rm == 4) {                              /* SIB */
        uint8_t sib = *q++;
        d->mem_scale = sib >> 6;
        d->mem_index = ((sib >> 3) & 7) == 4 ? 0xFF
                       : (((rex & 2) ? 8 : 0) | ((sib >> 3) & 7));
        rm = sib & 7;
        if (mod == 0 && rm == 5) {              /* [abs32], без базы */
            d->mem_base = 0xFF;
            memcpy(&d->mem_disp, q, 4); q += 4;
            return q;
        }
    }
    if (mod == 0 && rm == 5) {                  /* RIP+disp32 */
        d->mem_riprel = 1;
        memcpy(&d->mem_disp, q, 4); q += 4;
    }
    else if (mod == 1) { d->mem_disp = (int8_t)*q++; d->mem_base = ((rex & 1) ? 8 : 0) | rm; }
    else if (mod == 2) { memcpy(&d->mem_disp, q, 4); q += 4; d->mem_base = ((rex & 1) ? 8 : 0) | rm; }
    else               d->mem_base = ((rex & 1) ? 8 : 0) | rm;
    return q;
}

static void tnp_finish(tnp_insn *d, const uint8_t *p, const uint8_t *q,
                       uint64_t pc)
{
    d->len = (uint8_t)(q - p);
    d->next_ip = pc + d->len;
    memcpy(d->orig, p, d->len < 16 ? d->len : 16);
}

int tnp_decode(const uint8_t *p, uint64_t pc, tnp_insn *d)
{
    memset(d, 0, sizeof(*d));
    d->mem_base = d->mem_index = 0xFF;
    const uint8_t *q = p;
    uint8_t rex = 0, simd = PFX_NONE, p66 = 0;
    int npfx = 0;
    for (;;) {
        if (*q == 0x66) { p66 = 1; q++; }
        else if (*q == 0xF3) { simd = PFX_F3; q++; }
        else if (*q == 0xF2) { simd = PFX_F2; q++; }
        else if (*q == 0x2E || *q == 0x3E || *q == 0x26 || *q == 0x36 ||
                 *q == 0x64 || *q == 0x65 || *q == 0x67) { q++; }
        else if (*q >= 0x40 && *q <= 0x4F) { rex = *q & 15; q++; }
        else break;
        if (++npfx > 15) return 0;
    }
    d->rex = rex;

    /* VEX.128 (C4): только строковая семья, map 3 (0F3A), pp=66,
     * W=0, L=0, vvvv=1111. Кодировка: C4 rx m wvlp OPCODE modrm imm —
     * байтов 0F 3A в VEX-кодировке НЕТ (в отличие от legacy).        */
    if (q[0] == 0xC4) {
        uint8_t r1 = q[1], r2 = q[2], opc = q[3];
        if ((r1 & 0x1F) != 0x03) return 0;      /* map != 0F3A */
        if (opc < 0x60 || opc > 0x63) return 0;
        if ((r2 & 0x03) != 0x01) return 0;      /* pp != 66     */
        if (r2 & 0x04) return 0;                /* L=1 → 256бит */
        /* vvvv не проверяем: gas/SDM хранят его по-разному, а
         * у строковых форм он не используется                      */
        d->rex = (~(r1 >> 5)) & 7;              /* B,X,R (W=0)  */
        switch (opc) {
        case 0x60: d->form = TNP_F_PCMPESTRM; break;
        case 0x61: d->form = TNP_F_PCMPESTRI; break;
        case 0x62: d->form = TNP_F_PCMPISTRM; break;
        default:   d->form = TNP_F_PCMPISTRI; break;
        }
        q += 4;
        q = tnp_modrm(d, q, d->rex);
        if (!d->rm_is_reg) return 0;            /* v1: только reg */
        d->imm = *q++;
        d->opsize = 4;                          /* W=0: EAX/EDX/ECX */
        tnp_finish(d, p, q, pc);
        return 1;
    }

    if (q[0] != 0x0F) return 0;
    uint8_t op1 = q[1];

    if (q == p && op1 == 0xA2) {                /* cpuid (без префиксов) */
        d->form = TNP_F_CPUID; d->len = 2;
        d->orig[0] = 0x0F; d->orig[1] = 0xA2;
        d->next_ip = pc + 2;
        return 1;
    }
    if (op1 == 0xB8 && simd != PFX_NONE) {      /* popcnt: F2/F3 + 66→16бит */
        d->form = TNP_F_POPCNT;
        d->opsize = (rex & 8) ? 8 : (p66 ? 2 : 4);
        q += 2;
        q = tnp_modrm(d, q, rex);
        tnp_finish(d, p, q, pc);
        return 1;
    }
    if (op1 == 0xBC && simd == PFX_F3) {        /* tzcnt */
        d->form = TNP_F_TZCNT;
        d->opsize = (rex & 8) ? 8 : (p66 ? 2 : 4);
        q += 2;
        q = tnp_modrm(d, q, rex);
        tnp_finish(d, p, q, pc);
        return 1;
    }
    if (op1 == 0xBD && simd == PFX_F3) {        /* lzcnt */
        d->form = TNP_F_LZCNT;
        d->opsize = (rex & 8) ? 8 : (p66 ? 2 : 4);
        q += 2;
        q = tnp_modrm(d, q, rex);
        tnp_finish(d, p, q, pc);
        return 1;
    }
    if (op1 == 0x38 || op1 == 0x3A) {
        uint8_t op2 = q[2];
        /* CRC32: F2 0F 38 F0 (ист. 8 бит) / F1 (ист. 16/32/64;
         * 66 → 16 бит, REX.W → 64) — по SDM/gas: F0+66 невалиден  */
        if (op1 == 0x38 && (op2 == 0xF0 || op2 == 0xF1) && simd == PFX_F2) {
            d->form = TNP_F_CRC32;
            d->imm = op2;
            d->opsize = (rex & 8) ? 8 : 4;      /* назначение r32/r64 */
            d->srcsize = (op2 == 0xF0) ? 1
                        : (p66 ? 2 : ((rex & 8) ? 8 : 4));
            q += 3;
            q = tnp_modrm(d, q, rex);
            tnp_finish(d, p, q, pc);
            return 1;
        }
        /* MOVBE: 0F 38 F0/F1, БЕЗ F2/F3 (66 → 16 бит) */
        if (op1 == 0x38 && (op2 == 0xF0 || op2 == 0xF1) && simd == PFX_NONE) {
            d->form = (op2 == 0xF0) ? TNP_F_MOVBE_LD : TNP_F_MOVBE_ST;
            d->opsize = (rex & 8) ? 8 : (p66 ? 2 : 4);
            q += 3;
            q = tnp_modrm(d, q, rex);
            if (d->form == TNP_F_MOVBE_LD && d->rm_is_reg) return 0;
            if (d->form == TNP_F_MOVBE_ST && d->rm_is_reg) return 0;
            tnp_finish(d, p, q, pc);
            return 1;
        }
        /* строковая семья: 66 0F 3A 60..63 */
        if (op1 == 0x3A && op2 >= 0x60 && op2 <= 0x63 && p66) {
            switch (op2) {
            case 0x60: d->form = TNP_F_PCMPESTRM; break;
            case 0x61: d->form = TNP_F_PCMPESTRI; break;
            case 0x62: d->form = TNP_F_PCMPISTRM; break;
            default:   d->form = TNP_F_PCMPISTRI; break;
            }
            d->opsize = (rex & 8) ? 8 : 4;     /* ESTRx: RAX/RDX */
            q += 3;
            q = tnp_modrm(d, q, rex);
            d->imm = *q++;
            tnp_finish(d, p, q, pc);
            return 1;
        }
        /* AES: 66 0F 38 DB..DF */
        if (op1 == 0x38 && op2 >= 0xDB && op2 <= 0xDF && p66) {
            switch (op2) {
            case 0xDB: d->form = TNP_F_AESIMC; break;
            case 0xDC: d->form = TNP_F_AESENC; break;
            case 0xDD: d->form = TNP_F_AESENCLAST; break;
            case 0xDE: d->form = TNP_F_AESDEC; break;
            default:   d->form = TNP_F_AESDECLAST; break;
            }
            q += 3;
            q = tnp_modrm(d, q, rex);
            tnp_finish(d, p, q, pc);
            return 1;
        }
        /* AESKEYGENASSIST 66 0F 3A DF /r ib; PCLMULQDQ 66 0F 3A 44 /r ib */
        if (op1 == 0x3A && p66 && (op2 == 0xDF || op2 == 0x44)) {
            d->form = (op2 == 0xDF) ? TNP_F_AESKEYGENASSIST : TNP_F_PCLMULQDQ;
            q += 3;
            q = tnp_modrm(d, q, rex);
            d->imm = *q++;
            tnp_finish(d, p, q, pc);
            return 1;
        }
    }
    return 0;
}

/* ──────────── адрес rm-операнда ──────────── */
uint8_t *tnp_rm_addr(const tnp_regs *r, const tnp_insn *d)
{
    if (d->rm_is_reg) return NULL;
    uint64_t addr;
    if (d->mem_riprel)
        addr = d->next_ip + (int64_t)d->mem_disp;
    else {
        addr = (uint64_t)(int64_t)d->mem_disp;
        if (d->mem_base != 0xFF)
            addr += r->gpr[d->mem_base];
        if (d->mem_index != 0xFF)
            addr += r->gpr[d->mem_index] << d->mem_scale;
    }
    return (uint8_t *)addr;
}

/* ──────────── эмуляторы ──────────── */

static uint64_t tnp_popcount64(uint64_t x)
{
    x -= (x >> 1) & 0x5555555555555555ull;
    x  = (x & 0x3333333333333333ull) + ((x >> 2) & 0x3333333333333333ull);
    x  = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0Full;
    return (x * 0x0101010101010101ull) >> 56;
}

static uint64_t tnp_bswap(uint64_t v, int width)
{
    if (width == 8)
        return ((v & 0xFFull) << 56) | ((v & 0xFF00ull) << 40) |
               ((v & 0xFF0000ull) << 24) | ((v & 0xFF000000ull) << 8) |
               ((v >> 8) & 0xFF000000ull) | ((v >> 24) & 0xFF0000ull) |
               ((v >> 40) & 0xFF00ull) | ((v >> 56) & 0xFFull);
    if (width == 4)
        return ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) |
               ((v >> 8) & 0xFF00) | ((v >> 24) & 0xFF);
    return ((v & 0xFF) << 8) | ((v >> 8) & 0xFF);
}

/* значение rm-операнда (bytes = 1/2/4/8) */
static uint64_t tnp_src_val(const tnp_regs *r, const tnp_insn *d, int bytes)
{
    uint64_t v;
    if (d->rm_is_reg) {
        v = r->gpr[d->rm_reg];
        if (bytes == 1) v &= 0xFFull;
        else if (bytes == 2) v &= 0xFFFFull;
        else if (bytes == 4) v &= 0xFFFFFFFFull;
        return v;
    }
    uint8_t *p = tnp_rm_addr(r, d);
    switch (bytes) {
    case 1:  v = *p; break;
    case 2:  memcpy(&v, p, 2); v &= 0xFFFFull; break;
    case 4:  memcpy(&v, p, 4); v &= 0xFFFFFFFFull; break;
    default: memcpy(&v, p, 8); break;
    }
    return v;
}

/* канонические флаги счётных операций (см. шапку файла) */
static void tnp_flags_count(tnp_regs *r, uint64_t res, int cf)
{
    uint32_t fl = r->flags & ~(0x8D5u);
    if (res == 0) fl |= 0x40;                   /* ZF */
    if (cf)       fl |= 0x01;                   /* CF */
    r->flags = fl;
}

/* ── строковая SSE4.2: точный порт string_op из src/emu.c (§ B-2037c) ── */
static void tnp_string_op(tnp_regs *r, const tnp_insn *d)
{
    int is_estr = (d->form == TNP_F_PCMPESTRI || d->form == TNP_F_PCMPESTRM);
    int is_trm  = (d->form == TNP_F_PCMPESTRM || d->form == TNP_F_PCMPISTRM);
    const uint8_t *a = r->xmm[d->reg & 15];                 /* SRC1 = xmm.reg */
    const uint8_t *b;
    uint8_t tmp[16];
    if (d->rm_is_reg) b = r->xmm[d->rm_reg & 15];           /* SRC2 = xmm.rm  */
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); b = tmp; }   /* SRC2 = m128    */
    unsigned imm = d->imm;

    int sz = (imm & 1) ? 2 : 1;
    int ne = 16 / sz;
    int sgn = (int)((imm >> 1) & 1);
    int agg = (int)((imm >> 2) & 3);
    int pol = (int)((imm >> 4) & 3);
    int msb = (int)((imm >> 6) & 1);

    uint64_t abs1 = (uint64_t)ne, abs2 = (uint64_t)ne;
    int len1 = ne, len2 = ne;
    if (is_estr) {
        uint64_t r1 = r->gpr[0], r2 = r->gpr[2];            /* RAX, RDX */
        if (d->opsize != 8) { r1 &= 0xFFFFFFFFull; r2 &= 0xFFFFFFFFull; }
        int64_t l1 = (int64_t)r1, l2 = (int64_t)r2;
        abs1 = (l1 < 0) ? (uint64_t)(-l1) : (uint64_t)l1;
        abs2 = (l2 < 0) ? (uint64_t)(-l2) : (uint64_t)l2;
        len1 = (abs1 > (uint64_t)ne) ? ne : (int)abs1;
        len2 = (abs2 > (uint64_t)ne) ? ne : (int)abs2;
    } else {
        for (int i = 0; i < ne; i++) {
            int nul = (sz == 1) ? (a[i] == 0)
                                : (a[i*2] == 0 && a[i*2+1] == 0);
            if (nul) { len1 = i; break; }
        }
        for (int i = 0; i < ne; i++) {
            int nul = (sz == 1) ? (b[i] == 0)
                                : (b[i*2] == 0 && b[i*2+1] == 0);
            if (nul) { len2 = i; break; }
        }
        abs1 = (uint64_t)len1; abs2 = (uint64_t)len2;
    }

    /* ── БЫСТРЫЕ ПУТИ (коммон-кейсы): без массивов E1/E2 и без
     * матрицы BR — всё в одном плотном цикле.
     * agg=0 equal-any: R1[j] = E2[j] входит в множество валидных E1
     * agg=2 equal-each: R1[i] = (E1[i]==E2[i]) с форсингом пары     */
    int R1_fast[16];
    int have_fast = 0;
    if (agg == 0) {
        uint64_t memb[4] = {0, 0, 0, 0};
        for (int i = 0; i < len1; i++) {
            uint64_t e = (sz == 1) ? a[i]
                        : ((uint64_t)a[i*2] | ((uint64_t)a[i*2+1] << 8));
            memb[e >> 6] |= 1ull << (e & 63);
        }
        for (int j = 0; j < ne; j++) {
            uint64_t e = (sz == 1) ? b[j]
                        : ((uint64_t)b[j*2] | ((uint64_t)b[j*2+1] << 8));
            R1_fast[j] = (j < len2) && ((memb[e >> 6] >> (e & 63)) & 1);
        }
        have_fast = 1;
    } else if (agg == 2) {
        for (int i = 0; i < ne; i++) {
            int va = i < len1, vb = i < len2;
            if (va && vb) {
                uint64_t x = (sz == 1) ? a[i]
                            : ((uint64_t)a[i*2] | ((uint64_t)a[i*2+1] << 8));
                uint64_t y = (sz == 1) ? b[i]
                            : ((uint64_t)b[i*2] | ((uint64_t)b[i*2+1] << 8));
                R1_fast[i] = (x == y);
            } else {
                R1_fast[i] = (va == vb);   /* (inv,inv) → true */
            }
        }
        have_fast = 1;
    }

    /* валидность нужна всегда (полярность mask± её использует) */
    int v1[16], v2[16];
    for (int i = 0; i < ne; i++) { v1[i] = i < len1; v2[i] = i < len2; }
    uint64_t E1[16], E2[16];
    if (!have_fast) {
        for (int i = 0; i < ne; i++) {
            E1[i] = (sz == 1) ? a[i] : ((uint64_t)a[i*2] | ((uint64_t)a[i*2+1] << 8));
            E2[i] = (sz == 1) ? b[i] : ((uint64_t)b[i*2] | ((uint64_t)b[i*2+1] << 8));
        }
    }

    /* BoolRes[j][i]: SRC2[j] ? SRC1[i]; форсинг по валидности ПАРЫ
     * (SDM Table 4-7): each (inv,inv)→T; ordered wildcard-игла; прочее F */
    int BR[16][16];
    for (int j = 0; j < ne; j++)
        for (int i = 0; i < ne; i++) {
            int rr;
            if (!v1[i] || !v2[j]) {
                switch (agg) {
                case 2: rr = (!v1[i] && !v2[j]); break;
                case 3: rr = !v1[i]; break;
                default: rr = 0; break;
                }
            } else {
                int64_t x = (sz == 2) ? (sgn ? (int64_t)(int16_t)E2[j] : (int64_t)E2[j])
                                      : (sgn ? (int64_t)(int8_t)E2[j] : (int64_t)E2[j]);
                int64_t y = (sz == 2) ? (sgn ? (int64_t)(int16_t)E1[i] : (int64_t)E1[i])
                                      : (sgn ? (int64_t)(int8_t)E1[i] : (int64_t)E1[i]);
                if (agg == 1) rr = (i & 1) ? (x <= y) : (x >= y);
                else rr = (x == y);
            }
            BR[j][i] = rr;
        }

    /* IntRes1 (Table 4-3) */
    int R1[16];
    if (have_fast) {
        for (int i = 0; i < ne; i++) R1[i] = R1_fast[i];
    } else switch (agg) {
    case 0:
        for (int j = 0; j < ne; j++) {
            int acc = 0;
            for (int i = 0; i < ne; i++) acc |= BR[j][i];
            R1[j] = acc;
        }
        break;
    case 1:
        for (int j = 0; j < ne; j++) {
            int acc = 0;
            for (int k = 0; k + 1 < ne; k += 2) acc |= (BR[j][k] && BR[j][k+1]);
            R1[j] = acc;
        }
        break;
    case 2:
        for (int i = 0; i < ne; i++) R1[i] = BR[i][i];
        break;
    default:
        for (int j = 0; j < ne; j++) {
            int acc = 1;
            for (int i = 0; i + j < ne; i++) acc &= BR[j+i][i];
            R1[j] = acc;
        }
        break;
    }

    /* IntRes2: полярность (Table 4-4; B-2037c: mask+ = R1 && v2) */
    int R2[16];
    for (int i = 0; i < ne; i++) {
        switch (pol) {
        case 1: R2[i] = R1[i] ^ 1; break;
        case 2: R2[i] = R1[i] && v2[i]; break;
        case 3: R2[i] = v2[i] ? (R1[i] ^ 1) : R1[i]; break;
        default: R2[i] = R1[i]; break;
        }
    }

    int anyb = 0;
    for (int i = 0; i < ne; i++) if (R2[i]) anyb = 1;

    uint32_t fl = r->flags & ~(0x8D5u);
    if (anyb)  fl |= 0x001;                     /* CF */
    if (R2[0]) fl |= 0x800;                     /* OF */
    if (abs2 < (uint64_t)ne) fl |= 0x40;        /* ZF */
    if (abs1 < (uint64_t)ne) fl |= 0x80;        /* SF */
    r->flags = fl;

    if (is_trm) {
        uint8_t out[16];
        memset(out, 0, 16);
        if (msb) {                              /* поэлементная маска */
            for (int i = 0; i < ne; i++)
                if (R2[i]) {
                    if (sz == 1) out[i] = 0xFF;
                    else { out[i*2] = 0xFF; out[i*2+1] = 0xFF; }
                }
        } else {                                /* битовая маска IntRes2 */
            for (int i = 0; i < ne; i++)
                if (R2[i]) out[i / 8] |= (uint8_t)(1u << (i % 8));
        }
        memcpy(r->xmm[0], out, 16);             /* XMM0 = результат */
    } else {
        int idx = -1;
        if (!msb) { for (int i = 0; i < ne; i++) if (R2[i]) { idx = i; break; } }
        else      { for (int i = ne - 1; i >= 0; i--) if (R2[i]) { idx = i; break; } }
        uint64_t v = (idx < 0) ? (uint64_t)ne : (uint64_t)idx;
        if (is_estr && d->opsize == 8) r->gpr[1] = v;    /* RCX (REX.W) */
        else r->gpr[1] = v & 0xFFFFFFFFull;              /* ECX */
    }
}

/* ── AES-NI (порт из src/emu.c, семантика §7.3 run #106) ── */
static const uint8_t TNP_AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};
static const uint8_t TNP_AES_INV_SBOX[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};
static uint8_t tnp_xt(uint8_t a) { return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0)); }
static uint8_t tnp_gmul(uint8_t a, uint8_t b)
{
    uint8_t p = 0;
    while (b) {
        if (b & 1) p ^= a;
        a = tnp_xt(a);
        b >>= 1;
    }
    return p;
}
static void tnp_shift_rows(uint8_t *s)
{
    uint8_t t = s[1]; s[1] = s[5];  s[5] = s[9];  s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3]; s[3] = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = t;
}
static void tnp_inv_shift_rows(uint8_t *s)
{
    uint8_t t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
}
static void tnp_mix_cols(uint8_t *s)
{
    for (int c = 0; c < 4; c++) {
        uint8_t *p = s + c*4;
        uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
        p[0] = (uint8_t)(tnp_gmul(a0,2) ^ tnp_gmul(a1,3) ^ a2 ^ a3);
        p[1] = (uint8_t)(a0 ^ tnp_gmul(a1,2) ^ tnp_gmul(a2,3) ^ a3);
        p[2] = (uint8_t)(a0 ^ a1 ^ tnp_gmul(a2,2) ^ tnp_gmul(a3,3));
        p[3] = (uint8_t)(tnp_gmul(a0,3) ^ a1 ^ a2 ^ tnp_gmul(a3,2));
    }
}
static void tnp_inv_mix_cols(uint8_t *s)
{
    for (int c = 0; c < 4; c++) {
        uint8_t *p = s + c*4;
        uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
        p[0] = (uint8_t)(tnp_gmul(a0,14) ^ tnp_gmul(a1,11) ^ tnp_gmul(a2,13) ^ tnp_gmul(a3,9));
        p[1] = (uint8_t)(tnp_gmul(a0,9)  ^ tnp_gmul(a1,14) ^ tnp_gmul(a2,11) ^ tnp_gmul(a3,13));
        p[2] = (uint8_t)(tnp_gmul(a0,13) ^ tnp_gmul(a1,9)  ^ tnp_gmul(a2,14) ^ tnp_gmul(a3,11));
        p[3] = (uint8_t)(tnp_gmul(a0,11) ^ tnp_gmul(a1,13) ^ tnp_gmul(a2,9)  ^ tnp_gmul(a3,14));
    }
}
static void tnp_aes_block(tnp_regs *r, const tnp_insn *d)
{
    uint8_t x[16];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }

    if (d->form == TNP_F_AESIMC) {
        /* AESIMC — одноисточниковая: dst = InvMixColumns(RM-ист.) */
        memcpy(x, s2, 16);
        tnp_inv_mix_cols(x);
        memcpy(r->xmm[d->reg & 15], x, 16);
        return;
    }
    memcpy(x, r->xmm[d->reg & 15], 16);                    /* src1 = xmm.reg */

    switch (d->form) {
    case TNP_F_AESENC:
        for (int i = 0; i < 16; i++) x[i] = TNP_AES_SBOX[x[i]];
        tnp_shift_rows(x); tnp_mix_cols(x);
        for (int i = 0; i < 16; i++) x[i] ^= s2[i];
        break;
    case TNP_F_AESENCLAST:
        for (int i = 0; i < 16; i++) x[i] = TNP_AES_SBOX[x[i]];
        tnp_shift_rows(x);
        for (int i = 0; i < 16; i++) x[i] ^= s2[i];
        break;
    case TNP_F_AESDEC:
        tnp_inv_shift_rows(x);
        for (int i = 0; i < 16; i++) x[i] = TNP_AES_INV_SBOX[x[i]];
        tnp_inv_mix_cols(x);
        for (int i = 0; i < 16; i++) x[i] ^= s2[i];
        break;
    case TNP_F_AESDECLAST:
        tnp_inv_shift_rows(x);
        for (int i = 0; i < 16; i++) x[i] = TNP_AES_INV_SBOX[x[i]];
        for (int i = 0; i < 16; i++) x[i] ^= s2[i];
        break;
    default: break;   /* AESIMC обработан выше */
    }
    memcpy(r->xmm[d->reg & 15], x, 16);
}
static void tnp_aes_keygen(tnp_regs *r, const tnp_insn *d)
{
    uint8_t tmp[16];
    const uint8_t *s;
    if (d->rm_is_reg) s = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s = tmp; }
    uint8_t rc = d->imm, o[16];
    for (int h = 0; h < 2; h++) {
        const uint8_t *x = s + 4 + h * 8;
        uint8_t *dst = o + h * 8;
        dst[0] = TNP_AES_SBOX[x[0]]; dst[1] = TNP_AES_SBOX[x[1]];
        dst[2] = TNP_AES_SBOX[x[2]]; dst[3] = TNP_AES_SBOX[x[3]];
        dst[4] = TNP_AES_SBOX[x[1]] ^ rc;
        dst[5] = TNP_AES_SBOX[x[2]];
        dst[6] = TNP_AES_SBOX[x[3]];
        dst[7] = TNP_AES_SBOX[x[0]];
    }
    memcpy(r->xmm[d->reg & 15], o, 16);
}
static void tnp_pclmul(tnp_regs *r, const tnp_insn *d)
{
    uint64_t a, b;
    memcpy(&a, r->xmm[d->reg & 15] + ((d->imm & 1) ? 8 : 0), 8);
    if (d->rm_is_reg) memcpy(&b, r->xmm[d->rm_reg & 15] + ((d->imm & 16) ? 8 : 0), 8);
    else memcpy(&b, tnp_rm_addr(r, d) + ((d->imm & 16) ? 8 : 0), 8);
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 64; i++)
        if ((b >> i) & 1) {
            if (i == 0) lo ^= a;
            else { lo ^= a << i; hi ^= a >> (64 - i); }
        }
    memcpy(r->xmm[d->reg & 15],     &lo, 8);
    memcpy(r->xmm[d->reg & 15] + 8, &hi, 8);
}

/* ──────────── диспетчер эмуляции ──────────── */
int tnp_emulate_regs(tnp_regs *r, const tnp_insn *d)
{
    switch (d->form) {
    case TNP_F_CPUID: {
        uint32_t a, b, c, dd;
        tnp_cpuid_spoof((uint32_t)r->gpr[0], (uint32_t)r->gpr[1],
                        &a, &b, &c, &dd);
        /* CPUID пишет RAX, RBX, RCX, RDX = gpr[0], gpr[3], gpr[1], gpr[2] */
        r->gpr[0] = a; r->gpr[3] = b; r->gpr[1] = c; r->gpr[2] = dd;
        return 1;
    }
    case TNP_F_POPCNT: {
        uint64_t msk = (d->opsize == 8) ? ~0ull
                      : (d->opsize == 4) ? 0xFFFFFFFFull : 0xFFFFull;
        uint64_t src = tnp_src_val(r, d, d->opsize) & msk;
        uint64_t res = tnp_popcount64(src);
        r->gpr[d->reg] = res;                   /* нул-расширение */
        tnp_flags_count(r, res, 0);
        return 1;
    }
    case TNP_F_TZCNT:
    case TNP_F_LZCNT: {
        int w = d->opsize;                      /* байты: 2/4/8 */
        int wb = w * 8;                         /* биты: результат счётчика */
        uint64_t msk = (w == 8) ? ~0ull : (w == 4) ? 0xFFFFFFFFull : 0xFFFFull;
        uint64_t src = tnp_src_val(r, d, w) & msk;
        uint64_t res;
        int cf = (src == 0);
        if (src == 0) res = (uint64_t)wb;
        else if (d->form == TNP_F_TZCNT) {
            res = 0; uint64_t t = src;
            while ((t & 1) == 0) { t >>= 1; res++; }
        } else {
            res = 0; uint64_t t = src; int n = 0;
            while (t) { t >>= 1; n++; }
            res = (uint64_t)(wb - n);
        }
        r->gpr[d->reg] = res;
        tnp_flags_count(r, res, cf);
        return 1;
    }
    case TNP_F_MOVBE_LD: {
        int w = d->opsize;
        uint64_t v = tnp_src_val(r, d, w);
        r->gpr[d->reg] = tnp_bswap(v, w);
        return 1;
    }
    case TNP_F_MOVBE_ST: {
        int w = d->opsize;
        uint64_t v = r->gpr[d->reg] & ((w == 8) ? ~0ull
                     : (w == 4) ? 0xFFFFFFFFull : 0xFFFFull);
        uint64_t sw = tnp_bswap(v, w);
        uint8_t *p = tnp_rm_addr(r, d);
        if (w == 8) memcpy(p, &sw, 8);
        else if (w == 4) memcpy(p, &sw, 4);
        else memcpy(p, &sw, 2);
        return 1;
    }
    case TNP_F_CRC32: {
        int sb = d->srcsize;                    /* 1/2/4/8 байт ист. */
        uint64_t val = tnp_src_val(r, d, sb);
        uint32_t crc = (uint32_t)(r->gpr[d->reg] & 0xFFFFFFFFull);
        const uint32_t *tbl = tnp_crc32c_table();
        for (int k = 0; k < sb; k++)
            crc = (crc >> 8) ^ tbl[(crc ^ ((uint32_t)(val >> (8*k)) & 0xFF)) & 0xFF];
        r->gpr[d->reg] = crc;                   /* нул-расширение 32 */
        return 1;
    }
    case TNP_F_PCMPESTRI: case TNP_F_PCMPESTRM:
    case TNP_F_PCMPISTRI: case TNP_F_PCMPISTRM:
        tnp_string_op(r, d);
        return 1;
    case TNP_F_AESENC: case TNP_F_AESENCLAST: case TNP_F_AESDEC:
    case TNP_F_AESDECLAST: case TNP_F_AESIMC:
        tnp_aes_block(r, d);
        return 1;
    case TNP_F_AESKEYGENASSIST:
        tnp_aes_keygen(r, d);
        return 1;
    case TNP_F_PCLMULQDQ:
        tnp_pclmul(r, d);
        return 1;
    default:
        return 0;
    }
}

/* ──────────── таблица сайтов (хеш, открытая адресация) ──────────── */
static tnp_site *tnp_htab;
static uint32_t  tnp_hmask;
static uint32_t  tnp_hused;

static uint32_t tnp_hash(uintptr_t pc)
{
    uint64_t h = (uint64_t)pc;
    h ^= h >> 17; h *= 0x9E3779B97F4A7C15ull; h ^= h >> 29;
    return (uint32_t)h;
}

static void tnp_htab_grow(void)
{
    uint32_t nsize = (tnp_hmask + 1) * 2;
    tnp_site *nt = (tnp_site *)calloc(nsize, sizeof(tnp_site));
    if (!nt) return;
    for (uint32_t i = 0; i <= tnp_hmask; i++) {
        if (tnp_htab[i].pc == 0) continue;
        uint32_t j = tnp_hash(tnp_htab[i].pc) & (nsize - 1);
        while (nt[j].pc != 0) j = (j + 1) & (nsize - 1);
        nt[j] = tnp_htab[i];
    }
    free(tnp_htab);
    tnp_htab = nt;
    tnp_hmask = nsize - 1;
}

tnp_site *tnp_site_lookup(uintptr_t pc)
{
    if (tnp_htab == NULL || pc == 0) return NULL;
    uint32_t j = tnp_hash(pc) & tnp_hmask;
    for (;;) {
        if (tnp_htab[j].pc == 0) return NULL;
        if (tnp_htab[j].pc == pc) return &tnp_htab[j];
        j = (j + 1) & tnp_hmask;
    }
}

tnp_site *tnp_site_register(uintptr_t pc, const tnp_insn *d)
{
    if (tnp_htab == NULL) {
        tnp_htab = (tnp_site *)calloc(1u << 14, sizeof(tnp_site));
        tnp_hmask = (1u << 14) - 1;
        if (!tnp_htab) return NULL;
    }
    if ((tnp_hused + 1) * 10 >= (tnp_hmask + 1) * 7) tnp_htab_grow();
    uint32_t j = tnp_hash(pc) & tnp_hmask;
    while (tnp_htab[j].pc != 0) {
        if (tnp_htab[j].pc == pc) return &tnp_htab[j];
        j = (j + 1) & tnp_hmask;
    }
    tnp_htab[j].pc = pc;
    tnp_htab[j].count = 0;
    tnp_htab[j].patch_kind = TNP_PK_NONE;
    tnp_htab[j].d = *d;
    tnp_hused++;
    tnp_stat.n_sites++;
    return &tnp_htab[j];
}

uint32_t tnp_site_count(void) { return tnp_hused; }

const tnp_insn *tnp_find_site(uintptr_t pc)
{
    tnp_site *s = tnp_site_lookup(pc);
    return s ? &s->d : NULL;
}

/* ──────────── ловушка ──────────── */

/* форма не читает/пишет XMM → обработчику можно не копировать
 * 512 байт XMM-состояния (экономит ~100-200 нс на ловушке)     */
int tnp_form_is_gpr_only(int form)
{
    switch (form) {
    case TNP_F_CPUID: case TNP_F_POPCNT: case TNP_F_TZCNT:
    case TNP_F_LZCNT: case TNP_F_MOVBE_LD: case TNP_F_MOVBE_ST:
    case TNP_F_CRC32:
        return 1;
    default:
        return 0;
    }
}
static void tnp_maybe_patch(tnp_site *s)
{
    if (s->patch_kind == TNP_PK_JMP || s->patch_kind == TNP_PK_INT3) return;
    if (s->d.form == TNP_F_CPUID) return;       /* редкий: живёт на ud2 */
    if (tnp_emit_stub(s)) {
        if (tnp_write_jmp_patch(s)) { tnp_stat.n_patched_jmp++; return; }
    }
    if (tnp_write_int3_patch(s)) tnp_stat.n_patched_int3++;
}

int tnp_trap(uintptr_t pc, tnp_regs *regs, uint64_t *next_ip)
{
    if (tnp_os.log) tnp_os.log(&tnp_os, "TRAP: enter\n");
    tnp_site *s = tnp_site_lookup(pc);
    if (s == NULL) {
        tnp_insn d;
        if (!tnp_decode((const uint8_t *)pc, pc, &d)) return 0;
        s = tnp_site_register(pc, &d);
        if (s == NULL) return 0;
    }
    tnp_stat.n_traps++;
    if (s->patch_kind == TNP_PK_UD2 || s->patch_kind == TNP_PK_NONE) {
        s->count++;
        if (s->count >= (uint32_t)tnp_cfg.patch_thresh)
            tnp_maybe_patch(s);
    }
    if (tnp_os.log) tnp_os.log(&tnp_os, "TRAP: patched\n");
    if (!tnp_emulate_regs(regs, &s->d)) return 0;
    tnp_stat.n_emulated++;
    *next_ip = pc + s->d.len;
    if (tnp_os.log) tnp_os.log(&tnp_os, "TRAP: emulated\n");
    return 1;
}

int tnp_patch_site(uintptr_t pc)
{
    tnp_site *s = tnp_site_lookup(pc);
    if (s == NULL) return 0;
    tnp_maybe_patch(s);
    return (s->patch_kind == TNP_PK_JMP || s->patch_kind == TNP_PK_INT3);
}

/* ──────────── eager-сканер ────────────
 * Обязательные формы (нет естественного #UD на Penryn): CPUID,
 * TZCNT, LZCNT — патчатся всегда. Остальные — только eager_all
 * (тест на современном CPU). Ложные срабатывания (байты-посреди
 * другой инструкции) возможны — поэтому 0F-лид с формой, легкой
 * и БЕЗ префиксов (movbe/cpuid), требует, чтобы перед 0F не было
 * префикса (иначе это чужая инструкция с F2/F3/66 перед 0F 38).  */
static int tnp_form_mandatory(int form)
{
    return form == TNP_F_CPUID || form == TNP_F_TZCNT || form == TNP_F_LZCNT;
}

static int tnp_byte_is_prefix(uint8_t b)
{
    return b == 0x66 || b == 0xF2 || b == 0xF3 ||
           b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36 ||
           b == 0x64 || b == 0x65 || b == 0x67 ||
           (b >= 0x40 && b <= 0x4F);
}

static void tnp_scan_at(uint8_t *p, uint8_t *begin, uint8_t *end, int *nsites)
{
    tnp_insn d;
    if (p + 16 >= end) return;
    /* 0F-лид без префикса перед ним: если перед 0F стоит префикс-
       байт, форма с префиксами уже поймана своим лидом, а декод
       с 0F дал бы неверную форму (movbe вместо crc32 и т.п.)      */
    if (p > begin && *p == 0x0F && tnp_byte_is_prefix(p[-1])) return;
    if (!tnp_decode(p, (uint64_t)(uintptr_t)p, &d)) return;
    if (!tnp_cfg.eager_all && !tnp_form_mandatory(d.form)) return;
    if (d.form == TNP_F_CPUID && getenv("PASS_TNP_NOCPUID") != NULL) return;
    if ((d.form == TNP_F_TZCNT || d.form == TNP_F_LZCNT) &&
        getenv("PASS_TNP_NOTZCNT") != NULL) return;
    /* ложно-позитивный сайт (байты внутри чужой инструкции/данных):
       патч ud2 ломает disp/imm этой инструкции → AV или прыжок в кучу */
    if (tnp_os.verify_start &&
        !tnp_os.verify_start(&tnp_os, (uintptr_t)p)) return;
    if (tnp_site_lookup((uintptr_t)p) != NULL) return;
    tnp_site *s = tnp_site_register((uintptr_t)p, &d);
    if (s == NULL) return;
    tnp_logf("TNP: сайт %p форма=%d len=%d байты=%02x %02x %02x %02x\n",
             (void *)p, d.form, d.len, d.orig[0], d.orig[1],
             d.orig[2], d.orig[3]);
    if (!tnp_os.code_writable(&tnp_os, p, 2, 1)) return;
    volatile uint8_t *vp = p;
    vp[0] = 0x0F; vp[1] = 0x0B;                 /* ud2 */
    TNP_BARRIER();
    tnp_os.code_writable(&tnp_os, p, 2, 0);
    tnp_os.flush_icache(&tnp_os, p, 2);
    s->patch_kind = TNP_PK_UD2;
    (*nsites)++;
}

int tnp_scan_range(uint8_t *begin, uint8_t *end)
{
    int nsites = 0;
    if (!tnp_inited || begin == NULL || end <= begin) return 0;
    for (uint8_t *p = begin; p + 4 < end; p++) {
        uint8_t c = *p;
        if (c == 0x0F) {
            uint8_t c1 = p[1];
            if (c1 == 0xA2 || c1 == 0x38 || c1 == 0x3A)
                tnp_scan_at(p, begin, end, &nsites);
        } else if (c == 0xF3 || c == 0xF2 || c == 0x66) {
            tnp_scan_at(p, begin, end, &nsites);
        } else if (c == 0xC4) {
            tnp_scan_at(p, begin, end, &nsites);
        } else if (c >= 0x40 && c <= 0x4F) {
            if (p[1] == 0x0F && p[2] == 0x38 && (p[3] == 0xF0 || p[3] == 0xF1))
                tnp_scan_at(p, begin, end, &nsites);
        }
    }
    return nsites;
}
