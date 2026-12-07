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
#include <math.h>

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
/* тик последней ловушки (мс, источник — os->now_ms): основа
 * HANGWATCH-сторожа (сравнение с текущим временем).           */
static volatile uint64_t tnp_trap_tick;

void tnp_reset_stats(void) { memset(&tnp_stat, 0, sizeof(tnp_stat)); }
const tnp_stat_t *tnp_stats(void) { return &tnp_stat; }
uint64_t tnp_last_trap_tick(void) { return tnp_trap_tick; }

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
    tnp_trap_tick = (tnp_os.now_ms != NULL) ? tnp_os.now_ms(&tnp_os) : 0;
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

/* ──────────── CPUID-спуф (модель DR-режима P.A.S.S) ────────────
 * Витрина СОГЛАСОВАНА с emu_cpuid (src/cpuid_hook.c), доказанно
 * рабочей для bun 1.4.5 под DR на целевой машине (15.4 с, exit 0):
 *   leaf 1        честные биты Penryn-уровня (0xE3FD) + эмулируемые
 *                 (SSE4.1/4.2/POPCNT/AES/PCLMUL/MOVBE); FMA/F16C/
 *                 AVX/XSAVE/OSXSAVE и всё современное — гасится;
 *                 на Penryn это ровно 0x02D8E3FF (наблюдение B-2042)
 *   leaf 7.0      Penryn лист 7 не имеет: EBX/ECX/EDX = 0 (раньше
 *                 сырой EBX хоста мог рекламировать AVX-512 и пр.)
 *   leaf 0x80000001  LZCNT on; EDX 16..31 гасится (включая LM),
 *                 EBX проходит RAW
 *   leaf 0xD      XSAVE скрыт → 0 (как DR: «XSAVE не выставлен» —
 *                 иначе leaf1 без XSAVE противоречив)
 * B-2055: константы масок (TNP_L1_ECX_KEEP/EMU, TNP_EXT_EDX_CLR)
 * определены в tnp_stub.h — единый источник для спуфа и инлайн-
 * масок E9-трамплина (B-2053); дубль здесь удалял gcc-warning'ом.  */

/* ── переключаемые варианты спуф-профиля (диагностика bun 1.4.x
 * condvar-детлока, B-2045 п.2; прогонять на целевой машине):
 *   PASS_TNP_LZCNT_LEAF=0  не выставлять LZCNT в leaf 0x80000001
 *                          ECX бит5 (по умолчанию ВЫСТАВЛЕН — как
 *                          DR-режим; гипотеза (а): противоречие
 *                          «есть SSE4.2, нет LZCNT» для Zig-детектора)
 *   PASS_TNP_LEAF7=raw     не занулять leaf 7.0 EBX/ECX/EDX (по
 *                          умолчанию НУЛИ — Penryn листа 7 не имеет;
 *                          тест: полностью нулевой leaf7 уже дефолт,
 *                          raw — контрольное поведение хоста)
 *   PASS_TNP_LEAFD=raw     не занулять leaf 0xD (по умолчанию НУЛИ —
 *                          XSAVE скрыт за отсутствием бита в leaf1)   */
static int tnp_spoof_mode = -1;   /* -1 = env не читан; биты:
                                     1 = LZCNT_LEAF выкл, 2 = LEAF7 raw,
                                     4 = LEAFD raw */
static int tnp_spoof_flags(void)
{
    if (tnp_spoof_mode < 0) {
        int m = 0;
        const char *e;
        if ((e = getenv("PASS_TNP_LZCNT_LEAF")) != NULL && atoi(e) == 0)
            m |= 1;
        if ((e = getenv("PASS_TNP_LEAF7")) != NULL && strcmp(e, "raw") == 0)
            m |= 2;
        if ((e = getenv("PASS_TNP_LEAFD")) != NULL && strcmp(e, "raw") == 0)
            m |= 4;
        tnp_spoof_mode = m;
    }
    return tnp_spoof_mode;
}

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
    int sf = tnp_spoof_flags();
    tnp_raw_cpuid(leaf, sub, r);
    if (leaf == 1) {
        r[2] = (uint32_t)((r[2] & TNP_L1_ECX_KEEP) | TNP_L1_ECX_EMU);
    } else if (leaf == 7 && sub == 0) {
        if (!(sf & 2)) { r[1] = 0; r[2] = 0; r[3] = 0; }
    } else if (leaf == 0x80000001u) {
        /* LZCNT_LEAF=0 → бит СБРОШЕН (даже если хост имеет LZCNT:
           чистый эксперимент гипотезы (а) на любом риге);
           дефолт → УСТАНОВЛЕН (модель DR-режима)                    */
        if (sf & 1) r[2] &= ~(1u << 5);
        else        r[2] |= (1u << 5);
        /* EDX 16..31 ГАСИМ — БИТ-В-БИТ как emu_cpuid DR-режима (его
           маска (1u<<16)-1)<<16 фактически чистит 16..31, включая LM).
           КЛЮЧЕВОЕ наблюдение B-2050 (tnp_cpuid_diff на целевой машине):
           TNP с LM=1 (бит29 честного хоста) → bun 1.4.x SRW-детлок;
           DR с LM=0 → работает. bun/Zig с LM в витрине уходит в путь
           аллокации с самоблокировкой. НЕ выставлять LM!            */
        r[3] &= ~TNP_EXT_EDX_CLR;
    } else if (leaf == 0xD) {
        if (!(sf & 4)) { r[0] = 0; r[1] = 0; r[2] = 0; r[3] = 0; }
    }
    *pa = r[0]; *pb = r[1]; *pc = r[2]; *pd = r[3];
}

/* ── B-2051: хелпер CPUID-трамплина ──
 * Вызывается ИЗ сгенерированного стаба (в контексте приложения, НЕ
 * из VEH) — единственная точка, где CPUID-спуф выполняется как
 * обычный C-код поверх честного ABI-вызова. leaf/sub — входы из
 * RAX/RCX приложения; out[4] стаб разгружает в RAX/RBX/RCX/RDX.
 * Вход может быть произвольным листом: спуф-ветки — leaf 1/7.0/
 * 0x80000001/0xD, остальные проходят через честный CPUID хоста
 * (внутри libtnp — не патчится: сканер не ходит по собственному
 * образу). Потокобезопасность: tnp_cpuid_spoof не имеет общего
 * мутируемого состояния (кроме ленивого int режима спуфа —
 * безобидная гонка, значение детерминировано env).               */
void tnp_cpuid_trap_helper(uint32_t leaf, uint32_t sub, uint32_t out[4])
{
    tnp_cpuid_spin();                  /* B-2055: замедлитель (диагностика) */
    tnp_cpuid_spoof(leaf, sub, &out[0], &out[1], &out[2], &out[3]);
    /* B-2054: след CPUID-вызовов (сравнение с DR-следом, -verbose 2):
     * PASS_TNP_CPUID_TRACE=1 + PASS_TNP_LOG. Каждый вызов = строка
     * "CPUID leaf sub -> eax ebx ecx edx".                                */
    if (getenv("PASS_TNP_CPUID_TRACE") != NULL) {
        tnp_trace_push(leaf, sub);     /* единый след обоих путей доставки */
        tnp_logf("CPUID %08x %u -> %08x %08x %08x %08x\n",
                 leaf, sub, out[0], out[1], out[2], out[3]);
    }
}

/* ──────────── length-декодер x86-64 (для verify_start) ────────────
 * Полное покрытие обычных форм: ModRM/SIB/disp/imm, jcc rel32,
 * imm-формы, F6/F7 группы, endbr. 0 = декодировать не смог.
 * (Единая реализация для Windows-.pdata и Linux-.eh_frame walk.) */
int tnp_insn_len(const uint8_t *p, const uint8_t *end)
{
    const uint8_t *s = p;
    int rex = 0, l16 = 0;
    while (p < end) {
        uint8_t c = *p;
        if (c == 0x66) { l16 = 1; p++; continue; }
        if (c == 0x67 || c == 0x2E || c == 0x3E || c == 0x26 ||
            c == 0x36 || c == 0x64 || c == 0x65 ||
            c == 0xF0 || c == 0xF2 || c == 0xF3) { p++; continue; }
        if (c >= 0x40 && c <= 0x4F) { rex = c; p++; continue; }
        break;
    }
    if (p >= end) return 0;
    int w = (rex & 8) ? 1 : 0;
    uint8_t op = *p++;

#define MODRM() do { \
    if (p >= end) return 0; \
    uint8_t m_ = *p++; \
    int mod_ = m_ >> 6, rm_ = m_ & 7; \
    if (mod_ != 3) { \
        if (rm_ == 4) { \
            if (p >= end) return 0; \
            uint8_t sib_ = *p++; \
            if (mod_ == 0 && (sib_ & 7) == 5) p += 4; \
        } else if (mod_ == 0 && rm_ == 5) { p += 4; } \
        /* B-2053: disp8/disp32 — при ЛЮБОМ rm (в т.ч. SIB): раньше     \
         * обрабатывались только в ветке без SIB, из-за чего длина      \
         * `mov [rsp+8],ecx` (89 4C 24 08) считалась 3 вместо 4 —       \
         * walk десинхронизировался и релокация E9-трамплина срезала    \
         * байт реальной инструкции.                                    */ \
        if (mod_ == 1) p += 1; \
        else if (mod_ == 2) p += 4; \
        if (p > end) return 0; \
    } \
} while (0)

    /* VEX (C4/C5) и EVEX (62) — полные формы, иначе walk десинхронизи-
     * руется на любом AVX-коде и «доверяет» ложно-позитивным сайтам
     * (класс lea+bsr: SIB-байт F3 + REX 0F BD выглядит как lzcnt).  */
    if (op == 0x62) {                        /* EVEX: 62 + p0,p1,p2 + op */
        if (p + 3 >= end) return 0;
        p += 3;
        if (p >= end) return 0;
        uint8_t ev = *p++;
        MODRM();
        if (p > end) return 0;
        /* 0F3A-подобные EVEX-опкоды (_imm8): определить точно нельзя без
         * карты — практично: большинство EVEX imm8 = opcode >= 0x08 с
         * mod=11-формами у SIMD-пересечений; эвристика: известные imm8
         * группы 0x40-0x43, 0x7B-0x7D, 0x8A, 0x8E, 0x62-0x67            */
        if ((ev >= 0x08 && ev <= 0x0B) || (ev >= 0x40 && ev <= 0x43) ||
            ev == 0x44 || ev == 0x4A || ev == 0x4C || ev == 0x5B ||
            (ev >= 0x62 && ev <= 0x67) || ev == 0x75 || ev == 0x76 ||
            (ev >= 0x7B && ev <= 0x7D) || ev == 0x8A || ev == 0x8E ||
            ev == 0xD1 || ev == 0xD2)
            p += 1;
        if (p > end) return 0;
        return (int)(p - s);
    }
    if (op == 0xC4) {                        /* 3-байтовый VEX           */
        if (p + 1 >= end) return 0;
        uint8_t map = p[0] & 0x1F;
        p += 2;
        if (p >= end) return 0;
        uint8_t vop = *p++;
        if (map == 3 || map == 2) {          /* 0F3A/0F38-like           */
            MODRM();
            if (p > end) return 0;
            if (map == 3) p += 1;            /* 0F3A всегда imm8         */
            if (p > end) return 0;
            return (int)(p - s);
        }
        /* map 1 (0F) / map 0: modrm + imm8 только у известных форм */
        MODRM();
        if (p > end) return 0;
        switch (vop) {
        case 0x70: case 0x71: case 0x72: case 0x73:  /* pshuf/psrl/psld  */
        case 0xA4: case 0xAC:                        /* shld/shrd        */
        case 0xBA:                                   /* bt-группа        */
        case 0xC2: case 0xC6:                        /* cmp-pd/ps, shufpd*/
            p += 1;
            break;
        default:
            break;
        }
        if (p > end) return 0;
        return (int)(p - s);
    }
    if (op == 0xC5) {                        /* 2-байтовый VEX (map 1)   */
        if (p >= end) return 0;
        uint8_t vop = p[0];
        p += 1;
        if (p >= end) return 0;
        vop = *p++;
        MODRM();
        if (p > end) return 0;
        switch (vop) {
        case 0x70: case 0x71: case 0x72: case 0x73:
        case 0xA4: case 0xAC: case 0xBA: case 0xC2: case 0xC6:
            p += 1;
            break;
        default:
            break;
        }
        if (p > end) return 0;
        return (int)(p - s);
    }

    if (op == 0x0F) {
        if (p >= end) return 0;
        op = *p++;
        if (op == 0x38 || op == 0x3A) {
            if (p >= end) return 0;
            p++;                          /* третий байт 0F38/0F3A */
            MODRM();
            if (op == 0x3A) p += 1;      /* у 3A всегда imm8 */
            if (p > end) return 0;
            return (int)(p - s);
        }
        if (op == 0x0F) return 0;        /* 3DNow */
        switch (op) {
        case 0x05: case 0x07: case 0x0B: case 0x30: case 0x31: case 0x32:
        case 0x33: case 0x34: case 0x35: case 0x37: case 0x77: case 0xA0:
        case 0xA1: case 0xA2: case 0xA8: case 0xA9: case 0xAA: case 0xC8:
        case 0xC9: case 0xCA: case 0xCB: case 0xCC: case 0xCD: case 0xCE:
        case 0xCF:
            return (int)(p - s);         /* без ModRM */
        case 0x1E:
            p += 1; break;               /* endbr: F3 0F 1E FA — +1 байт */
        /* 0x1F (nop r/m) и прочие — через default с ModRM */
        case 0x80: case 0x81: case 0x82: case 0x83: case 0x84: case 0x85:
        case 0x86: case 0x87: case 0x88: case 0x89: case 0x8A: case 0x8B:
        case 0x8C: case 0x8D: case 0x8E: case 0x8F: {
            int rel = l16 ? 2 : 4;
            p += rel;
            return p <= end ? (int)(p - s) : 0;    /* jcc rel32/16 */
        }
        case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95:
        case 0x96: case 0x97: case 0x98: case 0x99: case 0x9A: case 0x9B:
        case 0x9C: case 0x9D: case 0x9E: case 0x9F:
            return (int)(p - s);         /* setcc */
        case 0xA4: case 0xAC:            /* shld/shrd, imm8 */
            MODRM(); p += 1; break;
        case 0xBA:                        /* bt-группа, imm8 */
            MODRM(); p += 1; break;
        case 0xC2: case 0xC6:            /* cmpps / cmp-psi, imm8 */
            MODRM(); p += 1; break;
        case 0x70: case 0x71: case 0x72: /* pshuf/psrlw..., imm8 */
            MODRM(); p += 1; break;
        default:
            MODRM(); break;              /* подавляющее большинство 0F */
        }
        if (p > end) return 0;
        return (int)(p - s);
    }

    switch (op) {
    case 0x04: case 0x0C: case 0x14: case 0x1C: case 0x24: case 0x2C:
    case 0x34: case 0x3C: case 0xA8: case 0xD4: case 0xD5:
        p += 1; break;                   /* AL, imm8 */
    case 0x05: case 0x0D: case 0x15: case 0x1D: case 0x25: case 0x2D:
    case 0x35: case 0x3D: case 0xA9:
        p += l16 ? 2 : 4; break;         /* EAX, imm32/16 */
    case 0x68: case 0x69:                /* push imm / imul r,rm,imm32 */
        if (op == 0x69) MODRM();
        p += l16 ? 2 : 4; break;
    case 0x6A: case 0x6B:                /* push imm8 / imul r,rm,imm8 */
        if (op == 0x6B) MODRM();
        p += 1; break;
    case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75:
    case 0x76: case 0x77: case 0x78: case 0x79: case 0x7A: case 0x7B:
    case 0x7C: case 0x7D: case 0x7E: case 0x7F: case 0xEB:
    case 0xE0: case 0xE1: case 0xE2: case 0xE3:
        p += 1; break;                   /* jcc/loop rel8 */
    case 0x80: case 0x82:                /* grp1, imm8 */
        MODRM(); p += 1; break;
    case 0x81:                           /* grp1, imm32 */
        MODRM(); p += l16 ? 2 : 4; break;
    case 0x83:                           /* grp1, imm8 sign-ext */
        MODRM(); p += 1; break;
    case 0xC0: case 0xC1:                /* shift, imm8 */
        MODRM(); p += 1; break;
    case 0xC2: case 0xCA:                /* ret imm16 */
        p += 2; break;
    case 0xC6:                           /* mov r/m8, imm8 */
        MODRM(); p += 1; break;
    case 0xC7:                           /* mov r/m, imm32 */
        MODRM(); p += l16 ? 2 : 4; break;
    case 0xC8:                           /* enter imm16, imm8 */
        p += 3; break;
    case 0xE8: case 0xE9:                /* call/jmp rel32 */
        p += l16 ? 2 : 4; break;
    case 0xB0: case 0xB1: case 0xB2: case 0xB3: case 0xB4: case 0xB5:
    case 0xB6: case 0xB7:
        p += 1; break;                   /* mov r8, imm8 */
    case 0xB8: case 0xB9: case 0xBA: case 0xBB: case 0xBC: case 0xBD:
    case 0xBE: case 0xBF:
        p += w ? 8 : (l16 ? 2 : 4); break;   /* mov r, imm (REX.W: 8) */
    case 0xA0: case 0xA1: case 0xA2: case 0xA3:
        p += w ? 8 : (l16 ? 2 : 4); break;   /* moffs64 */
    case 0xCD:
        p += 1; break;                   /* int imm8 */
    case 0xF6: {                         /* grp3 байт: imm8 при /0,/1 */
        if (p >= end) return 0;
        uint8_t m_ = *p++;
        if ((m_ >> 6) != 3 && (m_ & 7) == 4) {   /* SIB */
            if (p >= end) return 0;
            uint8_t sib_ = *p++;
            if ((m_ >> 6) == 0 && (sib_ & 7) == 5) p += 4;
        } else if ((m_ >> 6) == 0 && (m_ & 7) == 5) p += 4;
        else if ((m_ >> 6) == 1) p += 1;
        else if ((m_ >> 6) == 2) p += 4;
        if (((m_ >> 3) & 7) <= 1) p += 1;
        break;
    }
    case 0xF7: {                         /* grp3 32: imm32 при /0,/1 */
        if (p >= end) return 0;
        uint8_t m_ = *p++;
        if ((m_ >> 6) != 3 && (m_ & 7) == 4) {
            if (p >= end) return 0;
            uint8_t sib_ = *p++;
            if ((m_ >> 6) == 0 && (sib_ & 7) == 5) p += 4;
        } else if ((m_ >> 6) == 0 && (m_ & 7) == 5) p += 4;
        else if ((m_ >> 6) == 1) p += 1;
        else if ((m_ >> 6) == 2) p += 4;
        if (((m_ >> 3) & 7) <= 1) p += l16 ? 2 : 4;
        break;
    }
    default:
        /* всё остальное: ModRM или однобайтовые */
        if (op <= 0x3F || (op >= 0x50 && op <= 0x5F) ||
            op == 0x63 || (op >= 0x6C && op <= 0x6F) ||
            (op >= 0x84 && op <= 0x8F) ||
            (op >= 0x90 && op <= 0x9F && op != 0x9B) ||
            (op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF) ||
            (op >= 0xD0 && op <= 0xD3) || (op >= 0xD8 && op <= 0xDF) ||
            op == 0xFE || op == 0xFF) {
            MODRM();
        }
        /* 0x9B, 0xF4, 0xF5, 0xF8-0xFD, 0x98, 0x99, 0xEC-EF, 0xE4-E7... —
           однобайтовые, ничего не добавляем */
        break;
    }
#undef MODRM
    if (p > end) return 0;
    return (int)(p - s);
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
    /* B-2057: xgetbv (0F 01 D0, без префиксов/REX; прочие 0F 01 xx =
     * привилегированные/системные — не трогаем)                     */
    if (q == p && op1 == 0x01 && q[2] == 0xD0) {
        d->form = TNP_F_XGETBV; d->len = 3;
        d->orig[0] = 0x0F; d->orig[1] = 0x01; d->orig[2] = 0xD0;
        d->next_ip = pc + 3;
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
        /* ── SSE4.1/4.2 (66-формы; на Penryn — естественный #UD) ── */
        if (op1 == 0x38 && p66) {
            switch (op2) {
            case 0x10: d->form = TNP_F_PBLENDVB; goto simd_rm;
            case 0x14: d->form = TNP_F_BLENDVPS; goto simd_rm;
            case 0x15: d->form = TNP_F_BLENDVPD; goto simd_rm;
            case 0x17: d->form = TNP_F_PTEST;    goto simd_rm;
            case 0x28: d->form = TNP_F_PMULDQ;   goto simd_rm;
            case 0x29: d->form = TNP_F_PCMPEQQ;  goto simd_rm;
            case 0x2A: d->form = TNP_F_MOVNTDQA; goto simd_rm;
            case 0x2B: d->form = TNP_F_PACKUSDW; goto simd_rm;
            case 0x37: d->form = TNP_F_PCMPGTQ;  goto simd_rm;
            case 0x40: d->form = TNP_F_PMULLD;   goto simd_rm;
            case 0x41: d->form = TNP_F_PHMINPOSUW; goto simd_rm;
            simd_rm:
                q += 3;
                q = tnp_modrm(d, q, rex);
                tnp_finish(d, p, q, pc);
                return 1;
            }
        }
        if (op1 == 0x3A && p66) {
            /* формы с imm8: сначала опкод+modrm, потом imm */
            switch (op2) {
            case 0x08: d->form = TNP_F_ROUNDPS;   goto simd_imm;
            case 0x09: d->form = TNP_F_ROUNDPD;   goto simd_imm;
            case 0x0A: d->form = TNP_F_ROUNDSS;   goto simd_imm;
            case 0x0B: d->form = TNP_F_ROUNDSD;   goto simd_imm;
            case 0x0C: d->form = TNP_F_BLENDPS;   goto simd_imm;
            case 0x0D: d->form = TNP_F_BLENDPD;   goto simd_imm;
            case 0x21: d->form = TNP_F_INSERTPS;  goto simd_imm;
            case 0x40: d->form = TNP_F_DPPS;      goto simd_imm;
            case 0x41: d->form = TNP_F_DPPD;      goto simd_imm;
            case 0x42: d->form = TNP_F_MPSADBW;   goto simd_imm;
            simd_imm:
                q += 3;
                q = tnp_modrm(d, q, rex);
                d->imm = *q++;
                tnp_finish(d, p, q, pc);
                return 1;
            }
            switch (op2) {
            case 0x14: d->form = TNP_F_PEXTRB;    goto pextr;
            case 0x15: d->form = TNP_F_PEXTRW;    goto pextr;
            case 0x16: d->form = (rex & 8) ? TNP_F_PEXTRQ : TNP_F_PEXTRD;
                       goto pextr;
            case 0x17: d->form = TNP_F_EXTRACTPS; goto pextr;
            pextr:
                /* reg = xmm-источник, rm = GPR/mem-приёмник */
                q += 3;
                q = tnp_modrm(d, q, rex);
                d->imm = *q++;
                tnp_finish(d, p, q, pc);
                return 1;
            case 0x20: d->form = TNP_F_PINSRB;    goto pinsr;
            case 0x22: d->form = (rex & 8) ? TNP_F_PINSRQ : TNP_F_PINSRD;
                       goto pinsr;
            pinsr:
                /* reg = xmm-приёмник, rm = GPR/mem-источник */
                q += 3;
                q = tnp_modrm(d, q, rex);
                d->imm = *q++;
                tnp_finish(d, p, q, pc);
                return 1;
            }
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

/* ── SSE4 helpers ── */
static uint16_t tnp_ld16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t tnp_ld32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t tnp_ld64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static void tnp_st16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void tnp_st32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void tnp_st64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

/* ROUND-режимы (как emu.c: 0=nearest-even, 1=floor, 2=ceil, 3=trunc;
 * MXCSR не моделируем — режим от imm, точность по host-математике)  */
static inline float tnp_roundf(float x, int m)
{
    switch (m) {
    case 1: return floorf(x);
    case 2: return ceilf(x);
    case 3: return truncf(x);
    default: return nearbyintf(x);
    }
}
static inline double tnp_roundd(double x, int m)
{
    switch (m) {
    case 1: return floor(x);
    case 2: return ceil(x);
    case 3: return trunc(x);
    default: return nearbyint(x);
    }
}

/* ── SSE4.1/4.2 (порты блоков src/emu.c, семантика §7.3 run #106) ──
 * d  = приёмник (xmm.reg), s1/s2 = источники, m = маска (XMM0).
 * Флаги не трогаются (кроме PTEST — OF/SF/AF/PF=0, ZF/CF по SDM).   */

static void tnp_sse4_cmpqq(tnp_regs *r, const tnp_insn *d, int is_gt)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    const uint8_t *s1 = dst;                  /* dst==src1 (алиасинг OK) */
    uint8_t out[16];
    for (int qq = 0; qq < 2; qq++) {
        int64_t a = (int64_t)tnp_ld64(s1 + qq*8);
        int64_t b = (int64_t)tnp_ld64(s2 + qq*8);
        int cond = is_gt ? (a > b) : (a == b);
        uint64_t v = cond ? ~(uint64_t)0 : 0;
        tnp_st64(out + qq*8, v);
    }
    memcpy(dst, out, 16);
}

static void tnp_sse4_pmul(tnp_regs *r, const tnp_insn *d, int is_dq)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    uint8_t out[16];
    if (is_dq) {
        for (int i = 0; i < 2; i++)
            tnp_st64(out + i*8, (uint64_t)((int64_t)(int32_t)tnp_ld32(dst + i*8) *
                                           (int64_t)(int32_t)tnp_ld32(s2 + i*8)));
    } else {
        for (int i = 0; i < 4; i++)
            tnp_st32(out + i*4, (uint32_t)((int64_t)(int32_t)tnp_ld32(dst + i*4) *
                                           (int64_t)(int32_t)tnp_ld32(s2 + i*4)));
    }
    memcpy(dst, out, 16);
}

static void tnp_sse4_packusdw(tnp_regs *r, const tnp_insn *d)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    uint8_t out[16];
    for (int i = 0; i < 4; i++) {
        int32_t a = (int32_t)tnp_ld32(dst + i*4);
        int32_t b = (int32_t)tnp_ld32(s2 + i*4);
        uint16_t ua = a < 0 ? 0 : (a > 65535 ? 65535 : (uint16_t)a);
        uint16_t ub = b < 0 ? 0 : (b > 65535 ? 65535 : (uint16_t)b);
        tnp_st16(out + i*2, ua);
        tnp_st16(out + 8 + i*2, ub);
    }
    memcpy(dst, out, 16);
}

static void tnp_sse4_phminposuw(tnp_regs *r, const tnp_insn *d)
{
    uint8_t out[16];
    const uint8_t *s1;
    uint8_t tmp[16];
    if (d->rm_is_reg) s1 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s1 = tmp; }
    uint16_t mv = 0xFFFF; int mi = 0;
    for (int i = 0; i < 8; i++) {
        uint16_t v = tnp_ld16(s1 + i*2);
        if (v < mv) { mv = v; mi = i; }
    }
    memset(out, 0, 16);
    tnp_st16(out, mv);
    out[2] = (uint8_t)mi;
    memcpy(r->xmm[d->reg & 15], out, 16);
}

static void tnp_sse4_mpsadbw(tnp_regs *r, const tnp_insn *d)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    uint8_t out[16];
    int offA = ((d->imm >> 2) & 1) * 4;
    int offB = (d->imm & 3) * 4;
    for (int j = 0; j < 8; j++) {
        unsigned s = 0;
        for (int k = 0; k < 4; k++) {
            int a = dst[offA + j + k], b = s2[offB + k];
            s += (unsigned)(a > b ? a - b : b - a);
        }
        tnp_st16(out + j*2, (uint16_t)s);
    }
    memcpy(dst, out, 16);
}

static void tnp_sse4_ptest(tnp_regs *r, const tnp_insn *d)
{
    const uint8_t *s1 = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    int zf = 1, cf = 1;
    for (int i = 0; i < 16; i++) {
        if (s1[i] & s2[i]) zf = 0;
        if (~s1[i] & s2[i]) cf = 0;
    }
    uint32_t fl = (uint32_t)r->flags & ~0x8D5u;   /* OF/SF/AF/PF/CF = 0 */
    if (zf) fl |= 0x40;
    if (cf) fl |= 0x01;
    r->flags = fl;
}

/* маска XMM0 — неявный операнд BLENDV/PBLENDVB */
static void tnp_sse4_blendv(tnp_regs *r, const tnp_insn *d, int esz)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    const uint8_t *m = r->xmm[0];               /* неявный XMM0 */
    int n = 16 / esz;
    uint8_t out[16];
    for (int i = 0; i < n; i++) {
        const uint8_t *mb = m + i*esz;
        int sign = (esz == 4) ? (int)(tnp_ld32(mb) >> 31)
                 : (esz == 8) ? (int)(tnp_ld64(mb) >> 63)
                 : (m[i] & 0x80);
        memcpy(out + i*esz, sign ? s2 + i*esz : dst + i*esz, esz);
    }
    memcpy(dst, out, 16);
}

/* ROUNDPS/PD — полные лейны; ROUNDSS/SD — лейн0 из rm, остальное из dst */
static void tnp_sse4_round(tnp_regs *r, const tnp_insn *d)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    int md = (int)(d->imm & 3);
    uint8_t out[16];
    switch (d->form) {
    case TNP_F_ROUNDPS:
        /* SRC = rm-операнд (s2), DEST = xmm.reg — SDM ROUNDPS/PD */
        for (int i = 0; i < 4; i++) {
            float v; memcpy(&v, s2 + i*4, 4);
            float o = tnp_roundf(v, md);
            memcpy(out + i*4, &o, 4);
        }
        break;
    case TNP_F_ROUNDPD:
        for (int i = 0; i < 2; i++) {
            double v; memcpy(&v, s2 + i*8, 8);
            double o = tnp_roundd(v, md);
            memcpy(out + i*8, &o, 8);
        }
        break;
    case TNP_F_ROUNDSS:
        memcpy(out, dst, 16);
        { float v; memcpy(&v, s2, 4);
          float o = tnp_roundf(v, md);
          memcpy(out, &o, 4); }
        break;
    default: /* TNP_F_ROUNDSD */
        memcpy(out, dst, 16);
        { double v; memcpy(&v, s2, 8);
          double o = tnp_roundd(v, md);
          memcpy(out, &o, 8); }
        break;
    }
    memcpy(dst, out, 16);
}

static void tnp_sse4_blendimm(tnp_regs *r, const tnp_insn *d)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    int esz = (d->form == TNP_F_BLENDPD) ? 8 : 4;
    int n = 16 / esz;
    for (int i = 0; i < n; i++)
        memcpy(dst + i*esz, (d->imm & (1u << i)) ? s2 + i*esz : dst + i*esz,
               esz);
}

static void tnp_sse4_dp(tnp_regs *r, const tnp_insn *d)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    uint8_t out[16];
    memset(out, 0, 16);
    if (d->form == TNP_F_DPPS) {
        float sum = 0.0f;
        for (int i = 0; i < 4; i++)
            if (d->imm & (1 << (4+i))) {
                float a, b;
                memcpy(&a, dst + i*4, 4); memcpy(&b, s2 + i*4, 4);
                sum = (float)(sum + (float)(a * b));
            }
        for (int i = 0; i < 4; i++)
            if (d->imm & (1 << i)) memcpy(out + i*4, &sum, 4);
    } else {
        double sum = 0.0;
        for (int i = 0; i < 2; i++)
            if (d->imm & (1 << (4+i))) {
                double a, b;
                memcpy(&a, dst + i*8, 8); memcpy(&b, s2 + i*8, 8);
                sum = sum + a * b;
            }
        for (int i = 0; i < 2; i++)
            if (d->imm & (1 << i)) memcpy(out + i*8, &sum, 8);
    }
    memcpy(dst, out, 16);
}

static void tnp_sse4_insertps(tnp_regs *r, const tnp_insn *d)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    const uint8_t *s2;
    uint8_t tmp[16];
    if (d->rm_is_reg) s2 = r->xmm[d->rm_reg & 15];
    else { memcpy(tmp, tnp_rm_addr(r, d), 16); s2 = tmp; }
    int zmask = (int)(d->imm & 0xF);
    int dsel  = (int)((d->imm >> 4) & 3);
    int ssel  = (int)((d->imm >> 6) & 3);
    uint32_t v = tnp_ld32(s2 + ssel*4);
    uint8_t out[16];
    memset(out, 0, 16);
    for (int i = 0; i < 4; i++) {
        uint32_t val = tnp_ld32(dst + i*4);
        if (zmask & (1 << i)) val = 0;
        else if (i == dsel)   val = v;
        tnp_st32(out + i*4, val);
    }
    memcpy(dst, out, 16);
}

/* extract-семья: reg = xmm-источник, rm = GPR/mem-приёмник */
static void tnp_sse4_pextr(tnp_regs *r, const tnp_insn *d)
{
    const uint8_t *sv = r->xmm[d->reg & 15];
    int esz;
    switch (d->form) {
    case TNP_F_PEXTRB: esz = 1; break;
    case TNP_F_PEXTRW: esz = 2; break;
    case TNP_F_PEXTRQ: esz = 8; break;
    default:           esz = 4; break;   /* PEXTRD и EXTRACTPS */
    }
    uint64_t v;
    if (esz == 1)      v = sv[d->imm & 15];
    else if (esz == 2) v = tnp_ld16(sv + (d->imm & 7) * 2);
    else if (esz == 8) v = tnp_ld64(sv + (d->imm & 1) * 8);
    else               v = tnp_ld32(sv + (d->imm & 3) * 4);
    if (d->rm_is_reg) {
        r->gpr[d->rm_reg] = v;               /* нул-расширение в GPR */
    } else {
        uint8_t *mem = tnp_rm_addr(r, d);
        memcpy(mem, &v, esz);
    }
}

/* insert-семья: reg = xmm-приёмник, rm = GPR/mem-источник */
static void tnp_sse4_pinsr(tnp_regs *r, const tnp_insn *d)
{
    uint8_t *dst = r->xmm[d->reg & 15];
    int esz = (d->form == TNP_F_PINSRB) ? 1
            : (d->form == TNP_F_PINSRQ) ? 8 : 4;
    uint64_t v = tnp_src_val(r, d, esz == 1 ? 1 : esz);
    if (esz == 1)         dst[d->imm & 15] = (uint8_t)v;
    else if (esz == 4)    tnp_st32(dst + (d->imm & 3) * 4, (uint32_t)v);
    else                  tnp_st64(dst + (d->imm & 1) * 8, v);
}

static void tnp_sse4_movntdqa(tnp_regs *r, const tnp_insn *d)
{
    if (d->rm_is_reg) return;                /* mem-only форма */
    memcpy(r->xmm[d->reg & 15], tnp_rm_addr(r, d), 16);
}

/* ──────────── диспетчер эмуляции ──────────── */
int tnp_emulate_regs(tnp_regs *r, const tnp_insn *d)
{
    switch (d->form) {
    case TNP_F_CPUID: {
        uint32_t a, b, c, dd;
        /* B-2055: след CPUID generic-пути (ud2 → generic-стаб) —
         * PASS_TNP_CPUID_TRACE; формат строки совпадает с хелпером
         * трамплина (B-2054), след обоих путей сравним между собой.
         * Спин — ДО спуфа: замедлитель равномерен по вызовам.        */
        tnp_cpuid_spin();
        tnp_cpuid_spoof((uint32_t)r->gpr[0], (uint32_t)r->gpr[1],
                        &a, &b, &c, &dd);
        if (getenv("PASS_TNP_CPUID_TRACE") != NULL) {
            tnp_trace_push((uint32_t)r->gpr[0], (uint32_t)r->gpr[1]);
            tnp_logf("CPUID-EMU %08x %u -> %08x %08x %08x %08x\n",
                     (uint32_t)r->gpr[0], (uint32_t)r->gpr[1], a, b, c, dd);
        }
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
    /* ── SSE4.1/4.2 ── */
    case TNP_F_PTEST:
        tnp_sse4_ptest(r, d);
        return 1;
    case TNP_F_PCMPEQQ:
        tnp_sse4_cmpqq(r, d, 0);
        return 1;
    case TNP_F_PCMPGTQ:
        tnp_sse4_cmpqq(r, d, 1);
        return 1;
    case TNP_F_PMULDQ:
        tnp_sse4_pmul(r, d, 1);
        return 1;
    case TNP_F_PMULLD:
        tnp_sse4_pmul(r, d, 0);
        return 1;
    case TNP_F_PACKUSDW:
        tnp_sse4_packusdw(r, d);
        return 1;
    case TNP_F_PHMINPOSUW:
        tnp_sse4_phminposuw(r, d);
        return 1;
    case TNP_F_MOVNTDQA:
        tnp_sse4_movntdqa(r, d);
        return 1;
    case TNP_F_PBLENDVB:
        tnp_sse4_blendv(r, d, 1);
        return 1;
    case TNP_F_BLENDVPS:
        tnp_sse4_blendv(r, d, 4);
        return 1;
    case TNP_F_BLENDVPD:
        tnp_sse4_blendv(r, d, 8);
        return 1;
    case TNP_F_ROUNDPS: case TNP_F_ROUNDPD:
    case TNP_F_ROUNDSS: case TNP_F_ROUNDSD:
        tnp_sse4_round(r, d);
        return 1;
    case TNP_F_BLENDPS: case TNP_F_BLENDPD:
        tnp_sse4_blendimm(r, d);
        return 1;
    case TNP_F_DPPS: case TNP_F_DPPD:
        tnp_sse4_dp(r, d);
        return 1;
    case TNP_F_MPSADBW:
        tnp_sse4_mpsadbw(r, d);
        return 1;
    case TNP_F_INSERTPS:
        tnp_sse4_insertps(r, d);
        return 1;
    case TNP_F_PEXTRB: case TNP_F_PEXTRW: case TNP_F_PEXTRD:
    case TNP_F_PEXTRQ: case TNP_F_EXTRACTPS:
        tnp_sse4_pextr(r, d);
        return 1;
    case TNP_F_PINSRB: case TNP_F_PINSRD: case TNP_F_PINSRQ:
        tnp_sse4_pinsr(r, d);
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
/* int3-латки: ВЫКЛЮЧЕНЫ по умолчанию (B-2046; см. tnp_maybe_patch).
 * opt-in для диагностики: PASS_TNP_INT3=1 */
static int tnp_int3_mode = -1;            /* -1 = env ещё не читан */
static int tnp_int3_enabled(void)
{
    if (tnp_int3_mode < 0)
        tnp_int3_mode = (getenv("PASS_TNP_INT3") != NULL);
    return tnp_int3_mode;
}

/* B-2051: CPUID-трамплин — по умолчанию ВСЕГДА (фикс детлока bun 1.4.x).
 * PASS_TNP_CPUID_INCTX=1 — A/B-ключ диагностики на целевой машине:
 * вернуть СТАРЫЙ in-context-путь (правка CONTEXT в VEH) — ожидание:
 * детлок 1.4.x ВОССТАНАВЛИВАЕТСЯ, чем подтверждается диагноз.      */
static int tnp_cpuid_inctx_mode = -1;
static int tnp_cpuid_inctx(void)
{
    if (tnp_cpuid_inctx_mode < 0)
        tnp_cpuid_inctx_mode = (getenv("PASS_TNP_CPUID_INCTX") != NULL);
    return tnp_cpuid_inctx_mode;
}

static void tnp_maybe_patch(tnp_site *s)
{
    if (s->patch_kind == TNP_PK_JMP || s->patch_kind == TNP_PK_INT3) return;
    /* B-2051: CPUID не латается ни jmp, ни int3 (len=2) — вместо этого
     * генерируется трамплин и сайт живёт на ud2: ловушка → VEH ставит
     * Rip = стаб (redirect, БЕЗ in-context правок регистров) → стаб
     * вызывает tnp_cpuid_trap_helper и возвращается на site+2.       */
    if (s->d.form == TNP_F_CPUID) {
        if (s->stub == 0) tnp_emit_stub(s);
        return;
    }
    if (tnp_emit_stub(s)) {
        if (tnp_write_jmp_patch(s)) { tnp_stat.n_patched_jmp++; return; }
    }
    /* len<5: E9 rel32 не влезает — сайт ОСТАЁТСЯ на ud2-ловушке
     * (eager-патч) или на естественном #UD (динамическая регистрация).
     * Стоимость идентична int3-ловушке (~мкс на VEH/signal), а класс
     * отказов «0x80000003 на запатченном сайте» (opencode B-2044:
     * выход VEH по проверке *(pc)!=0xCC) — снят целиком.
     * int3-латка — opt-in: PASS_TNP_INT3=1 (диагностика/эксперимент). */
    if (tnp_int3_enabled() && tnp_write_int3_patch(s)) tnp_stat.n_patched_int3++;
}

/* ── разбор #BP (int3): какой pc нашего сайта поймали ──
 *
 * Семантика Rip для int3 на x64: ЛОВУШКА, Rip = pc+1 — но доставка
 * без отладчика в ряде контекстов даёт расхождения (повторный вход
 * после CONTINUE_EXECUTION, вход через 2-байтовый CD 03, чужой SEH).
 * Фактура B-2044: opencode дважды 0x80000003 на ЗАПАТЧЕННОМ сайте,
 * VEH вышел ДО лога depth — значит pc=Rip-1 не прошёл проверку байта.
 *
 * Порядок кандидатов:
 *   1) cand = Rip-1 (стандарт) — принимаем, если сайт в таблице И
 *      (байт CC — int3-латка/переходное CC протокола E9,
 *       ИЛИ patch_kind==JMP — гонка: поток поймал переходное CC,
 *           а латка уже дописана до E9; эмуляция по таблице даёт
 *           тот же результат, что и прыжок в стаб);
 *   2) cand = Rip (экзотика доставки) — только если байт по Rip = CC
 *      и байт ПЕРЕД ним (Rip-1) ≠ CC — иначе это чужой int3,
 *      исполнявшийся прямо перед нашим сайтом (стандартная
 *      семантика Rip=pc+1), и его нельзя глотать.
 *
 * 0 = не наш сайт (передать исключение дальше).               */
uintptr_t tnp_bp_site(uintptr_t rip)
{
    tnp_site *s = tnp_site_lookup(rip - 1);
    if (s != NULL) {
        volatile uint8_t *b = (volatile uint8_t *)(rip - 1);
        if (*b == 0xCC || s->patch_kind == TNP_PK_JMP) return rip - 1;
    }
    s = tnp_site_lookup(rip);
    if (s != NULL) {
        volatile uint8_t *b  = (volatile uint8_t *)rip;
        volatile uint8_t *b1 = (volatile uint8_t *)(rip - 1);
        if (*b == 0xCC && *b1 != 0xCC) return rip;
    }
    return 0;
}

int tnp_trap(uintptr_t pc, tnp_regs *regs, uint64_t *next_ip)
{
    if (tnp_os.now_ms != NULL) tnp_trap_tick = tnp_os.now_ms(&tnp_os);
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
    /* ── B-2051: CPUID — redirect RIP на трамплин, БЕЗ in-context ──
     * CPUID был единственной формой, которую VEH эмулировал правкой
     * CONTEXT (Rip+=2 + RAX/RBX/RCX/RDX). Диагноз B-2050: самодедлок
     * bun 1.4.x именно на CPUID-ловушках (NOCPUID чист, 13.8K
     * TZCNT-ловушек OK) — in-context-правка контекста держателя
     * Zig GPA-мутекса ломает путь после резюма. Теперь регистры не
     * трогаются вовсе: контекст правит только Rip, вся работа — в
     * стабе с честной машинной семантикой (флаги сохраняются
     * pushfq/popfq, выходы RAX/RBX/RCX/RDX — как у реального CPUID). */
    if (s->d.form == TNP_F_CPUID) {
        if (s->stub == 0) tnp_maybe_patch(s);       /* фолбэк-генерация */
        if (s->stub != 0 && !tnp_cpuid_inctx()) {
            tnp_stat.n_cpuid_stub++;
            if (tnp_os.log) tnp_os.log(&tnp_os, "TRAP: cpuid-stub\n");
            *next_ip = s->stub;                     /* redirect RIP     */
            return 1;
        }
        /* INCTX=1 (A/B-диагностика) или трамплин не удался (нет пула)
         * — старый in-context-путь ниже                            */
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

static int tnp_scan_at(uint8_t *p, uint8_t *begin, uint8_t *end, int *nsites)
{
    tnp_insn d;
    if (p + 16 >= end) return 1;
    /* 0F-лид без префикса перед ним: если перед 0F стоит префикс-
       байт, форма с префиксами уже поймана своим лидом, а декод
       с 0F дал бы неверную форму (movbe вместо crc32 и т.п.)      */
    if (p > begin && *p == 0x0F && tnp_byte_is_prefix(p[-1])) return 1;
    if (!tnp_decode(p, (uint64_t)(uintptr_t)p, &d)) return 1;
    /* B-2057: xgetbv — только по env-списку (PASS_TNP_XGETBV_RVA);
     * сразу E9-трамплин БЕЗ ud2 (len=3: ud2 из 2 байт оставил бы
     * хвостовой байт инструкции). Без env сайт не трогается.
     * Ставим ДО eager-гейта: форма не mandatory, скан должен
     * доходить сюда и без PASS_TNP_EAGER.                      */
    if (d.form == TNP_F_XGETBV) {
        if (getenv("PASS_TNP_XGETBV_RVA") == NULL) return 1;
        if (tnp_os.verify_start &&
            !tnp_os.verify_start(&tnp_os, (uintptr_t)p)) return 1;
        if (tnp_site_lookup((uintptr_t)p) != NULL) return 1;
        tnp_site *sx = tnp_site_register((uintptr_t)p, &d);
        if (sx == NULL) return 1;
        tnp_logf("TNP: сайт %p форма=%d len=%d байты=%02x %02x %02x %02x\n",
                 (void *)p, d.form, d.len, d.orig[0], d.orig[1],
                 d.orig[2], d.orig[3]);
        tnp_emit_stub(sx);
        if (sx->patch_kind == TNP_PK_JMP) {
            (*nsites)++;
            return sx->patch_len > 0 ? sx->patch_len : 5;
        }
        return 1;
    }
    if (!tnp_cfg.eager_all && !tnp_form_mandatory(d.form)) return 1;
    if (d.form == TNP_F_CPUID && getenv("PASS_TNP_NOCPUID") != NULL) return 1;
    if ((d.form == TNP_F_TZCNT || d.form == TNP_F_LZCNT) &&
        getenv("PASS_TNP_NOTZCNT") != NULL) return 1;
    /* ложно-позитивный сайт (байты внутри чужой инструкции/данных):
       патч ud2 ломает disp/imm этой инструкции → AV или прыжок в кучу */
    if (tnp_os.verify_start &&
        !tnp_os.verify_start(&tnp_os, (uintptr_t)p)) return 1;
    if (tnp_site_lookup((uintptr_t)p) != NULL) return 1;
    tnp_site *s = tnp_site_register((uintptr_t)p, &d);
    if (s == NULL) return 1;
    tnp_logf("TNP: сайт %p форма=%d len=%d байты=%02x %02x %02x %02x\n",
             (void *)p, d.form, d.len, d.orig[0], d.orig[1],
             d.orig[2], d.orig[3]);
    if (!tnp_os.code_writable(&tnp_os, p, 2, 1)) return 1;
    volatile uint8_t *vp = p;
    vp[0] = 0x0F; vp[1] = 0x0B;                 /* ud2 */
    TNP_BARRIER();
    tnp_os.code_writable(&tnp_os, p, 2, 0);
    tnp_os.flush_icache(&tnp_os, p, 2);
    s->patch_kind = TNP_PK_UD2;
    /* B-2051: трамплин CPUID генерируем СРАЗУ на скане — ни одна
       ловушка не должна уйти на in-context-путь (в т.ч. до порога
       patch_thresh: первые N ловушек раньше эмулировались in-context) */
    if (d.form == TNP_F_CPUID) {
        tnp_emit_stub(s);
        /* B-2053: если сайт перелатан E9, сканер обязан перепрыгнуть
         * ВСЁ окно (patch_len) — иначе дельта-E9 декодируется как
         * байты и фейковый 0F A2 внутри неё регистрируется как
         * сайт ВНУТРИ нашего патча (крушение трамплинов)            */
        if (s->patch_kind == TNP_PK_JMP) {
            (*nsites)++;
            return s->patch_len > 0 ? s->patch_len : 5;
        }
    }
    (*nsites)++;
    return 1;
}

int tnp_scan_range(uint8_t *begin, uint8_t *end)
{
    int nsites = 0;
    if (!tnp_inited || begin == NULL || end <= begin) return 0;
    for (uint8_t *p = begin; p + 4 < end; p++) {
        int skip = 1;
        uint8_t c = *p;
        if (c == 0x0F) {
            uint8_t c1 = p[1];
            if (c1 == 0xA2 || c1 == 0x38 || c1 == 0x3A || c1 == 0x01)
                skip = tnp_scan_at(p, begin, end, &nsites);
        } else if (c == 0xF3 || c == 0xF2 || c == 0x66) {
            /* B-2051: дешёвый пре-фильтр. Все целевые формы с этими
               префиксами содержат 0F после цепочки префиксов:
                 F3 0F B8/BC/BD (popcnt/tzcnt/lzcnt), F2/F3 66 0F 38
                 F0/F1 (crc32/movbe), 66 0F 3A/38 xx (SSE4.1/4.2,
                 AES, PCLMUL). Между префиксом и 0F допустимы только
                 другие префиксы/REX (F3 41 0F B8 и т.п.). байт после
                 префикса, НЕ префикс и НЕ 0F → декодер обязан
                 отклонить (однобайтный опкод вне целевых форм) —
                 пропускаем вызов полного декода. В Zig/bun это ~90%
                 байтов 0x66/F3/F2 (immediates/disp перед REX-мова­ми). */
            uint8_t c1 = p[1];
            if (c1 == 0x0F || c1 == 0x66 || c1 == 0x67 ||
                c1 == 0xF2 || c1 == 0xF3 || c1 == 0xF0 ||
                c1 == 0x2E || c1 == 0x3E || c1 == 0x26 ||
                c1 == 0x36 || c1 == 0x64 || c1 == 0x65 ||
                (c1 >= 0x40 && c1 <= 0x4F))
                skip = tnp_scan_at(p, begin, end, &nsites);
        } else if (c == 0xC4) {
            skip = tnp_scan_at(p, begin, end, &nsites);
        } else if (c >= 0x40 && c <= 0x4F) {
            if (p[1] == 0x0F && p[2] == 0x38 && (p[3] == 0xF0 || p[3] == 0xF1))
                skip = tnp_scan_at(p, begin, end, &nsites);
        }
        p += skip - 1;                   /* B-2053: перепрыгнуть окно E9 */
    }
    return nsites;
}
