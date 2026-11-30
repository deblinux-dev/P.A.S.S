/* ============================================================
 * P.A.S.S. TNP — Trap-And-Patch runtime (второй режим работы,
 * для JIT-тяжёлых приложений вроде OpenCode/Bun).
 * ------------------------------------------------------------
 * Без DynamoRIO: весь код исполняется нативно.
 *  1. CPUID-сайты образа приложения (0F A2) заменяются на ud2
 *     (0F 0B, та же длина) — VEH возвращает спуфнутые листья.
 *  2. Инструкции, которых нет на CPU (SSE4.2 и пр.), ловятся
 *     через VEH (#UD), эмулируются из контекста и — после
 *     порога срабатываний — латается на месте: прыжок на стаб.
 *  3. Стаб = сохранение GPR/RFLAGS + вызов эмулятора + возврат.
 * ============================================================ */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>

/* ── forward decls ── */
static void tnp_inject(HANDLE hproc);
static FARPROC tnp_real_CreateProcessW = NULL;
static HMODULE tnp_selfmod = NULL;

/* ──────────── диагностика ──────────── */
static HANDLE tnp_logh = NULL;
static CRITICAL_SECTION tnp_lock;

static void tnp_log(const char *fmt, ...)
{
    if (tnp_logh == NULL) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    buf[n] = '\r'; buf[n+1] = '\n';
    DWORD wr;
    EnterCriticalSection(&tnp_lock);
    WriteFile(tnp_logh, buf, (DWORD)(n + 2), &wr, NULL);
    LeaveCriticalSection(&tnp_lock);
}

static void tnp_log_open(void)
{
    char path[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("PASS_TNP_LOG", path, sizeof(path));
    if (n == 0 || n >= sizeof(path)) return;
    tnp_logh = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ |
                           FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
}

/* ──────────── спуф CPUID ────────────
 * exposed: SSE4.1|SSE4.2|POPCNT|AES|PCLMUL|MOVBE|LZCNT — как дефолт
 * PASS (без AVX-семейства: JIT его не сгенерирует, ловить нечего).  */
#define TNPB_SSE41   (1ull << 2)
#define TNPB_SSE42   (1ull << 3)
#define TNPB_POPCNT  (1ull << 4)
#define TNPB_AES     (1ull << 8)
#define TNPB_PCLMUL  (1ull << 9)
#define TNPB_MOVBE   (1ull << 12)
#define TNPB_LZCNT   (1ull << 13)
static uint64_t tnp_exposed =
    TNPB_SSE41 | TNPB_SSE42 | TNPB_POPCNT | TNPB_AES |
    TNPB_PCLMUL | TNPB_MOVBE | TNPB_LZCNT;

typedef struct { uint32_t a, b, c, d; } reg4;

/* настоящий cpuid */
static void tnp_raw_cpuid(uint32_t leaf, uint32_t sub, reg4 *r)
{
    __cpuidex((int *)r, (int)leaf, (int)sub);
}

static void tnp_cpuid(uint32_t leaf, uint32_t sub, reg4 *r)
{
    reg4 h;
    tnp_raw_cpuid(leaf, sub, &h);
    r->a = h.a; r->b = h.b; r->c = h.c; r->d = h.d;

    if (leaf == 1) {
        /* ecx: PCLMUL(1) SSE4.1(19) SSE4.2(20) MOVBE(22) POPCNT(23)
         * AES(25); AVX(28)/XSAVE(27)/OSXSAVE(26) — гасим всегда    */
        uint32_t mask_on  = 0, mask_off = 0;
        if (tnp_exposed & TNPB_SSE41)  mask_on |= (1u << 19);
        else mask_off |= (1u << 19);
        if (tnp_exposed & TNPB_SSE42)  mask_on |= (1u << 20);
        else mask_off |= (1u << 20);
        if (tnp_exposed & TNPB_POPCNT) mask_on |= (1u << 23);
        else mask_off |= (1u << 23);
        if (tnp_exposed & TNPB_AES)    mask_on |= (1u << 25);
        else mask_off |= (1u << 25);
        if (tnp_exposed & TNPB_PCLMUL) mask_on |= (1u << 1);
        else mask_off |= (1u << 1);
        if (tnp_exposed & TNPB_MOVBE)  mask_on |= (1u << 22);
        else mask_off |= (1u << 22);
        mask_off |= (1u << 28) | (1u << 27) | (1u << 26);
        r->c = (h.c & ~mask_off) | mask_on;
        /* edx не трогаем */
    } else if (leaf == 7 && sub == 0) {
        /* ebx: BMI1(3) AVX2(5) BMI2(8) — выключаем всегда;
         * 8-й бит... оставляем остальное как есть               */
        uint32_t mask_off = (1u << 3) | (1u << 5) | (1u << 8);
        r->b = h.b & ~mask_off;
    } else if (leaf == 0x80000001u) {
        uint32_t cmask_on = 0, cmask_off = 0;
        if (tnp_exposed & TNPB_LZCNT) cmask_on |= (1u << 5);
        else cmask_off |= (1u << 5);
        uint32_t dmask_off = 0;
        /* 2D/3DNow и пр. не трогаем */
        (void)dmask_off;
        r->c = (h.c & ~cmask_off) | cmask_on;
    } else if (leaf == 0xD) {
        /* XCR0-зависимые листья: оставляем честные (AVX не светим,
         * osxsave в leaf1 выключен — приложения не пойдут сюда)   */
    }
}

/* ──────────── статический патч cpuid-сайтов ────────────
 * 0F A2 (2 байта) → 0F 0B (ud2, та же длина). VEH узнаёт наш ud2
 * по адресу в образе приложения и эмулирует cpuid.                */
static HMODULE tnp_appmod = NULL;
static SIZE_T  tnp_appsize = 0;

static int tnp_is_app_pc(uintptr_t pc)
{
    return tnp_appmod != NULL &&
           pc >= (uintptr_t)tnp_appmod &&
           pc <  (uintptr_t)tnp_appmod + tnp_appsize;
}

static void tnp_patch_cpuid_sites(void)
{
    if (tnp_appmod == NULL) return;
    uint8_t *base = (uint8_t *)tnp_appmod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    DWORD scan = nt->OptionalHeader.SizeOfImage;
    int n = 0;
    for (DWORD off = 0; off + 1 < scan; off++) {
        if (base[off] == 0x0F && base[off + 1] == 0xA2) {
            DWORD oldp;
            if (!VirtualProtect(base + off, 2, PAGE_EXECUTE_READWRITE, &oldp))
                continue;
            base[off] = 0x0F; base[off + 1] = 0x0B;   /* ud2 */
            VirtualProtect(base + off, 2, oldp, &oldp);
            n++;
            off++;   /* не совпадать с перекрытием */
        }
    }
    tnp_log("TNP: cpuid-сайтов подменено: %d (образ %p+%llx)",
            n, (void*)base, (unsigned long long)scan);
}

/* ──────────── декодер фиксированных форм ──────────── */

typedef enum {
    TNP_F_UNKNOWN = 0,
    TNP_F_CPUID,            /* наш ud2-патч                    */
    TNP_F_POPCNT,           /* 66/F2/REX 0F B8 /r              */
    TNP_F_TZCNT,            /* F3 0F BC /r                     */
    TNP_F_LZCNT,            /* F3 0F BD /r                     */
    TNP_F_PCMPESTRI,        /* 66 0F 3A 61 /r ib               */
    TNP_F_PCMPESTRM,        /* 66 0F 3A 60 /r ib               */
    TNP_F_PCMPISTRI,        /* 66 0F 3A 63 /r ib               */
    TNP_F_PCMPISTRM,        /* 66 0F 3A 62 /r ib               */
    TNP_F_MOVBE_LD,         /* 0F 38 F0 /r                     */
    TNP_F_MOVBE_ST,         /* 0F 38 F1 /r                     */
    TNP_F_CRC32,            /* F2 0F 38 F0/F1 /r               */
} tnp_form;

typedef struct {
    uint8_t  form;
    uint8_t  len;           /* длина инструкции */
    uint8_t  rex;           /* REX-биты (W=8, R=4, X=2, B=1)   */
    uint8_t  reg;           /* modrm.reg (0..15)               */
    uint8_t  imm;           /* imm8 (string ops)               */
    uint8_t  opsize64;      /* 64-битные операнды              */
    uint8_t  p66;           /* был префикс 66                  */
    /* RM-операнд: регистр или память */
    uint8_t  rm_is_reg;
    uint8_t  rm_reg;        /* если регистр (0..15)            */
    uint8_t  mem_base;      /* регистр или 0xFF = нет          */
    uint8_t  mem_index;     /* регистр или 0xFF = нет          */
    uint8_t  mem_scale;     /* 0..3                            */
    uint8_t  mem_riprel;    /* disp32 от следующей инструкции  */
    int32_t  mem_disp;
    uint64_t next_ip;       /* RIP после инструкции            */
} tnp_insn;

/* регистры контекста в порядке кодирования 0..15 */
static DWORD64 *ctx_gpr(CONTEXT *c, int idx)
{
    switch (idx & 15) {
    case 0:  return &c->Rax;
    case 1:  return &c->Rcx;
    case 2:  return &c->Rdx;
    case 3:  return &c->Rbx;
    case 4:  return &c->Rsp;
    case 5:  return &c->Rbp;
    case 6:  return &c->Rsi;
    case 7:  return &c->Rdi;
    case 8:  return &c->R8;
    case 9:  return &c->R9;
    case 10: return &c->R10;
    case 11: return &c->R11;
    case 12: return &c->R12;
    case 13: return &c->R13;
    case 14: return &c->R14;
    default: return &c->R15;
    }
}

/* модифицированный R/M: вернуть адрес памяти или NULL (регистр) */
static uint8_t *tnp_rm_addr(CONTEXT *c, const tnp_insn *d)
{
    if (d->rm_is_reg) return NULL;
    uint64_t addr;
    if (d->mem_riprel)
        addr = d->next_ip + (int64_t)d->mem_disp;
    else {
        addr = (uint64_t)(int64_t)d->mem_disp;
        if (d->mem_base != 0xFF)
            addr += *ctx_gpr(c, d->mem_base);
        if (d->mem_index != 0xFF)
            addr += *ctx_gpr(c, d->mem_index) << d->mem_scale;
    }
    return (uint8_t *)addr;
}

static int tnp_decode(const uint8_t *p, uint64_t pc, tnp_insn *d)
{
    memset(d, 0, sizeof(*d));
    d->mem_base = d->mem_index = 0xFF;
    const uint8_t *q = p;
    uint8_t rex = 0, simd_prefix = 0;   /* 0=none,1=66,2=F3,3=F2 */
    int have_rex = 0;

    /* legacy префиксы (упрощённо: интересуют 66/F2/F3/REX) */
    for (;;) {
        if (*q == 0x66) { simd_prefix = 1; q++; }
        else if (*q == 0xF3) { simd_prefix = 2; q++; }
        else if (*q == 0xF2) { simd_prefix = 3; q++; }
        else if (*q == 0x2E || *q == 0x3E || *q == 0x26 || *q == 0x36 ||
                 *q == 0x64 || *q == 0x65 || *q == 0x67) { q++; }
        else if (*q >= 0x40 && *q <= 0x4F) {
            rex = *q & 15; have_rex = 1; q++;
        }
        else break;
    }
    (void)have_rex;

    /* VEX.128/256: C4 R1 R2 opcode — только string-семья 0F3A 60-63 */
    if (q[0] == 0xC4) {
        if (q[3] != 0x0F || q[4] != 0x3A) return 0;
        if (q[5] < 0x60 || q[5] > 0x63) return 0;
        uint8_t r1 = q[1], r2 = q[2];
        if (!(r1 & 0x80)) return 0;              /* только VEX.128 */
        d->rex = (~(r1 >> 5)) & 7;               /* R,X,B инвертированы */
        uint8_t vvvv = (~(r2 >> 3)) & 15;
        if (vvvv != 15) return 0;                /* vvvv должен быть 1111 */
        d->rex |= 0x08;                          /* W=1 (64-бит)         */
        q += 5;
        d->form = (q[0] == 0x61) ? TNP_F_PCMPESTRI :
                  (q[0] == 0x60) ? TNP_F_PCMPESTRM :
                  (q[0] == 0x63) ? TNP_F_PCMPISTRI : TNP_F_PCMPISTRM;
        q++;
        /* modrm + imm */
        uint8_t modrm = *q++;
        d->reg = ((d->rex & 4) ? 8 : 0) | ((modrm >> 3) & 7);
        uint8_t mod = modrm >> 6, rm = modrm & 7;
        if (mod == 3) { d->rm_is_reg = 1; d->rm_reg = ((d->rex & 1) ? 8:0) | rm; }
        else return 0;   /* mem-форма string-опов редка: не поддерж. в v1 */
        d->imm = *q++;
        d->len = (uint8_t)(q - p);
        d->next_ip = pc + d->len;
        d->opsize64 = 1;
        return 1;
    }

    uint8_t op0 = q[0];
    /* двухбайтовые 0F */
    if (op0 == 0x0F) {
        uint8_t op1 = q[1];
        if (op1 == 0x0B) { d->form = TNP_F_CPUID; d->len = 2;
            d->next_ip = pc + 2; return 1; }
        if (op1 == 0xB8 && simd_prefix != 0) {          /* popcnt */
            d->form = TNP_F_POPCNT;
            d->rex = rex; q += 2;
            uint8_t modrm = *q++;
            d->reg = ((rex & 4) ? 8:0) | ((modrm >> 3) & 7);
            uint8_t mod = modrm >> 6, rm = modrm & 7;
            d->opsize64 = (rex & 8) ? 1 : 0;
            if (mod == 3) { d->rm_is_reg = 1; d->rm_reg = ((rex&1)?8:0)|rm; }
            else {
                /* SIB/disp — общий разбор ниже по месту */
                if (rm == 4) {
                    uint8_t sib = *q++;
                    d->mem_scale = sib >> 6;
                    d->mem_index = ((sib >> 3) & 7) == 4 ? 0xFF
                                   : (((rex & 2) ? 8:0) | ((sib >> 3) & 7));
                    rm = sib & 7;
                }
                if (mod == 0 && rm == 5) d->mem_riprel = 1;
                else if (mod == 1) { d->mem_disp = (int8_t)*q++; d->mem_base = ((rex&1)?8:0)|rm; }
                else if (mod == 2) { memcpy(&d->mem_disp, q, 4); q += 4; d->mem_base = ((rex&1)?8:0)|rm; }
                else if (mod == 0) d->mem_base = ((rex&1)?8:0)|rm;
            }
            d->len = (uint8_t)(q - p); d->next_ip = pc + d->len;
            return 1;
        }
        if (op1 == 0xBC && simd_prefix == 2) {          /* tzcnt */
            d->form = TNP_F_TZCNT;
            d->rex = rex; q += 2;
            uint8_t modrm = *q++;
            d->reg = ((rex & 4) ? 8:0) | ((modrm >> 3) & 7);
            uint8_t mod = modrm >> 6, rm = modrm & 7;
            d->opsize64 = (rex & 8) ? 1 : 0;
            if (mod == 3) { d->rm_is_reg = 1; d->rm_reg = ((rex&1)?8:0)|rm; }
            else {
                if (rm == 4) {
                    uint8_t sib = *q++;
                    d->mem_scale = sib >> 6;
                    d->mem_index = ((sib >> 3) & 7) == 4 ? 0xFF
                                   : (((rex & 2) ? 8:0) | ((sib >> 3) & 7));
                    rm = sib & 7;
                }
                if (mod == 0 && rm == 5) d->mem_riprel = 1;
                else if (mod == 1) { d->mem_disp = (int8_t)*q++; d->mem_base = ((rex&1)?8:0)|rm; }
                else if (mod == 2) { memcpy(&d->mem_disp, q, 4); q += 4; d->mem_base = ((rex&1)?8:0)|rm; }
                else if (mod == 0) d->mem_base = ((rex&1)?8:0)|rm;
            }
            d->len = (uint8_t)(q - p); d->next_ip = pc + d->len;
            return 1;
        }
        if (op1 == 0xBD && simd_prefix == 2) {          /* lzcnt */
            d->form = TNP_F_LZCNT;
            d->rex = rex; q += 2;
            uint8_t modrm = *q++;
            d->reg = ((rex & 4) ? 8:0) | ((modrm >> 3) & 7);
            uint8_t mod = modrm >> 6, rm = modrm & 7;
            d->opsize64 = (rex & 8) ? 1 : 0;
            if (mod == 3) { d->rm_is_reg = 1; d->rm_reg = ((rex&1)?8:0)|rm; }
            else {
                if (rm == 4) {
                    uint8_t sib = *q++;
                    d->mem_scale = sib >> 6;
                    d->mem_index = ((sib >> 3) & 7) == 4 ? 0xFF
                                   : (((rex & 2) ? 8:0) | ((sib >> 3) & 7));
                    rm = sib & 7;
                }
                if (mod == 0 && rm == 5) d->mem_riprel = 1;
                else if (mod == 1) { d->mem_disp = (int8_t)*q++; d->mem_base = ((rex&1)?8:0)|rm; }
                else if (mod == 2) { memcpy(&d->mem_disp, q, 4); q += 4; d->mem_base = ((rex&1)?8:0)|rm; }
                else if (mod == 0) d->mem_base = ((rex&1)?8:0)|rm;
            }
            d->len = (uint8_t)(q - p); d->next_ip = pc + d->len;
            return 1;
        }
        /* 0F 38 / 0F 3A семьи */
        if (op1 == 0x38 || op1 == 0x3A) {
            uint8_t op2 = q[2];
            /* movbe: 0F 38 F0 (load) / F1 (store), 66/REX опциональны */
            if (op1 == 0x38 && (op2 == 0xF0 || op2 == 0xF1)) {
                d->form = (op2 == 0xF0) ? TNP_F_MOVBE_LD : TNP_F_MOVBE_ST;
                d->rex = rex; q += 3;
                uint8_t modrm = *q++;
                d->reg = ((rex & 4) ? 8:0) | ((modrm >> 3) & 7);
                uint8_t mod = modrm >> 6, rm = modrm & 7;
                d->opsize64 = (rex & 8) ? 1 : 0;
                if (mod == 3) { d->rm_is_reg = 1; d->rm_reg = ((rex&1)?8:0)|rm; }
                else {
                    if (rm == 4) {
                        uint8_t sib = *q++;
                        d->mem_scale = sib >> 6;
                        d->mem_index = ((sib >> 3) & 7) == 4 ? 0xFF
                                       : (((rex & 2) ? 8:0) | ((sib >> 3) & 7));
                        rm = sib & 7;
                    }
                    if (mod == 0 && rm == 5) d->mem_riprel = 1;
                    else if (mod == 1) { d->mem_disp = (int8_t)*q++; d->mem_base = ((rex&1)?8:0)|rm; }
                    else if (mod == 2) { memcpy(&d->mem_disp, q, 4); q += 4; d->mem_base = ((rex&1)?8:0)|rm; }
                    else if (mod == 0) d->mem_base = ((rex&1)?8:0)|rm;
                }
                d->len = (uint8_t)(q - p); d->next_ip = pc + d->len;
                return 1;
            }
            /* string-семья (только 66, без VEX) */
            if (op1 == 0x3A && op2 >= 0x60 && op2 <= 0x63 && simd_prefix == 1) {
                d->form = (op2 == 0x60) ? TNP_F_PCMPESTRM :
                          (op2 == 0x61) ? TNP_F_PCMPESTRI :
                          (op2 == 0x62) ? TNP_F_PCMPISTRM : TNP_F_PCMPISTRI;
                d->p66 = 1;
                d->rex = rex; q += 3;
                uint8_t modrm = *q++;
                d->reg = ((modrm >> 3) & 7);        /* REX.R у string-опов игнор. */
                uint8_t mod = modrm >> 6, rm = modrm & 7;
                if (mod == 3) { d->rm_is_reg = 1; d->rm_reg = rm; }
                else return 0;
                d->imm = *q++;
                d->len = (uint8_t)(q - p); d->next_ip = pc + d->len;
                return 1;
            }
            /* crc32: F2 0F 38 F0/F1 */
            if (op1 == 0x38 && (op2 == 0xF0 || op2 == 0xF1) && simd_prefix == 3) {
                d->form = TNP_F_CRC32;
                d->p66 = (simd_prefix == 1);
                d->rex = rex; q += 3;
                uint8_t modrm = *q++;
                d->reg = ((rex & 4) ? 8:0) | ((modrm >> 3) & 7);
                uint8_t mod = modrm >> 6, rm = modrm & 7;
                d->opsize64 = (rex & 8) ? 1 : 0;
                d->imm = op2;                       /* F0: 8/16-бит ист. */
                if (mod == 3) { d->rm_is_reg = 1; d->rm_reg = ((rex&1)?8:0)|rm; }
                else {
                    if (rm == 4) {
                        uint8_t sib = *q++;
                        d->mem_scale = sib >> 6;
                        d->mem_index = ((sib >> 3) & 7) == 4 ? 0xFF
                                       : (((rex & 2) ? 8:0) | ((sib >> 3) & 7));
                        rm = sib & 7;
                    }
                    if (mod == 0 && rm == 5) d->mem_riprel = 1;
                    else if (mod == 1) { d->mem_disp = (int8_t)*q++; d->mem_base = ((rex&1)?8:0)|rm; }
                    else if (mod == 2) { memcpy(&d->mem_disp, q, 4); q += 4; d->mem_base = ((rex&1)?8:0)|rm; }
                    else if (mod == 0) d->mem_base = ((rex&1)?8:0)|rm;
                }
                d->len = (uint8_t)(q - p); d->next_ip = pc + d->len;
                return 1;
            }
        }
    }
    return 0;
}

/* ──────────── эмуляторы форм (контекст) ──────────── */

static int popcount64(uint64_t v)
{
    int n = 0;
    while (v) { v &= v - 1; n++; }
    return n;
}

static uint32_t crc32c_u8(uint32_t crc, uint8_t b)
{
    crc ^= b;
    for (int i = 0; i < 8; i++)
        crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1)));
    return crc;
}

/* XMM-источник: регистр контекста (низкие 128 бит) */
static uint8_t *ctx_xmm(CONTEXT *c, int idx)
{
    /* M128A в CONTEXT: Xmm0..Xmm15 идут подряд начиная с поля Xmm0 */
    return (uint8_t *)&c->Xmm0 + (size_t)(idx & 15) * 16;
}

/* string-семья: точно по SDM (порт string_op из emu.c, см. раздел 12
 * отчёта — модель сверена exhaustive-тестом 239616 проверок)        */
static void tnp_string_op(CONTEXT *c, const tnp_insn *d)
{
    int is_estr = (d->form == TNP_F_PCMPESTRI || d->form == TNP_F_PCMPESTRM);
    int is_trm  = (d->form == TNP_F_PCMPESTRM || d->form == TNP_F_PCMPISTRM);
    uint8_t *a = ctx_xmm(c, d->reg);        /* SRC1 = xmm1 (reg)   */
    uint8_t *b = d->rm_is_reg ? ctx_xmm(c, d->rm_reg)
                              : tnp_rm_addr(c, d); /* SRC2        */
    unsigned imm = d->imm;

    int sz = (imm & 1) ? 2 : 1;
    int ne = 16 / sz;
    int sgn = (int)((imm >> 1) & 1);
    int agg = (int)((imm >> 2) & 3);
    int pol = (int)((imm >> 4) & 3);
    int msb = (int)((imm >> 6) & 1);

    uint64_t abs1 = ne, abs2 = ne;
    int len1 = ne, len2 = ne;
    if (is_estr) {
        uint64_t r1 = *ctx_gpr(c, 0);        /* EAX/RAX */
        uint64_t r2 = *ctx_gpr(c, 2);        /* EDX/RDX */
        if (!d->opsize64) { r1 &= 0xFFFFFFFFull; r2 &= 0xFFFFFFFFull; }
        int64_t l1 = (int64_t)r1, l2 = (int64_t)r2;
        abs1 = (l1 < 0) ? (uint64_t)(-l1) : (uint64_t)l1;
        abs2 = (l2 < 0) ? (uint64_t)(-l2) : (uint64_t)l2;
        len1 = (abs1 > (uint64_t)ne) ? ne : (int)abs1;
        len2 = (abs2 > (uint64_t)ne) ? ne : (int)abs2;
    } else {
        for (int i = 0; i < ne; i++) {
            int nul = (sz == 1) ? (a[i] == 0) : (a[i*2] == 0 && a[i*2+1] == 0);
            if (nul) { len1 = i; break; }
        }
        for (int i = 0; i < ne; i++) {
            int nul = (sz == 1) ? (b[i] == 0) : (b[i*2] == 0 && b[i*2+1] == 0);
            if (nul) { len2 = i; break; }
        }
        abs1 = (uint64_t)len1; abs2 = (uint64_t)len2;
    }

    uint64_t E1[16], E2[16];
    int v1[16], v2[16];
    for (int i = 0; i < ne; i++) {
        E1[i] = (sz == 1) ? a[i] : ((uint64_t)a[i*2] | ((uint64_t)a[i*2+1] << 8));
        E2[i] = (sz == 1) ? b[i] : ((uint64_t)b[i*2] | ((uint64_t)b[i*2+1] << 8));
        v1[i] = i < len1;
        v2[i] = i < len2;
    }

    int BR[16][16];
    for (int j = 0; j < ne; j++)
        for (int i = 0; i < ne; i++) {
            int r;
            if (!v1[i] || !v2[j]) {
                switch (agg) {
                case 2: r = (!v1[i] && !v2[j]); break;
                case 3: r = !v1[i]; break;
                default: r = 0; break;
                }
            } else {
                int64_t x = (sz == 2) ? (sgn ? (int64_t)(int16_t)E2[j] : (int64_t)E2[j])
                                      : (sgn ? (int64_t)(int8_t)E2[j] : (int64_t)E2[j]);
                int64_t y = (sz == 2) ? (sgn ? (int64_t)(int16_t)E1[i] : (int64_t)E1[i])
                                      : (sgn ? (int64_t)(int8_t)E1[i] : (int64_t)E1[i]);
                if (agg == 1) r = (i & 1) ? (x <= y) : (x >= y);
                else r = (x == y);
            }
            BR[j][i] = r;
        }

    int R1[16];
    switch (agg) {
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

    /* флаги */
    c->EFlags &= ~(0x8D5);   /* OF(0x800)|SF(0x80)|ZF(0x40)|AF(0x10)|CF(1)|PF(4) */
    if (R2[0]) c->EFlags |= 0x800;
    if (anyb)  c->EFlags |= 0x1;
    if (abs2 < (uint64_t)ne && !is_estr) c->EFlags |= 0x40; /* ISTR: NUL в SRC2 */
    if (is_estr && abs2 < (uint64_t)ne) c->EFlags |= 0x40;  /* ESTR: |EDX|<ne */
    if (is_estr && abs1 < (uint64_t)ne) c->EFlags |= 0x80;  /* SF: |EAX|<ne */
    /* PF/AF = 0 */

    if (is_trm) {
        /* маска в XMM0 */
        uint8_t out[16] = {0};
        if (sz == 1) {
            for (int i = 0; i < ne; i++) if (R2[i]) out[i] = 0xFF;
            if (msb) for (int i = 0; i < ne; i++) out[i] &= 0x80;
        } else {
            for (int i = 0; i < ne; i++) if (R2[i]) { out[i*2] = 0xFF; out[i*2+1] = 0xFF; }
            if (msb) for (int i = 0; i < ne; i++) { out[i*2] &= 0x80; out[i*2+1] &= 0x80; }
        }
        memcpy(ctx_xmm(c, 0), out, 16);
    } else {
        /* индекс в ECX (или RCX при REX.W у ESTR; ISTR всегда ECX) */
        int idx = -1;
        if (!msb) {
            for (int i = 0; i < ne; i++) if (R2[i]) { idx = i; break; }
        } else {
            for (int i = ne - 1; i >= 0; i--) if (R2[i]) { idx = i; break; }
        }
        uint64_t v = (idx < 0) ? (uint64_t)ne : (uint64_t)idx;
        if (d->opsize64 && is_estr) *ctx_gpr(c, 1) = v;   /* RCX */
        else *ctx_gpr(c, 1) = (uint32_t)v;                /* ECX */
    }
}

/* ──────────── учёт сайтов и латание ──────────── */

#define TNP_MAX_SITES 4096
typedef struct {
    uintptr_t pc;
    uint32_t  count;
    tnp_insn  d;            /* декодировка при первом ловле */
} tnp_site;
static tnp_site tnp_sites[TNP_MAX_SITES];
static uint32_t tnp_nsite;
#define TNP_PATCH_THRESHOLD 3

static tnp_site *tnp_site_find(uintptr_t pc, const tnp_insn *d)
{
    for (uint32_t i = 0; i < tnp_nsite; i++)
        if (tnp_sites[i].pc == pc) return &tnp_sites[i];
    if (tnp_nsite >= TNP_MAX_SITES) return NULL;
    tnp_site *s = &tnp_sites[tnp_nsite++];
    s->pc = pc; s->count = 0;
    if (d) s->d = *d; else memset(&s->d, 0, sizeof(s->d));
    return s;
}

/* эмуляция одной формы из контекста; 1 = успех */
static int tnp_emulate(CONTEXT *c, const tnp_insn *d)
{
    switch (d->form) {
    case TNP_F_CPUID: {
        reg4 r;
        tnp_cpuid((uint32_t)c->Rax, (uint32_t)c->Rcx, &r);
        c->Rax = r.a; c->Rbx = r.b; c->Rcx = r.c; c->Rdx = r.d;
        return 1;
    }
    case TNP_F_POPCNT: {
        int width = d->opsize64 ? 64 : 32;
        uint64_t msk = (width == 64) ? ~0ull : 0xFFFFFFFFull;
        uint64_t src;
        if (d->rm_is_reg) src = *ctx_gpr(c, d->rm_reg) & msk;
        else {
            uint8_t *p = tnp_rm_addr(c, d);
            if (!p) return 0;
            src = (width == 64) ? *(uint64_t *)p : *(uint32_t *)p;
        }
        int n = popcount64(src);
        *ctx_gpr(c, d->reg) = width == 64 ? (uint64_t)n : (uint32_t)n;
        c->EFlags &= ~(0x8D5);
        if (src == 0) c->EFlags |= 0x40;   /* ZF */
        return 1;
    }
    case TNP_F_TZCNT:
    case TNP_F_LZCNT: {
        int width = d->opsize64 ? 64 : 32;
        uint64_t msk = (width == 64) ? ~0ull : 0xFFFFFFFFull;
        uint64_t src;
        if (d->rm_is_reg) src = *ctx_gpr(c, d->rm_reg) & msk;
        else {
            uint8_t *p = tnp_rm_addr(c, d);
            if (!p) return 0;
            src = (width == 64) ? *(uint64_t *)p : *(uint32_t *)p;
        }
        uint64_t res;
        if (d->form == TNP_F_TZCNT) {
            res = 0;
            if (src != 0) { while ((src & 1) == 0) { src >>= 1; res++; } }
            else res = (uint64_t)width;
        } else {
            res = 0;
            if (src != 0) { uint64_t t = src; int n = 0;
                while (t) { t >>= 1; n++; } res = (uint64_t)(width - n); }
            else res = (uint64_t)width;
        }
        *ctx_gpr(c, d->reg) = width == 64 ? res : (uint32_t)res;
        c->EFlags &= ~(0x8D5);
        /* ZF у tzcnt/lzcnt всегда 0 (результат никогда не 0),
         * CF = (src==0) */
        if (src == 0) c->EFlags |= 0x1;
        return 1;
    }
    case TNP_F_MOVBE_LD: {
        int width = d->opsize64 ? 64 : 32;
        uint8_t *p = tnp_rm_addr(c, d);
        if (!p) return 0;
        uint64_t v = (width == 64) ? *(uint64_t *)p : *(uint32_t *)p;
        uint64_t sw = 0;
        for (int i = 0; i < width / 8; i++)
            sw |= ((v >> (i * 8)) & 0xFF) << ((width / 8 - 1 - i) * 8);
        *ctx_gpr(c, d->reg) = width == 64 ? sw : (uint32_t)sw;
        return 1;
    }
    case TNP_F_MOVBE_ST: {
        int width = d->opsize64 ? 64 : 32;
        uint8_t *p = tnp_rm_addr(c, d);
        if (!p) return 0;
        uint64_t v = *ctx_gpr(c, d->reg);
        if (width == 32) v &= 0xFFFFFFFFull;
        uint64_t sw = 0;
        for (int i = 0; i < width / 8; i++)
            sw |= ((v >> (i * 8)) & 0xFF) << ((width / 8 - 1 - i) * 8);
        if (width == 64) *(uint64_t *)p = sw; else *(uint32_t *)p = (uint32_t)sw;
        return 1;
    }
    case TNP_F_CRC32: {
        /* F2 0F 38 F0: 8-бит источник (66: 16-бит); F1: 32/64-бит */
        uint64_t src; int srcbytes;
        uint8_t *p = d->rm_is_reg ? NULL : tnp_rm_addr(c, d);
        if (d->imm == 0xF0) {
            srcbytes = d->p66 ? 2 : 1;
            if (d->rm_is_reg) src = *ctx_gpr(c, d->rm_reg) & (srcbytes == 2 ? 0xFFFFull : 0xFFull);
            else src = (srcbytes == 2) ? (uint64_t)*(uint16_t *)p : (uint64_t)*(uint8_t *)p;
        } else {
            srcbytes = d->opsize64 ? 8 : 4;
            if (d->rm_is_reg) src = *ctx_gpr(c, d->rm_reg);
            else src = (srcbytes == 8) ? *(uint64_t *)p : *(uint32_t *)p;
        }
        uint32_t crc = (uint32_t)(*ctx_gpr(c, d->reg) & 0xFFFFFFFFull);
        for (int i = 0; i < srcbytes; i++)
            crc = crc32c_u8(crc, (uint8_t)((src >> (i * 8)) & 0xFF));
        *ctx_gpr(c, d->reg) = (uint32_t)crc;
        return 1;
    }
    case TNP_F_PCMPESTRI: case TNP_F_PCMPESTRM:
    case TNP_F_PCMPISTRI: case TNP_F_PCMPISTRM:
        tnp_string_op(c, d);
        return 1;
    default:
        return 0;
    }
}


/* ──────────── латание: C-эмулятор стаба ────────────
 * Вызывается из сгенерированного стаба:
 *   rcx = gpr-блок (rax..r15 по +0..+0x78)
 *   rdx = tnp_insn*
 *   r8  = xmm-блок (16×16 байт)
 *   r9  = указатель на сохранённый RFLAGS
 */
static void __declspec(noinline) tnp_stub_entry(
    uint64_t *gpr, tnp_insn *d, uint8_t *xmm, uint64_t *rflags)
{
    CONTEXT c;
    memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_FULL;
    c.Rax = gpr[0];  c.Rcx = gpr[1];  c.Rdx = gpr[2];  c.Rbx = gpr[3];
    c.Rsp = gpr[4];  c.Rbp = gpr[5];  c.Rsi = gpr[6];  c.Rdi = gpr[7];
    c.R8  = gpr[8];  c.R9  = gpr[9];  c.R10 = gpr[10]; c.R11 = gpr[11];
    c.R12 = gpr[12]; c.R13 = gpr[13]; c.R14 = gpr[14]; c.R15 = gpr[15];
    c.EFlags = (DWORD)*rflags;
    for (int i = 0; i < 16; i++)
        memcpy(ctx_xmm(&c, i), xmm + (size_t)i * 16, 16);

    tnp_emulate(&c, d);

    gpr[0] = c.Rax;  gpr[1] = c.Rcx;  gpr[2] = c.Rdx;  gpr[3] = c.Rbx;
    /* rsp не восстанавливаем из контекста: наши формы его не меняют,
     * а слот 4 хранит app-rsp как был — но на всякий случай пишем
     * только если форма меняла rsp (не бывает) */
    gpr[5] = c.Rbp;  gpr[6] = c.Rsi;  gpr[7] = c.Rdi;
    gpr[8] = c.R8;   gpr[9] = c.R9;   gpr[10] = c.R10; gpr[11] = c.R11;
    gpr[12] = c.R12; gpr[13] = c.R13; gpr[14] = c.R14; gpr[15] = c.R15;
    *rflags = c.EFlags;
    for (int i = 0; i < 16; i++)
        memcpy(xmm + (size_t)i * 16, ctx_xmm(&c, i), 16);
}

/* ──────────── генерация стаба ──────────── */
static uint8_t *tnp_stub_base = NULL;
static SIZE_T   tnp_stub_used = 0;
#define TNP_STUB_POOL (8 * 1024 * 1024)

static void tnp_stub_pool_init(void)
{
    tnp_stub_base = (uint8_t *)VirtualAlloc(NULL, TNP_STUB_POOL,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    tnp_stub_used = 0;
}

/* GPR-слоты в блоке: rax=0 rcx=1 rdx=2 rbx=3 rsp=4 rbp=5 rsi=6 rdi=7
 * r8=8 .. r15=15; rflags — по указателю */
static int tnp_gpr_slot(int enc)   /* enc: код регистра 0..15 */
{
    return enc;   /* порядок кодировки == порядок слотов */
}

static int tnp_patch_site(tnp_site *s)
{
    if (tnp_stub_base == NULL) tnp_stub_pool_init();
    if (tnp_stub_base == NULL) return 0;
    if (s->d.len < 5) return 0;              /* v1: только >=5 байт */
    if (tnp_stub_used + 512 > TNP_STUB_POOL) return 0;

    uint8_t *st = tnp_stub_base + tnp_stub_used;
    uint8_t *w = st;

    /* дескриптор формы — в пуле рядом со стабом */
    tnp_insn *form = (tnp_insn *)(st + 512);
    *form = s->d;
    form->next_ip = s->pc + s->d.len;        /* rip-rel от места       */

    uint32_t oldp;
    /* сам стаб — в RWX-пуле, защита уже EXECUTE_READWRITE */
    *w++ = 0x9C;                                     /* pushfq          */
    /* sub rsp, 0x190 */
    *w++ = 0x48; *w++ = 0x81; *w++ = 0xEC;
    *(uint32_t *)w = 0x190; w += 4;
    /* XMM0..15 → [rsp+i*16] */
    for (int i = 0; i < 16; i++) {                   /* F3 [44] 0F 7F 84 24 d32 */
        if (i >= 8) *w++ = 0x44;
        *w++ = 0xF3; *w++ = 0x0F; *w++ = 0x7F;
        *w++ = 0x84; *w++ = 0x24;
        *(uint32_t *)w = (uint32_t)i * 16; w += 4;
    }
    /* GPR → [rsp+0x100+n*8] (mov [rsp+d32], r/m: 48/4C 89 84 24 d32) */
    static const uint8_t gp_push[16] = {
        0x58,0x59,0x5A,0x5B,0,0x5D,0x5E,0x5F,   /* rax..rdi (rsp редок) */
        0,0,0,0,0,0,0,0
    };
    (void)gp_push;
    for (int n = 0; n < 16; n++) {
        uint8_t rex = (n >= 8) ? 0x4C : 0x48;
        *w++ = rex; *w++ = 0x89; *w++ = 0x84; *w++ = 0x24;
        *(uint32_t *)w = 0x100 + (DWORD)n * 8; w += 4;
    }
    /* app-rsp → слот 4: lea rax,[rsp+0x198]; mov [rsp+0x120], rax */
    *w++ = 0x48; *w++ = 0x8D; *w++ = 0x84; *w++ = 0x24;
    *(uint32_t *)w = 0x198; w += 4;
    *w++ = 0x48; *w++ = 0x89; *w++ = 0x84; *w++ = 0x24;
    *(uint32_t *)w = 0x100 + 4 * 8; w += 4;
    /* rcx = gpr-блок: lea rcx,[rsp+0x100] */
    *w++ = 0x48; *w++ = 0x8D; *w++ = 0x8C; *w++ = 0x24;
    *(uint32_t *)w = 0x100; w += 4;
    /* r8 = xmm-блок: lea r8,[rsp] */
    *w++ = 0x49; *w++ = 0x8D; *w++ = 0x04; *w++ = 0x24;
    /* r9 = &rflags: lea r9,[rsp+0x190] */
    *w++ = 0x49; *w++ = 0x8D; *w++ = 0x8C; *w++ = 0x24;
    *(uint32_t *)w = 0x190; w += 4;
    /* rdx = form: mov rdx, imm64 (стаб-пул близко к клиенту? нет —
     * imm64 надёжнее) */
    *w++ = 0x48; *w++ = 0xBA;
    *(uint64_t *)w = (uint64_t)(uintptr_t)form; w += 8;
    /* call tnp_stub_entry (rel32) */
    *w++ = 0xE8;
    *(int32_t *)w = (int32_t)((int64_t)(uintptr_t)tnp_stub_entry
                  - (int64_t)(uintptr_t)(w + 4)); w += 4;
    /* XMM restore: movdqu xmm, [rsp+i*16] */
    for (int i = 0; i < 16; i++) {
        if (i >= 8) *w++ = 0x44;
        *w++ = 0xF3; *w++ = 0x0F; *w++ = 0x6F;
        *w++ = 0x84; *w++ = 0x24;
        *(uint32_t *)w = (uint32_t)i * 16; w += 4;
    }
    /* GPR restore */
    for (int n = 0; n < 16; n++) {
        uint8_t rex = (n >= 8) ? 0x4C : 0x48;
        *w++ = rex; *w++ = 0x8B; *w++ = 0x84; *w++ = 0x24;
        *(uint32_t *)w = 0x100 + (DWORD)n * 8; w += 4;
    }
    /* add rsp, 0x190 */
    *w++ = 0x48; *w++ = 0x81; *w++ = 0xC4;
    *(uint32_t *)w = 0x190; w += 4;
    *w++ = 0x9D;                                     /* popfq           */
    /* jmp next: E9 rel32 (от конца инструкции) */
    *w++ = 0xE9;
    *(int32_t *)w = (int32_t)((int64_t)(s->pc + s->d.len)
                  - (int64_t)(uintptr_t)(w + 4)); w += 4;

    SIZE_T total = (SIZE_T)(w - st) + sizeof(tnp_insn);
    tnp_stub_used += (total + 15) & ~(SIZE_T)15;

    /* латаем место: jmp rel32 → стаб */
    uint8_t *site = (uint8_t *)s->pc;
    if (!VirtualProtect(site, s->d.len, PAGE_EXECUTE_READWRITE, &oldp))
        return 0;
    site[0] = 0xE9;
    *(int32_t *)(site + 1) = (int32_t)((int64_t)(uintptr_t)st
                            - (int64_t)(uintptr_t)(site + 5));
    for (int i = 5; i < s->d.len; i++) site[i] = 0x90;
    FlushInstructionCache(GetCurrentProcess(), site, s->d.len);
    VirtualProtect(site, s->d.len, oldp, &oldp);

    tnp_log("TNP: запатчен сайт %p (форма %d, %d байт, ловился %u раз)",
            (void*)s->pc, s->d.form, s->d.len, s->count);
    return 1;
}

/* ──────────── VEH ──────────── */

static LONG NTAPI tnp_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION)
        return EXCEPTION_CONTINUE_SEARCH;

    CONTEXT *c = ep->ContextRecord;
    uintptr_t pc = (uintptr_t)c->Rip;
    /* наш ud2 (бывший cpuid) — только в образе приложения */
    if (tnp_is_app_pc(pc)) {
        uint8_t b0 = *(uint8_t *)pc, b1 = *(uint8_t *)(pc + 1);
        if (b0 == 0x0F && b1 == 0x0B) {
            reg4 r;
            tnp_cpuid((uint32_t)c->Rax, (uint32_t)c->Rcx, &r);
            c->Rax = r.a; c->Rbx = r.b; c->Rcx = r.c; c->Rdx = r.d;
            c->Rip += 2;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    tnp_insn d;
    if (!tnp_decode((const uint8_t *)pc, pc, &d))
        return EXCEPTION_CONTINUE_SEARCH;

    if (!tnp_emulate(c, &d))
        return EXCEPTION_CONTINUE_SEARCH;
    c->Rip = d.next_ip;

    /* учёт + латание (не в контексте исключения с тем же замком —
     * латание должно быть потокобезопасно)                          */
    EnterCriticalSection(&tnp_lock);
    tnp_site *s = tnp_site_find(pc, &d);
    if (s) {
        s->count++;
        if (s->count >= TNP_PATCH_THRESHOLD && s->d.len == 0)
            s->d = d;
        if (s->count >= TNP_PATCH_THRESHOLD && s->d.len >= 5)
            tnp_patch_site(s);
    }
    LeaveCriticalSection(&tnp_lock);
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* ──────────── инжект в дети: IAT-хук CreateProcessW ──────────── */

static BOOL WINAPI tnp_CreateProcessW_hook(
    LPCWSTR a1, LPWSTR a2, LPSECURITY_ATTRIBUTES a3,
    LPSECURITY_ATTRIBUTES a4, BOOL inherit, DWORD flags,
    LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si,
    LPPROCESS_INFORMATION pi)
{
    /* дочерний процесс создаётся suspended, в него инжектится TNP */
    BOOL ok = tnp_real_CreateProcessW(a1, a2, a3, a4, inherit,
                                      flags | CREATE_SUSPENDED,
                                      env, dir, si, pi);
    if (ok && pi && pi->hProcess && pi->hThread) {
        tnp_inject(pi->hProcess);
        if (!(flags & CREATE_SUSPENDED))
            ResumeThread(pi->hThread);   /* сами делали suspended */
    }
    return ok;
}

static void tnp_iat_hook(void)
{
    if (tnp_real_CreateProcessW == NULL)
        tnp_real_CreateProcessW = (FARPROC)GetProcAddress(
            GetModuleHandleA("kernel32.dll"), "CreateProcessW");
    HMODULE mod = GetModuleHandleA(NULL);
    uint8_t *base = (uint8_t *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)
        (base + nt->OptionalHeader.DataDirectory[1].VirtualAddress);
    for (; imp->Name; imp++) {
        IMAGE_THUNK_DATA *t = (IMAGE_THUNK_DATA *)(base + imp->FirstThunk);
        for (; t->u1.Function; t++) {
            FARPROC *slot = (FARPROC *)&t->u1.Function;
            FARPROC cur = (FARPROC)GetProcAddress(
                GetModuleHandleA("kernel32.dll"), "CreateProcessW");
            if (*slot == cur) {
                DWORD oldp;
                if (VirtualProtect(slot, sizeof(FARPROC),
                                   PAGE_READWRITE, &oldp)) {
                    *slot = (FARPROC)tnp_CreateProcessW_hook;
                    VirtualProtect(slot, sizeof(FARPROC), oldp, &oldp);
                    tnp_log("TNP: IAT CreateProcessW захучен");
                }
            }
        }
    }
}

/* инжект этой же DLL в чужой процесс */
static void tnp_inject(HANDLE hproc)
{
    char path[MAX_PATH];
    if (!GetModuleFileNameA(tnp_selfmod, path, MAX_PATH)) return;
    LPVOID rem = VirtualAllocEx(hproc, NULL, sizeof(path),
                                MEM_COMMIT, PAGE_READWRITE);
    if (!rem) return;
    WriteProcessMemory(hproc, rem, path, sizeof(path), NULL);
    LPTHREAD_START_ROUTINE load = (LPTHREAD_START_ROUTINE)GetProcAddress(
        GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    HANDLE th = CreateRemoteThread(hproc, NULL, 0, load, rem, 0, NULL);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
}


/* ──────────── init / DllMain ──────────── */

static void tnp_init(void)
{
    InitializeCriticalSection(&tnp_lock);
    tnp_log_open();

    /* образ приложения */
    HMODULE hm = GetModuleHandleA(NULL);
    tnp_appmod = hm;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)hm;
    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)
            ((uint8_t *)hm + dos->e_lfanew);
        tnp_appsize = nt->OptionalHeader.SizeOfImage;
    }

    AddVectoredExceptionHandler(1, tnp_veh);
    tnp_patch_cpuid_sites();
    if (GetEnvironmentVariableA("PASS_TNP_NOCHILD", NULL, 0) == 0)
        tnp_iat_hook();
    tnp_log("TNP: инициализация завершена (образ %p+%llx, exposed=%llx)",
            (void*)tnp_appmod, (unsigned long long)tnp_appsize,
            (unsigned long long)tnp_exposed);
}

static BOOL tnp_done = FALSE;

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        if (tnp_done) return TRUE;
        tnp_done = TRUE;
        tnp_selfmod = hinst;
        DisableThreadLibraryCalls(hinst);
        tnp_init();
    }
    return TRUE;
}
