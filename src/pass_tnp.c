/* ============================================================
 * P.A.S.S. TNP — Windows-оболочка (продакшн режим trap-and-patch).
 * ------------------------------------------------------------
 * Тонкий слой над портативным ядром (src/tnp_core.c + tnp_stub.c):
 *  - VEH: #UD (наши ud2/натуральные) и #BP (int3-латки);
 *  - CONTEXT ↔ tnp_regs (порядок Rax..R15 = порядку кодировки);
 *  - eager-скан ВСЕХ загруженных модулей (CPUID/TZCNT/LZCNT
 *    всегда; прочее — PASS_TNP_EAGER=1);
 *  - инжект в дочерние процессы: IAT-хуки CreateProcessW/A,
 *    адрес LoadLibraryA вычисляется по базе kernel32 ЦЕЛЯ;
 *  - пулы стабов VirtualAlloc рядом с образом (±2 ГБ rel32).
 *
 * Конфигурация (переменные окружения):
 *   PASS_TNP_EAGER=1   латать превентивно все формы (тест на
 *                      современном CPU; на Penryn естественные
 *                      ловушки и 0 по умолчанию)
 *   PASS_TNP_THRESH=N  латать после N срабатываний (1)
 *   PASS_TNP_LOG=файл  журнал
 *   PASS_TNP_NOCHILD=1 не инжектиться в детей
 * ============================================================ */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>

#include "tnp_core.h"

/* ──────────── лог ──────────── */
static HANDLE tnp_logh = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION tnp_lock;

static void os_log(tnp_os_t *os, const char *msg)
{
    (void)os;
    if (tnp_logh == INVALID_HANDLE_VALUE) return;
    char buf[512];
    DWORD wr;
    int n = _snprintf(buf, sizeof(buf) - 1, "[%lu] %s",
                      (unsigned long)GetTickCount(), msg);
    if (n <= 0) return;
    buf[sizeof(buf) - 1] = 0;
    EnterCriticalSection(&tnp_lock);
    WriteFile(tnp_logh, buf, (DWORD)n, &wr, NULL);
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

/* ──────────── ОС-адаптер ──────────── */
static void *os_pool_alloc(tnp_os_t *os, size_t size, uintptr_t near_to)
{
    (void)os;
    /* пул рядом с near_to: перебираем подсказки ±64МБ/±1ГБ */
    static const int64_t hints[] = { 0, 64ull << 20, -(64ull << 20),
                                     1ull << 30, -(1ull << 30) };
    for (unsigned i = 0; i < sizeof(hints) / sizeof(hints[0]); i++) {
        void *hint = (void *)((near_to + ((uintptr_t)hints[i] & 0xFFFFFFFFFFFF0000ull))
                              & ~0xFFFFull);
        void *p = VirtualAlloc(hint, size, MEM_COMMIT | MEM_RESERVE,
                               PAGE_EXECUTE_READWRITE);
        if (p == NULL) continue;
        uintptr_t a = (uintptr_t)p;
        uint64_t d = (a > near_to) ? a - near_to : near_to - a;
        if (d < 0x7F000000ull) return p;
        if (i + 1 == sizeof(hints) / sizeof(hints[0])) return p;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    return NULL;
}

/* защита участка кода: VirtualProtect с запоминанием старой */
typedef struct { uintptr_t page; DWORD prot; int rw; int ref; } pg_t;
static pg_t pgcache[512];
static HANDLE pglock;

static pg_t *pg_find(uintptr_t page)
{
    for (unsigned i = 0; i < sizeof(pgcache) / sizeof(pgcache[0]); i++)
        if (pgcache[i].rw && pgcache[i].page == page) return &pgcache[i];
    for (unsigned i = 0; i < sizeof(pgcache) / sizeof(pgcache[0]); i++)
        if (!pgcache[i].rw) return &pgcache[i];
    return NULL;      /* кеш полон — редкий случай */
}

static int os_code_writable(tnp_os_t *os, void *addr, size_t len, int on)
{
    (void)os;
    /* диапазон страниц, покрываемых [addr, addr+len): защита КАЖДОЙ —
       2-байтовый ud2 может пересекать границу страницы */
    if (len == 0) len = 1;
    uintptr_t start = (uintptr_t)addr & ~((uintptr_t)4096 - 1);
    uintptr_t stop  = ((uintptr_t)addr + len - 1) & ~((uintptr_t)4096 - 1);
    int ok = 1;
    WaitForSingleObject(pglock, INFINITE);
    for (uintptr_t page = start; ; page += 4096) {
        pg_t *e = pg_find(page);
        if (on) {
            if (e != NULL && e->rw) { e->ref++; }
            else {
                DWORD old;
                if (!VirtualProtect((void *)page, 4096,
                                    PAGE_EXECUTE_READWRITE, &old)) {
                    ok = 0;
                    break;
                }
                if (e != NULL) {
                    e->page = page; e->prot = old; e->rw = 1; e->ref = 1;
                }
            }
        } else {
            if (e != NULL && e->rw && --e->ref <= 0) {
                DWORD old;
                VirtualProtect((void *)page, 4096, e->prot, &old);
                e->rw = 0; e->ref = 0;
            }
        }
        if (page >= stop) break;
    }
    ReleaseMutex(pglock);
    return ok;
}

static void os_flush(tnp_os_t *os, void *addr, size_t len)
{
    (void)os;
    FlushInstructionCache(GetCurrentProcess(), addr, len);
}
static void os_lock(tnp_os_t *os)   { (void)os; EnterCriticalSection(&tnp_lock); }
static void os_unlock(tnp_os_t *os) { (void)os; LeaveCriticalSection(&tnp_lock); }

/* ──────────── CONTEXT ↔ tnp_regs ────────────
 * Порядок Rax..R15 в CONTEXT = порядку кодировки 0..15.        */
static void ctx_to_regs(tnp_regs *r, CONTEXT *c, int with_xmm)
{
    r->gpr[0] = c->Rax;  r->gpr[1] = c->Rcx;  r->gpr[2] = c->Rdx;
    r->gpr[3] = c->Rbx;  r->gpr[4] = c->Rsp;  r->gpr[5] = c->Rbp;
    r->gpr[6] = c->Rsi;  r->gpr[7] = c->Rdi;
    r->gpr[8] = c->R8;   r->gpr[9] = c->R9;   r->gpr[10] = c->R10;
    r->gpr[11] = c->R11; r->gpr[12] = c->R12; r->gpr[13] = c->R13;
    r->gpr[14] = c->R14; r->gpr[15] = c->R15;
    r->flags = c->EFlags;
    if (with_xmm)
        memcpy(r->xmm, &c->Xmm0, 16 * 16);   /* Xmm0..Xmm15 подряд */
}

static void regs_to_ctx(tnp_regs *r, CONTEXT *c, int with_xmm)
{
    c->Rax = r->gpr[0];  c->Rcx = r->gpr[1];  c->Rdx = r->gpr[2];
    c->Rbx = r->gpr[3];                       /* rsp не трогаем */
    c->Rbp = r->gpr[5];  c->Rsi = r->gpr[6];  c->Rdi = r->gpr[7];
    c->R8 = r->gpr[8];   c->R9 = r->gpr[9];   c->R10 = r->gpr[10];
    c->R11 = r->gpr[11]; c->R12 = r->gpr[12]; c->R13 = r->gpr[13];
    c->R14 = r->gpr[14]; c->R15 = r->gpr[15];
    c->EFlags = (DWORD)r->flags;
    if (with_xmm)
        memcpy(&c->Xmm0, r->xmm, 16 * 16);
}

/* ──────────── VEH ──────────── */
static HINSTANCE tnp_self = NULL;    /* база pass_tnp.dll (для скана) */

/* имя модуля + смещение для адреса (диагностика VEH) */
static const char *tnp_mod_of(uintptr_t addr, DWORD *off)
{
    static char name[32];
    static DWORD cached_lo, cached_hi; static const char *cached_name;
    if (cached_name && addr >= cached_lo && addr < cached_hi) {
        *off = (DWORD)(addr - cached_lo);
        return cached_name;
    }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,
                                           GetCurrentProcessId());
    *off = 0;
    if (snap == INVALID_HANDLE_VALUE) return "?";
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    const char *r = "?";
    if (Module32FirstW(snap, &me)) {
        do {
            uintptr_t b = (uintptr_t)me.modBaseAddr;
            if (addr >= b && addr < b + me.modBaseSize) {
                size_t i = 0;
                for (; i < sizeof(name) - 1 && me.szModule[i]; i++)
                    name[i] = (char)me.szModule[i];
                name[i] = 0;
                cached_lo = b; cached_hi = b + me.modBaseSize;
                cached_name = name;
                *off = (DWORD)(addr - b);
                r = name;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return r;
}

static LONG NTAPI tnp_veh(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    uintptr_t pc;

    if (tnp_logh != INVALID_HANDLE_VALUE) {
        DWORD pcoff = 0;
        const char *pcm = tnp_mod_of((uintptr_t)er->ExceptionAddress, &pcoff);
        char msg[160];
        uint64_t ra = 0;
        DWORD off = 0;
        if (c->Rsp) { __try { ra = *(volatile uint64_t *)c->Rsp; }
                     __except (EXCEPTION_EXECUTE_HANDLER) { ra = 0; } }
        _snprintf(msg, sizeof(msg) - 1,
                  "VEH-ANY: code=%08lX pc=%p mod=%s+0x%lx acc=%s addr=%p ra=%p\r\n",
                  (unsigned long)er->ExceptionCode,
                  (void *)(uintptr_t)er->ExceptionAddress,
                  pcm,
                  pcoff,
                  (er->ExceptionCode == 0xC0000005 && er->NumberParameters >= 1)
                      ? (er->ExceptionInformation[0] ? "W" : "R") : "?",
                  (void *)(er->ExceptionCode == 0xC0000005 && er->NumberParameters >= 2
                           ? (uintptr_t)er->ExceptionInformation[1] : 0),
                  (void *)ra);
        msg[sizeof(msg) - 1] = 0;
        os_log(NULL, msg);
        /* цепочка вызовов: первые 8 qword стека, резолв в mod+off */
        if (c->Rsp) {
            char st[256];
            int n = 0;
            n += _snprintf(st + n, sizeof(st) - n - 1, "STACK:");
            for (int q = 0; q < 8; q++) {
                uint64_t v = 0;
                __try { v = *(volatile uint64_t *)(c->Rsp + q * 8); }
                __except (EXCEPTION_EXECUTE_HANDLER) { break; }
                DWORD o2 = 0;
                const char *m = tnp_mod_of((uintptr_t)v, &o2);
                n += _snprintf(st + n, sizeof(st) - n - 1,
                               " %s+%lx", m, (unsigned long)o2);
                if (n >= (int)sizeof(st) - 32) break;
            }
            n += _snprintf(st + n, sizeof(st) - n - 1, "\r\n");
            st[sizeof(st) - 1] = 0;
            os_log(NULL, st);
        }
    }

    if (er->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION)
        pc = (uintptr_t)c->Rip;               /* fault: RIP = pc   */
    else if (er->ExceptionCode == EXCEPTION_BREAKPOINT)
        pc = (uintptr_t)c->Rip - 1;           /* trap: RIP = pc+1  */
    else
        return EXCEPTION_CONTINUE_SEARCH;

    /* наш int3? (мог быть и чужой брейкпоинт) */
    if (er->ExceptionCode == EXCEPTION_BREAKPOINT &&
        (*(volatile uint8_t *)pc) != 0xCC)
        return EXCEPTION_CONTINUE_SEARCH;

    if (tnp_logh != INVALID_HANDLE_VALUE) {
        static volatile LONG veh_depth = 0;
        LONG d = InterlockedIncrement(&veh_depth);
        char msg[96];
        wsprintfA(msg, "VEH: code=%08lX pc=%p depth=%ld\r\n",
                  (unsigned long)er->ExceptionCode, (void *)pc, d);
        os_log(NULL, msg);
        InterlockedDecrement(&veh_depth);
    }

    tnp_regs r;
    uint64_t next;
    int ok = 0;
    EnterCriticalSection(&tnp_lock);
    if (tnp_logh != INVALID_HANDLE_VALUE) os_log(NULL, "TNP: entered\r\n");
    const tnp_insn *known = tnp_find_site(pc);
    int with_xmm = !tnp_form_is_gpr_only(known ? known->form : TNP_F_NONE);
    memset(&r, 0, sizeof(r));
    ctx_to_regs(&r, c, with_xmm);
    ok = tnp_trap(pc, &r, &next);
    LeaveCriticalSection(&tnp_lock);
    if (tnp_logh != INVALID_HANDLE_VALUE) os_log(NULL, "TNP: left\r\n");
    if (tnp_logh != INVALID_HANDLE_VALUE) {
        char msg[128];
        _snprintf(msg, sizeof(msg) - 1,
                  "TNP: ok=%d next=%p flags=%016I64x rcx_in=%016I64x\r\n",
                  ok, (void *)next, (unsigned long long)r.flags,
                  (unsigned long long)r.gpr[1]);
        msg[sizeof(msg) - 1] = 0;
        os_log(NULL, msg);
    }
    if (!ok) return EXCEPTION_CONTINUE_SEARCH;
    regs_to_ctx(&r, c, with_xmm);
    c->Rip = next;
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* ──────────── verify_start: граница инструкции через .pdata ────────────
 * Сканер ловит сырые байты (0F A2 и т.п.); если они лежат внутри другой
 * инструкции (disp/imm), ud2-патч её ломает. Ходим length-декодером от
 * начала функции (RANGE из .pdata) до кандидата — точно совпали =
 * настоящая граница. Вне .pdata (JIT-память) — доверяем.                */

/* длина инструкции x86-64, 0 = не смогли декодировать */
static int insn_len64(const uint8_t *p, const uint8_t *end)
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
        else if (mod_ == 1) p += 1; \
        else if (mod_ == 2) p += 4; \
        if (p > end) return 0; \
    } \
} while (0)

    if (op == 0x0F) {
        if (p >= end) return 0;
        op = *p++;
        if (op == 0x38 || op == 0x3A) {
            if (p >= end) return 0;
            uint8_t op3 = *p++;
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
        if ((op >= 0x00 && op <= 0x3F) || (op >= 0x50 && op <= 0x5F) ||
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

static int tnp_verify_start(tnp_os_t *os, uintptr_t addr)
{
    (void)os;
    static uintptr_t v_lo, v_hi;          /* кеш последнего модуля */
    static uint8_t *v_base;

    uint8_t *mbase = NULL;
    if (v_base && addr >= v_lo && addr < v_hi) {
        mbase = v_base;
    } else {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,
                                               GetCurrentProcessId());
        if (snap == INVALID_HANDLE_VALUE) return 1;
        MODULEENTRY32W me;
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                uintptr_t b = (uintptr_t)me.modBaseAddr;
                if (addr >= b && addr < b + me.modBaseSize) {
                    mbase = me.modBaseAddr;
                    v_lo = b; v_hi = b + me.modBaseSize; v_base = mbase;
                    break;
                }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
        if (mbase == NULL) return 1;      /* JIT-память: не проверить */
    }

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)mbase;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(mbase + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (dd->VirtualAddress == 0 || dd->Size < 12) return 1;

    IMAGE_RUNTIME_FUNCTION_ENTRY *rf = (IMAGE_RUNTIME_FUNCTION_ENTRY *)
        (mbase + dd->VirtualAddress);
    DWORD n = dd->Size / 12;
    DWORD rva = (DWORD)(addr - (uintptr_t)mbase);
    /* бинарный поиск: последняя запись с BeginAddress <= rva */
    DWORD lo = 0, hi = n;
    while (lo < hi) {
        DWORD mid = (lo + hi) / 2;
        if (rf[mid].BeginAddress <= rva) lo = mid + 1; else hi = mid;
    }
    if (lo == 0) return 1;                /* не нашли — доверяем */
    rf += lo - 1;                         /* запись с Begin <= rva */
    if (rva >= rf->EndAddress) return 1;  /* дыра между функциями — доверяем */

    /* ход length-декодера от начала функции */
    uint8_t *p = mbase + rf->BeginAddress;
    uint8_t *fe = mbase + rf->EndAddress;
    while ((uintptr_t)p < addr) {
        int n = insn_len64(p, fe);
        if (n <= 0) return 1;
        /* декодер не смог (пробел покрытия) — доверяем сайту:
           доказанные FP-байты (disp/imm чужих инструкций) отбраковываются
           ниже по несовпадению, а здесь мы лишь не уверены          */
        p += n;
        if ((uintptr_t)p > addr) return 0;
        /* walk прошёл МИМО сайта → байты внутри чужой инструкции → FP */
        if ((uintptr_t)p - (uintptr_t)mbase - rf->BeginAddress > 0x10000)
            return 1;                     /* runaway — не уверен, доверяем */
    }
    /* фильтр jump-таблиц: линейный декод может «пройти» сквозь таблицу
       переходов (4-байтовые dword-смещения декодируются как инструкции).
       Таблица = много подряд идущих выровненных dword, похожих на
       смещения; в реальном коде такое почти не встречается.          */
    {
        IMAGE_NT_HEADERS *nt2 = (IMAGE_NT_HEADERS *)(mbase + dos->e_lfanew);
        DWORD imgsz = nt2->OptionalHeader.SizeOfImage;
        uintptr_t a4 = addr & ~(uintptr_t)3;
        int hits = 0, total = 0;
        for (int k = -4; k <= 6; k++) {
            uintptr_t q = a4 + (uintptr_t)k * 4;
            if (q < (uintptr_t)mbase ||
                q + 4 > (uintptr_t)mbase + imgsz) continue;
            __try {
                int32_t v = *(volatile int32_t *)q;
                total++;
                if (v != 0 && v > -(int32_t)imgsz && v < (int32_t)imgsz)
                    hits++;
            } __except (EXCEPTION_EXECUTE_HANDLER) { break; }
        }
        if (total >= 8 && hits >= 6) return 0;    /* таблица — не код */
    }
    return 1;                             /* точно совпали */
}

/* ──────────── скан загруженных модулей ────────────
 * v1: по умолчанию ТОЛЬКО образ приложения — патч ud2 в системных
 * DLL небезопасен (ложно-позитивные сайты в .text с данными/jump-
 * таблицами ломают ветвления: cmd.exe падал с прыжком в кучу).
 * PASS_TNP_SCAN_ALL=1 — старое поведение (все модули).              */
static void tnp_scan_all_modules(int eager_all)
{
    uint8_t *main_base = (uint8_t *)GetModuleHandleA(NULL);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)main_base;
    if (GetEnvironmentVariableA("PASS_TNP_SCAN_ALL", NULL, 0) == 0) {
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)
            (main_base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return;
        IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
        for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
            if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
            uint8_t *b = main_base + sec[i].VirtualAddress;
            tnp_scan_range(b, b + sec[i].Misc.VirtualSize);
        }
        return;
    }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            /* свой модуль не сканируем: иначе ud2 попадёт в
               __cpuidex эмулятора → рекурсия VEH → stack overflow */
            if ((HMODULE)(uintptr_t)me.modBaseAddr == tnp_self) continue;
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)me.modBaseAddr;
            if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)
                ((uint8_t *)me.modBaseAddr + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE) continue;
            IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
            for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
                if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
                uint8_t *b = (uint8_t *)me.modBaseAddr + sec[i].VirtualAddress;
                tnp_scan_range(b, b + sec[i].Misc.VirtualSize);
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    (void)eager_all;
}

/* ──────────── инжект в дочерние процессы ────────────
 * Адрес LoadLibraryA в ЦЕЛИ: база kernel32 цели + смещение
 * LoadLibraryA от нашей базы kernel32 (перенос через Toolhelp). */
static HMODULE tnp_k32 = NULL;
static FARPROC tnp_real_CreateProcessW = NULL;
static FARPROC tnp_real_CreateProcessA = NULL;

static void tnp_inject(HANDLE hproc);

static BOOL tnp_spawn(LPCSTR app1, LPCWSTR app2,
                      LPSTR cmdl1, LPWSTR cmdl2,
                      LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES tb,
                      BOOL inherit, DWORD flags, LPVOID env, const void *dir,
                      LPSTARTUPINFOA siA, LPSTARTUPINFOW siW,
                      LPPROCESS_INFORMATION pi)
{
    BOOL ok;
    STARTUPINFOA sa;
    STARTUPINFOW sw;
    if (tnp_logh != INVALID_HANDLE_VALUE) {
        char msg[192];
        _snprintf(msg, sizeof(msg) - 1, "SPAWN: ra=%p w=%d app=%ls cmd=%ls\r\n",
                  (void *)_ReturnAddress(), app2 ? 1 : 0,
                  app2 ? app2 : (const wchar_t *)app1,
                  cmdl2 ? cmdl2 : (const wchar_t *)cmdl1);
        msg[sizeof(msg) - 1] = 0;
        os_log(NULL, msg);
    }
    if (app2 || cmdl2) {
        if (siW) sw = *siW; else { memset(&sw, 0, sizeof(sw)); sw.cb = sizeof(sw); }
        ok = tnp_real_CreateProcessW != NULL
             ? ((BOOL (WINAPI *)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                  LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR,
                  LPSTARTUPINFOW, LPPROCESS_INFORMATION))
                tnp_real_CreateProcessW)(app2, cmdl2, pa, tb, inherit,
                                         flags | CREATE_SUSPENDED, env,
                                         (LPCWSTR)dir, &sw, pi)
             : CreateProcessW(app2, cmdl2, pa, tb, inherit,
                              flags | CREATE_SUSPENDED, env, dir, &sw, pi);
    } else {
        if (siA) sa = *siA; else { memset(&sa, 0, sizeof(sa)); sa.cb = sizeof(sa); }
        ok = tnp_real_CreateProcessA != NULL
             ? ((BOOL (WINAPI *)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
                  LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR,
                  LPSTARTUPINFOA, LPPROCESS_INFORMATION))
                tnp_real_CreateProcessA)(app1, cmdl1, pa, tb, inherit,
                                         flags | CREATE_SUSPENDED, env,
                                         (LPCSTR)dir, &sa, pi)
             : CreateProcessA(app1, cmdl1, pa, tb, inherit,
                              flags | CREATE_SUSPENDED, env, dir, &sa, pi);
    }
    if (ok && pi && pi->hProcess && pi->hThread) {
        tnp_inject(pi->hProcess);
        if (!(flags & CREATE_SUSPENDED)) ResumeThread(pi->hThread);
    }
    return ok;
}

static BOOL WINAPI tnp_CreateProcessW_hook(
    LPCWSTR a1, LPWSTR a2, LPSECURITY_ATTRIBUTES a3,
    LPSECURITY_ATTRIBUTES a4, BOOL inherit, DWORD flags,
    LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi)
{
    return tnp_spawn(NULL, a1, NULL, a2, a3, a4, inherit, flags, env, dir,
                     NULL, si, pi);
}
static BOOL WINAPI tnp_CreateProcessA_hook(
    LPCSTR a1, LPSTR a2, LPSECURITY_ATTRIBUTES a3,
    LPSECURITY_ATTRIBUTES a4, BOOL inherit, DWORD flags,
    LPVOID env, LPCSTR dir, LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi)
{
    return tnp_spawn(a1, NULL, a2, NULL, a3, a4, inherit, flags, env,
                     (LPCWSTR)(uintptr_t)dir, si, NULL, pi);
}

/* хук IAT обоих CreateProcess во всех модулях образа */
static void tnp_iat_hook(const char *name, FARPROC hook, FARPROC *save)
{
    HMODULE mod = GetModuleHandleA(NULL);
    uint8_t *base = (uint8_t *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)
        (base + nt->OptionalHeader.DataDirectory[1].VirtualAddress);
    if (nt->OptionalHeader.DataDirectory[1].VirtualAddress == 0) return;
    FARPROC cur = GetProcAddress(tnp_k32, name);
    for (; imp->Name; imp++) {
        IMAGE_THUNK_DATA *t = (IMAGE_THUNK_DATA *)(base + imp->FirstThunk);
        for (; t->u1.Function; t++) {
            FARPROC *slot = (FARPROC *)&t->u1.Function;
            if (*slot == cur) {
                DWORD oldp;
                if (VirtualProtect(slot, sizeof(FARPROC),
                                   PAGE_READWRITE, &oldp)) {
                    if (save && *save == NULL) *save = *slot;
                    *slot = hook;
                    VirtualProtect(slot, sizeof(FARPROC), oldp, &oldp);
                }
            }
        }
    }
}

static void tnp_inject(HANDLE hproc)
{
    char path[MAX_PATH];
    if (!GetModuleFileNameA(NULL, path, MAX_PATH)) return;

    /* база kernel32 в ЦЕЛИ (модули цели ещё загружены) */
    uintptr_t k32_target = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetProcessId(hproc));
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me;
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                if (_wcsicmp(me.szModule, L"kernel32.dll") == 0) {
                    k32_target = (uintptr_t)me.modBaseAddr;
                    break;
                }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }
    if (k32_target == 0) return;
    uintptr_t k32_local = (uintptr_t)tnp_k32;
    uintptr_t load = k32_target +
        ((uintptr_t)GetProcAddress(tnp_k32, "LoadLibraryA") - k32_local);

    SIZE_T len = lstrlenA(path) + 1;
    LPVOID rem = VirtualAllocEx(hproc, NULL, len, MEM_COMMIT, PAGE_READWRITE);
    if (rem == NULL) return;
    if (!WriteProcessMemory(hproc, rem, path, len, NULL)) {
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return;
    }
    HANDLE th = CreateRemoteThread(hproc, NULL, 0,
                                   (LPTHREAD_START_ROUTINE)load, rem, 0, NULL);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
}

/* ──────────── init / DllMain ──────────── */
static BOOL tnp_done = FALSE;

static void tnp_init(void)
{
    tnp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.eager_all = GetEnvironmentVariableA("PASS_TNP_EAGER", NULL, 0) > 0;
    cfg.patch_thresh = 1;
    cfg.stub_native = 1;
    {
        char buf[16];
        if (GetEnvironmentVariableA("PASS_TNP_THRESH", buf, sizeof(buf)) > 0)
            cfg.patch_thresh = atoi(buf);
        if (GetEnvironmentVariableA("PASS_TNP_NONATIVE", buf, sizeof(buf)) > 0)
            cfg.stub_native = !atoi(buf);
    }

    InitializeCriticalSection(&tnp_lock);
    pglock = CreateMutexA(NULL, FALSE, NULL);
    tnp_log_open();

    static tnp_os_t os;
    memset(&os, 0, sizeof(os));
    os.pool_alloc = os_pool_alloc;
    os.code_writable = os_code_writable;
    os.flush_icache = os_flush;
    os.verify_start = tnp_verify_start;
    os.lock = os_lock;
    os.unlock = os_unlock;
    os.log = (tnp_logh != INVALID_HANDLE_VALUE) ? os_log : NULL;
    tnp_core_init(&os, &cfg);

    AddVectoredExceptionHandler(1, tnp_veh);
    if (GetEnvironmentVariableA("PASS_TNP_NOSCAN", NULL, 0) == 0)
        tnp_scan_all_modules(cfg.eager_all);

    /* инжект в детей пока opt-in: IAT-хук CreateProcessW/A вызывает
       краш CreateProcessW в системе (kernelbase+0x68f2, rcx=3) —
       TODO v2: разобраться и включить по умолчанию */
    if (GetEnvironmentVariableA("PASS_TNP_CHILD", NULL, 0) > 0) {
        tnp_iat_hook("CreateProcessW", (FARPROC)tnp_CreateProcessW_hook,
                     &tnp_real_CreateProcessW);
        tnp_iat_hook("CreateProcessA", (FARPROC)tnp_CreateProcessA_hook,
                     &tnp_real_CreateProcessA);
    }
    if (tnp_logh != INVALID_HANDLE_VALUE) {
        char msg[128];
        const tnp_stat_t *st = tnp_stats();
        wsprintfA(msg, "TNP win: init ok, sites=%u\r\n", st->n_sites);
        os_log(&os, msg);
        wsprintfA(msg, "TNP: self=%p\r\n", (void *)tnp_self);
        os_log(&os, msg);
    }
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        if (tnp_done) return TRUE;
        tnp_done = TRUE;
        tnp_self = hinst;
        tnp_k32 = GetModuleHandleA("kernel32.dll");
        DisableThreadLibraryCalls(hinst);
        tnp_init();
    }
    return TRUE;
}
