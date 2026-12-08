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
 *   PASS_TNP_SCAN_JIT=1 B-2052: перехват CPUID ВНЕ образа (JIT/
 *                      heap-регионы): init-скан MEM_PRIVATE+EXECUTE
 *                      (VirtualQuery), IAT-хуки VirtualAlloc/
 *                      VirtualAlloc2/VirtualProtect главного образа
 *                      (EXECUTE-коммит/защита → скан диапазона),
 *                      rescan на CPUID-ловушках и тике HANGWATCH.
 *                      Гипотеза B-2051: честный CPUID в куче даёт
 *                      смешанный feature-профиль → детлок bun 1.4.x.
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

/* ──────────── B-2052: SCAN_JIT — общие помощники ────────────
 * (скан/хуки — ниже, после таблицы модулей и tnp_iat_hook)      */
#define TNP_EXEC_PROT(p) \
    ((p) & (PAGE_EXECUTE | PAGE_EXECUTE_READ | \
            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))

static int tnp_scan_jit_mode = -1;
static int tnp_scan_jit_enabled(void)
{
    if (tnp_scan_jit_mode < 0)
        tnp_scan_jit_mode =
            (GetEnvironmentVariableA("PASS_TNP_SCAN_JIT", NULL, 0) > 0);
    return tnp_scan_jit_mode;
}

/* B-2055: выгрузка следа CPUID по тику HANGWATCH (PASS_TNP_CPUID_TRACE)
 * B-2057: выгрузка БЕЗУСЛОВНАЯ по тику (не только в тишине) — иначе
 * замедленные прогоны (PASS_TNP_CPUID_SPIN) не дампятся.             */
static int tnp_trace_drain_on = 1;   /* безусловная (B-2057)          */
static int tnp_trace_drain_enabled(void)
{
    return tnp_trace_drain_on;
}

/* диапазоны, которые JIT-скан не трогает: наш RWX-пул стабов —
 * иначе скан патчит/регистрирует сайты в СВОЕЙ генерируемой памяти
 * и гоняется с генерацией стабов из другого потока              */
typedef struct { uintptr_t lo, hi; } tnpskip_t;
static tnpskip_t tnp_jit_skip[64];
static int tnp_jit_skip_n;
static void tnp_jit_skip_add(uintptr_t lo, uintptr_t hi)
{
    if (tnp_jit_skip_n < (int)(sizeof(tnp_jit_skip) / sizeof(tnp_jit_skip[0]))) {
        tnp_jit_skip[tnp_jit_skip_n].lo = lo;
        tnp_jit_skip[tnp_jit_skip_n].hi = hi;
        tnp_jit_skip_n++;
    }
}
static int tnp_jit_skipped(uintptr_t lo, uintptr_t hi)
{
    for (int i = 0; i < tnp_jit_skip_n; i++)
        if (lo < tnp_jit_skip[i].hi && hi > tnp_jit_skip[i].lo) return 1;
    return 0;
}

/* маркер потока «идёт JIT-скан»: переходы EXECUTE, вызванные самим
 * сканом (code_writable → VirtualProtect), не порождают рекурсию */
static __declspec(thread) volatile int tnp_in_jit_scan;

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
        tnp_jit_skip_add((uintptr_t)p, (uintptr_t)p + size);   /* B-2052 */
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
static uint64_t os_now_ms(tnp_os_t *os) { (void)os; return (uint64_t)GetTickCount(); }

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

/* поток-маркер «идёт дамп HANGWATCH» (объявлен до VEH; см. секцию
 * HANGWATCH ниже): AV из чтений цели логируется короткой строкой   */
static __declspec(thread) volatile LONG tnp_hw_busy;

/* ── предвычисленная таблица модулей ──
 * VEH не должен звать функции с loader/heap-lock'ами (CreateToolhelp-
 * 32Snapshot) — исключение может прийти из кода под локом. Таблица
 * строится на init (и в стороже HANGWATCH), VEH — только lookup.  */
typedef struct { uintptr_t lo, hi; char name[48]; } tnpmod_t;
static tnpmod_t tnp_mods[96];
static int tnp_nmods;

static void tnp_build_module_table(void)
{
    tnp_nmods = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,
                                           GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (tnp_nmods >= (int)(sizeof(tnp_mods) / sizeof(tnp_mods[0])))
                break;
            tnpmod_t *m = &tnp_mods[tnp_nmods++];
            m->lo = (uintptr_t)me.modBaseAddr;
            m->hi = m->lo + me.modBaseSize;
            size_t i = 0;
            for (; i < sizeof(m->name) - 1 && me.szModule[i]; i++)
                m->name[i] = (char)me.szModule[i];
            m->name[i] = 0;
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
}

/* имя модуля + смещение для адреса (только lookup, без сисколлов) */
static const char *tnp_mod_of(uintptr_t addr, DWORD *off)
{
    *off = 0;
    for (int i = 0; i < tnp_nmods; i++)
        if (addr >= tnp_mods[i].lo && addr < tnp_mods[i].hi) {
            *off = (DWORD)(addr - tnp_mods[i].lo);
            return tnp_mods[i].name;
        }
    return "?";
}

/* ──────────── B-2052: JIT-скан (VirtualQuery walk) ────────────
 * Обходит диапазон [lo,hi) и сканирует tnp_scan_range'ом
 * КОММИТЧЕНЫЕ MEM_PRIVATE+EXECUTE регионы вне модулей и пула.
 * ЛОК НЕ БЕРЁТ — вызывающий обязан держать tnp_lock (VEH держит;
 * хуки/сторож берут сами; CRITICAL_SECTION реентерабелен).
 *
 * Триггеры (PASS_TNP_SCAN_JIT=1):
 *   init          — после скана модулей;
 *   VA/VP         — IAT-хуки VirtualAlloc/VirtualProtect главного
 *                   образа при переходе в EXECUTE (регионы, созданные
 *                   ПОСЛЕ init; RW→RX патчится ПОСЛЕ записи кода —
 *                   до первого исполнения);
 *   trap          — после каждой CPUID-ловушки (регионы, созданные
 *                   между сканами);
 *   hw            — тик HANGWATCH (страховка RWX-регионов, где код
 *                   дописывается ПОСЛЕ коммита: их CPUID, исполненные
 *                   до латания, остаются честными — ограничение
 *                   механизма, осознано в B-2052).                     */
static void tnp_scan_jit_span(uintptr_t lo, uintptr_t hi, const char *why)
{
    if (!tnp_scan_jit_enabled() || tnp_in_jit_scan) return;
    tnp_in_jit_scan = 1;
    uintptr_t a = lo & ~(uintptr_t)0xFFF;
    int nreg = 0, nsites = 0;
    while (a < hi) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)a, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        uintptr_t rlo = (uintptr_t)mbi.BaseAddress;
        uintptr_t rhi = rlo + mbi.RegionSize;
        if (rhi <= a) break;                  /* защита от зависания */
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
            TNP_EXEC_PROT(mbi.Protect) && !tnp_jit_skipped(rlo, rhi)) {
            DWORD moff = 0;
            if (tnp_mod_of(rlo, &moff)[0] == '?') {   /* вне образов */
                int n = tnp_scan_range((uint8_t *)rlo, (uint8_t *)rhi);
                if (n > 0) {
                    nreg++;
                    nsites += n;
                    if (tnp_logh != INVALID_HANDLE_VALUE) {
                        char msg[176];
                        _snprintf(msg, sizeof(msg) - 1,
                                  "TNP: JIT-скан(%s) [%p+%I64x): %d сайтов\r\n",
                                  why, (void *)rlo,
                                  (unsigned long long)(rhi - rlo), n);
                        msg[sizeof(msg) - 1] = 0;
                        os_log(NULL, msg);
                    }
                }
            }
        }
        a = rhi;
    }
    if (nreg > 0 && tnp_logh != INVALID_HANDLE_VALUE) {
        char msg[112];
        _snprintf(msg, sizeof(msg) - 1,
                  "TNP: JIT-скан(%s): регионов=%d всего сайтов=%d\r\n",
                  why, nreg, nsites);
        msg[sizeof(msg) - 1] = 0;
        os_log(NULL, msg);
    }
    tnp_in_jit_scan = 0;
}

/* ── диагностика #BP (B-2044: opencode 0x80000003 на запатченном
 * сайте — VEH выходил ДО лога depth, т.е. pc=Rip-1 не совпал или
 * *(pc)!=0xCC). Логируем полную фактуру: точный Rip, ExceptionAddress,
 * их расхождение и байты памяти [Rip-3 .. Rip+9] на момент ловушки
 * (покрывает [pc-2..pc+8] при стандартной семантике Rip=pc+1).   */
static void tnp_log_bp(CONTEXT *c, EXCEPTION_RECORD *er)
{
    if (tnp_logh == INVALID_HANDLE_VALUE) return;
    char msg[288];
    uintptr_t rip = (uintptr_t)c->Rip;
    int n = _snprintf(msg, sizeof(msg) - 1,
                      "BP-FACT: Rip=%p ExcAddr=%p delta=%ld bytes[%p..]:",
                      (void *)rip, er->ExceptionAddress,
                      (long)(rip - (uintptr_t)er->ExceptionAddress),
                      (void *)(rip - 3));
    if (n < 0) return;
    for (int i = -3; i <= 9 && n < (int)sizeof(msg) - 8; i++) {
        uint8_t b = 0;
        __try { b = *(volatile uint8_t *)(uintptr_t)(rip + i); }
        __except (EXCEPTION_EXECUTE_HANDLER) { break; }
        int k = _snprintf(msg + n, sizeof(msg) - n - 1, " %02X", b);
        if (k < 0) break;
        n += k;
    }
    if (n >= (int)sizeof(msg) - 3) n = (int)sizeof(msg) - 3;
    msg[n] = '\r'; msg[n + 1] = '\n'; msg[n + 2] = 0;
    os_log(NULL, msg);
}

static LONG NTAPI tnp_veh(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    uintptr_t pc;

    if (tnp_logh != INVALID_HANDLE_VALUE) {
        /* B-2046 п.3: AV из чтений HANGWATCH — короткая строка в
         * [HANGW]-формате (не VEH-ANY-дамп), обработка — локальным
         * __except в tnp_read_qword (продолжить поиск)             */
        if (er->ExceptionCode == 0xC0000005 && tnp_hw_busy) {
            char m2[112];
            _snprintf(m2, sizeof(m2) - 1,
                      "[HANGW] AV чтения памяти цели: addr=%p — скип страницы\r\n",
                      (er->NumberParameters >= 2)
                          ? (void *)(uintptr_t)er->ExceptionInformation[1]
                          : NULL);
            m2[sizeof(m2) - 1] = 0;
            os_log(NULL, m2);
            return EXCEPTION_CONTINUE_SEARCH;
        }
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
        /* B-2044: при #BP — полная фактура для разбора семантики Rip */
        if (er->ExceptionCode == EXCEPTION_BREAKPOINT)
            tnp_log_bp(c, er);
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
    else if (er->ExceptionCode == EXCEPTION_BREAKPOINT) {
        /* trap: стандартно Rip = pc+1, НО доставка без отладчика
         * (повторный вход после CONTINUE_EXECUTION, вход через CD 03,
         * чужой SEH) даёт расхождения — фактура B-2044. Разбор
         * кандидатов (Rip-1 / Rip / гонка E9-перехода) — в ядре.  */
        pc = 0;
        __try { pc = tnp_bp_site((uintptr_t)c->Rip); }
        __except (EXCEPTION_EXECUTE_HANDLER) { pc = 0; }
        if (pc == 0)
            return EXCEPTION_CONTINUE_SEARCH;  /* чужой брейкпоинт */
    }
    else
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
    /* B-2052: rescan JIT-регионов после CPUID-ловушки — регионы,
     * созданные/дописанные с прошлого скана, латуются до своих
     * первых исполнений, если те ещё впереди (гипотеза B-2051:
     * честный CPUID в куче — детлок bun 1.4.x). Форма берём из
     * таблицы ПОСЛЕ tnp_trap: сайт мог быть зарегистрирован
     * динамически (known == NULL на входе).                     */
    if (ok && tnp_scan_jit_enabled()) {
        const tnp_insn *s2 = tnp_find_site(pc);
        if (s2 != NULL && s2->form == TNP_F_CPUID)
            tnp_scan_jit_span(0, (uintptr_t)-1, "trap");
    }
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

/* length-декодер перенесён в tnp_core.c (tnp_insn_len) — единая
 * реализация с Linux-ригом .eh_frame. */

static int tnp_verify_start(tnp_os_t *os, uintptr_t addr)
{
    (void)os;
    static uintptr_t v_lo, v_hi;          /* кеш последнего модуля */
    static uint8_t *v_base;

    uint8_t *mbase = NULL;
    if (v_base && addr >= v_lo && addr < v_hi) {
        mbase = v_base;
    } else {
        /* B-2052: дешёвая проверка по таблице модулей ПЕРВЫМ делом:
           адрес вне всех образов — JIT-память → доверять сразу.
           Раньше каждый кандидат вне кеша уходил в Toolhelp-снапшот;
           под хуками VirtualAlloc/VirtualProtect (SCAN_JIT) сотни
           таких вызовов на скан — риск loader-lock и тормоза.      */
        DWORD jmoff = 0;
        if (tnp_nmods > 0 && tnp_mod_of(addr, &jmoff)[0] == '?') return 1;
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
        int n = tnp_insn_len(p, fe);
        if (n <= 0) return 0;
        /* декодер не смог (пробел покрытия) — ОТКАЗ сайту (раньше был
           trust → ud2 попадал в середину пары инструкций и ломал код:
           класс lea+bsr, SIB=F3 + REX 0F BD выглядит как lzcnt).
           Пропущенный сайт безопаснее: он либо естественно #UD, либо
           — в худшем случае — BSF-семантика на Penryn, локально.    */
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
    if (cur == NULL) return;      /* B-2052: не экспортируется — не хукать
                                   * (иначе NULL-слоты delay-import примут
                                   *  адрес хука) */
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

/* ──────────── B-2052: IAT-хуки переходов в EXECUTE ────────────
 * Ловят исполняемые регионы, созданные ПОСЛЕ init-скана. Хукается
 * IAT ТОЛЬКО главного образа (как CreateProcessW/A): пути JIT
 * bun (VirtualAlloc/VirtualProtect Zig/wtf) идут через его IAT.
 * Ограничения: вызовы из ntdll/KernelBase мимо IAT и из других
 * модулей не видны — их закрывают trap-rescan и тик HANGWATCH.  */
static FARPROC tnp_real_VirtualAlloc = NULL;
static FARPROC tnp_real_VirtualAlloc2 = NULL;
static FARPROC tnp_real_VirtualProtect = NULL;

static void tnp_scan_jit_hook_span(uintptr_t lo, uintptr_t hi, const char *why)
{
    EnterCriticalSection(&tnp_lock);
    tnp_scan_jit_span(lo, hi, why);
    LeaveCriticalSection(&tnp_lock);
}

static LPVOID WINAPI tnp_VirtualAlloc_hook(LPVOID addr, SIZE_T size,
                                           DWORD type, DWORD prot)
{
    LPVOID r = ((LPVOID (WINAPI *)(LPVOID, SIZE_T, DWORD, DWORD))
                tnp_real_VirtualAlloc)(addr, size, type, prot);
    if (r != NULL && (type & MEM_COMMIT) && TNP_EXEC_PROT(prot))
        tnp_scan_jit_hook_span((uintptr_t)r, (uintptr_t)r + size, "VA");
    return r;
}

static LPVOID WINAPI tnp_VirtualAlloc2_hook(HANDLE proc, LPVOID base,
                                            SIZE_T size, DWORD type,
                                            DWORD prot, void *parms,
                                            DWORD parmcount)
{
    LPVOID r = ((LPVOID (WINAPI *)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD,
                                   void *, DWORD))
                tnp_real_VirtualAlloc2)(proc, base, size, type, prot,
                                        parms, parmcount);
    if (r != NULL && proc == GetCurrentProcess() &&
        (type & MEM_COMMIT) && TNP_EXEC_PROT(prot))
        tnp_scan_jit_hook_span((uintptr_t)r, (uintptr_t)r + size, "VA2");
    return r;
}

static BOOL WINAPI tnp_VirtualProtect_hook(LPVOID addr, SIZE_T size,
                                           DWORD prot, PDWORD oldp)
{
    BOOL r = ((BOOL (WINAPI *)(LPVOID, SIZE_T, DWORD, PDWORD))
              tnp_real_VirtualProtect)(addr, size, prot, oldp);
    if (r && TNP_EXEC_PROT(prot))
        tnp_scan_jit_hook_span((uintptr_t)addr, (uintptr_t)addr + size, "VP");
    return r;
}

static void tnp_install_jit_hooks(void)
{
    if (!tnp_scan_jit_enabled() || tnp_k32 == NULL) return;
    tnp_iat_hook("VirtualAlloc", (FARPROC)tnp_VirtualAlloc_hook,
                 &tnp_real_VirtualAlloc);
    tnp_iat_hook("VirtualAlloc2", (FARPROC)tnp_VirtualAlloc2_hook,
                 &tnp_real_VirtualAlloc2);
    tnp_iat_hook("VirtualProtect", (FARPROC)tnp_VirtualProtect_hook,
                 &tnp_real_VirtualProtect);
    if (tnp_logh != INVALID_HANDLE_VALUE)
        os_log(NULL, "TNP: SCAN_JIT — хуки VA/VA2/VP установлены\r\n");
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


/* ──────────── HANGWATCH (TNP): сторож + дамп стеков потоков ────────────
 * bun под спуфом блокировался (B-2042) БЕЗ единого исключения — снимаем
 * стеки сами: раз в секунду сторож проверяет тик последней ловушки;
 * тишина дольше PASS_TNP_HANGSEC секунд → для каждого потока:
 * SuspendThread → GetThreadContext → pc + скан стека (64 КБ) на адреса
 * модулей → в лог как [HANGW]. PASS_TNP_NOHANGWATCH=1 — выключить.
 *
 * B-2046 п.3: собственный шум убран:
 *  - чтение чужой памяти — постранично, только COMMITTED-страницы
 *    (VirtualQuery, кеш последней страницы), при отказе — СКИП страницы
 *    (не break: над guard-строкой стека лежат валидные кадры);
 *  - AV из HANGWATCH не мусорит VEH-ANY: поток-маркер tnp_hw_busy,
 *    VEH пишет короткую [HANGW]-строку вместо полного дампа;
 *  - в дампе потока — и RAX (номер активного syscall в момент wait:
 *    в ntdll-заглушках номер лежит в RAX; сверка с таблицей Zw* по
 *    RVA — метод в TNP-REPORT).                                   */
static void tnp_hangwatch_log(const char *fmt, ...)
{
    if (tnp_logh == INVALID_HANDLE_VALUE) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = _snprintf(buf, sizeof(buf) - 1, "[%lu] ", (unsigned long)GetTickCount());
    if (n > 0 && n < (int)sizeof(buf))
        n += _vsnprintf(buf + n, sizeof(buf) - n - 1, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    buf[sizeof(buf) - 1] = 0;
    EnterCriticalSection(&tnp_lock);
    DWORD wr;
    WriteFile(tnp_logh, buf, (DWORD)n, &wr, NULL);
    LeaveCriticalSection(&tnp_lock);
}

/* страница валидна для чтения? (COMMITTED; кешируем последнюю) */
static int tnp_page_readable(uintptr_t page, uintptr_t *cached)
{
    if (page == *cached) return 1;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((LPCVOID)page, &mbi, sizeof(mbi)) == sizeof(mbi) &&
        (mbi.State & MEM_COMMIT) != 0 &&
        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0)
        { *cached = page; return 1; }
    return 0;
}

/* адрес читаемого qword: постранично, VirtualQuery + __try-страховка */
static int tnp_read_qword(uintptr_t a, uint64_t *out, uintptr_t *cached)
{
    if (!tnp_page_readable(a & ~(uintptr_t)0xFFF, cached)) return 0;
    __try { *out = *(volatile uint64_t *)a; return 1; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

static void tnp_dump_thread(DWORD tid, HANDLE th)
{
    CONTEXT c;
    memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(th, &c)) {
        tnp_hangwatch_log("[HANGW] tid=%lu: GetThreadContext отказ\r\n",
                          (unsigned long)tid);
        return;
    }
    DWORD pcoff = 0;
    const char *pcmod = tnp_mod_of((uintptr_t)c.Rip, &pcoff);
    /* RAX: в ntdll-заглушке syscall-номер ждёт в RAX — имя ожидающего
     * syscall без отладчика (сверка с таблицей Zw* по RVA)           */
    tnp_hangwatch_log("[HANGW] tid=%lu pc=%s+0x%lx rax=%I64x rsp=%p\r\n",
                      (unsigned long)tid, pcmod, (unsigned long)pcoff,
                      (unsigned long long)c.Rax,
                      (void *)(uintptr_t)c.Rsp);
    /* фьюкс/лок-аргументы: WaitOnAddress(RCX=addr,RDX=&cmp,R8=size,R9=to),
       SRW(RCX=PSRWLOCK): дамп памяти по RCX и RDX (значение слова лока) */
    tnp_hw_busy = 1;
    {
        uint64_t v1 = 0, v2 = 0;
        uintptr_t cp = 0;
        int r1 = tnp_read_qword((uintptr_t)c.Rcx, &v1, &cp);
        int r2 = tnp_read_qword((uintptr_t)c.Rdx, &v2, &cp);
        tnp_hangwatch_log("[HANGW] tid=%lu rcx=%I64x [rcx]=%I64x rdx=%I64x [rdx]=%I64x r8=%I64x\r\n",
                          (unsigned long)tid,
                          (unsigned long long)c.Rcx, r1 ? v1 : 0,
                          (unsigned long long)c.Rdx, r2 ? v2 : 0,
                          (unsigned long long)c.R8);
    }
    /* B-2056: mimalloc-контекст (разбор второй ИИ): per-thread структура
     * = RSI (динамический слот, слово 0x69b7680); поля +0x410/+0x418 =
     * указатели хипа; [tls+0x418]+0x558 = GPA SRW 0x6ac8170. Дамп RSI
     * и его хип-полей — виден владелец/состояние при детлоке.          */
    {
        uint64_t v0 = 0, v1 = 0, v2 = 0;
        uintptr_t cp = 0;
        tnp_hangwatch_log("[HANGW] tid=%lu rsi=%I64x rdi=%I64x rbx=%I64x r12=%I64x\r\n",
                          (unsigned long)tid,
                          (unsigned long long)c.Rsi, (unsigned long long)c.Rdi,
                          (unsigned long long)c.Rbx, (unsigned long long)c.R12);
        int r0 = tnp_read_qword((uintptr_t)c.Rsi + 0x410, &v0, &cp);
        int r1 = tnp_read_qword((uintptr_t)c.Rsi + 0x418, &v1, &cp);
        int r2 = tnp_read_qword((uintptr_t)c.Rsi + 0x420, &v2, &cp);
        tnp_hangwatch_log("[HANGW] tid=%lu [rsi+410]=%I64x [rsi+418]=%I64x [rsi+420]=%I64x ok=%d%d%d\r\n",
                          (unsigned long)tid,
                          r0 ? v0 : 0, r1 ? v1 : 0, r2 ? v2 : 0, r0, r1, r2);
    }
    /* B-2058: TEB-пробы потока (решающие по анализу второй ИИ,
     * scripts/b2058_АНАЛИЗ.md §0/§7):
     *  - TEB+0x1780 = TlsExpansionSlots; [exp+0x1FF8] = expansion[1023]
     *    (=raw TLS-индекс 1087) — «один qword решает всё» для fallback-
     *    модели мусорного theap; [exp+0x1FF0] = expansion[1022] (P1-
     *    патч читает его); NULL массив ⇒ фолбэк NULL ⇒ канал другой;
     *  - TEB+0x58 = массив static-TLS; [arr+0] = блок модуля-владельца
     *    индекса 0 (bun.exe vs pass_tnp.dll — канал смещённого индекса);
     *  - сам TEB потока — сверка с once-словом 0x6AC8168 (RVA+база):
     *    владелец process-init = remote-поток инжектора (§0) доказан,
     *    если once.tid не совпадает ни с одним живым TEB дампа.        */
    {
        typedef LONG (WINAPI *tnp_NtQIT_t)(HANDLE, LONG, PVOID, ULONG, PULONG);
        static tnp_NtQIT_t pNtQIT;
        if (pNtQIT == NULL) {
            HMODULE nt = GetModuleHandleA("ntdll.dll");
            if (nt != NULL)
                pNtQIT = (tnp_NtQIT_t)(void *)GetProcAddress(
                             nt, "NtQueryInformationThread");
        }
        if (pNtQIT != NULL) {
            /* THREAD_BASIC_INFORMATION (локально, без winternl.h):
             * x64: ExitStatus(LONG+pad) TebBaseAddress ClientId{2} ... */
            struct tnp_tbi_s {
                PVOID ExitStatus;
                PVOID TebBaseAddress;
                struct { PVOID UniqueProcess; PVOID UniqueThread; } ClientId;
                PVOID AffinityMask, Priority, BasePriority;
            } tbi;
            memset(&tbi, 0, sizeof(tbi));
            if (pNtQIT(th, 0 /* ThreadBasicInformation */,
                       &tbi, (ULONG)sizeof(tbi), NULL) == 0) {
                uintptr_t teb = (uintptr_t)tbi.TebBaseAddress;
                uint64_t exparr = 0, e1023 = 0, e1022 = 0, tlsarr = 0, tls0 = 0;
                uintptr_t cp = 0;
                int re = tnp_read_qword(teb + 0x1780, &exparr, &cp);
                if (re && exparr != 0) {
                    (void)tnp_read_qword((uintptr_t)exparr + 0x1FF8, &e1023, &cp);
                    (void)tnp_read_qword((uintptr_t)exparr + 0x1FF0, &e1022, &cp);
                }
                int rt = tnp_read_qword(teb + 0x58, &tlsarr, &cp);
                if (rt && tlsarr != 0)
                    (void)tnp_read_qword((uintptr_t)tlsarr, &tls0, &cp);
                tnp_hangwatch_log("[HANGW] tid=%lu teb=%I64x exp=%I64x e1023=%I64x e1022=%I64x tls0=%I64x\r\n",
                                  (unsigned long)tid,
                                  (unsigned long long)teb,
                                  re ? exparr : 0,
                                  (re && exparr != 0) ? e1023 : 0,
                                  (re && exparr != 0) ? e1022 : 0,
                                  (rt && tlsarr != 0) ? tls0 : 0);
            } else {
                tnp_hangwatch_log("[HANGW] tid=%lu NtQIT отказ\r\n",
                                  (unsigned long)tid);
            }
        }
    }
    tnp_hw_busy = 0;
    if (!c.Rsp) return;
    /* скан стека: адреса модулей = вероятные фреймы вызова;
       отказ чтения → СКИП страницы (выше guard-строки — валидные)   */
    tnp_hw_busy = 1;                     /* AV отсюда — не в VEH-ANY */
    char line[512];
    int n = _snprintf(line, sizeof(line) - 1, "[HANGW] tid=%lu stack:",
                      (unsigned long)tid);
    int shown = 0;
    uintptr_t cached_page = 0;
    for (uintptr_t q = (uintptr_t)c.Rsp & ~(uintptr_t)7;
         q + 8 <= (uintptr_t)c.Rsp + 0x10000 && n < (int)sizeof(line) - 40;
         q += 8) {
        uint64_t v;
        if (!tnp_read_qword(q, &v, &cached_page)) {
            q |= 0xFFF;                  /* перескок на след. страницу */
            continue;
        }
        DWORD o2 = 0;
        const char *m = tnp_mod_of((uintptr_t)v, &o2);
        if (m[0] != '?') {
            int k = _snprintf(line + n, sizeof(line) - n - 1,
                              " %s+%lx", m, (unsigned long)o2);
            if (k <= 0) break;
            n += k;
            if (++shown >= 24) break;
        }
    }
    tnp_hw_busy = 0;
    if (n > 0 && shown > 0) {
        line[n] = 0;
        tnp_hangwatch_log("%s\r\n", line);
    }
}

static DWORD WINAPI tnp_hangwatch(LPVOID arg)
{
    (void)arg;
    DWORD hangsec = 15;
    char buf[16];
    if (GetEnvironmentVariableA("PASS_TNP_HANGSEC", buf, sizeof(buf)) > 0)
        hangsec = (DWORD)atoi(buf);
    if (hangsec == 0) return 0;              /* выключен */
    int dumped_this_silence = 0;
    uint64_t prev_tick = tnp_last_trap_tick();
    uint32_t idx_last = 0;               /* B-2057: только НОВЫЕ записи за тик
                                     * (дрэн не потребляет кольцо; печать
                                     * перекрывающихся окон давала «сбросы
                                     * seq» в логе между тиками)         */
    for (;;) {
        Sleep(1000);
        /* B-2055/B-2057: выгрузка следа CPUID/xgetbv по тику —
         * безусловная (не только в тишине: спин-эксперименты должны
         * дампиться). Запись {leaf, sub, tid, pad} (B-2057: TID
         * разделяет 5 потоков фазы A; маркер-лист 0xF01D0 = xgetbv
         * (sub = XCR0.hi, pad = XCR0.lo). SEQ монотонный глобально. */
        if (tnp_trace_drain_enabled()) {
            uint32_t ents[256][4];
            uint32_t cnt = tnp_cpuid_trace_pos();
            uint32_t from = (idx_last < cnt) ? idx_last : cnt;
            uint32_t n = cnt - from;
            if (n > 256) { from = cnt - 256; n = 256; }
            if (n > 0) {
                n = tnp_cpuid_trace_drain(ents, n);
                DWORD tick = GetTickCount();
                for (uint32_t i = 0; i < n; i++)
                    tnp_hangwatch_log("[CPUIDX] seq=%lu tid=%lu tick=%lu leaf=%08x sub=%u pad=%08x\r\n",
                                      (unsigned long)(from + i),
                                      (unsigned long)ents[i][2],
                                      (unsigned long)tick,
                                      ents[i][0], ents[i][1], ents[i][3]);
                idx_last = from + n;
            }
        }
        /* B-2052: тик-скан JIT-регионов — страховка RWX-регионов,
         * где код дописывается ПОСЛЕ коммита (хуки VA/VP такой
         * переход не видят). Вне модулей/пула, tnp_lock держим.  */
        if (tnp_scan_jit_enabled()) {
            EnterCriticalSection(&tnp_lock);
            tnp_scan_jit_span(0, (uintptr_t)-1, "hw");
            LeaveCriticalSection(&tnp_lock);
        }
        uint64_t last = tnp_last_trap_tick();
        uint64_t now  = (uint64_t)GetTickCount();
        if (last != prev_tick) {          /* активность вернулась */
            prev_tick = last;
            dumped_this_silence = 0;
            continue;
        }
        if (dumped_this_silence) continue;      /* один дамп на эпизод тишины */
        if (now <= last || now - last < (uint64_t)hangsec * 1000ull) continue;
        dumped_this_silence = 1;
        tnp_hangwatch_log("[HANGW] == такт: ловушек нет %lu мс — дамп потоков\r\n",
                          (unsigned long)(now - last));
        tnp_build_module_table();            /* свежие модули для RVA */
        /* PASS_TNP_WATCH_RVA="rva1[,rva2..]" — дампа QWORD-ов главного
         * образа каждый такт тишины (эволюция слова мутекса/фьюкса
         * без отладчика; B-2050: слово GPA-мутекса bun 1.4.x)        */
        {
            char wr[128];
            if (GetEnvironmentVariableA("PASS_TNP_WATCH_RVA", wr, sizeof(wr)) > 0
                && tnp_nmods > 0) {
                uintptr_t base = tnp_mods[0].lo;   /* главный exe */
                char *p = wr;
                while (*p) {
                    unsigned long rva = strtoul(p, &p, 16);
                    uint64_t v = 0;
                    uintptr_t pg = 0;
                    if (tnp_read_qword(base + rva, &v, &pg))
                        tnp_hangwatch_log("[HANGW] WATCH rva=0x%lx -> 0x%I64x\r\n",
                                          rva, v);
                    else
                        tnp_hangwatch_log("[HANGW] WATCH rva=0x%lx -> UNREADABLE\r\n", rva);
                    if (*p == ',') p++; else break;
                }
            }
        }
        /* все потоки процесса */
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) continue;
        DWORD pid = GetCurrentProcessId();
        THREADENTRY32 te;
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID != pid) continue;
                DWORD me_tid = GetCurrentThreadId();
                if (te.th32ThreadID == me_tid) continue;
                HANDLE th = OpenThread(THREAD_SUSPEND_RESUME |
                                       THREAD_GET_CONTEXT |
                                       THREAD_QUERY_INFORMATION, FALSE,
                                       te.th32ThreadID);
                if (th == NULL) continue;
                DWORD susp = SuspendThread(th);
                if (susp != (DWORD)-1) {
                    tnp_dump_thread(te.th32ThreadID, th);
                    ResumeThread(th);
                }
                CloseHandle(th);
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
        /* сторож дампит каждый такт тишины — лог растёт, но hang-период
         * ограничен жизнью процесса; дальше решает оператор            */
    }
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
    os.now_ms = os_now_ms;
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
    tnp_build_module_table();            /* для VEH-лога без сисколлов */
    /* B-2052: SCAN_JIT — хуки переходов в EXECUTE + init-скан.
       Пул стабов уже мог появиться (скан модулей → трамплины) — он
       в skip-листе; init-скан идёт ПОСЛЕ build_module_table, чтобы
       tnp_mod_of отсекал образы без сисколлов.                  */
    tnp_install_jit_hooks();
    if (tnp_scan_jit_enabled()) {
        EnterCriticalSection(&tnp_lock);
        tnp_scan_jit_span(0, (uintptr_t)-1, "init");
        LeaveCriticalSection(&tnp_lock);
    }
    if (tnp_logh != INVALID_HANDLE_VALUE) {
        char msg[128];
        const tnp_stat_t *st = tnp_stats();
        wsprintfA(msg, "TNP win: init ok, sites=%u mods=%d scan_jit=%d\r\n",
                  st->n_sites, tnp_nmods, tnp_scan_jit_enabled());
        os_log(&os, msg);
        wsprintfA(msg, "TNP: self=%p\r\n", (void *)tnp_self);
        os_log(&os, msg);
    }
    /* HANGWATCH (off: PASS_TNP_NOHANGWATCH=1; период: PASS_TNP_HANGSEC) */
    if (GetEnvironmentVariableA("PASS_TNP_NOHANGWATCH", NULL, 0) == 0) {
        HANDLE hw = CreateThread(NULL, 0, tnp_hangwatch, NULL, 0, NULL);
        if (hw != NULL) CloseHandle(hw);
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
