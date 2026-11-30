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
    DWORD wr;
    EnterCriticalSection(&tnp_lock);
    WriteFile(tnp_logh, msg, (DWORD)lstrlenA(msg), &wr, NULL);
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
static void *os_pool_alloc(tnp_os_t *os, size_t size, uintptr_t near)
{
    (void)os;
    /* пул рядом с near: перебираем подсказки ±64МБ/±1ГБ */
    static const int64_t hints[] = { 0, 64ull << 20, -(64ull << 20),
                                     1ull << 30, -(1ull << 30) };
    for (unsigned i = 0; i < sizeof(hints) / sizeof(hints[0]); i++) {
        void *hint = (void *)((near + ((uintptr_t)hints[i] & 0xFFFFFFFFFFFF0000ull))
                              & ~0xFFFFull);
        void *p = VirtualAlloc(hint, size, MEM_COMMIT | MEM_RESERVE,
                               PAGE_EXECUTE_READWRITE);
        if (p == NULL) continue;
        uintptr_t a = (uintptr_t)p;
        uint64_t d = (a > near) ? a - near : near - a;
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
    (void)os; (void)len;
    uintptr_t page = (uintptr_t)addr & ~((uintptr_t)4096 - 1);
    WaitForSingleObject(pglock, INFINITE);
    pg_t *e = pg_find(page);
    if (on) {
        if (e != NULL && e->rw) { e->ref++; ReleaseMutex(pglock); return 1; }
        DWORD old;
        if (!VirtualProtect((void *)page, 4096,
                            PAGE_EXECUTE_READWRITE, &old)) {
            ReleaseMutex(pglock);
            return 0;
        }
        if (e != NULL) { e->page = page; e->prot = old; e->rw = 1; e->ref = 1; }
        ReleaseMutex(pglock);
        return 1;
    }
    if (e != NULL && e->rw && --e->ref <= 0) {
        DWORD old;
        VirtualProtect((void *)page, 4096, e->prot, &old);
        e->rw = 0; e->ref = 0;
    }
    ReleaseMutex(pglock);
    return 1;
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
static LONG NTAPI tnp_veh(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    uintptr_t pc;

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

    tnp_regs r;
    uint64_t next;
    int ok = 0;
    EnterCriticalSection(&tnp_lock);
    const tnp_insn *known = tnp_find_site(pc);
    int with_xmm = !tnp_form_is_gpr_only(known ? known->form : TNP_F_NONE);
    memset(&r, 0, sizeof(r));
    ctx_to_regs(&r, c, with_xmm);
    ok = tnp_trap(pc, &r, &next);
    LeaveCriticalSection(&tnp_lock);
    if (!ok) return EXCEPTION_CONTINUE_SEARCH;
    regs_to_ctx(&r, c, with_xmm);
    c->Rip = next;
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* ──────────── скан всех загруженных модулей ──────────── */
static void tnp_scan_all_modules(int eager_all)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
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
static HINSTANCE tnp_self = NULL;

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
    os.lock = os_lock;
    os.unlock = os_unlock;
    os.log = (tnp_logh != INVALID_HANDLE_VALUE) ? os_log : NULL;
    tnp_core_init(&os, &cfg);

    AddVectoredExceptionHandler(1, tnp_veh);
    tnp_scan_all_modules(cfg.eager_all);

    if (GetEnvironmentVariableA("PASS_TNP_NOCHILD", NULL, 0) == 0) {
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
