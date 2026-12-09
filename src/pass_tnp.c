/* ============================================================
 * P.A.S.S. TNP вЂ” Windows-РѕР±РѕР»РѕС‡РєР° (РїСЂРѕРґР°РєС€РЅ СЂРµР¶РёРј trap-and-patch).
 * ------------------------------------------------------------
 * РўРѕРЅРєРёР№ СЃР»РѕР№ РЅР°Рґ РїРѕСЂС‚Р°С‚РёРІРЅС‹Рј СЏРґСЂРѕРј (src/tnp_core.c + tnp_stub.c):
 *  - VEH: #UD (РЅР°С€Рё ud2/РЅР°С‚СѓСЂР°Р»СЊРЅС‹Рµ) Рё #BP (int3-Р»Р°С‚РєРё);
 *  - CONTEXT в†” tnp_regs (РїРѕСЂСЏРґРѕРє Rax..R15 = РїРѕСЂСЏРґРєСѓ РєРѕРґРёСЂРѕРІРєРё);
 *  - eager-СЃРєР°РЅ Р’РЎР•РҐ Р·Р°РіСЂСѓР¶РµРЅРЅС‹С… РјРѕРґСѓР»РµР№ (CPUID/TZCNT/LZCNT
 *    РІСЃРµРіРґР°; РїСЂРѕС‡РµРµ вЂ” PASS_TNP_EAGER=1);
 *  - РёРЅР¶РµРєС‚ РІ РґРѕС‡РµСЂРЅРёРµ РїСЂРѕС†РµСЃСЃС‹: IAT-С…СѓРєРё CreateProcessW/A,
 *    Р°РґСЂРµСЃ LoadLibraryA РІС‹С‡РёСЃР»СЏРµС‚СЃСЏ РїРѕ Р±Р°Р·Рµ kernel32 Р¦Р•Р›РЇ;
 *  - РїСѓР»С‹ СЃС‚Р°Р±РѕРІ VirtualAlloc СЂСЏРґРѕРј СЃ РѕР±СЂР°Р·РѕРј (В±2 Р“Р‘ rel32).
 *
 * РљРѕРЅС„РёРіСѓСЂР°С†РёСЏ (РїРµСЂРµРјРµРЅРЅС‹Рµ РѕРєСЂСѓР¶РµРЅРёСЏ):
 *   PASS_TNP_EAGER=1   Р»Р°С‚Р°С‚СЊ РїСЂРµРІРµРЅС‚РёРІРЅРѕ РІСЃРµ С„РѕСЂРјС‹ (С‚РµСЃС‚ РЅР°
 *                      СЃРѕРІСЂРµРјРµРЅРЅРѕРј CPU; РЅР° Penryn РµСЃС‚РµСЃС‚РІРµРЅРЅС‹Рµ
 *                      Р»РѕРІСѓС€РєРё Рё 0 РїРѕ СѓРјРѕР»С‡Р°РЅРёСЋ)
 *   PASS_TNP_THRESH=N  Р»Р°С‚Р°С‚СЊ РїРѕСЃР»Рµ N СЃСЂР°Р±Р°С‚С‹РІР°РЅРёР№ (1)
 *   PASS_TNP_LOG=С„Р°Р№Р»  Р¶СѓСЂРЅР°Р»
 *   PASS_TNP_NOCHILD=1 РЅРµ РёРЅР¶РµРєС‚РёС‚СЊСЃСЏ РІ РґРµС‚РµР№
 *   PASS_TNP_SCAN_JIT=1 B-2052: РїРµСЂРµС…РІР°С‚ CPUID Р’РќР• РѕР±СЂР°Р·Р° (JIT/
 *                      heap-СЂРµРіРёРѕРЅС‹): init-СЃРєР°РЅ MEM_PRIVATE+EXECUTE
 *                      (VirtualQuery), IAT-С…СѓРєРё VirtualAlloc/
 *                      VirtualAlloc2/VirtualProtect РіР»Р°РІРЅРѕРіРѕ РѕР±СЂР°Р·Р°
 *                      (EXECUTE-РєРѕРјРјРёС‚/Р·Р°С‰РёС‚Р° в†’ СЃРєР°РЅ РґРёР°РїР°Р·РѕРЅР°),
 *                      rescan РЅР° CPUID-Р»РѕРІСѓС€РєР°С… Рё С‚РёРєРµ HANGWATCH.
 *                      Р“РёРїРѕС‚РµР·Р° B-2051: С‡РµСЃС‚РЅС‹Р№ CPUID РІ РєСѓС‡Рµ РґР°С‘С‚
 *                      СЃРјРµС€Р°РЅРЅС‹Р№ feature-РїСЂРѕС„РёР»СЊ в†’ РґРµС‚Р»РѕРє bun 1.4.x.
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

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ Р»РѕРі в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ */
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

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ B-2052: SCAN_JIT вЂ” РѕР±С‰РёРµ РїРѕРјРѕС‰РЅРёРєРё в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * (СЃРєР°РЅ/С…СѓРєРё вЂ” РЅРёР¶Рµ, РїРѕСЃР»Рµ С‚Р°Р±Р»РёС†С‹ РјРѕРґСѓР»РµР№ Рё tnp_iat_hook)      */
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

/* B-2055: РІС‹РіСЂСѓР·РєР° СЃР»РµРґР° CPUID РїРѕ С‚РёРєСѓ HANGWATCH (PASS_TNP_CPUID_TRACE)
 * B-2057: РІС‹РіСЂСѓР·РєР° Р‘Р•Р—РЈРЎР›РћР’РќРђРЇ РїРѕ С‚РёРєСѓ (РЅРµ С‚РѕР»СЊРєРѕ РІ С‚РёС€РёРЅРµ) вЂ” РёРЅР°С‡Рµ
 * Р·Р°РјРµРґР»РµРЅРЅС‹Рµ РїСЂРѕРіРѕРЅС‹ (PASS_TNP_CPUID_SPIN) РЅРµ РґР°РјРїСЏС‚СЃСЏ.             */
static int tnp_trace_drain_on = 1;   /* Р±РµР·СѓСЃР»РѕРІРЅР°СЏ (B-2057)          */
static int tnp_trace_drain_enabled(void)
{
    return tnp_trace_drain_on;
}

/* РґРёР°РїР°Р·РѕРЅС‹, РєРѕС‚РѕСЂС‹Рµ JIT-СЃРєР°РЅ РЅРµ С‚СЂРѕРіР°РµС‚: РЅР°С€ RWX-РїСѓР» СЃС‚Р°Р±РѕРІ вЂ”
 * РёРЅР°С‡Рµ СЃРєР°РЅ РїР°С‚С‡РёС‚/СЂРµРіРёСЃС‚СЂРёСЂСѓРµС‚ СЃР°Р№С‚С‹ РІ РЎР’РћР•Р™ РіРµРЅРµСЂРёСЂСѓРµРјРѕР№ РїР°РјСЏС‚Рё
 * Рё РіРѕРЅСЏРµС‚СЃСЏ СЃ РіРµРЅРµСЂР°С†РёРµР№ СЃС‚Р°Р±РѕРІ РёР· РґСЂСѓРіРѕРіРѕ РїРѕС‚РѕРєР°              */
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

/* РјР°СЂРєРµСЂ РїРѕС‚РѕРєР° В«РёРґС‘С‚ JIT-СЃРєР°РЅВ»: РїРµСЂРµС…РѕРґС‹ EXECUTE, РІС‹Р·РІР°РЅРЅС‹Рµ СЃР°РјРёРј
 * СЃРєР°РЅРѕРј (code_writable в†’ VirtualProtect), РЅРµ РїРѕСЂРѕР¶РґР°СЋС‚ СЂРµРєСѓСЂСЃРёСЋ */
static __declspec(thread) volatile int tnp_in_jit_scan;

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ РћРЎ-Р°РґР°РїС‚РµСЂ в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ */
static void *os_pool_alloc(tnp_os_t *os, size_t size, uintptr_t near_to)
{
    (void)os;
    /* РїСѓР» СЂСЏРґРѕРј СЃ near_to: РїРµСЂРµР±РёСЂР°РµРј РїРѕРґСЃРєР°Р·РєРё В±64РњР‘/В±1Р“Р‘ */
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

/* Р·Р°С‰РёС‚Р° СѓС‡Р°СЃС‚РєР° РєРѕРґР°: VirtualProtect СЃ Р·Р°РїРѕРјРёРЅР°РЅРёРµРј СЃС‚Р°СЂРѕР№ */
typedef struct { uintptr_t page; DWORD prot; int rw; int ref; } pg_t;
static pg_t pgcache[512];
static HANDLE pglock;

static pg_t *pg_find(uintptr_t page)
{
    for (unsigned i = 0; i < sizeof(pgcache) / sizeof(pgcache[0]); i++)
        if (pgcache[i].rw && pgcache[i].page == page) return &pgcache[i];
    for (unsigned i = 0; i < sizeof(pgcache) / sizeof(pgcache[0]); i++)
        if (!pgcache[i].rw) return &pgcache[i];
    return NULL;      /* РєРµС€ РїРѕР»РѕРЅ вЂ” СЂРµРґРєРёР№ СЃР»СѓС‡Р°Р№ */
}

static int os_code_writable(tnp_os_t *os, void *addr, size_t len, int on)
{
    (void)os;
    /* РґРёР°РїР°Р·РѕРЅ СЃС‚СЂР°РЅРёС†, РїРѕРєСЂС‹РІР°РµРјС‹С… [addr, addr+len): Р·Р°С‰РёС‚Р° РљРђР–Р”РћР™ вЂ”
       2-Р±Р°Р№С‚РѕРІС‹Р№ ud2 РјРѕР¶РµС‚ РїРµСЂРµСЃРµРєР°С‚СЊ РіСЂР°РЅРёС†Сѓ СЃС‚СЂР°РЅРёС†С‹ */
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

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ CONTEXT в†” tnp_regs в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * РџРѕСЂСЏРґРѕРє Rax..R15 РІ CONTEXT = РїРѕСЂСЏРґРєСѓ РєРѕРґРёСЂРѕРІРєРё 0..15.        */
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
        memcpy(r->xmm, &c->Xmm0, 16 * 16);   /* Xmm0..Xmm15 РїРѕРґСЂСЏРґ */
}

static void regs_to_ctx(tnp_regs *r, CONTEXT *c, int with_xmm)
{
    c->Rax = r->gpr[0];  c->Rcx = r->gpr[1];  c->Rdx = r->gpr[2];
    c->Rbx = r->gpr[3];                       /* rsp РЅРµ С‚СЂРѕРіР°РµРј */
    c->Rbp = r->gpr[5];  c->Rsi = r->gpr[6];  c->Rdi = r->gpr[7];
    c->R8 = r->gpr[8];   c->R9 = r->gpr[9];   c->R10 = r->gpr[10];
    c->R11 = r->gpr[11]; c->R12 = r->gpr[12]; c->R13 = r->gpr[13];
    c->R14 = r->gpr[14]; c->R15 = r->gpr[15];
    c->EFlags = (DWORD)r->flags;
    if (with_xmm)
        memcpy(&c->Xmm0, r->xmm, 16 * 16);
}

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ VEH в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ */
static HINSTANCE tnp_self = NULL;    /* Р±Р°Р·Р° pass_tnp.dll (РґР»СЏ СЃРєР°РЅР°) */

/* РїРѕС‚РѕРє-РјР°СЂРєРµСЂ В«РёРґС‘С‚ РґР°РјРї HANGWATCHВ» (РѕР±СЉСЏРІР»РµРЅ РґРѕ VEH; СЃРј. СЃРµРєС†РёСЋ
 * HANGWATCH РЅРёР¶Рµ): AV РёР· С‡С‚РµРЅРёР№ С†РµР»Рё Р»РѕРіРёСЂСѓРµС‚СЃСЏ РєРѕСЂРѕС‚РєРѕР№ СЃС‚СЂРѕРєРѕР№   */
static __declspec(thread) volatile LONG tnp_hw_busy;

/* в”Ђв”Ђ РїСЂРµРґРІС‹С‡РёСЃР»РµРЅРЅР°СЏ С‚Р°Р±Р»РёС†Р° РјРѕРґСѓР»РµР№ в”Ђв”Ђ
 * VEH РЅРµ РґРѕР»Р¶РµРЅ Р·РІР°С‚СЊ С„СѓРЅРєС†РёРё СЃ loader/heap-lock'Р°РјРё (CreateToolhelp-
 * 32Snapshot) вЂ” РёСЃРєР»СЋС‡РµРЅРёРµ РјРѕР¶РµС‚ РїСЂРёР№С‚Рё РёР· РєРѕРґР° РїРѕРґ Р»РѕРєРѕРј. РўР°Р±Р»РёС†Р°
 * СЃС‚СЂРѕРёС‚СЃСЏ РЅР° init (Рё РІ СЃС‚РѕСЂРѕР¶Рµ HANGWATCH), VEH вЂ” С‚РѕР»СЊРєРѕ lookup.  */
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

/* РёРјСЏ РјРѕРґСѓР»СЏ + СЃРјРµС‰РµРЅРёРµ РґР»СЏ Р°РґСЂРµСЃР° (С‚РѕР»СЊРєРѕ lookup, Р±РµР· СЃРёСЃРєРѕР»Р»РѕРІ) */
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

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ B-2052: JIT-СЃРєР°РЅ (VirtualQuery walk) в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * РћР±С…РѕРґРёС‚ РґРёР°РїР°Р·РѕРЅ [lo,hi) Рё СЃРєР°РЅРёСЂСѓРµС‚ tnp_scan_range'РѕРј
 * РљРћРњРњРРўР§Р•РќР«Р• MEM_PRIVATE+EXECUTE СЂРµРіРёРѕРЅС‹ РІРЅРµ РјРѕРґСѓР»РµР№ Рё РїСѓР»Р°.
 * Р›РћРљ РќР• Р‘Р•Р РЃРў вЂ” РІС‹Р·С‹РІР°СЋС‰РёР№ РѕР±СЏР·Р°РЅ РґРµСЂР¶Р°С‚СЊ tnp_lock (VEH РґРµСЂР¶РёС‚;
 * С…СѓРєРё/СЃС‚РѕСЂРѕР¶ Р±РµСЂСѓС‚ СЃР°РјРё; CRITICAL_SECTION СЂРµРµРЅС‚РµСЂР°Р±РµР»РµРЅ).
 *
 * РўСЂРёРіРіРµСЂС‹ (PASS_TNP_SCAN_JIT=1):
 *   init          вЂ” РїРѕСЃР»Рµ СЃРєР°РЅР° РјРѕРґСѓР»РµР№;
 *   VA/VP         вЂ” IAT-С…СѓРєРё VirtualAlloc/VirtualProtect РіР»Р°РІРЅРѕРіРѕ
 *                   РѕР±СЂР°Р·Р° РїСЂРё РїРµСЂРµС…РѕРґРµ РІ EXECUTE (СЂРµРіРёРѕРЅС‹, СЃРѕР·РґР°РЅРЅС‹Рµ
 *                   РџРћРЎР›Р• init; RWв†’RX РїР°С‚С‡РёС‚СЃСЏ РџРћРЎР›Р• Р·Р°РїРёСЃРё РєРѕРґР° вЂ”
 *                   РґРѕ РїРµСЂРІРѕРіРѕ РёСЃРїРѕР»РЅРµРЅРёСЏ);
 *   trap          вЂ” РїРѕСЃР»Рµ РєР°Р¶РґРѕР№ CPUID-Р»РѕРІСѓС€РєРё (СЂРµРіРёРѕРЅС‹, СЃРѕР·РґР°РЅРЅС‹Рµ
 *                   РјРµР¶РґСѓ СЃРєР°РЅР°РјРё);
 *   hw            вЂ” С‚РёРє HANGWATCH (СЃС‚СЂР°С…РѕРІРєР° RWX-СЂРµРіРёРѕРЅРѕРІ, РіРґРµ РєРѕРґ
 *                   РґРѕРїРёСЃС‹РІР°РµС‚СЃСЏ РџРћРЎР›Р• РєРѕРјРјРёС‚Р°: РёС… CPUID, РёСЃРїРѕР»РЅРµРЅРЅС‹Рµ
 *                   РґРѕ Р»Р°С‚Р°РЅРёСЏ, РѕСЃС‚Р°СЋС‚СЃСЏ С‡РµСЃС‚РЅС‹РјРё вЂ” РѕРіСЂР°РЅРёС‡РµРЅРёРµ
 *                   РјРµС…Р°РЅРёР·РјР°, РѕСЃРѕР·РЅР°РЅРѕ РІ B-2052).                     */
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
        if (rhi <= a) break;                  /* Р·Р°С‰РёС‚Р° РѕС‚ Р·Р°РІРёСЃР°РЅРёСЏ */
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
            TNP_EXEC_PROT(mbi.Protect) && !tnp_jit_skipped(rlo, rhi)) {
            DWORD moff = 0;
            if (tnp_mod_of(rlo, &moff)[0] == '?') {   /* РІРЅРµ РѕР±СЂР°Р·РѕРІ */
                int n = tnp_scan_range((uint8_t *)rlo, (uint8_t *)rhi);
                if (n > 0) {
                    nreg++;
                    nsites += n;
                    if (tnp_logh != INVALID_HANDLE_VALUE) {
                        char msg[176];
                        _snprintf(msg, sizeof(msg) - 1,
                                  "TNP: JIT-СЃРєР°РЅ(%s) [%p+%I64x): %d СЃР°Р№С‚РѕРІ\r\n",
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
                  "TNP: JIT-СЃРєР°РЅ(%s): СЂРµРіРёРѕРЅРѕРІ=%d РІСЃРµРіРѕ СЃР°Р№С‚РѕРІ=%d\r\n",
                  why, nreg, nsites);
        msg[sizeof(msg) - 1] = 0;
        os_log(NULL, msg);
    }
    tnp_in_jit_scan = 0;
}

/* в”Ђв”Ђ РґРёР°РіРЅРѕСЃС‚РёРєР° #BP (B-2044: opencode 0x80000003 РЅР° Р·Р°РїР°С‚С‡РµРЅРЅРѕРј
 * СЃР°Р№С‚Рµ вЂ” VEH РІС‹С…РѕРґРёР» Р”Рћ Р»РѕРіР° depth, С‚.Рµ. pc=Rip-1 РЅРµ СЃРѕРІРїР°Р» РёР»Рё
 * *(pc)!=0xCC). Р›РѕРіРёСЂСѓРµРј РїРѕР»РЅСѓСЋ С„Р°РєС‚СѓСЂСѓ: С‚РѕС‡РЅС‹Р№ Rip, ExceptionAddress,
 * РёС… СЂР°СЃС…РѕР¶РґРµРЅРёРµ Рё Р±Р°Р№С‚С‹ РїР°РјСЏС‚Рё [Rip-3 .. Rip+9] РЅР° РјРѕРјРµРЅС‚ Р»РѕРІСѓС€РєРё
 * (РїРѕРєСЂС‹РІР°РµС‚ [pc-2..pc+8] РїСЂРё СЃС‚Р°РЅРґР°СЂС‚РЅРѕР№ СЃРµРјР°РЅС‚РёРєРµ Rip=pc+1).   */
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
        /* B-2046 Рї.3: AV РёР· С‡С‚РµРЅРёР№ HANGWATCH вЂ” РєРѕСЂРѕС‚РєР°СЏ СЃС‚СЂРѕРєР° РІ
         * [HANGW]-С„РѕСЂРјР°С‚Рµ (РЅРµ VEH-ANY-РґР°РјРї), РѕР±СЂР°Р±РѕС‚РєР° вЂ” Р»РѕРєР°Р»СЊРЅС‹Рј
         * __except РІ tnp_read_qword (РїСЂРѕРґРѕР»Р¶РёС‚СЊ РїРѕРёСЃРє)             */
        if (er->ExceptionCode == 0xC0000005 && tnp_hw_busy) {
            char m2[112];
            _snprintf(m2, sizeof(m2) - 1,
                      "[HANGW] AV С‡С‚РµРЅРёСЏ РїР°РјСЏС‚Рё С†РµР»Рё: addr=%p вЂ” СЃРєРёРї СЃС‚СЂР°РЅРёС†С‹\r\n",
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
        /* B-2044: РїСЂРё #BP вЂ” РїРѕР»РЅР°СЏ С„Р°РєС‚СѓСЂР° РґР»СЏ СЂР°Р·Р±РѕСЂР° СЃРµРјР°РЅС‚РёРєРё Rip */
        if (er->ExceptionCode == EXCEPTION_BREAKPOINT)
            tnp_log_bp(c, er);
        /* С†РµРїРѕС‡РєР° РІС‹Р·РѕРІРѕРІ: РїРµСЂРІС‹Рµ 8 qword СЃС‚РµРєР°, СЂРµР·РѕР»РІ РІ mod+off */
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
        /* trap: СЃС‚Р°РЅРґР°СЂС‚РЅРѕ Rip = pc+1, РќРћ РґРѕСЃС‚Р°РІРєР° Р±РµР· РѕС‚Р»Р°РґС‡РёРєР°
         * (РїРѕРІС‚РѕСЂРЅС‹Р№ РІС…РѕРґ РїРѕСЃР»Рµ CONTINUE_EXECUTION, РІС…РѕРґ С‡РµСЂРµР· CD 03,
         * С‡СѓР¶РѕР№ SEH) РґР°С‘С‚ СЂР°СЃС…РѕР¶РґРµРЅРёСЏ вЂ” С„Р°РєС‚СѓСЂР° B-2044. Р Р°Р·Р±РѕСЂ
         * РєР°РЅРґРёРґР°С‚РѕРІ (Rip-1 / Rip / РіРѕРЅРєР° E9-РїРµСЂРµС…РѕРґР°) вЂ” РІ СЏРґСЂРµ.  */
        pc = 0;
        __try { pc = tnp_bp_site((uintptr_t)c->Rip); }
        __except (EXCEPTION_EXECUTE_HANDLER) { pc = 0; }
        if (pc == 0)
            return EXCEPTION_CONTINUE_SEARCH;  /* С‡СѓР¶РѕР№ Р±СЂРµР№РєРїРѕРёРЅС‚ */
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
    /* B-2052: rescan JIT-СЂРµРіРёРѕРЅРѕРІ РїРѕСЃР»Рµ CPUID-Р»РѕРІСѓС€РєРё вЂ” СЂРµРіРёРѕРЅС‹,
     * СЃРѕР·РґР°РЅРЅС‹Рµ/РґРѕРїРёСЃР°РЅРЅС‹Рµ СЃ РїСЂРѕС€Р»РѕРіРѕ СЃРєР°РЅР°, Р»Р°С‚СѓСЋС‚СЃСЏ РґРѕ СЃРІРѕРёС…
     * РїРµСЂРІС‹С… РёСЃРїРѕР»РЅРµРЅРёР№, РµСЃР»Рё С‚Рµ РµС‰С‘ РІРїРµСЂРµРґРё (РіРёРїРѕС‚РµР·Р° B-2051:
     * С‡РµСЃС‚РЅС‹Р№ CPUID РІ РєСѓС‡Рµ вЂ” РґРµС‚Р»РѕРє bun 1.4.x). Р¤РѕСЂРјР° Р±РµСЂС‘Рј РёР·
     * С‚Р°Р±Р»РёС†С‹ РџРћРЎР›Р• tnp_trap: СЃР°Р№С‚ РјРѕРі Р±С‹С‚СЊ Р·Р°СЂРµРіРёСЃС‚СЂРёСЂРѕРІР°РЅ
     * РґРёРЅР°РјРёС‡РµСЃРєРё (known == NULL РЅР° РІС…РѕРґРµ).                     */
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

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ verify_start: РіСЂР°РЅРёС†Р° РёРЅСЃС‚СЂСѓРєС†РёРё С‡РµСЂРµР· .pdata в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * РЎРєР°РЅРµСЂ Р»РѕРІРёС‚ СЃС‹СЂС‹Рµ Р±Р°Р№С‚С‹ (0F A2 Рё С‚.Рї.); РµСЃР»Рё РѕРЅРё Р»РµР¶Р°С‚ РІРЅСѓС‚СЂРё РґСЂСѓРіРѕР№
 * РёРЅСЃС‚СЂСѓРєС†РёРё (disp/imm), ud2-РїР°С‚С‡ РµС‘ Р»РѕРјР°РµС‚. РҐРѕРґРёРј length-РґРµРєРѕРґРµСЂРѕРј РѕС‚
 * РЅР°С‡Р°Р»Р° С„СѓРЅРєС†РёРё (RANGE РёР· .pdata) РґРѕ РєР°РЅРґРёРґР°С‚Р° вЂ” С‚РѕС‡РЅРѕ СЃРѕРІРїР°Р»Рё =
 * РЅР°СЃС‚РѕСЏС‰Р°СЏ РіСЂР°РЅРёС†Р°. Р’РЅРµ .pdata (JIT-РїР°РјСЏС‚СЊ) вЂ” РґРѕРІРµСЂСЏРµРј.                */

/* length-РґРµРєРѕРґРµСЂ РїРµСЂРµРЅРµСЃС‘РЅ РІ tnp_core.c (tnp_insn_len) вЂ” РµРґРёРЅР°СЏ
 * СЂРµР°Р»РёР·Р°С†РёСЏ СЃ Linux-СЂРёРіРѕРј .eh_frame. */

static int tnp_verify_start(tnp_os_t *os, uintptr_t addr)
{
    (void)os;
    static uintptr_t v_lo, v_hi;          /* РєРµС€ РїРѕСЃР»РµРґРЅРµРіРѕ РјРѕРґСѓР»СЏ */
    static uint8_t *v_base;

    uint8_t *mbase = NULL;
    if (v_base && addr >= v_lo && addr < v_hi) {
        mbase = v_base;
    } else {
        /* B-2052: РґРµС€С‘РІР°СЏ РїСЂРѕРІРµСЂРєР° РїРѕ С‚Р°Р±Р»РёС†Рµ РјРѕРґСѓР»РµР№ РџР•Р Р’Р«Рњ РґРµР»РѕРј:
           Р°РґСЂРµСЃ РІРЅРµ РІСЃРµС… РѕР±СЂР°Р·РѕРІ вЂ” JIT-РїР°РјСЏС‚СЊ в†’ РґРѕРІРµСЂСЏС‚СЊ СЃСЂР°Р·Сѓ.
           Р Р°РЅСЊС€Рµ РєР°Р¶РґС‹Р№ РєР°РЅРґРёРґР°С‚ РІРЅРµ РєРµС€Р° СѓС…РѕРґРёР» РІ Toolhelp-СЃРЅР°РїС€РѕС‚;
           РїРѕРґ С…СѓРєР°РјРё VirtualAlloc/VirtualProtect (SCAN_JIT) СЃРѕС‚РЅРё
           С‚Р°РєРёС… РІС‹Р·РѕРІРѕРІ РЅР° СЃРєР°РЅ вЂ” СЂРёСЃРє loader-lock Рё С‚РѕСЂРјРѕР·Р°.      */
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
        if (mbase == NULL) return 1;      /* JIT-РїР°РјСЏС‚СЊ: РЅРµ РїСЂРѕРІРµСЂРёС‚СЊ */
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
    /* Р±РёРЅР°СЂРЅС‹Р№ РїРѕРёСЃРє: РїРѕСЃР»РµРґРЅСЏСЏ Р·Р°РїРёСЃСЊ СЃ BeginAddress <= rva */
    DWORD lo = 0, hi = n;
    while (lo < hi) {
        DWORD mid = (lo + hi) / 2;
        if (rf[mid].BeginAddress <= rva) lo = mid + 1; else hi = mid;
    }
    if (lo == 0) return 1;                /* РЅРµ РЅР°С€Р»Рё вЂ” РґРѕРІРµСЂСЏРµРј */
    rf += lo - 1;                         /* Р·Р°РїРёСЃСЊ СЃ Begin <= rva */
    if (rva >= rf->EndAddress) return 1;  /* РґС‹СЂР° РјРµР¶РґСѓ С„СѓРЅРєС†РёСЏРјРё вЂ” РґРѕРІРµСЂСЏРµРј */

    /* С…РѕРґ length-РґРµРєРѕРґРµСЂР° РѕС‚ РЅР°С‡Р°Р»Р° С„СѓРЅРєС†РёРё */
    uint8_t *p = mbase + rf->BeginAddress;
    uint8_t *fe = mbase + rf->EndAddress;
    while ((uintptr_t)p < addr) {
        int n = tnp_insn_len(p, fe);
        if (n <= 0) return 0;
        /* РґРµРєРѕРґРµСЂ РЅРµ СЃРјРѕРі (РїСЂРѕР±РµР» РїРѕРєСЂС‹С‚РёСЏ) вЂ” РћРўРљРђР— СЃР°Р№С‚Сѓ (СЂР°РЅСЊС€Рµ Р±С‹Р»
           trust в†’ ud2 РїРѕРїР°РґР°Р» РІ СЃРµСЂРµРґРёРЅСѓ РїР°СЂС‹ РёРЅСЃС‚СЂСѓРєС†РёР№ Рё Р»РѕРјР°Р» РєРѕРґ:
           РєР»Р°СЃСЃ lea+bsr, SIB=F3 + REX 0F BD РІС‹РіР»СЏРґРёС‚ РєР°Рє lzcnt).
           РџСЂРѕРїСѓС‰РµРЅРЅС‹Р№ СЃР°Р№С‚ Р±РµР·РѕРїР°СЃРЅРµРµ: РѕРЅ Р»РёР±Рѕ РµСЃС‚РµСЃС‚РІРµРЅРЅРѕ #UD, Р»РёР±Рѕ
           вЂ” РІ С…СѓРґС€РµРј СЃР»СѓС‡Р°Рµ вЂ” BSF-СЃРµРјР°РЅС‚РёРєР° РЅР° Penryn, Р»РѕРєР°Р»СЊРЅРѕ.    */
        p += n;
        if ((uintptr_t)p > addr) return 0;
        /* walk РїСЂРѕС€С‘Р» РњРРњРћ СЃР°Р№С‚Р° в†’ Р±Р°Р№С‚С‹ РІРЅСѓС‚СЂРё С‡СѓР¶РѕР№ РёРЅСЃС‚СЂСѓРєС†РёРё в†’ FP */
        if ((uintptr_t)p - (uintptr_t)mbase - rf->BeginAddress > 0x10000)
            return 1;                     /* runaway вЂ” РЅРµ СѓРІРµСЂРµРЅ, РґРѕРІРµСЂСЏРµРј */
    }
    /* С„РёР»СЊС‚СЂ jump-С‚Р°Р±Р»РёС†: Р»РёРЅРµР№РЅС‹Р№ РґРµРєРѕРґ РјРѕР¶РµС‚ В«РїСЂРѕР№С‚РёВ» СЃРєРІРѕР·СЊ С‚Р°Р±Р»РёС†Сѓ
       РїРµСЂРµС…РѕРґРѕРІ (4-Р±Р°Р№С‚РѕРІС‹Рµ dword-СЃРјРµС‰РµРЅРёСЏ РґРµРєРѕРґРёСЂСѓСЋС‚СЃСЏ РєР°Рє РёРЅСЃС‚СЂСѓРєС†РёРё).
       РўР°Р±Р»РёС†Р° = РјРЅРѕРіРѕ РїРѕРґСЂСЏРґ РёРґСѓС‰РёС… РІС‹СЂРѕРІРЅРµРЅРЅС‹С… dword, РїРѕС…РѕР¶РёС… РЅР°
       СЃРјРµС‰РµРЅРёСЏ; РІ СЂРµР°Р»СЊРЅРѕРј РєРѕРґРµ С‚Р°РєРѕРµ РїРѕС‡С‚Рё РЅРµ РІСЃС‚СЂРµС‡Р°РµС‚СЃСЏ.          */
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
        if (total >= 8 && hits >= 6) return 0;    /* С‚Р°Р±Р»РёС†Р° вЂ” РЅРµ РєРѕРґ */
    }
    return 1;                             /* С‚РѕС‡РЅРѕ СЃРѕРІРїР°Р»Рё */
}

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ СЃРєР°РЅ Р·Р°РіСЂСѓР¶РµРЅРЅС‹С… РјРѕРґСѓР»РµР№ в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * v1: РїРѕ СѓРјРѕР»С‡Р°РЅРёСЋ РўРћР›Р¬РљРћ РѕР±СЂР°Р· РїСЂРёР»РѕР¶РµРЅРёСЏ вЂ” РїР°С‚С‡ ud2 РІ СЃРёСЃС‚РµРјРЅС‹С…
 * DLL РЅРµР±РµР·РѕРїР°СЃРµРЅ (Р»РѕР¶РЅРѕ-РїРѕР·РёС‚РёРІРЅС‹Рµ СЃР°Р№С‚С‹ РІ .text СЃ РґР°РЅРЅС‹РјРё/jump-
 * С‚Р°Р±Р»РёС†Р°РјРё Р»РѕРјР°СЋС‚ РІРµС‚РІР»РµРЅРёСЏ: cmd.exe РїР°РґР°Р» СЃ РїСЂС‹Р¶РєРѕРј РІ РєСѓС‡Сѓ).
 * PASS_TNP_SCAN_ALL=1 вЂ” СЃС‚Р°СЂРѕРµ РїРѕРІРµРґРµРЅРёРµ (РІСЃРµ РјРѕРґСѓР»Рё).              */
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
            /* СЃРІРѕР№ РјРѕРґСѓР»СЊ РЅРµ СЃРєР°РЅРёСЂСѓРµРј: РёРЅР°С‡Рµ ud2 РїРѕРїР°РґС‘С‚ РІ
               __cpuidex СЌРјСѓР»СЏС‚РѕСЂР° в†’ СЂРµРєСѓСЂСЃРёСЏ VEH в†’ stack overflow */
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

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ РёРЅР¶РµРєС‚ РІ РґРѕС‡РµСЂРЅРёРµ РїСЂРѕС†РµСЃСЃС‹ в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * РђРґСЂРµСЃ LoadLibraryA РІ Р¦Р•Р›Р: Р±Р°Р·Р° kernel32 С†РµР»Рё + СЃРјРµС‰РµРЅРёРµ
 * LoadLibraryA РѕС‚ РЅР°С€РµР№ Р±Р°Р·С‹ kernel32 (РїРµСЂРµРЅРѕСЃ С‡РµСЂРµР· Toolhelp). */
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

/* С…СѓРє IAT РѕР±РѕРёС… CreateProcess РІРѕ РІСЃРµС… РјРѕРґСѓР»СЏС… РѕР±СЂР°Р·Р° */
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
    if (cur == NULL) return;      /* B-2052: РЅРµ СЌРєСЃРїРѕСЂС‚РёСЂСѓРµС‚СЃСЏ вЂ” РЅРµ С…СѓРєР°С‚СЊ
                                   * (РёРЅР°С‡Рµ NULL-СЃР»РѕС‚С‹ delay-import РїСЂРёРјСѓС‚
                                   *  Р°РґСЂРµСЃ С…СѓРєР°) */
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

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ B-2052: IAT-С…СѓРєРё РїРµСЂРµС…РѕРґРѕРІ РІ EXECUTE в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * Р›РѕРІСЏС‚ РёСЃРїРѕР»РЅСЏРµРјС‹Рµ СЂРµРіРёРѕРЅС‹, СЃРѕР·РґР°РЅРЅС‹Рµ РџРћРЎР›Р• init-СЃРєР°РЅР°. РҐСѓРєР°РµС‚СЃСЏ
 * IAT РўРћР›Р¬РљРћ РіР»Р°РІРЅРѕРіРѕ РѕР±СЂР°Р·Р° (РєР°Рє CreateProcessW/A): РїСѓС‚Рё JIT
 * bun (VirtualAlloc/VirtualProtect Zig/wtf) РёРґСѓС‚ С‡РµСЂРµР· РµРіРѕ IAT.
 * РћРіСЂР°РЅРёС‡РµРЅРёСЏ: РІС‹Р·РѕРІС‹ РёР· ntdll/KernelBase РјРёРјРѕ IAT Рё РёР· РґСЂСѓРіРёС…
 * РјРѕРґСѓР»РµР№ РЅРµ РІРёРґРЅС‹ вЂ” РёС… Р·Р°РєСЂС‹РІР°СЋС‚ trap-rescan Рё С‚РёРє HANGWATCH.  */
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
        os_log(NULL, "TNP: SCAN_JIT вЂ” С…СѓРєРё VA/VA2/VP СѓСЃС‚Р°РЅРѕРІР»РµРЅС‹\r\n");
}

static void tnp_inject(HANDLE hproc)
{
    char path[MAX_PATH];
    if (!GetModuleFileNameA(NULL, path, MAX_PATH)) return;

    /* Р±Р°Р·Р° kernel32 РІ Р¦Р•Р›Р (РјРѕРґСѓР»Рё С†РµР»Рё РµС‰С‘ Р·Р°РіСЂСѓР¶РµРЅС‹) */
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


/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ HANGWATCH (TNP): СЃС‚РѕСЂРѕР¶ + РґР°РјРї СЃС‚РµРєРѕРІ РїРѕС‚РѕРєРѕРІ в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * bun РїРѕРґ СЃРїСѓС„РѕРј Р±Р»РѕРєРёСЂРѕРІР°Р»СЃСЏ (B-2042) Р‘Р•Р— РµРґРёРЅРѕРіРѕ РёСЃРєР»СЋС‡РµРЅРёСЏ вЂ” СЃРЅРёРјР°РµРј
 * СЃС‚РµРєРё СЃР°РјРё: СЂР°Р· РІ СЃРµРєСѓРЅРґСѓ СЃС‚РѕСЂРѕР¶ РїСЂРѕРІРµСЂСЏРµС‚ С‚РёРє РїРѕСЃР»РµРґРЅРµР№ Р»РѕРІСѓС€РєРё;
 * С‚РёС€РёРЅР° РґРѕР»СЊС€Рµ PASS_TNP_HANGSEC СЃРµРєСѓРЅРґ в†’ РґР»СЏ РєР°Р¶РґРѕРіРѕ РїРѕС‚РѕРєР°:
 * SuspendThread в†’ GetThreadContext в†’ pc + СЃРєР°РЅ СЃС‚РµРєР° (64 РљР‘) РЅР° Р°РґСЂРµСЃР°
 * РјРѕРґСѓР»РµР№ в†’ РІ Р»РѕРі РєР°Рє [HANGW]. PASS_TNP_NOHANGWATCH=1 вЂ” РІС‹РєР»СЋС‡РёС‚СЊ.
 *
 * B-2046 Рї.3: СЃРѕР±СЃС‚РІРµРЅРЅС‹Р№ С€СѓРј СѓР±СЂР°РЅ:
 *  - С‡С‚РµРЅРёРµ С‡СѓР¶РѕР№ РїР°РјСЏС‚Рё вЂ” РїРѕСЃС‚СЂР°РЅРёС‡РЅРѕ, С‚РѕР»СЊРєРѕ COMMITTED-СЃС‚СЂР°РЅРёС†С‹
 *    (VirtualQuery, РєРµС€ РїРѕСЃР»РµРґРЅРµР№ СЃС‚СЂР°РЅРёС†С‹), РїСЂРё РѕС‚РєР°Р·Рµ вЂ” РЎРљРРџ СЃС‚СЂР°РЅРёС†С‹
 *    (РЅРµ break: РЅР°Рґ guard-СЃС‚СЂРѕРєРѕР№ СЃС‚РµРєР° Р»РµР¶Р°С‚ РІР°Р»РёРґРЅС‹Рµ РєР°РґСЂС‹);
 *  - AV РёР· HANGWATCH РЅРµ РјСѓСЃРѕСЂРёС‚ VEH-ANY: РїРѕС‚РѕРє-РјР°СЂРєРµСЂ tnp_hw_busy,
 *    VEH РїРёС€РµС‚ РєРѕСЂРѕС‚РєСѓСЋ [HANGW]-СЃС‚СЂРѕРєСѓ РІРјРµСЃС‚Рѕ РїРѕР»РЅРѕРіРѕ РґР°РјРїР°;
 *  - РІ РґР°РјРїРµ РїРѕС‚РѕРєР° вЂ” Рё RAX (РЅРѕРјРµСЂ Р°РєС‚РёРІРЅРѕРіРѕ syscall РІ РјРѕРјРµРЅС‚ wait:
 *    РІ ntdll-Р·Р°РіР»СѓС€РєР°С… РЅРѕРјРµСЂ Р»РµР¶РёС‚ РІ RAX; СЃРІРµСЂРєР° СЃ С‚Р°Р±Р»РёС†РµР№ Zw* РїРѕ
 *    RVA вЂ” РјРµС‚РѕРґ РІ TNP-REPORT).                                   */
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

/* СЃС‚СЂР°РЅРёС†Р° РІР°Р»РёРґРЅР° РґР»СЏ С‡С‚РµРЅРёСЏ? (COMMITTED; РєРµС€РёСЂСѓРµРј РїРѕСЃР»РµРґРЅСЋСЋ) */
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

/* Р°РґСЂРµСЃ С‡РёС‚Р°РµРјРѕРіРѕ qword: РїРѕСЃС‚СЂР°РЅРёС‡РЅРѕ, VirtualQuery + __try-СЃС‚СЂР°С…РѕРІРєР° */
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
        tnp_hangwatch_log("[HANGW] tid=%lu: GetThreadContext РѕС‚РєР°Р·\r\n",
                          (unsigned long)tid);
        return;
    }
    DWORD pcoff = 0;
    const char *pcmod = tnp_mod_of((uintptr_t)c.Rip, &pcoff);
    /* RAX: РІ ntdll-Р·Р°РіР»СѓС€РєРµ syscall-РЅРѕРјРµСЂ Р¶РґС‘С‚ РІ RAX вЂ” РёРјСЏ РѕР¶РёРґР°СЋС‰РµРіРѕ
     * syscall Р±РµР· РѕС‚Р»Р°РґС‡РёРєР° (СЃРІРµСЂРєР° СЃ С‚Р°Р±Р»РёС†РµР№ Zw* РїРѕ RVA)           */
    tnp_hangwatch_log("[HANGW] tid=%lu pc=%s+0x%lx rax=%I64x rsp=%p\r\n",
                      (unsigned long)tid, pcmod, (unsigned long)pcoff,
                      (unsigned long long)c.Rax,
                      (void *)(uintptr_t)c.Rsp);
    /* С„СЊСЋРєСЃ/Р»РѕРє-Р°СЂРіСѓРјРµРЅС‚С‹: WaitOnAddress(RCX=addr,RDX=&cmp,R8=size,R9=to),
       SRW(RCX=PSRWLOCK): РґР°РјРї РїР°РјСЏС‚Рё РїРѕ RCX Рё RDX (Р·РЅР°С‡РµРЅРёРµ СЃР»РѕРІР° Р»РѕРєР°) */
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
    /* B-2056: mimalloc-РєРѕРЅС‚РµРєСЃС‚ (СЂР°Р·Р±РѕСЂ РІС‚РѕСЂРѕР№ РР): per-thread СЃС‚СЂСѓРєС‚СѓСЂР°
     * = RSI (РґРёРЅР°РјРёС‡РµСЃРєРёР№ СЃР»РѕС‚, СЃР»РѕРІРѕ 0x69b7680); РїРѕР»СЏ +0x410/+0x418 =
     * СѓРєР°Р·Р°С‚РµР»Рё С…РёРїР°; [tls+0x418]+0x558 = GPA SRW 0x6ac8170. Р”Р°РјРї RSI
     * Рё РµРіРѕ С…РёРї-РїРѕР»РµР№ вЂ” РІРёРґРµРЅ РІР»Р°РґРµР»РµС†/СЃРѕСЃС‚РѕСЏРЅРёРµ РїСЂРё РґРµС‚Р»РѕРєРµ.          */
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
    /* B-2058: TEB-РїСЂРѕР±С‹ РїРѕС‚РѕРєР° (СЂРµС€Р°СЋС‰РёРµ РїРѕ Р°РЅР°Р»РёР·Сѓ РІС‚РѕСЂРѕР№ РР,
     * scripts/b2058_РђРќРђР›РР—.md В§0/В§7):
     *  - TEB+0x1780 = TlsExpansionSlots; [exp+0x1FF8] = expansion[1023]
     *    (=raw TLS-РёРЅРґРµРєСЃ 1087) вЂ” В«РѕРґРёРЅ qword СЂРµС€Р°РµС‚ РІСЃС‘В» РґР»СЏ fallback-
     *    РјРѕРґРµР»Рё РјСѓСЃРѕСЂРЅРѕРіРѕ theap; [exp+0x1FF0] = expansion[1022] (P1-
     *    РїР°С‚С‡ С‡РёС‚Р°РµС‚ РµРіРѕ); NULL РјР°СЃСЃРёРІ в‡’ С„РѕР»Р±СЌРє NULL в‡’ РєР°РЅР°Р» РґСЂСѓРіРѕР№;
     *  - TEB+0x58 = РјР°СЃСЃРёРІ static-TLS; [arr+0] = Р±Р»РѕРє РјРѕРґСѓР»СЏ-РІР»Р°РґРµР»СЊС†Р°
     *    РёРЅРґРµРєСЃР° 0 (bun.exe vs pass_tnp.dll вЂ” РєР°РЅР°Р» СЃРјРµС‰С‘РЅРЅРѕРіРѕ РёРЅРґРµРєСЃР°);
     *  - СЃР°Рј TEB РїРѕС‚РѕРєР° вЂ” СЃРІРµСЂРєР° СЃ once-СЃР»РѕРІРѕРј 0x6AC8168 (RVA+Р±Р°Р·Р°):
     *    РІР»Р°РґРµР»РµС† process-init = remote-РїРѕС‚РѕРє РёРЅР¶РµРєС‚РѕСЂР° (В§0) РґРѕРєР°Р·Р°РЅ,
     *    РµСЃР»Рё once.tid РЅРµ СЃРѕРІРїР°РґР°РµС‚ РЅРё СЃ РѕРґРЅРёРј Р¶РёРІС‹Рј TEB РґР°РјРїР°.        */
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
            /* THREAD_BASIC_INFORMATION (Р»РѕРєР°Р»СЊРЅРѕ, Р±РµР· winternl.h):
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
                tnp_hangwatch_log("[HANGW] tid=%lu NtQIT РѕС‚РєР°Р·\r\n",
                                  (unsigned long)tid);
            }
        }
    }
    tnp_hw_busy = 0;
    if (!c.Rsp) return;
    /* СЃРєР°РЅ СЃС‚РµРєР°: Р°РґСЂРµСЃР° РјРѕРґСѓР»РµР№ = РІРµСЂРѕСЏС‚РЅС‹Рµ С„СЂРµР№РјС‹ РІС‹Р·РѕРІР°;
       РѕС‚РєР°Р· С‡С‚РµРЅРёСЏ в†’ РЎРљРРџ СЃС‚СЂР°РЅРёС†С‹ (РІС‹С€Рµ guard-СЃС‚СЂРѕРєРё вЂ” РІР°Р»РёРґРЅС‹Рµ)   */
    tnp_hw_busy = 1;                     /* AV РѕС‚СЃСЋРґР° вЂ” РЅРµ РІ VEH-ANY */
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
            q |= 0xFFF;                  /* РїРµСЂРµСЃРєРѕРє РЅР° СЃР»РµРґ. СЃС‚СЂР°РЅРёС†Сѓ */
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
    if (hangsec == 0) return 0;              /* РІС‹РєР»СЋС‡РµРЅ */
    int dumped_this_silence = 0;
    uint64_t prev_tick = tnp_last_trap_tick();
    uint32_t idx_last = 0;               /* B-2057: С‚РѕР»СЊРєРѕ РќРћР’Р«Р• Р·Р°РїРёСЃРё Р·Р° С‚РёРє
                                     * (РґСЂСЌРЅ РЅРµ РїРѕС‚СЂРµР±Р»СЏРµС‚ РєРѕР»СЊС†Рѕ; РїРµС‡Р°С‚СЊ
                                     * РїРµСЂРµРєСЂС‹РІР°СЋС‰РёС…СЃСЏ РѕРєРѕРЅ РґР°РІР°Р»Р° В«СЃР±СЂРѕСЃС‹
                                     * seqВ» РІ Р»РѕРіРµ РјРµР¶РґСѓ С‚РёРєР°РјРё)         */
    for (;;) {
        Sleep(1000);
        /* B-2055/B-2057: РІС‹РіСЂСѓР·РєР° СЃР»РµРґР° CPUID/xgetbv РїРѕ С‚РёРєСѓ вЂ”
         * Р±РµР·СѓСЃР»РѕРІРЅР°СЏ (РЅРµ С‚РѕР»СЊРєРѕ РІ С‚РёС€РёРЅРµ: СЃРїРёРЅ-СЌРєСЃРїРµСЂРёРјРµРЅС‚С‹ РґРѕР»Р¶РЅС‹
         * РґР°РјРїРёС‚СЊСЃСЏ). Р—Р°РїРёСЃСЊ {leaf, sub, tid, pad} (B-2057: TID
         * СЂР°Р·РґРµР»СЏРµС‚ 5 РїРѕС‚РѕРєРѕРІ С„Р°Р·С‹ A; РјР°СЂРєРµСЂ-Р»РёСЃС‚ 0xF01D0 = xgetbv
         * (sub = XCR0.hi, pad = XCR0.lo). SEQ РјРѕРЅРѕС‚РѕРЅРЅС‹Р№ РіР»РѕР±Р°Р»СЊРЅРѕ. */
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
        /* B-2052: С‚РёРє-СЃРєР°РЅ JIT-СЂРµРіРёРѕРЅРѕРІ вЂ” СЃС‚СЂР°С…РѕРІРєР° RWX-СЂРµРіРёРѕРЅРѕРІ,
         * РіРґРµ РєРѕРґ РґРѕРїРёСЃС‹РІР°РµС‚СЃСЏ РџРћРЎР›Р• РєРѕРјРјРёС‚Р° (С…СѓРєРё VA/VP С‚Р°РєРѕР№
         * РїРµСЂРµС…РѕРґ РЅРµ РІРёРґСЏС‚). Р’РЅРµ РјРѕРґСѓР»РµР№/РїСѓР»Р°, tnp_lock РґРµСЂР¶РёРј.  */
        if (tnp_scan_jit_enabled()) {
            EnterCriticalSection(&tnp_lock);
            tnp_scan_jit_span(0, (uintptr_t)-1, "hw");
            LeaveCriticalSection(&tnp_lock);
        }
        uint64_t last = tnp_last_trap_tick();
        uint64_t now  = (uint64_t)GetTickCount();
        if (last != prev_tick) {          /* Р°РєС‚РёРІРЅРѕСЃС‚СЊ РІРµСЂРЅСѓР»Р°СЃСЊ */
            prev_tick = last;
            dumped_this_silence = 0;
            continue;
        }
        if (dumped_this_silence) continue;      /* РѕРґРёРЅ РґР°РјРї РЅР° СЌРїРёР·РѕРґ С‚РёС€РёРЅС‹ */
        if (now <= last || now - last < (uint64_t)hangsec * 1000ull) continue;
        dumped_this_silence = 1;
        tnp_hangwatch_log("[HANGW] == С‚Р°РєС‚: Р»РѕРІСѓС€РµРє РЅРµС‚ %lu РјСЃ вЂ” РґР°РјРї РїРѕС‚РѕРєРѕРІ\r\n",
                          (unsigned long)(now - last));
        tnp_build_module_table();            /* СЃРІРµР¶РёРµ РјРѕРґСѓР»Рё РґР»СЏ RVA */
        /* PASS_TNP_WATCH_RVA="rva1[,rva2..]" вЂ” РґР°РјРїР° QWORD-РѕРІ РіР»Р°РІРЅРѕРіРѕ
         * РѕР±СЂР°Р·Р° РєР°Р¶РґС‹Р№ С‚Р°РєС‚ С‚РёС€РёРЅС‹ (СЌРІРѕР»СЋС†РёСЏ СЃР»РѕРІР° РјСѓС‚РµРєСЃР°/С„СЊСЋРєСЃР°
         * Р±РµР· РѕС‚Р»Р°РґС‡РёРєР°; B-2050: СЃР»РѕРІРѕ GPA-РјСѓС‚РµРєСЃР° bun 1.4.x)        */
        {
            char wr[128];
            if (GetEnvironmentVariableA("PASS_TNP_WATCH_RVA", wr, sizeof(wr)) > 0
                && tnp_nmods > 0) {
                uintptr_t base = tnp_mods[0].lo;   /* РіР»Р°РІРЅС‹Р№ exe */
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
        /* РІСЃРµ РїРѕС‚РѕРєРё РїСЂРѕС†РµСЃСЃР° */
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
        /* СЃС‚РѕСЂРѕР¶ РґР°РјРїРёС‚ РєР°Р¶РґС‹Р№ С‚Р°РєС‚ С‚РёС€РёРЅС‹ вЂ” Р»РѕРі СЂР°СЃС‚С‘С‚, РЅРѕ hang-РїРµСЂРёРѕРґ
         * РѕРіСЂР°РЅРёС‡РµРЅ Р¶РёР·РЅСЊСЋ РїСЂРѕС†РµСЃСЃР°; РґР°Р»СЊС€Рµ СЂРµС€Р°РµС‚ РѕРїРµСЂР°С‚РѕСЂ            */
    }
}

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ B-2060: PAGEMAP-FIX (РїРѕСЂС‚ B-2023 РёР· DR-РєР»РёРµРЅС‚Р°) в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ
 * mimalloc 3.5.3 РІ bun: page-map РЎРўРђРўРР§Р•РЎРљРР™ (.data, RVA 0x69B7860:
 * count=1, capacity=0x38 вЂ” СЂРѕСЃС‚ РјР°С‚РµРјР°С‚РёС‡РµСЃРєРё РЅРµРІРѕР·РјРѕР¶РµРЅ). Р›СЋР±Р°СЏ
 * СЃС‚СЂР°РЅРёС†Р° СЃ VA в‰Ґ 512 РњРёР‘ (top_idx = addr>>29 в‰Ґ 1) РЅРµ СЂРµРіРёСЃС‚СЂРёСЂСѓРµС‚СЃСЏ
 * в†’ seggetв†’NULL в†’ В«memory allocation of N bytes failedВ» в†’ fail-fast.
 * Р”РёРЅР°РјРёС‡РµСЃРєР°СЏ РєР°СЂС‚Р° (576Рљ) СЃРѕР·РґР°С‘С‚СЃСЏ РІ _mi_process_init в†’ call 0x2500,
 * РЅРѕ РїРѕРґ PASS С†РµРїРѕС‡РєР° РґРѕ РЅРµС‘ РЅРµ РґРѕС…РѕРґРёС‚ (РєР°Рє Рё РІ DR, B-2023).
 *
 * Р¤РёРєСЃ: РґРѕ РїРµСЂРІРѕРіРѕ bun-РєРѕРґР° (РЅР°С€ DllMain СЃС‚Р°СЂС‚СѓРµС‚ entry-stub'РѕРј Р”Рћ
 * entry) Р°Р»Р»РѕС†РёСЂРѕРІР°С‚СЊ РєР°СЂС‚Сѓ 2РњРёР‘+64Рљ, РјР°РєРµС‚ 1:1 РїРѕ РґРёР·Р°СЃРјСѓ init-РІРµС‚РєРё
 * (count=(cap-0x38)/8+1=270330 в†’ VA РґРѕ ~132 РўРёР‘; submaps[0]=map+cap
 * вЂ” РІСЃС‚СЂРѕРµРЅРЅР°СЏ СЃСѓР±РјР°РїР° #0; memid/SRWLOCK РЅСѓР»СЏРјРё), РјРёРіСЂРёСЂРѕРІР°С‚СЊ
 * СЃСѓР±РјР°РїС‹ СЃС‚Р°СЂРѕР№ РєР°СЂС‚С‹, PRE-SEED 1024 СЃСѓР±РјР°Рї (B-2036: worker-РґРµРґР»РѕРє
 * С‡РµСЂРµР· on-demand map_grow), Р·Р°РјРµРЅРёС‚СЊ СѓРєР°Р·Р°С‚РµР»СЊ [base+0x69B76C0]
 * (1518 СЃСЃС‹Р»РѕРє РІ РєРѕРґРµ вЂ” РІСЃРµ С‡РµСЂРµР· РіР»РѕР±Р°Р»; РЅР° СЃС‚Р°С‚РёС‡РµСЃРєСѓСЋ РєР°СЂС‚Сѓ
 * РїСЂСЏРјС‹С… СЃСЃС‹Р»РѕРє 0).
 *
 * Р“РµР№С‚: СЃРёРіРЅР°С‚СѓСЂР° СЃС‚Р°С‚РёС‡РµСЃРєРѕР№ РєР°СЂС‚С‹ [1, 0x38, 0, 0, 0x010100000002, 0]
 * вЂ” РЅРµ-bun С†РµР»Рё РЅРµ С‚СЂРѕРіР°СЋС‚СЃСЏ. РћС‚РєР»СЋС‡РµРЅРёРµ: PASS_TNP_NOPAGEMAPFIX=1.   */
static void tnp_pagemap_fix(void)
{
    unsigned char buf[8];
    char msg[512];
    int k;
    ULONG_PTR base = (ULONG_PTR)GetModuleHandleA(NULL);
    ULONG_PTR rva_global = 0x69B76C0, rva_static = 0x69B7860;
    const ULONG_PTR PM_CAP = 0x210000ull;              /* 2 МиБ          */
    const ULONG_PTR PM_ALLOC = PM_CAP + 0x10000ull;    /* + субмапа #0   */
    const ULONG_PTR PM_COUNT = (PM_CAP - 0x38) / 8 + 1; /* 270330       */
    unsigned char *map;
    unsigned long long old_map = 0, old_cnt = 0, old_cap = 0;
    unsigned long long *q;
    int migrate_n = 0, seeded = 0, km;

    /* B-2060-генерик: если фиксированные RVA не дают сигнатуру
     * [1, 0x38, 0, 0] — сканируем .data по паттерну статической карты
     * (count=1, capacity=0x38, 0, 0) + ищем глобальный указатель на неё.
     * Работает для любых версий bun (1.4.4/1.4.5/1.3.11).               */
    {
        volatile unsigned long long *st =
            (volatile unsigned long long *)(base + rva_static);
        unsigned long long s0 = st[0], s1 = st[1], s4 = st[4], s5 = st[5];
        if (!(s0 == 1 && s1 == 0x38 && st[2] == 0 && st[3] == 0)) {
            /* фиксированные RVA не совпали — генерический поиск        */
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)
                (base + dos->e_lfanew);
            IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
            ULONG_PTR found_static = 0, found_global = 0;
            int si;
            for (si = 0; si < nt->FileHeader.NumberOfSections &&
                 found_global == 0; si++) {
                unsigned char *d = (unsigned char *)(base +
                    sec[si].VirtualAddress);
                SIZE_T dsz = sec[si].Misc.VirtualSize;
                SIZE_T i;
                if (!(sec[si].Characteristics & IMAGE_SCN_MEM_READ) ||
                    dsz < 0x100) continue;
                for (i = 0; i + 0x30 <= dsz && found_global == 0; i += 8) {
                    unsigned long long *cand = (unsigned long long *)(d + i);
                    if (cand[0] != 1 || cand[1] != 0x38 ||
                        cand[2] != 0 || cand[3] != 0) continue;
                    /* кандидат на статическую карту: ищем указатель
                     * на неё в первых 64 КиБ той же секции            */
                    SIZE_T j;
                    for (j = 0; j + 8 <= dsz; j += 8) {
                        unsigned long long *gp = (unsigned long long *)
                            (d + j);
                        if (*gp == (unsigned long long)(uintptr_t)cand) {
                            found_static = (uintptr_t)cand;
                            found_global = (uintptr_t)gp;
                            break;
                        }
                    }
                }
            }
            if (found_global == 0) {
                os_log(NULL, "[PAGEMAP] B-2060: сигнатура не найдена "
                             "(фикс. RVA и генпоиск) — не bun, фикс "
                             "не применён\n");
                return;
            }
            rva_global = found_global - base;
            rva_static = found_static - base;
            k = _snprintf(msg, sizeof(msg) - 1,
                          "[PAGEMAP] B-2060: генпоиск: global=+%llx "
                          "static=+%llx\n",
                          (unsigned long long)rva_global,
                          (unsigned long long)rva_static);
            if (k > 0) { msg[k] = 0; os_log(NULL, msg); }
        }
    }

    if (GetEnvironmentVariableA("PASS_TNP_NOPAGEMAPFIX", buf, 8) > 0) {
        os_log(NULL, "[PAGEMAP] B-2060: РѕС‚РєР»СЋС‡С‘РЅ (PASS_TNP_NOPAGEMAPFIX)\n");
        return;
    }
    /* СЃС‚Р°С‚РёС‡РµСЃРєР°СЏ РєР°СЂС‚Р°: СЃРёРіРЅР°С‚СѓСЂР° = РіРµР№С‚ В«СЌС‚Рѕ bun СЃ РѕР¶РёРґР°РµРјРѕР№ РјРѕРґРµР»СЊСЋВ»
     * (qword-СЃСЂР°РІРЅРµРЅРёРµ вЂ” [1, 0x38, 0, 0, 0x010100000002, 0])            */
    {
        volatile unsigned long long *st =
            (volatile unsigned long long *)(base + rva_static);
        unsigned long long s0 = st[0], s1 = st[1], s4 = st[4], s5 = st[5];
        if (!(s0 == 1 && s1 == 0x38 && st[2] == 0 && st[3] == 0)) {
            k = _snprintf(msg, sizeof(msg) - 1,
                          "[PAGEMAP] B-2060: СЃРёРіРЅР°С‚СѓСЂР° СЃС‚Р°С‚РёС‡РµСЃРєРѕР№ РєР°СЂС‚С‹ РЅРµ "
                          "СЃРѕРІРїР°Р»Р° (%llx,%llx,%llx,%llx) вЂ” РЅРµ bun-РїСЂРѕС„РёР»СЊ, "
                          "С„РёРєСЃ РЅРµ РїСЂРёРјРµРЅС‘РЅ\n",
                          (unsigned long long)s0, (unsigned long long)s1,
                          (unsigned long long)s4, (unsigned long long)s5);
            if (k > 0) { msg[k] = 0; os_log(NULL, msg); }
            return;
        }
        if (!(s4 == 0x010100000002ull && s5 == 0)) {
            os_log(NULL, "[PAGEMAP] B-2060: memid РѕС‚Р»РёС‡Р°РµС‚СЃСЏ РѕС‚ 1.4.5 "
                         "(РґСЂСѓРіР°СЏ РІРµСЂСЃРёСЏ bun) вЂ” РїСЂРёРјРµРЅСЏРµРј РїРѕ count/cap\n");
        }
    }
    memcpy(&old_map, (const void *)(base + rva_global), 8);
    if (old_map != 0) {
        memcpy(&old_cnt, (const void *)(old_map + 0x00), 8);
        memcpy(&old_cap, (const void *)(old_map + 0x08), 8);
    }
    if (old_map != 0 && old_cnt >= 4096) {
        os_log(NULL, "[PAGEMAP] B-2060: РєР°СЂС‚Р° СѓР¶Рµ РґРѕСЃС‚Р°С‚РѕС‡РЅР° вЂ” Р·Р°РјРµРЅР° "
                     "РЅРµ РЅСѓР¶РЅР°\n");
        return;
    }
    map = (unsigned char *)VirtualAlloc(NULL, (SIZE_T)PM_ALLOC,
                                        MEM_RESERVE | MEM_COMMIT,
                                        PAGE_READWRITE);
    if (map == NULL) {
        os_log(NULL, "[PAGEMAP] B-2060: VirtualAlloc РѕС‚РєР°Р·Р°Р» вЂ” С„РёРєСЃ РЅРµ "
                     "РїСЂРёРјРµРЅС‘РЅ\n");
        return;
    }
    /* VirtualAlloc РІРµСЂРЅСѓР» Р·Р°РЅСѓР»С‘РЅРЅСѓСЋ РїР°РјСЏС‚СЊ: memid/SRWLOCK/СЃСѓР±РјР°РїС‹
     * РѕСЃС‚Р°СЋС‚СЃСЏ РЅСѓР»СЏРјРё вЂ” РІР°Р»РёРґРЅРѕРµ РЅР°С‡Р°Р»СЊРЅРѕРµ СЃРѕСЃС‚РѕСЏРЅРёРµ                  */
    q = (unsigned long long *)map;
    q[0x00 / 8] = PM_COUNT;                            /* count         */
    q[0x08 / 8] = PM_CAP;                              /* capacity      */
    q[0x30 / 8] = (unsigned long long)(uintptr_t)(map + (size_t)PM_CAP);
                                        /* submaps[0] = РІСЃС‚СЂРѕРµРЅРЅР°СЏ #0   */
    /* РјРёРіСЂР°С†РёСЏ СЃСѓР±РјР°Рї СЃС‚Р°СЂРѕР№ РєР°СЂС‚С‹ (СЃС‚СЂР°РЅРёС†С‹, Р·Р°СЂРµРіРёСЃС‚СЂРёСЂРѕРІР°РЅРЅС‹Рµ
     * РґРѕ РЅР°СЃ вЂ” РЅР°РїСЂРёРјРµСЂ Р»РѕР°РґРµСЂРѕРј вЂ” РѕСЃС‚Р°СЋС‚СЃСЏ РґРѕСЃС‚РёР¶РёРјС‹РјРё)              */
    if (old_map != 0 && old_cnt > 0) {
        migrate_n = (old_cnt < PM_COUNT) ? (int)old_cnt : (int)PM_COUNT;
        for (km = 0; km < migrate_n; km++) {
            unsigned long long e = *(volatile unsigned long long *)
                (old_map + 0x30 + (unsigned long long)km * 8);
            if (e != 0)
                *(volatile unsigned long long *)(map + 0x30 +
                    (unsigned long long)km * 8) = e;
        }
    }
    *(volatile unsigned long long *)(base + rva_global) =
        (unsigned long long)(uintptr_t)map;
    /* B-2036: PRE-SEED 1024 СЃСѓР±РјР°Рї (64 РљРёР‘ РєР°Р¶РґР°СЏ) вЂ” on-demand
     * map_grow РїСѓС‚СЊ РЅРµРґРѕСЃС‚РёР¶РёРј РЅР°С‚РёРІРЅРѕ Рё РїРѕС‚РѕРјСѓ РЅРµ РІС‹СЃС‚СЂР°РґР°РЅ;
     * worker-РґРµРґР»РѕРє bun 1.4.x РїРѕРґ PASS РёРјРµРЅРЅРѕ С‚Р°Рј.                    */
    {
        const unsigned long long PRESEED = 1024;
        int start = migrate_n;
        int endi = start + (int)PRESEED;
        if (endi > (int)PM_COUNT) endi = (int)PM_COUNT;
        for (km = start; km < endi; km++) {
            unsigned long long e = *(volatile unsigned long long *)
                (map + 0x30 + (unsigned long long)km * 8);
            unsigned char *sub;
            if (e != 0) continue;
            sub = (unsigned char *)VirtualAlloc(NULL, (SIZE_T)0x10000,
                                                MEM_RESERVE | MEM_COMMIT,
                                                PAGE_READWRITE);
            if (sub == NULL) break;
            *(volatile unsigned long long *)(map + 0x30 +
                (unsigned long long)km * 8) =
                (unsigned long long)(uintptr_t)sub;
            seeded++;
        }
    }
    k = _snprintf(msg, sizeof(msg) - 1,
                  "[PAGEMAP] B-2060: РґРёРЅР°РјРёС‡РµСЃРєР°СЏ РєР°СЂС‚Р° СѓСЃС‚Р°РЅРѕРІР»РµРЅР°: "
                  "map=%p count=%llu cap=%llu СЃСѓР±РјР°РїС‹: РјРёРіСЂРёСЂРѕРІР°РЅРѕ=%d "
                  "pre-seed=%d (СЃС‚Р°СЂР°СЏ: map=%p count=%llu cap=%llu)\n",
                  (void *)map, (unsigned long long)PM_COUNT,
                  (unsigned long long)PM_CAP, migrate_n, seeded,
                  (void *)(uintptr_t)old_map,
                  (unsigned long long)old_cnt,
                  (unsigned long long)old_cap);
    if (k > 0) { msg[k] = 0; os_log(NULL, msg); }
}

/* в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ init / DllMain в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ */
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

    /* РёРЅР¶РµРєС‚ РІ РґРµС‚РµР№ РїРѕРєР° opt-in: IAT-С…СѓРє CreateProcessW/A РІС‹Р·С‹РІР°РµС‚
       РєСЂР°С€ CreateProcessW РІ СЃРёСЃС‚РµРјРµ (kernelbase+0x68f2, rcx=3) вЂ”
       TODO v2: СЂР°Р·РѕР±СЂР°С‚СЊСЃСЏ Рё РІРєР»СЋС‡РёС‚СЊ РїРѕ СѓРјРѕР»С‡Р°РЅРёСЋ */
    if (GetEnvironmentVariableA("PASS_TNP_CHILD", NULL, 0) > 0) {
        tnp_iat_hook("CreateProcessW", (FARPROC)tnp_CreateProcessW_hook,
                     &tnp_real_CreateProcessW);
        tnp_iat_hook("CreateProcessA", (FARPROC)tnp_CreateProcessA_hook,
                     &tnp_real_CreateProcessA);
    }
    tnp_build_module_table();            /* РґР»СЏ VEH-Р»РѕРіР° Р±РµР· СЃРёСЃРєРѕР»Р»РѕРІ */
    /* B-2052: SCAN_JIT вЂ” С…СѓРєРё РїРµСЂРµС…РѕРґРѕРІ РІ EXECUTE + init-СЃРєР°РЅ.
       РџСѓР» СЃС‚Р°Р±РѕРІ СѓР¶Рµ РјРѕРі РїРѕСЏРІРёС‚СЊСЃСЏ (СЃРєР°РЅ РјРѕРґСѓР»РµР№ в†’ С‚СЂР°РјРїР»РёРЅС‹) вЂ” РѕРЅ
       РІ skip-Р»РёСЃС‚Рµ; init-СЃРєР°РЅ РёРґС‘С‚ РџРћРЎР›Р• build_module_table, С‡С‚РѕР±С‹
       tnp_mod_of РѕС‚СЃРµРєР°Р» РѕР±СЂР°Р·С‹ Р±РµР· СЃРёСЃРєРѕР»Р»РѕРІ.                  */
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
    /* B-2060: PAGEMAP-FIX вЂ” РґРѕ bun-РєРѕРґР° (РјС‹ РІ DllMain, entry-stub
     * РёСЃРїРѕР»РЅРёР»СЃСЏ Р”Рћ entry): СЃС‚Р°С‚РёС‡РµСЃРєРёР№ page-map mimalloc РЅРµ СЂР°СЃС‚С‘С‚,
     * РїРµСЂРІР°СЏ СЃС‚СЂР°РЅРёС†Р° СЃ VA в‰Ґ 512 РњРёР‘ = fail-fast OOM. РџСЂРѕС„РёР»СЊРЅС‹Р№
     * РіРµР№С‚ РїРѕ СЃРёРіРЅР°С‚СѓСЂРµ СЃС‚Р°С‚РёС‡РµСЃРєРѕР№ РєР°СЂС‚С‹ вЂ” РЅРµ-bun С†РµР»Рё РЅРµ С‚СЂРѕРіР°РµРј. */
    tnp_pagemap_fix();
    /* HANGWATCH (off: PASS_TNP_NOHANGWATCH=1; РїРµСЂРёРѕРґ: PASS_TNP_HANGSEC) */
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

