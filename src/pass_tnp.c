/* ============================================================
 * P.A.S.S. TNP РІР‚вЂќ Windows-Р С•Р В±Р С•Р В»Р С•РЎвЂЎР С”Р В° (Р С—РЎР‚Р С•Р Т‘Р В°Р С”РЎв‚¬Р Р… РЎР‚Р ВµР В¶Р С‘Р С trap-and-patch).
 * ------------------------------------------------------------
 * Р СћР С•Р Р…Р С”Р С‘Р в„– РЎРѓР В»Р С•Р в„– Р Р…Р В°Р Т‘ Р С—Р С•РЎР‚РЎвЂљР В°РЎвЂљР С‘Р Р†Р Р…РЎвЂ№Р С РЎРЏР Т‘РЎР‚Р С•Р С (src/tnp_core.c + tnp_stub.c):
 *  - VEH: #UD (Р Р…Р В°РЎв‚¬Р С‘ ud2/Р Р…Р В°РЎвЂљРЎС“РЎР‚Р В°Р В»РЎРЉР Р…РЎвЂ№Р Вµ) Р С‘ #BP (int3-Р В»Р В°РЎвЂљР С”Р С‘);
 *  - CONTEXT РІвЂ вЂќ tnp_regs (Р С—Р С•РЎР‚РЎРЏР Т‘Р С•Р С” Rax..R15 = Р С—Р С•РЎР‚РЎРЏР Т‘Р С”РЎС“ Р С”Р С•Р Т‘Р С‘РЎР‚Р С•Р Р†Р С”Р С‘);
 *  - eager-РЎРѓР С”Р В°Р Р… Р вЂ™Р РЋР вЂўР Тђ Р В·Р В°Р С–РЎР‚РЎС“Р В¶Р ВµР Р…Р Р…РЎвЂ№РЎвЂ¦ Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– (CPUID/TZCNT/LZCNT
 *    Р Р†РЎРѓР ВµР С–Р Т‘Р В°; Р С—РЎР‚Р С•РЎвЂЎР ВµР Вµ РІР‚вЂќ PASS_TNP_EAGER=1);
 *  - Р С‘Р Р…Р В¶Р ВµР С”РЎвЂљ Р Р† Р Т‘Р С•РЎвЂЎР ВµРЎР‚Р Р…Р С‘Р Вµ Р С—РЎР‚Р С•РЎвЂ Р ВµРЎРѓРЎРѓРЎвЂ№: IAT-РЎвЂ¦РЎС“Р С”Р С‘ CreateProcessW/A,
 *    Р В°Р Т‘РЎР‚Р ВµРЎРѓ LoadLibraryA Р Р†РЎвЂ№РЎвЂЎР С‘РЎРѓР В»РЎРЏР ВµРЎвЂљРЎРѓРЎРЏ Р С—Р С• Р В±Р В°Р В·Р Вµ kernel32 Р В¦Р вЂўР вЂєР Р‡;
 *  - Р С—РЎС“Р В»РЎвЂ№ РЎРѓРЎвЂљР В°Р В±Р С•Р Р† VirtualAlloc РЎР‚РЎРЏР Т‘Р С•Р С РЎРѓ Р С•Р В±РЎР‚Р В°Р В·Р С•Р С (Р’В±2 Р вЂњР вЂ rel32).
 *
 * Р С™Р С•Р Р…РЎвЂћР С‘Р С–РЎС“РЎР‚Р В°РЎвЂ Р С‘РЎРЏ (Р С—Р ВµРЎР‚Р ВµР СР ВµР Р…Р Р…РЎвЂ№Р Вµ Р С•Р С”РЎР‚РЎС“Р В¶Р ВµР Р…Р С‘РЎРЏ):
 *   PASS_TNP_EAGER=1   Р В»Р В°РЎвЂљР В°РЎвЂљРЎРЉ Р С—РЎР‚Р ВµР Р†Р ВµР Р…РЎвЂљР С‘Р Р†Р Р…Р С• Р Р†РЎРѓР Вµ РЎвЂћР С•РЎР‚Р СРЎвЂ№ (РЎвЂљР ВµРЎРѓРЎвЂљ Р Р…Р В°
 *                      РЎРѓР С•Р Р†РЎР‚Р ВµР СР ВµР Р…Р Р…Р С•Р С CPU; Р Р…Р В° Penryn Р ВµРЎРѓРЎвЂљР ВµРЎРѓРЎвЂљР Р†Р ВµР Р…Р Р…РЎвЂ№Р Вµ
 *                      Р В»Р С•Р Р†РЎС“РЎв‚¬Р С”Р С‘ Р С‘ 0 Р С—Р С• РЎС“Р СР С•Р В»РЎвЂЎР В°Р Р…Р С‘РЎР‹)
 *   PASS_TNP_THRESH=N  Р В»Р В°РЎвЂљР В°РЎвЂљРЎРЉ Р С—Р С•РЎРѓР В»Р Вµ N РЎРѓРЎР‚Р В°Р В±Р В°РЎвЂљРЎвЂ№Р Р†Р В°Р Р…Р С‘Р в„– (1)
 *   PASS_TNP_LOG=РЎвЂћР В°Р в„–Р В»  Р В¶РЎС“РЎР‚Р Р…Р В°Р В»
 *   PASS_TNP_NOCHILD=1 Р Р…Р Вµ Р С‘Р Р…Р В¶Р ВµР С”РЎвЂљР С‘РЎвЂљРЎРЉРЎРѓРЎРЏ Р Р† Р Т‘Р ВµРЎвЂљР ВµР в„–
 *   PASS_TNP_SCAN_JIT=1 B-2052: Р С—Р ВµРЎР‚Р ВµРЎвЂ¦Р Р†Р В°РЎвЂљ CPUID Р вЂ™Р СњР вЂў Р С•Р В±РЎР‚Р В°Р В·Р В° (JIT/
 *                      heap-РЎР‚Р ВµР С–Р С‘Р С•Р Р…РЎвЂ№): init-РЎРѓР С”Р В°Р Р… MEM_PRIVATE+EXECUTE
 *                      (VirtualQuery), IAT-РЎвЂ¦РЎС“Р С”Р С‘ VirtualAlloc/
 *                      VirtualAlloc2/VirtualProtect Р С–Р В»Р В°Р Р†Р Р…Р С•Р С–Р С• Р С•Р В±РЎР‚Р В°Р В·Р В°
 *                      (EXECUTE-Р С”Р С•Р СР СР С‘РЎвЂљ/Р В·Р В°РЎвЂ°Р С‘РЎвЂљР В° РІвЂ вЂ™ РЎРѓР С”Р В°Р Р… Р Т‘Р С‘Р В°Р С—Р В°Р В·Р С•Р Р…Р В°),
 *                      rescan Р Р…Р В° CPUID-Р В»Р С•Р Р†РЎС“РЎв‚¬Р С”Р В°РЎвЂ¦ Р С‘ РЎвЂљР С‘Р С”Р Вµ HANGWATCH.
 *                      Р вЂњР С‘Р С—Р С•РЎвЂљР ВµР В·Р В° B-2051: РЎвЂЎР ВµРЎРѓРЎвЂљР Р…РЎвЂ№Р в„– CPUID Р Р† Р С”РЎС“РЎвЂЎР Вµ Р Т‘Р В°РЎвЂРЎвЂљ
 *                      РЎРѓР СР ВµРЎв‚¬Р В°Р Р…Р Р…РЎвЂ№Р в„– feature-Р С—РЎР‚Р С•РЎвЂћР С‘Р В»РЎРЉ РІвЂ вЂ™ Р Т‘Р ВµРЎвЂљР В»Р С•Р С” bun 1.4.x.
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

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ Р В»Р С•Р С– РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ */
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

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ B-2052: SCAN_JIT РІР‚вЂќ Р С•Р В±РЎвЂ°Р С‘Р Вµ Р С—Р С•Р СР С•РЎвЂ°Р Р…Р С‘Р С”Р С‘ РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚
 * (РЎРѓР С”Р В°Р Р…/РЎвЂ¦РЎС“Р С”Р С‘ РІР‚вЂќ Р Р…Р С‘Р В¶Р Вµ, Р С—Р С•РЎРѓР В»Р Вµ РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ РЎвЂ№ Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– Р С‘ tnp_iat_hook)      */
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

/* B-2055: Р Р†РЎвЂ№Р С–РЎР‚РЎС“Р В·Р С”Р В° РЎРѓР В»Р ВµР Т‘Р В° CPUID Р С—Р С• РЎвЂљР С‘Р С”РЎС“ HANGWATCH (PASS_TNP_CPUID_TRACE)
 * B-2057: Р Р†РЎвЂ№Р С–РЎР‚РЎС“Р В·Р С”Р В° Р вЂР вЂўР вЂ”Р Р€Р РЋР вЂєР С›Р вЂ™Р СњР С’Р Р‡ Р С—Р С• РЎвЂљР С‘Р С”РЎС“ (Р Р…Р Вµ РЎвЂљР С•Р В»РЎРЉР С”Р С• Р Р† РЎвЂљР С‘РЎв‚¬Р С‘Р Р…Р Вµ) РІР‚вЂќ Р С‘Р Р…Р В°РЎвЂЎР Вµ
 * Р В·Р В°Р СР ВµР Т‘Р В»Р ВµР Р…Р Р…РЎвЂ№Р Вµ Р С—РЎР‚Р С•Р С–Р С•Р Р…РЎвЂ№ (PASS_TNP_CPUID_SPIN) Р Р…Р Вµ Р Т‘Р В°Р СР С—РЎРЏРЎвЂљРЎРѓРЎРЏ.             */
static int tnp_trace_drain_on = 1;   /* Р В±Р ВµР В·РЎС“РЎРѓР В»Р С•Р Р†Р Р…Р В°РЎРЏ (B-2057)          */
static int tnp_trace_drain_enabled(void)
{
    return tnp_trace_drain_on;
}

/* Р Т‘Р С‘Р В°Р С—Р В°Р В·Р С•Р Р…РЎвЂ№, Р С”Р С•РЎвЂљР С•РЎР‚РЎвЂ№Р Вµ JIT-РЎРѓР С”Р В°Р Р… Р Р…Р Вµ РЎвЂљРЎР‚Р С•Р С–Р В°Р ВµРЎвЂљ: Р Р…Р В°РЎв‚¬ RWX-Р С—РЎС“Р В» РЎРѓРЎвЂљР В°Р В±Р С•Р Р† РІР‚вЂќ
 * Р С‘Р Р…Р В°РЎвЂЎР Вµ РЎРѓР С”Р В°Р Р… Р С—Р В°РЎвЂљРЎвЂЎР С‘РЎвЂљ/РЎР‚Р ВµР С–Р С‘РЎРѓРЎвЂљРЎР‚Р С‘РЎР‚РЎС“Р ВµРЎвЂљ РЎРѓР В°Р в„–РЎвЂљРЎвЂ№ Р Р† Р РЋР вЂ™Р С›Р вЂўР в„ў Р С–Р ВµР Р…Р ВµРЎР‚Р С‘РЎР‚РЎС“Р ВµР СР С•Р в„– Р С—Р В°Р СРЎРЏРЎвЂљР С‘
 * Р С‘ Р С–Р С•Р Р…РЎРЏР ВµРЎвЂљРЎРѓРЎРЏ РЎРѓ Р С–Р ВµР Р…Р ВµРЎР‚Р В°РЎвЂ Р С‘Р ВµР в„– РЎРѓРЎвЂљР В°Р В±Р С•Р Р† Р С‘Р В· Р Т‘РЎР‚РЎС“Р С–Р С•Р С–Р С• Р С—Р С•РЎвЂљР С•Р С”Р В°              */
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

/* Р СР В°РЎР‚Р С”Р ВµРЎР‚ Р С—Р С•РЎвЂљР С•Р С”Р В° Р’В«Р С‘Р Т‘РЎвЂРЎвЂљ JIT-РЎРѓР С”Р В°Р Р…Р’В»: Р С—Р ВµРЎР‚Р ВµРЎвЂ¦Р С•Р Т‘РЎвЂ№ EXECUTE, Р Р†РЎвЂ№Р В·Р Р†Р В°Р Р…Р Р…РЎвЂ№Р Вµ РЎРѓР В°Р СР С‘Р С
 * РЎРѓР С”Р В°Р Р…Р С•Р С (code_writable РІвЂ вЂ™ VirtualProtect), Р Р…Р Вµ Р С—Р С•РЎР‚Р С•Р В¶Р Т‘Р В°РЎР‹РЎвЂљ РЎР‚Р ВµР С”РЎС“РЎР‚РЎРѓР С‘РЎР‹ */
static __declspec(thread) volatile int tnp_in_jit_scan;

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ Р С›Р РЋ-Р В°Р Т‘Р В°Р С—РЎвЂљР ВµРЎР‚ РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ */
static void *os_pool_alloc(tnp_os_t *os, size_t size, uintptr_t near_to)
{
    (void)os;
    /* Р С—РЎС“Р В» РЎР‚РЎРЏР Т‘Р С•Р С РЎРѓ near_to: Р С—Р ВµРЎР‚Р ВµР В±Р С‘РЎР‚Р В°Р ВµР С Р С—Р С•Р Т‘РЎРѓР С”Р В°Р В·Р С”Р С‘ Р’В±64Р СљР вЂ/Р’В±1Р вЂњР вЂ */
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

/* Р В·Р В°РЎвЂ°Р С‘РЎвЂљР В° РЎС“РЎвЂЎР В°РЎРѓРЎвЂљР С”Р В° Р С”Р С•Р Т‘Р В°: VirtualProtect РЎРѓ Р В·Р В°Р С—Р С•Р СР С‘Р Р…Р В°Р Р…Р С‘Р ВµР С РЎРѓРЎвЂљР В°РЎР‚Р С•Р в„– */
typedef struct { uintptr_t page; DWORD prot; int rw; int ref; } pg_t;
static pg_t pgcache[512];
static HANDLE pglock;

static pg_t *pg_find(uintptr_t page)
{
    for (unsigned i = 0; i < sizeof(pgcache) / sizeof(pgcache[0]); i++)
        if (pgcache[i].rw && pgcache[i].page == page) return &pgcache[i];
    for (unsigned i = 0; i < sizeof(pgcache) / sizeof(pgcache[0]); i++)
        if (!pgcache[i].rw) return &pgcache[i];
    return NULL;      /* Р С”Р ВµРЎв‚¬ Р С—Р С•Р В»Р С•Р Р… РІР‚вЂќ РЎР‚Р ВµР Т‘Р С”Р С‘Р в„– РЎРѓР В»РЎС“РЎвЂЎР В°Р в„– */
}

static int os_code_writable(tnp_os_t *os, void *addr, size_t len, int on)
{
    (void)os;
    /* Р Т‘Р С‘Р В°Р С—Р В°Р В·Р С•Р Р… РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ , Р С—Р С•Р С”РЎР‚РЎвЂ№Р Р†Р В°Р ВµР СРЎвЂ№РЎвЂ¦ [addr, addr+len): Р В·Р В°РЎвЂ°Р С‘РЎвЂљР В° Р С™Р С’Р вЂ“Р вЂќР С›Р в„ў РІР‚вЂќ
       2-Р В±Р В°Р в„–РЎвЂљР С•Р Р†РЎвЂ№Р в„– ud2 Р СР С•Р В¶Р ВµРЎвЂљ Р С—Р ВµРЎР‚Р ВµРЎРѓР ВµР С”Р В°РЎвЂљРЎРЉ Р С–РЎР‚Р В°Р Р…Р С‘РЎвЂ РЎС“ РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ РЎвЂ№ */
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

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ CONTEXT РІвЂ вЂќ tnp_regs РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚
 * Р СџР С•РЎР‚РЎРЏР Т‘Р С•Р С” Rax..R15 Р Р† CONTEXT = Р С—Р С•РЎР‚РЎРЏР Т‘Р С”РЎС“ Р С”Р С•Р Т‘Р С‘РЎР‚Р С•Р Р†Р С”Р С‘ 0..15.        */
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
        memcpy(r->xmm, &c->Xmm0, 16 * 16);   /* Xmm0..Xmm15 Р С—Р С•Р Т‘РЎР‚РЎРЏР Т‘ */
}

static void regs_to_ctx(tnp_regs *r, CONTEXT *c, int with_xmm)
{
    c->Rax = r->gpr[0];  c->Rcx = r->gpr[1];  c->Rdx = r->gpr[2];
    c->Rbx = r->gpr[3];                       /* rsp Р Р…Р Вµ РЎвЂљРЎР‚Р С•Р С–Р В°Р ВµР С */
    c->Rbp = r->gpr[5];  c->Rsi = r->gpr[6];  c->Rdi = r->gpr[7];
    c->R8 = r->gpr[8];   c->R9 = r->gpr[9];   c->R10 = r->gpr[10];
    c->R11 = r->gpr[11]; c->R12 = r->gpr[12]; c->R13 = r->gpr[13];
    c->R14 = r->gpr[14]; c->R15 = r->gpr[15];
    c->EFlags = (DWORD)r->flags;
    if (with_xmm)
        memcpy(&c->Xmm0, r->xmm, 16 * 16);
}

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ VEH РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ */
static HINSTANCE tnp_self = NULL;    /* Р В±Р В°Р В·Р В° pass_tnp.dll (Р Т‘Р В»РЎРЏ РЎРѓР С”Р В°Р Р…Р В°) */

/* Р С—Р С•РЎвЂљР С•Р С”-Р СР В°РЎР‚Р С”Р ВµРЎР‚ Р’В«Р С‘Р Т‘РЎвЂРЎвЂљ Р Т‘Р В°Р СР С— HANGWATCHР’В» (Р С•Р В±РЎР‰РЎРЏР Р†Р В»Р ВµР Р… Р Т‘Р С• VEH; РЎРѓР С. РЎРѓР ВµР С”РЎвЂ Р С‘РЎР‹
 * HANGWATCH Р Р…Р С‘Р В¶Р Вµ): AV Р С‘Р В· РЎвЂЎРЎвЂљР ВµР Р…Р С‘Р в„– РЎвЂ Р ВµР В»Р С‘ Р В»Р С•Р С–Р С‘РЎР‚РЎС“Р ВµРЎвЂљРЎРѓРЎРЏ Р С”Р С•РЎР‚Р С•РЎвЂљР С”Р С•Р в„– РЎРѓРЎвЂљРЎР‚Р С•Р С”Р С•Р в„–   */
static __declspec(thread) volatile LONG tnp_hw_busy;

/* РІвЂќР‚РІвЂќР‚ Р С—РЎР‚Р ВµР Т‘Р Р†РЎвЂ№РЎвЂЎР С‘РЎРѓР В»Р ВµР Р…Р Р…Р В°РЎРЏ РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ Р В° Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– РІвЂќР‚РІвЂќР‚
 * VEH Р Р…Р Вµ Р Т‘Р С•Р В»Р В¶Р ВµР Р… Р В·Р Р†Р В°РЎвЂљРЎРЉ РЎвЂћРЎС“Р Р…Р С”РЎвЂ Р С‘Р С‘ РЎРѓ loader/heap-lock'Р В°Р СР С‘ (CreateToolhelp-
 * 32Snapshot) РІР‚вЂќ Р С‘РЎРѓР С”Р В»РЎР‹РЎвЂЎР ВµР Р…Р С‘Р Вµ Р СР С•Р В¶Р ВµРЎвЂљ Р С—РЎР‚Р С‘Р в„–РЎвЂљР С‘ Р С‘Р В· Р С”Р С•Р Т‘Р В° Р С—Р С•Р Т‘ Р В»Р С•Р С”Р С•Р С. Р СћР В°Р В±Р В»Р С‘РЎвЂ Р В°
 * РЎРѓРЎвЂљРЎР‚Р С•Р С‘РЎвЂљРЎРѓРЎРЏ Р Р…Р В° init (Р С‘ Р Р† РЎРѓРЎвЂљР С•РЎР‚Р С•Р В¶Р Вµ HANGWATCH), VEH РІР‚вЂќ РЎвЂљР С•Р В»РЎРЉР С”Р С• lookup.  */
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

/* Р С‘Р СРЎРЏ Р СР С•Р Т‘РЎС“Р В»РЎРЏ + РЎРѓР СР ВµРЎвЂ°Р ВµР Р…Р С‘Р Вµ Р Т‘Р В»РЎРЏ Р В°Р Т‘РЎР‚Р ВµРЎРѓР В° (РЎвЂљР С•Р В»РЎРЉР С”Р С• lookup, Р В±Р ВµР В· РЎРѓР С‘РЎРѓР С”Р С•Р В»Р В»Р С•Р Р†) */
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

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ B-2052: JIT-РЎРѓР С”Р В°Р Р… (VirtualQuery walk) РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚
 * Р С›Р В±РЎвЂ¦Р С•Р Т‘Р С‘РЎвЂљ Р Т‘Р С‘Р В°Р С—Р В°Р В·Р С•Р Р… [lo,hi) Р С‘ РЎРѓР С”Р В°Р Р…Р С‘РЎР‚РЎС“Р ВµРЎвЂљ tnp_scan_range'Р С•Р С
 * Р С™Р С›Р СљР СљР ВР СћР В§Р вЂўР СњР В«Р вЂў MEM_PRIVATE+EXECUTE РЎР‚Р ВµР С–Р С‘Р С•Р Р…РЎвЂ№ Р Р†Р Р…Р Вµ Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– Р С‘ Р С—РЎС“Р В»Р В°.
 * Р вЂєР С›Р С™ Р СњР вЂў Р вЂР вЂўР В Р РѓР Сћ РІР‚вЂќ Р Р†РЎвЂ№Р В·РЎвЂ№Р Р†Р В°РЎР‹РЎвЂ°Р С‘Р в„– Р С•Р В±РЎРЏР В·Р В°Р Р… Р Т‘Р ВµРЎР‚Р В¶Р В°РЎвЂљРЎРЉ tnp_lock (VEH Р Т‘Р ВµРЎР‚Р В¶Р С‘РЎвЂљ;
 * РЎвЂ¦РЎС“Р С”Р С‘/РЎРѓРЎвЂљР С•РЎР‚Р С•Р В¶ Р В±Р ВµРЎР‚РЎС“РЎвЂљ РЎРѓР В°Р СР С‘; CRITICAL_SECTION РЎР‚Р ВµР ВµР Р…РЎвЂљР ВµРЎР‚Р В°Р В±Р ВµР В»Р ВµР Р…).
 *
 * Р СћРЎР‚Р С‘Р С–Р С–Р ВµРЎР‚РЎвЂ№ (PASS_TNP_SCAN_JIT=1):
 *   init          РІР‚вЂќ Р С—Р С•РЎРѓР В»Р Вµ РЎРѓР С”Р В°Р Р…Р В° Р СР С•Р Т‘РЎС“Р В»Р ВµР в„–;
 *   VA/VP         РІР‚вЂќ IAT-РЎвЂ¦РЎС“Р С”Р С‘ VirtualAlloc/VirtualProtect Р С–Р В»Р В°Р Р†Р Р…Р С•Р С–Р С•
 *                   Р С•Р В±РЎР‚Р В°Р В·Р В° Р С—РЎР‚Р С‘ Р С—Р ВµРЎР‚Р ВµРЎвЂ¦Р С•Р Т‘Р Вµ Р Р† EXECUTE (РЎР‚Р ВµР С–Р С‘Р С•Р Р…РЎвЂ№, РЎРѓР С•Р В·Р Т‘Р В°Р Р…Р Р…РЎвЂ№Р Вµ
 *                   Р СџР С›Р РЋР вЂєР вЂў init; RWРІвЂ вЂ™RX Р С—Р В°РЎвЂљРЎвЂЎР С‘РЎвЂљРЎРѓРЎРЏ Р СџР С›Р РЋР вЂєР вЂў Р В·Р В°Р С—Р С‘РЎРѓР С‘ Р С”Р С•Р Т‘Р В° РІР‚вЂќ
 *                   Р Т‘Р С• Р С—Р ВµРЎР‚Р Р†Р С•Р С–Р С• Р С‘РЎРѓР С—Р С•Р В»Р Р…Р ВµР Р…Р С‘РЎРЏ);
 *   trap          РІР‚вЂќ Р С—Р С•РЎРѓР В»Р Вµ Р С”Р В°Р В¶Р Т‘Р С•Р в„– CPUID-Р В»Р С•Р Р†РЎС“РЎв‚¬Р С”Р С‘ (РЎР‚Р ВµР С–Р С‘Р С•Р Р…РЎвЂ№, РЎРѓР С•Р В·Р Т‘Р В°Р Р…Р Р…РЎвЂ№Р Вµ
 *                   Р СР ВµР В¶Р Т‘РЎС“ РЎРѓР С”Р В°Р Р…Р В°Р СР С‘);
 *   hw            РІР‚вЂќ РЎвЂљР С‘Р С” HANGWATCH (РЎРѓРЎвЂљРЎР‚Р В°РЎвЂ¦Р С•Р Р†Р С”Р В° RWX-РЎР‚Р ВµР С–Р С‘Р С•Р Р…Р С•Р Р†, Р С–Р Т‘Р Вµ Р С”Р С•Р Т‘
 *                   Р Т‘Р С•Р С—Р С‘РЎРѓРЎвЂ№Р Р†Р В°Р ВµРЎвЂљРЎРѓРЎРЏ Р СџР С›Р РЋР вЂєР вЂў Р С”Р С•Р СР СР С‘РЎвЂљР В°: Р С‘РЎвЂ¦ CPUID, Р С‘РЎРѓР С—Р С•Р В»Р Р…Р ВµР Р…Р Р…РЎвЂ№Р Вµ
 *                   Р Т‘Р С• Р В»Р В°РЎвЂљР В°Р Р…Р С‘РЎРЏ, Р С•РЎРѓРЎвЂљР В°РЎР‹РЎвЂљРЎРѓРЎРЏ РЎвЂЎР ВµРЎРѓРЎвЂљР Р…РЎвЂ№Р СР С‘ РІР‚вЂќ Р С•Р С–РЎР‚Р В°Р Р…Р С‘РЎвЂЎР ВµР Р…Р С‘Р Вµ
 *                   Р СР ВµРЎвЂ¦Р В°Р Р…Р С‘Р В·Р СР В°, Р С•РЎРѓР С•Р В·Р Р…Р В°Р Р…Р С• Р Р† B-2052).                     */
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
        if (rhi <= a) break;                  /* Р В·Р В°РЎвЂ°Р С‘РЎвЂљР В° Р С•РЎвЂљ Р В·Р В°Р Р†Р С‘РЎРѓР В°Р Р…Р С‘РЎРЏ */
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
            TNP_EXEC_PROT(mbi.Protect) && !tnp_jit_skipped(rlo, rhi)) {
            DWORD moff = 0;
            if (tnp_mod_of(rlo, &moff)[0] == '?') {   /* Р Р†Р Р…Р Вµ Р С•Р В±РЎР‚Р В°Р В·Р С•Р Р† */
                int n = tnp_scan_range((uint8_t *)rlo, (uint8_t *)rhi);
                if (n > 0) {
                    nreg++;
                    nsites += n;
                    if (tnp_logh != INVALID_HANDLE_VALUE) {
                        char msg[176];
                        _snprintf(msg, sizeof(msg) - 1,
                                  "TNP: JIT-РЎРѓР С”Р В°Р Р…(%s) [%p+%I64x): %d РЎРѓР В°Р в„–РЎвЂљР С•Р Р†\r\n",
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
                  "TNP: JIT-РЎРѓР С”Р В°Р Р…(%s): РЎР‚Р ВµР С–Р С‘Р С•Р Р…Р С•Р Р†=%d Р Р†РЎРѓР ВµР С–Р С• РЎРѓР В°Р в„–РЎвЂљР С•Р Р†=%d\r\n",
                  why, nreg, nsites);
        msg[sizeof(msg) - 1] = 0;
        os_log(NULL, msg);
    }
    tnp_in_jit_scan = 0;
}

/* РІвЂќР‚РІвЂќР‚ Р Т‘Р С‘Р В°Р С–Р Р…Р С•РЎРѓРЎвЂљР С‘Р С”Р В° #BP (B-2044: opencode 0x80000003 Р Р…Р В° Р В·Р В°Р С—Р В°РЎвЂљРЎвЂЎР ВµР Р…Р Р…Р С•Р С
 * РЎРѓР В°Р в„–РЎвЂљР Вµ РІР‚вЂќ VEH Р Р†РЎвЂ№РЎвЂ¦Р С•Р Т‘Р С‘Р В» Р вЂќР С› Р В»Р С•Р С–Р В° depth, РЎвЂљ.Р Вµ. pc=Rip-1 Р Р…Р Вµ РЎРѓР С•Р Р†Р С—Р В°Р В» Р С‘Р В»Р С‘
 * *(pc)!=0xCC). Р вЂєР С•Р С–Р С‘РЎР‚РЎС“Р ВµР С Р С—Р С•Р В»Р Р…РЎС“РЎР‹ РЎвЂћР В°Р С”РЎвЂљРЎС“РЎР‚РЎС“: РЎвЂљР С•РЎвЂЎР Р…РЎвЂ№Р в„– Rip, ExceptionAddress,
 * Р С‘РЎвЂ¦ РЎР‚Р В°РЎРѓРЎвЂ¦Р С•Р В¶Р Т‘Р ВµР Р…Р С‘Р Вµ Р С‘ Р В±Р В°Р в„–РЎвЂљРЎвЂ№ Р С—Р В°Р СРЎРЏРЎвЂљР С‘ [Rip-3 .. Rip+9] Р Р…Р В° Р СР С•Р СР ВµР Р…РЎвЂљ Р В»Р С•Р Р†РЎС“РЎв‚¬Р С”Р С‘
 * (Р С—Р С•Р С”РЎР‚РЎвЂ№Р Р†Р В°Р ВµРЎвЂљ [pc-2..pc+8] Р С—РЎР‚Р С‘ РЎРѓРЎвЂљР В°Р Р…Р Т‘Р В°РЎР‚РЎвЂљР Р…Р С•Р в„– РЎРѓР ВµР СР В°Р Р…РЎвЂљР С‘Р С”Р Вµ Rip=pc+1).   */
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
        /* B-2046 Р С—.3: AV Р С‘Р В· РЎвЂЎРЎвЂљР ВµР Р…Р С‘Р в„– HANGWATCH РІР‚вЂќ Р С”Р С•РЎР‚Р С•РЎвЂљР С”Р В°РЎРЏ РЎРѓРЎвЂљРЎР‚Р С•Р С”Р В° Р Р†
         * [HANGW]-РЎвЂћР С•РЎР‚Р СР В°РЎвЂљР Вµ (Р Р…Р Вµ VEH-ANY-Р Т‘Р В°Р СР С—), Р С•Р В±РЎР‚Р В°Р В±Р С•РЎвЂљР С”Р В° РІР‚вЂќ Р В»Р С•Р С”Р В°Р В»РЎРЉР Р…РЎвЂ№Р С
         * __except Р Р† tnp_read_qword (Р С—РЎР‚Р С•Р Т‘Р С•Р В»Р В¶Р С‘РЎвЂљРЎРЉ Р С—Р С•Р С‘РЎРѓР С”)             */
        if (er->ExceptionCode == 0xC0000005 && tnp_hw_busy) {
            char m2[112];
            _snprintf(m2, sizeof(m2) - 1,
                      "[HANGW] AV РЎвЂЎРЎвЂљР ВµР Р…Р С‘РЎРЏ Р С—Р В°Р СРЎРЏРЎвЂљР С‘ РЎвЂ Р ВµР В»Р С‘: addr=%p РІР‚вЂќ РЎРѓР С”Р С‘Р С— РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ РЎвЂ№\r\n",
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
        /* B-2044: Р С—РЎР‚Р С‘ #BP РІР‚вЂќ Р С—Р С•Р В»Р Р…Р В°РЎРЏ РЎвЂћР В°Р С”РЎвЂљРЎС“РЎР‚Р В° Р Т‘Р В»РЎРЏ РЎР‚Р В°Р В·Р В±Р С•РЎР‚Р В° РЎРѓР ВµР СР В°Р Р…РЎвЂљР С‘Р С”Р С‘ Rip */
        if (er->ExceptionCode == EXCEPTION_BREAKPOINT)
            tnp_log_bp(c, er);
        /* РЎвЂ Р ВµР С—Р С•РЎвЂЎР С”Р В° Р Р†РЎвЂ№Р В·Р С•Р Р†Р С•Р Р†: Р С—Р ВµРЎР‚Р Р†РЎвЂ№Р Вµ 8 qword РЎРѓРЎвЂљР ВµР С”Р В°, РЎР‚Р ВµР В·Р С•Р В»Р Р† Р Р† mod+off */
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
        /* trap: РЎРѓРЎвЂљР В°Р Р…Р Т‘Р В°РЎР‚РЎвЂљР Р…Р С• Rip = pc+1, Р СњР С› Р Т‘Р С•РЎРѓРЎвЂљР В°Р Р†Р С”Р В° Р В±Р ВµР В· Р С•РЎвЂљР В»Р В°Р Т‘РЎвЂЎР С‘Р С”Р В°
         * (Р С—Р С•Р Р†РЎвЂљР С•РЎР‚Р Р…РЎвЂ№Р в„– Р Р†РЎвЂ¦Р С•Р Т‘ Р С—Р С•РЎРѓР В»Р Вµ CONTINUE_EXECUTION, Р Р†РЎвЂ¦Р С•Р Т‘ РЎвЂЎР ВµРЎР‚Р ВµР В· CD 03,
         * РЎвЂЎРЎС“Р В¶Р С•Р в„– SEH) Р Т‘Р В°РЎвЂРЎвЂљ РЎР‚Р В°РЎРѓРЎвЂ¦Р С•Р В¶Р Т‘Р ВµР Р…Р С‘РЎРЏ РІР‚вЂќ РЎвЂћР В°Р С”РЎвЂљРЎС“РЎР‚Р В° B-2044. Р В Р В°Р В·Р В±Р С•РЎР‚
         * Р С”Р В°Р Р…Р Т‘Р С‘Р Т‘Р В°РЎвЂљР С•Р Р† (Rip-1 / Rip / Р С–Р С•Р Р…Р С”Р В° E9-Р С—Р ВµРЎР‚Р ВµРЎвЂ¦Р С•Р Т‘Р В°) РІР‚вЂќ Р Р† РЎРЏР Т‘РЎР‚Р Вµ.  */
        pc = 0;
        __try { pc = tnp_bp_site((uintptr_t)c->Rip); }
        __except (EXCEPTION_EXECUTE_HANDLER) { pc = 0; }
        if (pc == 0)
            return EXCEPTION_CONTINUE_SEARCH;  /* РЎвЂЎРЎС“Р В¶Р С•Р в„– Р В±РЎР‚Р ВµР в„–Р С”Р С—Р С•Р С‘Р Р…РЎвЂљ */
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
    /* B-2052: rescan JIT-РЎР‚Р ВµР С–Р С‘Р С•Р Р…Р С•Р Р† Р С—Р С•РЎРѓР В»Р Вµ CPUID-Р В»Р С•Р Р†РЎС“РЎв‚¬Р С”Р С‘ РІР‚вЂќ РЎР‚Р ВµР С–Р С‘Р С•Р Р…РЎвЂ№,
     * РЎРѓР С•Р В·Р Т‘Р В°Р Р…Р Р…РЎвЂ№Р Вµ/Р Т‘Р С•Р С—Р С‘РЎРѓР В°Р Р…Р Р…РЎвЂ№Р Вµ РЎРѓ Р С—РЎР‚Р С•РЎв‚¬Р В»Р С•Р С–Р С• РЎРѓР С”Р В°Р Р…Р В°, Р В»Р В°РЎвЂљРЎС“РЎР‹РЎвЂљРЎРѓРЎРЏ Р Т‘Р С• РЎРѓР Р†Р С•Р С‘РЎвЂ¦
     * Р С—Р ВµРЎР‚Р Р†РЎвЂ№РЎвЂ¦ Р С‘РЎРѓР С—Р С•Р В»Р Р…Р ВµР Р…Р С‘Р в„–, Р ВµРЎРѓР В»Р С‘ РЎвЂљР Вµ Р ВµРЎвЂ°РЎвЂ Р Р†Р С—Р ВµРЎР‚Р ВµР Т‘Р С‘ (Р С–Р С‘Р С—Р С•РЎвЂљР ВµР В·Р В° B-2051:
     * РЎвЂЎР ВµРЎРѓРЎвЂљР Р…РЎвЂ№Р в„– CPUID Р Р† Р С”РЎС“РЎвЂЎР Вµ РІР‚вЂќ Р Т‘Р ВµРЎвЂљР В»Р С•Р С” bun 1.4.x). Р В¤Р С•РЎР‚Р СР В° Р В±Р ВµРЎР‚РЎвЂР С Р С‘Р В·
     * РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ РЎвЂ№ Р СџР С›Р РЋР вЂєР вЂў tnp_trap: РЎРѓР В°Р в„–РЎвЂљ Р СР С•Р С– Р В±РЎвЂ№РЎвЂљРЎРЉ Р В·Р В°РЎР‚Р ВµР С–Р С‘РЎРѓРЎвЂљРЎР‚Р С‘РЎР‚Р С•Р Р†Р В°Р Р…
     * Р Т‘Р С‘Р Р…Р В°Р СР С‘РЎвЂЎР ВµРЎРѓР С”Р С‘ (known == NULL Р Р…Р В° Р Р†РЎвЂ¦Р С•Р Т‘Р Вµ).                     */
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

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ verify_start: Р С–РЎР‚Р В°Р Р…Р С‘РЎвЂ Р В° Р С‘Р Р…РЎРѓРЎвЂљРЎР‚РЎС“Р С”РЎвЂ Р С‘Р С‘ РЎвЂЎР ВµРЎР‚Р ВµР В· .pdata РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚
 * Р РЋР С”Р В°Р Р…Р ВµРЎР‚ Р В»Р С•Р Р†Р С‘РЎвЂљ РЎРѓРЎвЂ№РЎР‚РЎвЂ№Р Вµ Р В±Р В°Р в„–РЎвЂљРЎвЂ№ (0F A2 Р С‘ РЎвЂљ.Р С—.); Р ВµРЎРѓР В»Р С‘ Р С•Р Р…Р С‘ Р В»Р ВµР В¶Р В°РЎвЂљ Р Р†Р Р…РЎС“РЎвЂљРЎР‚Р С‘ Р Т‘РЎР‚РЎС“Р С–Р С•Р в„–
 * Р С‘Р Р…РЎРѓРЎвЂљРЎР‚РЎС“Р С”РЎвЂ Р С‘Р С‘ (disp/imm), ud2-Р С—Р В°РЎвЂљРЎвЂЎ Р ВµРЎвЂ Р В»Р С•Р СР В°Р ВµРЎвЂљ. Р ТђР С•Р Т‘Р С‘Р С length-Р Т‘Р ВµР С”Р С•Р Т‘Р ВµРЎР‚Р С•Р С Р С•РЎвЂљ
 * Р Р…Р В°РЎвЂЎР В°Р В»Р В° РЎвЂћРЎС“Р Р…Р С”РЎвЂ Р С‘Р С‘ (RANGE Р С‘Р В· .pdata) Р Т‘Р С• Р С”Р В°Р Р…Р Т‘Р С‘Р Т‘Р В°РЎвЂљР В° РІР‚вЂќ РЎвЂљР С•РЎвЂЎР Р…Р С• РЎРѓР С•Р Р†Р С—Р В°Р В»Р С‘ =
 * Р Р…Р В°РЎРѓРЎвЂљР С•РЎРЏРЎвЂ°Р В°РЎРЏ Р С–РЎР‚Р В°Р Р…Р С‘РЎвЂ Р В°. Р вЂ™Р Р…Р Вµ .pdata (JIT-Р С—Р В°Р СРЎРЏРЎвЂљРЎРЉ) РІР‚вЂќ Р Т‘Р С•Р Р†Р ВµРЎР‚РЎРЏР ВµР С.                */

/* length-Р Т‘Р ВµР С”Р С•Р Т‘Р ВµРЎР‚ Р С—Р ВµРЎР‚Р ВµР Р…Р ВµРЎРѓРЎвЂР Р… Р Р† tnp_core.c (tnp_insn_len) РІР‚вЂќ Р ВµР Т‘Р С‘Р Р…Р В°РЎРЏ
 * РЎР‚Р ВµР В°Р В»Р С‘Р В·Р В°РЎвЂ Р С‘РЎРЏ РЎРѓ Linux-РЎР‚Р С‘Р С–Р С•Р С .eh_frame. */

static int tnp_verify_start(tnp_os_t *os, uintptr_t addr)
{
    (void)os;
    static uintptr_t v_lo, v_hi;          /* Р С”Р ВµРЎв‚¬ Р С—Р С•РЎРѓР В»Р ВµР Т‘Р Р…Р ВµР С–Р С• Р СР С•Р Т‘РЎС“Р В»РЎРЏ */
    static uint8_t *v_base;

    uint8_t *mbase = NULL;
    if (v_base && addr >= v_lo && addr < v_hi) {
        mbase = v_base;
    } else {
        /* B-2052: Р Т‘Р ВµРЎв‚¬РЎвЂР Р†Р В°РЎРЏ Р С—РЎР‚Р С•Р Р†Р ВµРЎР‚Р С”Р В° Р С—Р С• РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ Р Вµ Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– Р СџР вЂўР В Р вЂ™Р В«Р Сљ Р Т‘Р ВµР В»Р С•Р С:
           Р В°Р Т‘РЎР‚Р ВµРЎРѓ Р Р†Р Р…Р Вµ Р Р†РЎРѓР ВµРЎвЂ¦ Р С•Р В±РЎР‚Р В°Р В·Р С•Р Р† РІР‚вЂќ JIT-Р С—Р В°Р СРЎРЏРЎвЂљРЎРЉ РІвЂ вЂ™ Р Т‘Р С•Р Р†Р ВµРЎР‚РЎРЏРЎвЂљРЎРЉ РЎРѓРЎР‚Р В°Р В·РЎС“.
           Р В Р В°Р Р…РЎРЉРЎв‚¬Р Вµ Р С”Р В°Р В¶Р Т‘РЎвЂ№Р в„– Р С”Р В°Р Р…Р Т‘Р С‘Р Т‘Р В°РЎвЂљ Р Р†Р Р…Р Вµ Р С”Р ВµРЎв‚¬Р В° РЎС“РЎвЂ¦Р С•Р Т‘Р С‘Р В» Р Р† Toolhelp-РЎРѓР Р…Р В°Р С—РЎв‚¬Р С•РЎвЂљ;
           Р С—Р С•Р Т‘ РЎвЂ¦РЎС“Р С”Р В°Р СР С‘ VirtualAlloc/VirtualProtect (SCAN_JIT) РЎРѓР С•РЎвЂљР Р…Р С‘
           РЎвЂљР В°Р С”Р С‘РЎвЂ¦ Р Р†РЎвЂ№Р В·Р С•Р Р†Р С•Р Р† Р Р…Р В° РЎРѓР С”Р В°Р Р… РІР‚вЂќ РЎР‚Р С‘РЎРѓР С” loader-lock Р С‘ РЎвЂљР С•РЎР‚Р СР С•Р В·Р В°.      */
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
        if (mbase == NULL) return 1;      /* JIT-Р С—Р В°Р СРЎРЏРЎвЂљРЎРЉ: Р Р…Р Вµ Р С—РЎР‚Р С•Р Р†Р ВµРЎР‚Р С‘РЎвЂљРЎРЉ */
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
    /* Р В±Р С‘Р Р…Р В°РЎР‚Р Р…РЎвЂ№Р в„– Р С—Р С•Р С‘РЎРѓР С”: Р С—Р С•РЎРѓР В»Р ВµР Т‘Р Р…РЎРЏРЎРЏ Р В·Р В°Р С—Р С‘РЎРѓРЎРЉ РЎРѓ BeginAddress <= rva */
    DWORD lo = 0, hi = n;
    while (lo < hi) {
        DWORD mid = (lo + hi) / 2;
        if (rf[mid].BeginAddress <= rva) lo = mid + 1; else hi = mid;
    }
    if (lo == 0) return 1;                /* Р Р…Р Вµ Р Р…Р В°РЎв‚¬Р В»Р С‘ РІР‚вЂќ Р Т‘Р С•Р Р†Р ВµРЎР‚РЎРЏР ВµР С */
    rf += lo - 1;                         /* Р В·Р В°Р С—Р С‘РЎРѓРЎРЉ РЎРѓ Begin <= rva */
    if (rva >= rf->EndAddress) return 1;  /* Р Т‘РЎвЂ№РЎР‚Р В° Р СР ВµР В¶Р Т‘РЎС“ РЎвЂћРЎС“Р Р…Р С”РЎвЂ Р С‘РЎРЏР СР С‘ РІР‚вЂќ Р Т‘Р С•Р Р†Р ВµРЎР‚РЎРЏР ВµР С */

    /* РЎвЂ¦Р С•Р Т‘ length-Р Т‘Р ВµР С”Р С•Р Т‘Р ВµРЎР‚Р В° Р С•РЎвЂљ Р Р…Р В°РЎвЂЎР В°Р В»Р В° РЎвЂћРЎС“Р Р…Р С”РЎвЂ Р С‘Р С‘ */
    uint8_t *p = mbase + rf->BeginAddress;
    uint8_t *fe = mbase + rf->EndAddress;
    while ((uintptr_t)p < addr) {
        int n = tnp_insn_len(p, fe);
        if (n <= 0) return 0;
        /* Р Т‘Р ВµР С”Р С•Р Т‘Р ВµРЎР‚ Р Р…Р Вµ РЎРѓР СР С•Р С– (Р С—РЎР‚Р С•Р В±Р ВµР В» Р С—Р С•Р С”РЎР‚РЎвЂ№РЎвЂљР С‘РЎРЏ) РІР‚вЂќ Р С›Р СћР С™Р С’Р вЂ” РЎРѓР В°Р в„–РЎвЂљРЎС“ (РЎР‚Р В°Р Р…РЎРЉРЎв‚¬Р Вµ Р В±РЎвЂ№Р В»
           trust РІвЂ вЂ™ ud2 Р С—Р С•Р С—Р В°Р Т‘Р В°Р В» Р Р† РЎРѓР ВµРЎР‚Р ВµР Т‘Р С‘Р Р…РЎС“ Р С—Р В°РЎР‚РЎвЂ№ Р С‘Р Р…РЎРѓРЎвЂљРЎР‚РЎС“Р С”РЎвЂ Р С‘Р в„– Р С‘ Р В»Р С•Р СР В°Р В» Р С”Р С•Р Т‘:
           Р С”Р В»Р В°РЎРѓРЎРѓ lea+bsr, SIB=F3 + REX 0F BD Р Р†РЎвЂ№Р С–Р В»РЎРЏР Т‘Р С‘РЎвЂљ Р С”Р В°Р С” lzcnt).
           Р СџРЎР‚Р С•Р С—РЎС“РЎвЂ°Р ВµР Р…Р Р…РЎвЂ№Р в„– РЎРѓР В°Р в„–РЎвЂљ Р В±Р ВµР В·Р С•Р С—Р В°РЎРѓР Р…Р ВµР Вµ: Р С•Р Р… Р В»Р С‘Р В±Р С• Р ВµРЎРѓРЎвЂљР ВµРЎРѓРЎвЂљР Р†Р ВµР Р…Р Р…Р С• #UD, Р В»Р С‘Р В±Р С•
           РІР‚вЂќ Р Р† РЎвЂ¦РЎС“Р Т‘РЎв‚¬Р ВµР С РЎРѓР В»РЎС“РЎвЂЎР В°Р Вµ РІР‚вЂќ BSF-РЎРѓР ВµР СР В°Р Р…РЎвЂљР С‘Р С”Р В° Р Р…Р В° Penryn, Р В»Р С•Р С”Р В°Р В»РЎРЉР Р…Р С•.    */
        p += n;
        if ((uintptr_t)p > addr) return 0;
        /* walk Р С—РЎР‚Р С•РЎв‚¬РЎвЂР В» Р СљР ВР СљР С› РЎРѓР В°Р в„–РЎвЂљР В° РІвЂ вЂ™ Р В±Р В°Р в„–РЎвЂљРЎвЂ№ Р Р†Р Р…РЎС“РЎвЂљРЎР‚Р С‘ РЎвЂЎРЎС“Р В¶Р С•Р в„– Р С‘Р Р…РЎРѓРЎвЂљРЎР‚РЎС“Р С”РЎвЂ Р С‘Р С‘ РІвЂ вЂ™ FP */
        if ((uintptr_t)p - (uintptr_t)mbase - rf->BeginAddress > 0x10000)
            return 1;                     /* runaway РІР‚вЂќ Р Р…Р Вµ РЎС“Р Р†Р ВµРЎР‚Р ВµР Р…, Р Т‘Р С•Р Р†Р ВµРЎР‚РЎРЏР ВµР С */
    }
    /* РЎвЂћР С‘Р В»РЎРЉРЎвЂљРЎР‚ jump-РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ : Р В»Р С‘Р Р…Р ВµР в„–Р Р…РЎвЂ№Р в„– Р Т‘Р ВµР С”Р С•Р Т‘ Р СР С•Р В¶Р ВµРЎвЂљ Р’В«Р С—РЎР‚Р С•Р в„–РЎвЂљР С‘Р’В» РЎРѓР С”Р Р†Р С•Р В·РЎРЉ РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ РЎС“
       Р С—Р ВµРЎР‚Р ВµРЎвЂ¦Р С•Р Т‘Р С•Р Р† (4-Р В±Р В°Р в„–РЎвЂљР С•Р Р†РЎвЂ№Р Вµ dword-РЎРѓР СР ВµРЎвЂ°Р ВµР Р…Р С‘РЎРЏ Р Т‘Р ВµР С”Р С•Р Т‘Р С‘РЎР‚РЎС“РЎР‹РЎвЂљРЎРѓРЎРЏ Р С”Р В°Р С” Р С‘Р Р…РЎРѓРЎвЂљРЎР‚РЎС“Р С”РЎвЂ Р С‘Р С‘).
       Р СћР В°Р В±Р В»Р С‘РЎвЂ Р В° = Р СР Р…Р С•Р С–Р С• Р С—Р С•Р Т‘РЎР‚РЎРЏР Т‘ Р С‘Р Т‘РЎС“РЎвЂ°Р С‘РЎвЂ¦ Р Р†РЎвЂ№РЎР‚Р С•Р Р†Р Р…Р ВµР Р…Р Р…РЎвЂ№РЎвЂ¦ dword, Р С—Р С•РЎвЂ¦Р С•Р В¶Р С‘РЎвЂ¦ Р Р…Р В°
       РЎРѓР СР ВµРЎвЂ°Р ВµР Р…Р С‘РЎРЏ; Р Р† РЎР‚Р ВµР В°Р В»РЎРЉР Р…Р С•Р С Р С”Р С•Р Т‘Р Вµ РЎвЂљР В°Р С”Р С•Р Вµ Р С—Р С•РЎвЂЎРЎвЂљР С‘ Р Р…Р Вµ Р Р†РЎРѓРЎвЂљРЎР‚Р ВµРЎвЂЎР В°Р ВµРЎвЂљРЎРѓРЎРЏ.          */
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
        if (total >= 8 && hits >= 6) return 0;    /* РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ Р В° РІР‚вЂќ Р Р…Р Вµ Р С”Р С•Р Т‘ */
    }
    return 1;                             /* РЎвЂљР С•РЎвЂЎР Р…Р С• РЎРѓР С•Р Р†Р С—Р В°Р В»Р С‘ */
}

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ РЎРѓР С”Р В°Р Р… Р В·Р В°Р С–РЎР‚РЎС“Р В¶Р ВµР Р…Р Р…РЎвЂ№РЎвЂ¦ Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚
 * v1: Р С—Р С• РЎС“Р СР С•Р В»РЎвЂЎР В°Р Р…Р С‘РЎР‹ Р СћР С›Р вЂєР В¬Р С™Р С› Р С•Р В±РЎР‚Р В°Р В· Р С—РЎР‚Р С‘Р В»Р С•Р В¶Р ВµР Р…Р С‘РЎРЏ РІР‚вЂќ Р С—Р В°РЎвЂљРЎвЂЎ ud2 Р Р† РЎРѓР С‘РЎРѓРЎвЂљР ВµР СР Р…РЎвЂ№РЎвЂ¦
 * DLL Р Р…Р ВµР В±Р ВµР В·Р С•Р С—Р В°РЎРѓР ВµР Р… (Р В»Р С•Р В¶Р Р…Р С•-Р С—Р С•Р В·Р С‘РЎвЂљР С‘Р Р†Р Р…РЎвЂ№Р Вµ РЎРѓР В°Р в„–РЎвЂљРЎвЂ№ Р Р† .text РЎРѓ Р Т‘Р В°Р Р…Р Р…РЎвЂ№Р СР С‘/jump-
 * РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ Р В°Р СР С‘ Р В»Р С•Р СР В°РЎР‹РЎвЂљ Р Р†Р ВµРЎвЂљР Р†Р В»Р ВµР Р…Р С‘РЎРЏ: cmd.exe Р С—Р В°Р Т‘Р В°Р В» РЎРѓ Р С—РЎР‚РЎвЂ№Р В¶Р С”Р С•Р С Р Р† Р С”РЎС“РЎвЂЎРЎС“).
 * PASS_TNP_SCAN_ALL=1 РІР‚вЂќ РЎРѓРЎвЂљР В°РЎР‚Р С•Р Вµ Р С—Р С•Р Р†Р ВµР Т‘Р ВµР Р…Р С‘Р Вµ (Р Р†РЎРѓР Вµ Р СР С•Р Т‘РЎС“Р В»Р С‘).              */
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
            /* РЎРѓР Р†Р С•Р в„– Р СР С•Р Т‘РЎС“Р В»РЎРЉ Р Р…Р Вµ РЎРѓР С”Р В°Р Р…Р С‘РЎР‚РЎС“Р ВµР С: Р С‘Р Р…Р В°РЎвЂЎР Вµ ud2 Р С—Р С•Р С—Р В°Р Т‘РЎвЂРЎвЂљ Р Р†
               __cpuidex РЎРЊР СРЎС“Р В»РЎРЏРЎвЂљР С•РЎР‚Р В° РІвЂ вЂ™ РЎР‚Р ВµР С”РЎС“РЎР‚РЎРѓР С‘РЎРЏ VEH РІвЂ вЂ™ stack overflow */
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

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ Р С‘Р Р…Р В¶Р ВµР С”РЎвЂљ Р Р† Р Т‘Р С•РЎвЂЎР ВµРЎР‚Р Р…Р С‘Р Вµ Р С—РЎР‚Р С•РЎвЂ Р ВµРЎРѓРЎРѓРЎвЂ№ РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚
 * Р С’Р Т‘РЎР‚Р ВµРЎРѓ LoadLibraryA Р Р† Р В¦Р вЂўР вЂєР В: Р В±Р В°Р В·Р В° kernel32 РЎвЂ Р ВµР В»Р С‘ + РЎРѓР СР ВµРЎвЂ°Р ВµР Р…Р С‘Р Вµ
 * LoadLibraryA Р С•РЎвЂљ Р Р…Р В°РЎв‚¬Р ВµР в„– Р В±Р В°Р В·РЎвЂ№ kernel32 (Р С—Р ВµРЎР‚Р ВµР Р…Р С•РЎРѓ РЎвЂЎР ВµРЎР‚Р ВµР В· Toolhelp). */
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
        tnp_inject(pi->hProcess, pi->hThread);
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

/* РЎвЂ¦РЎС“Р С” IAT Р С•Р В±Р С•Р С‘РЎвЂ¦ CreateProcess Р Р†Р С• Р Р†РЎРѓР ВµРЎвЂ¦ Р СР С•Р Т‘РЎС“Р В»РЎРЏРЎвЂ¦ Р С•Р В±РЎР‚Р В°Р В·Р В° */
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
    if (cur == NULL) return;      /* B-2052: Р Р…Р Вµ РЎРЊР С”РЎРѓР С—Р С•РЎР‚РЎвЂљР С‘РЎР‚РЎС“Р ВµРЎвЂљРЎРѓРЎРЏ РІР‚вЂќ Р Р…Р Вµ РЎвЂ¦РЎС“Р С”Р В°РЎвЂљРЎРЉ
                                   * (Р С‘Р Р…Р В°РЎвЂЎР Вµ NULL-РЎРѓР В»Р С•РЎвЂљРЎвЂ№ delay-import Р С—РЎР‚Р С‘Р СРЎС“РЎвЂљ
                                   *  Р В°Р Т‘РЎР‚Р ВµРЎРѓ РЎвЂ¦РЎС“Р С”Р В°) */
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

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ B-2052: IAT-РЎвЂ¦РЎС“Р С”Р С‘ Р С—Р ВµРЎР‚Р ВµРЎвЂ¦Р С•Р Т‘Р С•Р Р† Р Р† EXECUTE РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚
 * Р вЂєР С•Р Р†РЎРЏРЎвЂљ Р С‘РЎРѓР С—Р С•Р В»Р Р…РЎРЏР ВµР СРЎвЂ№Р Вµ РЎР‚Р ВµР С–Р С‘Р С•Р Р…РЎвЂ№, РЎРѓР С•Р В·Р Т‘Р В°Р Р…Р Р…РЎвЂ№Р Вµ Р СџР С›Р РЋР вЂєР вЂў init-РЎРѓР С”Р В°Р Р…Р В°. Р ТђРЎС“Р С”Р В°Р ВµРЎвЂљРЎРѓРЎРЏ
 * IAT Р СћР С›Р вЂєР В¬Р С™Р С› Р С–Р В»Р В°Р Р†Р Р…Р С•Р С–Р С• Р С•Р В±РЎР‚Р В°Р В·Р В° (Р С”Р В°Р С” CreateProcessW/A): Р С—РЎС“РЎвЂљР С‘ JIT
 * bun (VirtualAlloc/VirtualProtect Zig/wtf) Р С‘Р Т‘РЎС“РЎвЂљ РЎвЂЎР ВµРЎР‚Р ВµР В· Р ВµР С–Р С• IAT.
 * Р С›Р С–РЎР‚Р В°Р Р…Р С‘РЎвЂЎР ВµР Р…Р С‘РЎРЏ: Р Р†РЎвЂ№Р В·Р С•Р Р†РЎвЂ№ Р С‘Р В· ntdll/KernelBase Р СР С‘Р СР С• IAT Р С‘ Р С‘Р В· Р Т‘РЎР‚РЎС“Р С–Р С‘РЎвЂ¦
 * Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– Р Р…Р Вµ Р Р†Р С‘Р Т‘Р Р…РЎвЂ№ РІР‚вЂќ Р С‘РЎвЂ¦ Р В·Р В°Р С”РЎР‚РЎвЂ№Р Р†Р В°РЎР‹РЎвЂљ trap-rescan Р С‘ РЎвЂљР С‘Р С” HANGWATCH.  */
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
        os_log(NULL, "TNP: SCAN_JIT РІР‚вЂќ РЎвЂ¦РЎС“Р С”Р С‘ VA/VA2/VP РЎС“РЎРѓРЎвЂљР В°Р Р…Р С•Р Р†Р В»Р ВµР Р…РЎвЂ№\r\n");
}

/* в”Ђв”Ђ B-2061: child-РёРЅР¶РµРєС‚ Р‘Р•Р— CreateRemoteThread (main-thread РјРµС‚РѕРґ) в”Ђв”Ђ
 * Р”РІРµ РїСЂРёС‡РёРЅС‹ СЃР»РѕРјР°РЅРЅРѕСЃС‚Рё СЃС‚Р°СЂРѕРіРѕ РїСѓС‚Рё:
 *  1. GetModuleFileNameA(NULL) РІРѕР·РІСЂР°С‰Р°Р» РїСѓС‚СЊ EXE СЂРµР±С‘РЅРєР°, Р° РЅРµ
 *     pass_tnp.dll в†’ LoadLibraryA РіСЂСѓР·РёР» РЅРµ С‚РѕС‚ РјРѕРґСѓР»СЊ;
 *  2. CreateRemoteThread РєСЂР°РґС‘С‚ process-init СЂРµР±С‘РЅРєР° (LdrpInitialize-
 *     Process + TLS-callbacks = mimalloc once РЅР° remote-РїРѕС‚РѕРєРµ,
 *     main = РІС‚РѕСЂРѕР№ РїРѕС‚РѕРє в†’ С‚РѕС‚ Р¶Рµ GPA-СЃР°РјРѕРґРµРґР»РѕРє, B-2059).
 *
 * РќРѕРІС‹Р№ РїСѓС‚СЊ: pi->hThread СЂРµР±С‘РЅРєР° suspended РЅР° СЃРёСЃС‚РµРјРЅРѕР№ С‚РѕС‡РєРµ вЂ”
 * SetThreadContext(Rip = entry-stub РІ СЂРµР±С‘РЅРєРµ). Р РµР±С‘РЅРѕРє СЂРµР·СЋРјРёС‚СЃСЏ
 * (СЃРЅР°СЂСѓР¶Рё): LdrpInitializeProcess + TLS-callbacks РЅР° РџР•Р Р’РћРњ РїРѕС‚РѕРєРµ
 * (mimalloc once Р·Р°РІРµСЂС€Р°РµС‚СЃСЏ РЅР°С‚РёРІРЅРѕ) в†’ entry-stub в†’ LoadLibraryA
 * pass_tnp.dll (tnp_self вЂ” РїСѓС‚СЊ РЅР°С€РµРіРѕ DLL) в†’ tnp_init (СЃРєР°РЅ +
 * PAGEMAP-FIX) в†’ jmp entry в†’ СЂРµР±С‘РЅРѕРє instrumented.                    */
static void tnp_inject(HANDLE hproc, HANDLE hthread)
{
    typedef LONG (WINAPI *tnp_NQIP_t)(HANDLE, ULONG, void *, ULONG, PULONG);
    static tnp_NQIP_t pNtQIP;
    char path[MAX_PATH];
    unsigned char pbi[48], pe[8];
    ULONG_PTR peb, base, imgbase, entry, la;
    LONG e_lfanew;
    DWORD entry_rva;
    SIZE_T plen;
    LPVOID rem, stub;
    unsigned char st[64];
    size_t n;
    ULONG rlen = 0;
    CONTEXT ctx;

    if (!GetModuleFileNameA(tnp_self, path, MAX_PATH)) return;
    if (pNtQIP == NULL) {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        if (nt == NULL) return;
        pNtQIP = (tnp_NQIP_t)(void *)GetProcAddress(nt,
                     "NtQueryInformationProcess");
        if (pNtQIP == NULL) return;
    }
    memset(pbi, 0, sizeof(pbi));
    if (pNtQIP(hproc, 0 /*ProcessBasicInformation*/, pbi, sizeof(pbi),
              &rlen) != 0) return;
    memcpy(&peb, pbi + 8, sizeof(peb));
    if (peb == 0) return;
    if (!ReadProcessMemory(hproc, (LPCVOID)(peb + 0x10), &imgbase,
                           sizeof(imgbase), NULL) || imgbase == 0) return;
    base = imgbase;
    if (!ReadProcessMemory(hproc, (LPCVOID)(base + 0x3C), pe, 4, NULL))
        return;
    memcpy(&e_lfanew, pe, 4);
    if (!ReadProcessMemory(hproc, (LPCVOID)(base + e_lfanew + 0x28),
                           &entry_rva, 4, NULL)) return;
    entry = base + entry_rva;
    la = (uintptr_t)GetProcAddress(tnp_k32, "LoadLibraryA");
    if (la == 0) return;

    plen = strlen(path) + 1;
    rem = VirtualAllocEx(hproc, NULL, plen, MEM_COMMIT, PAGE_READWRITE);
    if (rem == NULL) return;
    if (!WriteProcessMemory(hproc, rem, path, plen, NULL)) {
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return;
    }
    /* СЃС‚Р°Р±: sub rsp,0x28; movabs rcx,path; movabs rax,LLA; call rax;
       add rsp,0x28; movabs rax,entry; jmp rax                          */
    n = 0;
    st[n++]=0x48; st[n++]=0x83; st[n++]=0xEC; st[n++]=0x28;
    st[n++]=0x48; st[n++]=0xB9;
    memcpy(st+n, &rem, 8); n += 8;
    st[n++]=0x48; st[n++]=0xB8;
    memcpy(st+n, &la, 8); n += 8;
    st[n++]=0xFF; st[n++]=0xD0;
    st[n++]=0x48; st[n++]=0x83; st[n++]=0xC4; st[n++]=0x28;
    st[n++]=0x48; st[n++]=0xB8;
    memcpy(st+n, &entry, 8); n += 8;
    st[n++]=0xFF; st[n++]=0xE0;

    stub = VirtualAllocEx(hproc, NULL, 4096, MEM_COMMIT,
                          PAGE_EXECUTE_READWRITE);
    if (stub == NULL) { VirtualFreeEx(hproc, rem, 0, MEM_RELEASE); return; }
    if (!WriteProcessMemory(hproc, stub, st, n, NULL)) {
        VirtualFreeEx(hproc, stub, 0, MEM_RELEASE);
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return;
    }
    FlushInstructionCache(hproc, stub, n);

    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(hthread, &ctx)) {
        VirtualFreeEx(hproc, stub, 0, MEM_RELEASE);
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return;
    }
    ctx.Rip = (DWORD64)(uintptr_t)stub;
    SetThreadContext(hthread, &ctx);
    /* resume вЂ” РІ tnp_spawn СЃРЅР°СЂСѓР¶Рё                                     */
}


/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ HANGWATCH (TNP): РЎРѓРЎвЂљР С•РЎР‚Р С•Р В¶ + Р Т‘Р В°Р СР С— РЎРѓРЎвЂљР ВµР С”Р С•Р Р† Р С—Р С•РЎвЂљР С•Р С”Р С•Р Р† РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚
 * bun Р С—Р С•Р Т‘ РЎРѓР С—РЎС“РЎвЂћР С•Р С Р В±Р В»Р С•Р С”Р С‘РЎР‚Р С•Р Р†Р В°Р В»РЎРѓРЎРЏ (B-2042) Р вЂР вЂўР вЂ” Р ВµР Т‘Р С‘Р Р…Р С•Р С–Р С• Р С‘РЎРѓР С”Р В»РЎР‹РЎвЂЎР ВµР Р…Р С‘РЎРЏ РІР‚вЂќ РЎРѓР Р…Р С‘Р СР В°Р ВµР С
 * РЎРѓРЎвЂљР ВµР С”Р С‘ РЎРѓР В°Р СР С‘: РЎР‚Р В°Р В· Р Р† РЎРѓР ВµР С”РЎС“Р Р…Р Т‘РЎС“ РЎРѓРЎвЂљР С•РЎР‚Р С•Р В¶ Р С—РЎР‚Р С•Р Р†Р ВµРЎР‚РЎРЏР ВµРЎвЂљ РЎвЂљР С‘Р С” Р С—Р С•РЎРѓР В»Р ВµР Т‘Р Р…Р ВµР в„– Р В»Р С•Р Р†РЎС“РЎв‚¬Р С”Р С‘;
 * РЎвЂљР С‘РЎв‚¬Р С‘Р Р…Р В° Р Т‘Р С•Р В»РЎРЉРЎв‚¬Р Вµ PASS_TNP_HANGSEC РЎРѓР ВµР С”РЎС“Р Р…Р Т‘ РІвЂ вЂ™ Р Т‘Р В»РЎРЏ Р С”Р В°Р В¶Р Т‘Р С•Р С–Р С• Р С—Р С•РЎвЂљР С•Р С”Р В°:
 * SuspendThread РІвЂ вЂ™ GetThreadContext РІвЂ вЂ™ pc + РЎРѓР С”Р В°Р Р… РЎРѓРЎвЂљР ВµР С”Р В° (64 Р С™Р вЂ) Р Р…Р В° Р В°Р Т‘РЎР‚Р ВµРЎРѓР В°
 * Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– РІвЂ вЂ™ Р Р† Р В»Р С•Р С– Р С”Р В°Р С” [HANGW]. PASS_TNP_NOHANGWATCH=1 РІР‚вЂќ Р Р†РЎвЂ№Р С”Р В»РЎР‹РЎвЂЎР С‘РЎвЂљРЎРЉ.
 *
 * B-2046 Р С—.3: РЎРѓР С•Р В±РЎРѓРЎвЂљР Р†Р ВµР Р…Р Р…РЎвЂ№Р в„– РЎв‚¬РЎС“Р С РЎС“Р В±РЎР‚Р В°Р Р…:
 *  - РЎвЂЎРЎвЂљР ВµР Р…Р С‘Р Вµ РЎвЂЎРЎС“Р В¶Р С•Р в„– Р С—Р В°Р СРЎРЏРЎвЂљР С‘ РІР‚вЂќ Р С—Р С•РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂЎР Р…Р С•, РЎвЂљР С•Р В»РЎРЉР С”Р С• COMMITTED-РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ РЎвЂ№
 *    (VirtualQuery, Р С”Р ВµРЎв‚¬ Р С—Р С•РЎРѓР В»Р ВµР Т‘Р Р…Р ВµР в„– РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ РЎвЂ№), Р С—РЎР‚Р С‘ Р С•РЎвЂљР С”Р В°Р В·Р Вµ РІР‚вЂќ Р РЋР С™Р ВР Сџ РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ РЎвЂ№
 *    (Р Р…Р Вµ break: Р Р…Р В°Р Т‘ guard-РЎРѓРЎвЂљРЎР‚Р С•Р С”Р С•Р в„– РЎРѓРЎвЂљР ВµР С”Р В° Р В»Р ВµР В¶Р В°РЎвЂљ Р Р†Р В°Р В»Р С‘Р Т‘Р Р…РЎвЂ№Р Вµ Р С”Р В°Р Т‘РЎР‚РЎвЂ№);
 *  - AV Р С‘Р В· HANGWATCH Р Р…Р Вµ Р СРЎС“РЎРѓР С•РЎР‚Р С‘РЎвЂљ VEH-ANY: Р С—Р С•РЎвЂљР С•Р С”-Р СР В°РЎР‚Р С”Р ВµРЎР‚ tnp_hw_busy,
 *    VEH Р С—Р С‘РЎв‚¬Р ВµРЎвЂљ Р С”Р С•РЎР‚Р С•РЎвЂљР С”РЎС“РЎР‹ [HANGW]-РЎРѓРЎвЂљРЎР‚Р С•Р С”РЎС“ Р Р†Р СР ВµРЎРѓРЎвЂљР С• Р С—Р С•Р В»Р Р…Р С•Р С–Р С• Р Т‘Р В°Р СР С—Р В°;
 *  - Р Р† Р Т‘Р В°Р СР С—Р Вµ Р С—Р С•РЎвЂљР С•Р С”Р В° РІР‚вЂќ Р С‘ RAX (Р Р…Р С•Р СР ВµРЎР‚ Р В°Р С”РЎвЂљР С‘Р Р†Р Р…Р С•Р С–Р С• syscall Р Р† Р СР С•Р СР ВµР Р…РЎвЂљ wait:
 *    Р Р† ntdll-Р В·Р В°Р С–Р В»РЎС“РЎв‚¬Р С”Р В°РЎвЂ¦ Р Р…Р С•Р СР ВµРЎР‚ Р В»Р ВµР В¶Р С‘РЎвЂљ Р Р† RAX; РЎРѓР Р†Р ВµРЎР‚Р С”Р В° РЎРѓ РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ Р ВµР в„– Zw* Р С—Р С•
 *    RVA РІР‚вЂќ Р СР ВµРЎвЂљР С•Р Т‘ Р Р† TNP-REPORT).                                   */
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

/* РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ Р В° Р Р†Р В°Р В»Р С‘Р Т‘Р Р…Р В° Р Т‘Р В»РЎРЏ РЎвЂЎРЎвЂљР ВµР Р…Р С‘РЎРЏ? (COMMITTED; Р С”Р ВµРЎв‚¬Р С‘РЎР‚РЎС“Р ВµР С Р С—Р С•РЎРѓР В»Р ВµР Т‘Р Р…РЎР‹РЎР‹) */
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

/* Р В°Р Т‘РЎР‚Р ВµРЎРѓ РЎвЂЎР С‘РЎвЂљР В°Р ВµР СР С•Р С–Р С• qword: Р С—Р С•РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂЎР Р…Р С•, VirtualQuery + __try-РЎРѓРЎвЂљРЎР‚Р В°РЎвЂ¦Р С•Р Р†Р С”Р В° */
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
        tnp_hangwatch_log("[HANGW] tid=%lu: GetThreadContext Р С•РЎвЂљР С”Р В°Р В·\r\n",
                          (unsigned long)tid);
        return;
    }
    DWORD pcoff = 0;
    const char *pcmod = tnp_mod_of((uintptr_t)c.Rip, &pcoff);
    /* RAX: Р Р† ntdll-Р В·Р В°Р С–Р В»РЎС“РЎв‚¬Р С”Р Вµ syscall-Р Р…Р С•Р СР ВµРЎР‚ Р В¶Р Т‘РЎвЂРЎвЂљ Р Р† RAX РІР‚вЂќ Р С‘Р СРЎРЏ Р С•Р В¶Р С‘Р Т‘Р В°РЎР‹РЎвЂ°Р ВµР С–Р С•
     * syscall Р В±Р ВµР В· Р С•РЎвЂљР В»Р В°Р Т‘РЎвЂЎР С‘Р С”Р В° (РЎРѓР Р†Р ВµРЎР‚Р С”Р В° РЎРѓ РЎвЂљР В°Р В±Р В»Р С‘РЎвЂ Р ВµР в„– Zw* Р С—Р С• RVA)           */
    tnp_hangwatch_log("[HANGW] tid=%lu pc=%s+0x%lx rax=%I64x rsp=%p\r\n",
                      (unsigned long)tid, pcmod, (unsigned long)pcoff,
                      (unsigned long long)c.Rax,
                      (void *)(uintptr_t)c.Rsp);
    /* РЎвЂћРЎРЉРЎР‹Р С”РЎРѓ/Р В»Р С•Р С”-Р В°РЎР‚Р С–РЎС“Р СР ВµР Р…РЎвЂљРЎвЂ№: WaitOnAddress(RCX=addr,RDX=&cmp,R8=size,R9=to),
       SRW(RCX=PSRWLOCK): Р Т‘Р В°Р СР С— Р С—Р В°Р СРЎРЏРЎвЂљР С‘ Р С—Р С• RCX Р С‘ RDX (Р В·Р Р…Р В°РЎвЂЎР ВµР Р…Р С‘Р Вµ РЎРѓР В»Р С•Р Р†Р В° Р В»Р С•Р С”Р В°) */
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
    /* B-2056: mimalloc-Р С”Р С•Р Р…РЎвЂљР ВµР С”РЎРѓРЎвЂљ (РЎР‚Р В°Р В·Р В±Р С•РЎР‚ Р Р†РЎвЂљР С•РЎР‚Р С•Р в„– Р ВР В): per-thread РЎРѓРЎвЂљРЎР‚РЎС“Р С”РЎвЂљРЎС“РЎР‚Р В°
     * = RSI (Р Т‘Р С‘Р Р…Р В°Р СР С‘РЎвЂЎР ВµРЎРѓР С”Р С‘Р в„– РЎРѓР В»Р С•РЎвЂљ, РЎРѓР В»Р С•Р Р†Р С• 0x69b7680); Р С—Р С•Р В»РЎРЏ +0x410/+0x418 =
     * РЎС“Р С”Р В°Р В·Р В°РЎвЂљР ВµР В»Р С‘ РЎвЂ¦Р С‘Р С—Р В°; [tls+0x418]+0x558 = GPA SRW 0x6ac8170. Р вЂќР В°Р СР С— RSI
     * Р С‘ Р ВµР С–Р С• РЎвЂ¦Р С‘Р С—-Р С—Р С•Р В»Р ВµР в„– РІР‚вЂќ Р Р†Р С‘Р Т‘Р ВµР Р… Р Р†Р В»Р В°Р Т‘Р ВµР В»Р ВµРЎвЂ /РЎРѓР С•РЎРѓРЎвЂљР С•РЎРЏР Р…Р С‘Р Вµ Р С—РЎР‚Р С‘ Р Т‘Р ВµРЎвЂљР В»Р С•Р С”Р Вµ.          */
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
    /* B-2058: TEB-Р С—РЎР‚Р С•Р В±РЎвЂ№ Р С—Р С•РЎвЂљР С•Р С”Р В° (РЎР‚Р ВµРЎв‚¬Р В°РЎР‹РЎвЂ°Р С‘Р Вµ Р С—Р С• Р В°Р Р…Р В°Р В»Р С‘Р В·РЎС“ Р Р†РЎвЂљР С•РЎР‚Р С•Р в„– Р ВР В,
     * scripts/b2058_Р С’Р СњР С’Р вЂєР ВР вЂ”.md Р’В§0/Р’В§7):
     *  - TEB+0x1780 = TlsExpansionSlots; [exp+0x1FF8] = expansion[1023]
     *    (=raw TLS-Р С‘Р Р…Р Т‘Р ВµР С”РЎРѓ 1087) РІР‚вЂќ Р’В«Р С•Р Т‘Р С‘Р Р… qword РЎР‚Р ВµРЎв‚¬Р В°Р ВµРЎвЂљ Р Р†РЎРѓРЎвЂР’В» Р Т‘Р В»РЎРЏ fallback-
     *    Р СР С•Р Т‘Р ВµР В»Р С‘ Р СРЎС“РЎРѓР С•РЎР‚Р Р…Р С•Р С–Р С• theap; [exp+0x1FF0] = expansion[1022] (P1-
     *    Р С—Р В°РЎвЂљРЎвЂЎ РЎвЂЎР С‘РЎвЂљР В°Р ВµРЎвЂљ Р ВµР С–Р С•); NULL Р СР В°РЎРѓРЎРѓР С‘Р Р† РІвЂЎвЂ™ РЎвЂћР С•Р В»Р В±РЎРЊР С” NULL РІвЂЎвЂ™ Р С”Р В°Р Р…Р В°Р В» Р Т‘РЎР‚РЎС“Р С–Р С•Р в„–;
     *  - TEB+0x58 = Р СР В°РЎРѓРЎРѓР С‘Р Р† static-TLS; [arr+0] = Р В±Р В»Р С•Р С” Р СР С•Р Т‘РЎС“Р В»РЎРЏ-Р Р†Р В»Р В°Р Т‘Р ВµР В»РЎРЉРЎвЂ Р В°
     *    Р С‘Р Р…Р Т‘Р ВµР С”РЎРѓР В° 0 (bun.exe vs pass_tnp.dll РІР‚вЂќ Р С”Р В°Р Р…Р В°Р В» РЎРѓР СР ВµРЎвЂ°РЎвЂР Р…Р Р…Р С•Р С–Р С• Р С‘Р Р…Р Т‘Р ВµР С”РЎРѓР В°);
     *  - РЎРѓР В°Р С TEB Р С—Р С•РЎвЂљР С•Р С”Р В° РІР‚вЂќ РЎРѓР Р†Р ВµРЎР‚Р С”Р В° РЎРѓ once-РЎРѓР В»Р С•Р Р†Р С•Р С 0x6AC8168 (RVA+Р В±Р В°Р В·Р В°):
     *    Р Р†Р В»Р В°Р Т‘Р ВµР В»Р ВµРЎвЂ  process-init = remote-Р С—Р С•РЎвЂљР С•Р С” Р С‘Р Р…Р В¶Р ВµР С”РЎвЂљР С•РЎР‚Р В° (Р’В§0) Р Т‘Р С•Р С”Р В°Р В·Р В°Р Р…,
     *    Р ВµРЎРѓР В»Р С‘ once.tid Р Р…Р Вµ РЎРѓР С•Р Р†Р С—Р В°Р Т‘Р В°Р ВµРЎвЂљ Р Р…Р С‘ РЎРѓ Р С•Р Т‘Р Р…Р С‘Р С Р В¶Р С‘Р Р†РЎвЂ№Р С TEB Р Т‘Р В°Р СР С—Р В°.        */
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
            /* THREAD_BASIC_INFORMATION (Р В»Р С•Р С”Р В°Р В»РЎРЉР Р…Р С•, Р В±Р ВµР В· winternl.h):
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
                tnp_hangwatch_log("[HANGW] tid=%lu NtQIT Р С•РЎвЂљР С”Р В°Р В·\r\n",
                                  (unsigned long)tid);
            }
        }
    }
    tnp_hw_busy = 0;
    if (!c.Rsp) return;
    /* РЎРѓР С”Р В°Р Р… РЎРѓРЎвЂљР ВµР С”Р В°: Р В°Р Т‘РЎР‚Р ВµРЎРѓР В° Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– = Р Р†Р ВµРЎР‚Р С•РЎРЏРЎвЂљР Р…РЎвЂ№Р Вµ РЎвЂћРЎР‚Р ВµР в„–Р СРЎвЂ№ Р Р†РЎвЂ№Р В·Р С•Р Р†Р В°;
       Р С•РЎвЂљР С”Р В°Р В· РЎвЂЎРЎвЂљР ВµР Р…Р С‘РЎРЏ РІвЂ вЂ™ Р РЋР С™Р ВР Сџ РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ РЎвЂ№ (Р Р†РЎвЂ№РЎв‚¬Р Вµ guard-РЎРѓРЎвЂљРЎР‚Р С•Р С”Р С‘ РІР‚вЂќ Р Р†Р В°Р В»Р С‘Р Т‘Р Р…РЎвЂ№Р Вµ)   */
    tnp_hw_busy = 1;                     /* AV Р С•РЎвЂљРЎРѓРЎР‹Р Т‘Р В° РІР‚вЂќ Р Р…Р Вµ Р Р† VEH-ANY */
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
            q |= 0xFFF;                  /* Р С—Р ВµРЎР‚Р ВµРЎРѓР С”Р С•Р С” Р Р…Р В° РЎРѓР В»Р ВµР Т‘. РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ РЎС“ */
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
    if (hangsec == 0) return 0;              /* Р Р†РЎвЂ№Р С”Р В»РЎР‹РЎвЂЎР ВµР Р… */
    int dumped_this_silence = 0;
    uint64_t prev_tick = tnp_last_trap_tick();
    uint32_t idx_last = 0;               /* B-2057: РЎвЂљР С•Р В»РЎРЉР С”Р С• Р СњР С›Р вЂ™Р В«Р вЂў Р В·Р В°Р С—Р С‘РЎРѓР С‘ Р В·Р В° РЎвЂљР С‘Р С”
                                     * (Р Т‘РЎР‚РЎРЊР Р… Р Р…Р Вµ Р С—Р С•РЎвЂљРЎР‚Р ВµР В±Р В»РЎРЏР ВµРЎвЂљ Р С”Р С•Р В»РЎРЉРЎвЂ Р С•; Р С—Р ВµРЎвЂЎР В°РЎвЂљРЎРЉ
                                     * Р С—Р ВµРЎР‚Р ВµР С”РЎР‚РЎвЂ№Р Р†Р В°РЎР‹РЎвЂ°Р С‘РЎвЂ¦РЎРѓРЎРЏ Р С•Р С”Р С•Р Р… Р Т‘Р В°Р Р†Р В°Р В»Р В° Р’В«РЎРѓР В±РЎР‚Р С•РЎРѓРЎвЂ№
                                     * seqР’В» Р Р† Р В»Р С•Р С–Р Вµ Р СР ВµР В¶Р Т‘РЎС“ РЎвЂљР С‘Р С”Р В°Р СР С‘)         */
    for (;;) {
        Sleep(1000);
        /* B-2055/B-2057: Р Р†РЎвЂ№Р С–РЎР‚РЎС“Р В·Р С”Р В° РЎРѓР В»Р ВµР Т‘Р В° CPUID/xgetbv Р С—Р С• РЎвЂљР С‘Р С”РЎС“ РІР‚вЂќ
         * Р В±Р ВµР В·РЎС“РЎРѓР В»Р С•Р Р†Р Р…Р В°РЎРЏ (Р Р…Р Вµ РЎвЂљР С•Р В»РЎРЉР С”Р С• Р Р† РЎвЂљР С‘РЎв‚¬Р С‘Р Р…Р Вµ: РЎРѓР С—Р С‘Р Р…-РЎРЊР С”РЎРѓР С—Р ВµРЎР‚Р С‘Р СР ВµР Р…РЎвЂљРЎвЂ№ Р Т‘Р С•Р В»Р В¶Р Р…РЎвЂ№
         * Р Т‘Р В°Р СР С—Р С‘РЎвЂљРЎРЉРЎРѓРЎРЏ). Р вЂ”Р В°Р С—Р С‘РЎРѓРЎРЉ {leaf, sub, tid, pad} (B-2057: TID
         * РЎР‚Р В°Р В·Р Т‘Р ВµР В»РЎРЏР ВµРЎвЂљ 5 Р С—Р С•РЎвЂљР С•Р С”Р С•Р Р† РЎвЂћР В°Р В·РЎвЂ№ A; Р СР В°РЎР‚Р С”Р ВµРЎР‚-Р В»Р С‘РЎРѓРЎвЂљ 0xF01D0 = xgetbv
         * (sub = XCR0.hi, pad = XCR0.lo). SEQ Р СР С•Р Р…Р С•РЎвЂљР С•Р Р…Р Р…РЎвЂ№Р в„– Р С–Р В»Р С•Р В±Р В°Р В»РЎРЉР Р…Р С•. */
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
        /* B-2052: РЎвЂљР С‘Р С”-РЎРѓР С”Р В°Р Р… JIT-РЎР‚Р ВµР С–Р С‘Р С•Р Р…Р С•Р Р† РІР‚вЂќ РЎРѓРЎвЂљРЎР‚Р В°РЎвЂ¦Р С•Р Р†Р С”Р В° RWX-РЎР‚Р ВµР С–Р С‘Р С•Р Р…Р С•Р Р†,
         * Р С–Р Т‘Р Вµ Р С”Р С•Р Т‘ Р Т‘Р С•Р С—Р С‘РЎРѓРЎвЂ№Р Р†Р В°Р ВµРЎвЂљРЎРѓРЎРЏ Р СџР С›Р РЋР вЂєР вЂў Р С”Р С•Р СР СР С‘РЎвЂљР В° (РЎвЂ¦РЎС“Р С”Р С‘ VA/VP РЎвЂљР В°Р С”Р С•Р в„–
         * Р С—Р ВµРЎР‚Р ВµРЎвЂ¦Р С•Р Т‘ Р Р…Р Вµ Р Р†Р С‘Р Т‘РЎРЏРЎвЂљ). Р вЂ™Р Р…Р Вµ Р СР С•Р Т‘РЎС“Р В»Р ВµР в„–/Р С—РЎС“Р В»Р В°, tnp_lock Р Т‘Р ВµРЎР‚Р В¶Р С‘Р С.  */
        if (tnp_scan_jit_enabled()) {
            EnterCriticalSection(&tnp_lock);
            tnp_scan_jit_span(0, (uintptr_t)-1, "hw");
            LeaveCriticalSection(&tnp_lock);
        }
        uint64_t last = tnp_last_trap_tick();
        uint64_t now  = (uint64_t)GetTickCount();
        if (last != prev_tick) {          /* Р В°Р С”РЎвЂљР С‘Р Р†Р Р…Р С•РЎРѓРЎвЂљРЎРЉ Р Р†Р ВµРЎР‚Р Р…РЎС“Р В»Р В°РЎРѓРЎРЉ */
            prev_tick = last;
            dumped_this_silence = 0;
            continue;
        }
        if (dumped_this_silence) continue;      /* Р С•Р Т‘Р С‘Р Р… Р Т‘Р В°Р СР С— Р Р…Р В° РЎРЊР С—Р С‘Р В·Р С•Р Т‘ РЎвЂљР С‘РЎв‚¬Р С‘Р Р…РЎвЂ№ */
        if (now <= last || now - last < (uint64_t)hangsec * 1000ull) continue;
        dumped_this_silence = 1;
        tnp_hangwatch_log("[HANGW] == РЎвЂљР В°Р С”РЎвЂљ: Р В»Р С•Р Р†РЎС“РЎв‚¬Р ВµР С” Р Р…Р ВµРЎвЂљ %lu Р СРЎРѓ РІР‚вЂќ Р Т‘Р В°Р СР С— Р С—Р С•РЎвЂљР С•Р С”Р С•Р Р†\r\n",
                          (unsigned long)(now - last));
        tnp_build_module_table();            /* РЎРѓР Р†Р ВµР В¶Р С‘Р Вµ Р СР С•Р Т‘РЎС“Р В»Р С‘ Р Т‘Р В»РЎРЏ RVA */
        /* PASS_TNP_WATCH_RVA="rva1[,rva2..]" РІР‚вЂќ Р Т‘Р В°Р СР С—Р В° QWORD-Р С•Р Р† Р С–Р В»Р В°Р Р†Р Р…Р С•Р С–Р С•
         * Р С•Р В±РЎР‚Р В°Р В·Р В° Р С”Р В°Р В¶Р Т‘РЎвЂ№Р в„– РЎвЂљР В°Р С”РЎвЂљ РЎвЂљР С‘РЎв‚¬Р С‘Р Р…РЎвЂ№ (РЎРЊР Р†Р С•Р В»РЎР‹РЎвЂ Р С‘РЎРЏ РЎРѓР В»Р С•Р Р†Р В° Р СРЎС“РЎвЂљР ВµР С”РЎРѓР В°/РЎвЂћРЎРЉРЎР‹Р С”РЎРѓР В°
         * Р В±Р ВµР В· Р С•РЎвЂљР В»Р В°Р Т‘РЎвЂЎР С‘Р С”Р В°; B-2050: РЎРѓР В»Р С•Р Р†Р С• GPA-Р СРЎС“РЎвЂљР ВµР С”РЎРѓР В° bun 1.4.x)        */
        {
            char wr[128];
            if (GetEnvironmentVariableA("PASS_TNP_WATCH_RVA", wr, sizeof(wr)) > 0
                && tnp_nmods > 0) {
                uintptr_t base = tnp_mods[0].lo;   /* Р С–Р В»Р В°Р Р†Р Р…РЎвЂ№Р в„– exe */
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
        /* Р Р†РЎРѓР Вµ Р С—Р С•РЎвЂљР С•Р С”Р С‘ Р С—РЎР‚Р С•РЎвЂ Р ВµРЎРѓРЎРѓР В° */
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
        /* РЎРѓРЎвЂљР С•РЎР‚Р С•Р В¶ Р Т‘Р В°Р СР С—Р С‘РЎвЂљ Р С”Р В°Р В¶Р Т‘РЎвЂ№Р в„– РЎвЂљР В°Р С”РЎвЂљ РЎвЂљР С‘РЎв‚¬Р С‘Р Р…РЎвЂ№ РІР‚вЂќ Р В»Р С•Р С– РЎР‚Р В°РЎРѓРЎвЂљРЎвЂРЎвЂљ, Р Р…Р С• hang-Р С—Р ВµРЎР‚Р С‘Р С•Р Т‘
         * Р С•Р С–РЎР‚Р В°Р Р…Р С‘РЎвЂЎР ВµР Р… Р В¶Р С‘Р В·Р Р…РЎРЉРЎР‹ Р С—РЎР‚Р С•РЎвЂ Р ВµРЎРѓРЎРѓР В°; Р Т‘Р В°Р В»РЎРЉРЎв‚¬Р Вµ РЎР‚Р ВµРЎв‚¬Р В°Р ВµРЎвЂљ Р С•Р С—Р ВµРЎР‚Р В°РЎвЂљР С•РЎР‚            */
    }
}

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ B-2060: PAGEMAP-FIX (Р С—Р С•РЎР‚РЎвЂљ B-2023 Р С‘Р В· DR-Р С”Р В»Р С‘Р ВµР Р…РЎвЂљР В°) РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚
 * mimalloc 3.5.3 Р Р† bun: page-map Р РЋР СћР С’Р СћР ВР В§Р вЂўР РЋР С™Р ВР в„ў (.data, RVA 0x69B7860:
 * count=1, capacity=0x38 РІР‚вЂќ РЎР‚Р С•РЎРѓРЎвЂљ Р СР В°РЎвЂљР ВµР СР В°РЎвЂљР С‘РЎвЂЎР ВµРЎРѓР С”Р С‘ Р Р…Р ВµР Р†Р С•Р В·Р СР С•Р В¶Р ВµР Р…). Р вЂєРЎР‹Р В±Р В°РЎРЏ
 * РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ Р В° РЎРѓ VA РІвЂ°Тђ 512 Р СљР С‘Р вЂ (top_idx = addr>>29 РІвЂ°Тђ 1) Р Р…Р Вµ РЎР‚Р ВµР С–Р С‘РЎРѓРЎвЂљРЎР‚Р С‘РЎР‚РЎС“Р ВµРЎвЂљРЎРѓРЎРЏ
 * РІвЂ вЂ™ seggetРІвЂ вЂ™NULL РІвЂ вЂ™ Р’В«memory allocation of N bytes failedР’В» РІвЂ вЂ™ fail-fast.
 * Р вЂќР С‘Р Р…Р В°Р СР С‘РЎвЂЎР ВµРЎРѓР С”Р В°РЎРЏ Р С”Р В°РЎР‚РЎвЂљР В° (576Р С™) РЎРѓР С•Р В·Р Т‘Р В°РЎвЂРЎвЂљРЎРѓРЎРЏ Р Р† _mi_process_init РІвЂ вЂ™ call 0x2500,
 * Р Р…Р С• Р С—Р С•Р Т‘ PASS РЎвЂ Р ВµР С—Р С•РЎвЂЎР С”Р В° Р Т‘Р С• Р Р…Р ВµРЎвЂ Р Р…Р Вµ Р Т‘Р С•РЎвЂ¦Р С•Р Т‘Р С‘РЎвЂљ (Р С”Р В°Р С” Р С‘ Р Р† DR, B-2023).
 *
 * Р В¤Р С‘Р С”РЎРѓ: Р Т‘Р С• Р С—Р ВµРЎР‚Р Р†Р С•Р С–Р С• bun-Р С”Р С•Р Т‘Р В° (Р Р…Р В°РЎв‚¬ DllMain РЎРѓРЎвЂљР В°РЎР‚РЎвЂљРЎС“Р ВµРЎвЂљ entry-stub'Р С•Р С Р вЂќР С›
 * entry) Р В°Р В»Р В»Р С•РЎвЂ Р С‘РЎР‚Р С•Р Р†Р В°РЎвЂљРЎРЉ Р С”Р В°РЎР‚РЎвЂљРЎС“ 2Р СљР С‘Р вЂ+64Р С™, Р СР В°Р С”Р ВµРЎвЂљ 1:1 Р С—Р С• Р Т‘Р С‘Р В·Р В°РЎРѓР СРЎС“ init-Р Р†Р ВµРЎвЂљР С”Р С‘
 * (count=(cap-0x38)/8+1=270330 РІвЂ вЂ™ VA Р Т‘Р С• ~132 Р СћР С‘Р вЂ; submaps[0]=map+cap
 * РІР‚вЂќ Р Р†РЎРѓРЎвЂљРЎР‚Р С•Р ВµР Р…Р Р…Р В°РЎРЏ РЎРѓРЎС“Р В±Р СР В°Р С—Р В° #0; memid/SRWLOCK Р Р…РЎС“Р В»РЎРЏР СР С‘), Р СР С‘Р С–РЎР‚Р С‘РЎР‚Р С•Р Р†Р В°РЎвЂљРЎРЉ
 * РЎРѓРЎС“Р В±Р СР В°Р С—РЎвЂ№ РЎРѓРЎвЂљР В°РЎР‚Р С•Р в„– Р С”Р В°РЎР‚РЎвЂљРЎвЂ№, PRE-SEED 1024 РЎРѓРЎС“Р В±Р СР В°Р С— (B-2036: worker-Р Т‘Р ВµР Т‘Р В»Р С•Р С”
 * РЎвЂЎР ВµРЎР‚Р ВµР В· on-demand map_grow), Р В·Р В°Р СР ВµР Р…Р С‘РЎвЂљРЎРЉ РЎС“Р С”Р В°Р В·Р В°РЎвЂљР ВµР В»РЎРЉ [base+0x69B76C0]
 * (1518 РЎРѓРЎРѓРЎвЂ№Р В»Р С•Р С” Р Р† Р С”Р С•Р Т‘Р Вµ РІР‚вЂќ Р Р†РЎРѓР Вµ РЎвЂЎР ВµРЎР‚Р ВµР В· Р С–Р В»Р С•Р В±Р В°Р В»; Р Р…Р В° РЎРѓРЎвЂљР В°РЎвЂљР С‘РЎвЂЎР ВµРЎРѓР С”РЎС“РЎР‹ Р С”Р В°РЎР‚РЎвЂљРЎС“
 * Р С—РЎР‚РЎРЏР СРЎвЂ№РЎвЂ¦ РЎРѓРЎРѓРЎвЂ№Р В»Р С•Р С” 0).
 *
 * Р вЂњР ВµР в„–РЎвЂљ: РЎРѓР С‘Р С–Р Р…Р В°РЎвЂљРЎС“РЎР‚Р В° РЎРѓРЎвЂљР В°РЎвЂљР С‘РЎвЂЎР ВµРЎРѓР С”Р С•Р в„– Р С”Р В°РЎР‚РЎвЂљРЎвЂ№ [1, 0x38, 0, 0, 0x010100000002, 0]
 * РІР‚вЂќ Р Р…Р Вµ-bun РЎвЂ Р ВµР В»Р С‘ Р Р…Р Вµ РЎвЂљРЎР‚Р С•Р С–Р В°РЎР‹РЎвЂљРЎРѓРЎРЏ. Р С›РЎвЂљР С”Р В»РЎР‹РЎвЂЎР ВµР Р…Р С‘Р Вµ: PASS_TNP_NOPAGEMAPFIX=1.   */
static void tnp_pagemap_fix(void)
{
    unsigned char buf[8];
    char msg[512];
    int k;
    ULONG_PTR base = (ULONG_PTR)GetModuleHandleA(NULL);
    ULONG_PTR rva_global = 0x69B76C0, rva_static = 0x69B7860;
    const ULONG_PTR PM_CAP = 0x210000ull;              /* 2 РњРёР‘          */
    const ULONG_PTR PM_ALLOC = PM_CAP + 0x10000ull;    /* + СЃСѓР±РјР°РїР° #0   */
    const ULONG_PTR PM_COUNT = (PM_CAP - 0x38) / 8 + 1; /* 270330       */
    unsigned char *map;
    unsigned long long old_map = 0, old_cnt = 0, old_cap = 0;
    unsigned long long *q;
    int migrate_n = 0, seeded = 0, km;

    /* B-2060-РіРµРЅРµСЂРёРє: РµСЃР»Рё С„РёРєСЃРёСЂРѕРІР°РЅРЅС‹Рµ RVA РЅРµ РґР°СЋС‚ СЃРёРіРЅР°С‚СѓСЂСѓ
     * [1, 0x38, 0, 0] вЂ” СЃРєР°РЅРёСЂСѓРµРј .data РїРѕ РїР°С‚С‚РµСЂРЅСѓ СЃС‚Р°С‚РёС‡РµСЃРєРѕР№ РєР°СЂС‚С‹
     * (count=1, capacity=0x38, 0, 0) + РёС‰РµРј РіР»РѕР±Р°Р»СЊРЅС‹Р№ СѓРєР°Р·Р°С‚РµР»СЊ РЅР° РЅРµС‘.
     * Р Р°Р±РѕС‚Р°РµС‚ РґР»СЏ Р»СЋР±С‹С… РІРµСЂСЃРёР№ bun (1.4.4/1.4.5/1.3.11).               */
    {
        volatile unsigned long long *st =
            (volatile unsigned long long *)(base + rva_static);
        unsigned long long s0 = st[0], s1 = st[1], s4 = st[4], s5 = st[5];
        if (!(s0 == 1 && s1 == 0x38 && st[2] == 0 && st[3] == 0)) {
            /* С„РёРєСЃРёСЂРѕРІР°РЅРЅС‹Рµ RVA РЅРµ СЃРѕРІРїР°Р»Рё вЂ” РіРµРЅРµСЂРёС‡РµСЃРєРёР№ РїРѕРёСЃРє        */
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
                    /* РєР°РЅРґРёРґР°С‚ РЅР° СЃС‚Р°С‚РёС‡РµСЃРєСѓСЋ РєР°СЂС‚Сѓ: РёС‰РµРј СѓРєР°Р·Р°С‚РµР»СЊ
                     * РЅР° РЅРµС‘ РІ РїРµСЂРІС‹С… 64 РљРёР‘ С‚РѕР№ Р¶Рµ СЃРµРєС†РёРё            */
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
                os_log(NULL, "[PAGEMAP] B-2060: СЃРёРіРЅР°С‚СѓСЂР° РЅРµ РЅР°Р№РґРµРЅР° "
                             "(С„РёРєСЃ. RVA Рё РіРµРЅРїРѕРёСЃРє) вЂ” РЅРµ bun, С„РёРєСЃ "
                             "РЅРµ РїСЂРёРјРµРЅС‘РЅ\n");
                return;
            }
            rva_global = found_global - base;
            rva_static = found_static - base;
            k = _snprintf(msg, sizeof(msg) - 1,
                          "[PAGEMAP] B-2060: РіРµРЅРїРѕРёСЃРє: global=+%llx "
                          "static=+%llx\n",
                          (unsigned long long)rva_global,
                          (unsigned long long)rva_static);
            if (k > 0) { msg[k] = 0; os_log(NULL, msg); }
        }
    }

    if (GetEnvironmentVariableA("PASS_TNP_NOPAGEMAPFIX", buf, 8) > 0) {
        os_log(NULL, "[PAGEMAP] B-2060: Р С•РЎвЂљР С”Р В»РЎР‹РЎвЂЎРЎвЂР Р… (PASS_TNP_NOPAGEMAPFIX)\n");
        return;
    }
    /* РЎРѓРЎвЂљР В°РЎвЂљР С‘РЎвЂЎР ВµРЎРѓР С”Р В°РЎРЏ Р С”Р В°РЎР‚РЎвЂљР В°: РЎРѓР С‘Р С–Р Р…Р В°РЎвЂљРЎС“РЎР‚Р В° = Р С–Р ВµР в„–РЎвЂљ Р’В«РЎРЊРЎвЂљР С• bun РЎРѓ Р С•Р В¶Р С‘Р Т‘Р В°Р ВµР СР С•Р в„– Р СР С•Р Т‘Р ВµР В»РЎРЉРЎР‹Р’В»
     * (qword-РЎРѓРЎР‚Р В°Р Р†Р Р…Р ВµР Р…Р С‘Р Вµ РІР‚вЂќ [1, 0x38, 0, 0, 0x010100000002, 0])            */
    {
        volatile unsigned long long *st =
            (volatile unsigned long long *)(base + rva_static);
        unsigned long long s0 = st[0], s1 = st[1], s4 = st[4], s5 = st[5];
        if (!(s0 == 1 && s1 == 0x38 && st[2] == 0 && st[3] == 0)) {
            k = _snprintf(msg, sizeof(msg) - 1,
                          "[PAGEMAP] B-2060: РЎРѓР С‘Р С–Р Р…Р В°РЎвЂљРЎС“РЎР‚Р В° РЎРѓРЎвЂљР В°РЎвЂљР С‘РЎвЂЎР ВµРЎРѓР С”Р С•Р в„– Р С”Р В°РЎР‚РЎвЂљРЎвЂ№ Р Р…Р Вµ "
                          "РЎРѓР С•Р Р†Р С—Р В°Р В»Р В° (%llx,%llx,%llx,%llx) РІР‚вЂќ Р Р…Р Вµ bun-Р С—РЎР‚Р С•РЎвЂћР С‘Р В»РЎРЉ, "
                          "РЎвЂћР С‘Р С”РЎРѓ Р Р…Р Вµ Р С—РЎР‚Р С‘Р СР ВµР Р…РЎвЂР Р…\n",
                          (unsigned long long)s0, (unsigned long long)s1,
                          (unsigned long long)s4, (unsigned long long)s5);
            if (k > 0) { msg[k] = 0; os_log(NULL, msg); }
            return;
        }
        if (!(s4 == 0x010100000002ull && s5 == 0)) {
            os_log(NULL, "[PAGEMAP] B-2060: memid Р С•РЎвЂљР В»Р С‘РЎвЂЎР В°Р ВµРЎвЂљРЎРѓРЎРЏ Р С•РЎвЂљ 1.4.5 "
                         "(Р Т‘РЎР‚РЎС“Р С–Р В°РЎРЏ Р Р†Р ВµРЎР‚РЎРѓР С‘РЎРЏ bun) РІР‚вЂќ Р С—РЎР‚Р С‘Р СР ВµР Р…РЎРЏР ВµР С Р С—Р С• count/cap\n");
        }
    }
    memcpy(&old_map, (const void *)(base + rva_global), 8);
    if (old_map != 0) {
        memcpy(&old_cnt, (const void *)(old_map + 0x00), 8);
        memcpy(&old_cap, (const void *)(old_map + 0x08), 8);
    }
    if (old_map != 0 && old_cnt >= 4096) {
        os_log(NULL, "[PAGEMAP] B-2060: Р С”Р В°РЎР‚РЎвЂљР В° РЎС“Р В¶Р Вµ Р Т‘Р С•РЎРѓРЎвЂљР В°РЎвЂљР С•РЎвЂЎР Р…Р В° РІР‚вЂќ Р В·Р В°Р СР ВµР Р…Р В° "
                     "Р Р…Р Вµ Р Р…РЎС“Р В¶Р Р…Р В°\n");
        return;
    }
    map = (unsigned char *)VirtualAlloc(NULL, (SIZE_T)PM_ALLOC,
                                        MEM_RESERVE | MEM_COMMIT,
                                        PAGE_READWRITE);
    if (map == NULL) {
        os_log(NULL, "[PAGEMAP] B-2060: VirtualAlloc Р С•РЎвЂљР С”Р В°Р В·Р В°Р В» РІР‚вЂќ РЎвЂћР С‘Р С”РЎРѓ Р Р…Р Вµ "
                     "Р С—РЎР‚Р С‘Р СР ВµР Р…РЎвЂР Р…\n");
        return;
    }
    /* VirtualAlloc Р Р†Р ВµРЎР‚Р Р…РЎС“Р В» Р В·Р В°Р Р…РЎС“Р В»РЎвЂР Р…Р Р…РЎС“РЎР‹ Р С—Р В°Р СРЎРЏРЎвЂљРЎРЉ: memid/SRWLOCK/РЎРѓРЎС“Р В±Р СР В°Р С—РЎвЂ№
     * Р С•РЎРѓРЎвЂљР В°РЎР‹РЎвЂљРЎРѓРЎРЏ Р Р…РЎС“Р В»РЎРЏР СР С‘ РІР‚вЂќ Р Р†Р В°Р В»Р С‘Р Т‘Р Р…Р С•Р Вµ Р Р…Р В°РЎвЂЎР В°Р В»РЎРЉР Р…Р С•Р Вµ РЎРѓР С•РЎРѓРЎвЂљР С•РЎРЏР Р…Р С‘Р Вµ                  */
    q = (unsigned long long *)map;
    q[0x00 / 8] = PM_COUNT;                            /* count         */
    q[0x08 / 8] = PM_CAP;                              /* capacity      */
    q[0x30 / 8] = (unsigned long long)(uintptr_t)(map + (size_t)PM_CAP);
                                        /* submaps[0] = Р Р†РЎРѓРЎвЂљРЎР‚Р С•Р ВµР Р…Р Р…Р В°РЎРЏ #0   */
    /* Р СР С‘Р С–РЎР‚Р В°РЎвЂ Р С‘РЎРЏ РЎРѓРЎС“Р В±Р СР В°Р С— РЎРѓРЎвЂљР В°РЎР‚Р С•Р в„– Р С”Р В°РЎР‚РЎвЂљРЎвЂ№ (РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ РЎвЂ№, Р В·Р В°РЎР‚Р ВµР С–Р С‘РЎРѓРЎвЂљРЎР‚Р С‘РЎР‚Р С•Р Р†Р В°Р Р…Р Р…РЎвЂ№Р Вµ
     * Р Т‘Р С• Р Р…Р В°РЎРѓ РІР‚вЂќ Р Р…Р В°Р С—РЎР‚Р С‘Р СР ВµРЎР‚ Р В»Р С•Р В°Р Т‘Р ВµРЎР‚Р С•Р С РІР‚вЂќ Р С•РЎРѓРЎвЂљР В°РЎР‹РЎвЂљРЎРѓРЎРЏ Р Т‘Р С•РЎРѓРЎвЂљР С‘Р В¶Р С‘Р СРЎвЂ№Р СР С‘)              */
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
    /* B-2036: PRE-SEED 1024 РЎРѓРЎС“Р В±Р СР В°Р С— (64 Р С™Р С‘Р вЂ Р С”Р В°Р В¶Р Т‘Р В°РЎРЏ) РІР‚вЂќ on-demand
     * map_grow Р С—РЎС“РЎвЂљРЎРЉ Р Р…Р ВµР Т‘Р С•РЎРѓРЎвЂљР С‘Р В¶Р С‘Р С Р Р…Р В°РЎвЂљР С‘Р Р†Р Р…Р С• Р С‘ Р С—Р С•РЎвЂљР С•Р СРЎС“ Р Р…Р Вµ Р Р†РЎвЂ№РЎРѓРЎвЂљРЎР‚Р В°Р Т‘Р В°Р Р…;
     * worker-Р Т‘Р ВµР Т‘Р В»Р С•Р С” bun 1.4.x Р С—Р С•Р Т‘ PASS Р С‘Р СР ВµР Р…Р Р…Р С• РЎвЂљР В°Р С.                    */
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
                  "[PAGEMAP] B-2060: Р Т‘Р С‘Р Р…Р В°Р СР С‘РЎвЂЎР ВµРЎРѓР С”Р В°РЎРЏ Р С”Р В°РЎР‚РЎвЂљР В° РЎС“РЎРѓРЎвЂљР В°Р Р…Р С•Р Р†Р В»Р ВµР Р…Р В°: "
                  "map=%p count=%llu cap=%llu РЎРѓРЎС“Р В±Р СР В°Р С—РЎвЂ№: Р СР С‘Р С–РЎР‚Р С‘РЎР‚Р С•Р Р†Р В°Р Р…Р С•=%d "
                  "pre-seed=%d (РЎРѓРЎвЂљР В°РЎР‚Р В°РЎРЏ: map=%p count=%llu cap=%llu)\n",
                  (void *)map, (unsigned long long)PM_COUNT,
                  (unsigned long long)PM_CAP, migrate_n, seeded,
                  (void *)(uintptr_t)old_map,
                  (unsigned long long)old_cnt,
                  (unsigned long long)old_cap);
    if (k > 0) { msg[k] = 0; os_log(NULL, msg); }
}

/* РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ init / DllMain РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚РІвЂќР‚ */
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

    /* Р С‘Р Р…Р В¶Р ВµР С”РЎвЂљ Р Р† Р Т‘Р ВµРЎвЂљР ВµР в„– Р С—Р С•Р С”Р В° opt-in: IAT-РЎвЂ¦РЎС“Р С” CreateProcessW/A Р Р†РЎвЂ№Р В·РЎвЂ№Р Р†Р В°Р ВµРЎвЂљ
       Р С”РЎР‚Р В°РЎв‚¬ CreateProcessW Р Р† РЎРѓР С‘РЎРѓРЎвЂљР ВµР СР Вµ (kernelbase+0x68f2, rcx=3) РІР‚вЂќ
       TODO v2: РЎР‚Р В°Р В·Р С•Р В±РЎР‚Р В°РЎвЂљРЎРЉРЎРѓРЎРЏ Р С‘ Р Р†Р С”Р В»РЎР‹РЎвЂЎР С‘РЎвЂљРЎРЉ Р С—Р С• РЎС“Р СР С•Р В»РЎвЂЎР В°Р Р…Р С‘РЎР‹ */
    /* B-2062: child-инжект ВКЛЮЧЁН по умолчанию (opencode spawns себя
       как child — без инжекта child bun fails «missing SSE4.2» и
       родитель вечно ждёт IPC). Отключение: PASS_TNP_NOCHILD=1.        */
    if (GetEnvironmentVariableA("PASS_TNP_NOCHILD", NULL, 0) == 0) {
        tnp_iat_hook("CreateProcessW", (FARPROC)tnp_CreateProcessW_hook,
                     &tnp_real_CreateProcessW);
        tnp_iat_hook("CreateProcessA", (FARPROC)tnp_CreateProcessA_hook,
                     &tnp_real_CreateProcessA);
    }
    tnp_build_module_table();            /* Р Т‘Р В»РЎРЏ VEH-Р В»Р С•Р С–Р В° Р В±Р ВµР В· РЎРѓР С‘РЎРѓР С”Р С•Р В»Р В»Р С•Р Р† */
    /* B-2052: SCAN_JIT РІР‚вЂќ РЎвЂ¦РЎС“Р С”Р С‘ Р С—Р ВµРЎР‚Р ВµРЎвЂ¦Р С•Р Т‘Р С•Р Р† Р Р† EXECUTE + init-РЎРѓР С”Р В°Р Р….
       Р СџРЎС“Р В» РЎРѓРЎвЂљР В°Р В±Р С•Р Р† РЎС“Р В¶Р Вµ Р СР С•Р С– Р С—Р С•РЎРЏР Р†Р С‘РЎвЂљРЎРЉРЎРѓРЎРЏ (РЎРѓР С”Р В°Р Р… Р СР С•Р Т‘РЎС“Р В»Р ВµР в„– РІвЂ вЂ™ РЎвЂљРЎР‚Р В°Р СР С—Р В»Р С‘Р Р…РЎвЂ№) РІР‚вЂќ Р С•Р Р…
       Р Р† skip-Р В»Р С‘РЎРѓРЎвЂљР Вµ; init-РЎРѓР С”Р В°Р Р… Р С‘Р Т‘РЎвЂРЎвЂљ Р СџР С›Р РЋР вЂєР вЂў build_module_table, РЎвЂЎРЎвЂљР С•Р В±РЎвЂ№
       tnp_mod_of Р С•РЎвЂљРЎРѓР ВµР С”Р В°Р В» Р С•Р В±РЎР‚Р В°Р В·РЎвЂ№ Р В±Р ВµР В· РЎРѓР С‘РЎРѓР С”Р С•Р В»Р В»Р С•Р Р†.                  */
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
    /* B-2060: PAGEMAP-FIX РІР‚вЂќ Р Т‘Р С• bun-Р С”Р С•Р Т‘Р В° (Р СРЎвЂ№ Р Р† DllMain, entry-stub
     * Р С‘РЎРѓР С—Р С•Р В»Р Р…Р С‘Р В»РЎРѓРЎРЏ Р вЂќР С› entry): РЎРѓРЎвЂљР В°РЎвЂљР С‘РЎвЂЎР ВµРЎРѓР С”Р С‘Р в„– page-map mimalloc Р Р…Р Вµ РЎР‚Р В°РЎРѓРЎвЂљРЎвЂРЎвЂљ,
     * Р С—Р ВµРЎР‚Р Р†Р В°РЎРЏ РЎРѓРЎвЂљРЎР‚Р В°Р Р…Р С‘РЎвЂ Р В° РЎРѓ VA РІвЂ°Тђ 512 Р СљР С‘Р вЂ = fail-fast OOM. Р СџРЎР‚Р С•РЎвЂћР С‘Р В»РЎРЉР Р…РЎвЂ№Р в„–
     * Р С–Р ВµР в„–РЎвЂљ Р С—Р С• РЎРѓР С‘Р С–Р Р…Р В°РЎвЂљРЎС“РЎР‚Р Вµ РЎРѓРЎвЂљР В°РЎвЂљР С‘РЎвЂЎР ВµРЎРѓР С”Р С•Р в„– Р С”Р В°РЎР‚РЎвЂљРЎвЂ№ РІР‚вЂќ Р Р…Р Вµ-bun РЎвЂ Р ВµР В»Р С‘ Р Р…Р Вµ РЎвЂљРЎР‚Р С•Р С–Р В°Р ВµР С. */
    tnp_pagemap_fix();
    /* HANGWATCH (off: PASS_TNP_NOHANGWATCH=1; Р С—Р ВµРЎР‚Р С‘Р С•Р Т‘: PASS_TNP_HANGSEC) */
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

