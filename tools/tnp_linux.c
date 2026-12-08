/* ============================================================
 * P.A.S.S. TNP — Linux-оболочка (тестовый риг режима TNP).
 * ------------------------------------------------------------
 * LD_PRELOAD-библиотека: конструктор сканирует исполнимые
 * сегменты главного образа (eager-патч), ставит обработчики
 * SIGILL/SIGTRAP, перехватывает sigaction(SIGILL/SIGTRAP),
 * чтобы прикладной обработчик не снял наш.
 *
 * Это ТЕСТОВЫЙ РИГ для портативного ядра tnp_core/tnp_stub на
 * современном CPU (в песочнице нет Penryn): все формы патчатся
 * eager (PASS_TNP_EAGER=1 по умолчанию в tnp-run). Продакшн-
 * оболочка — Windows pass_tnp.dll.
 *
 * B-2052: PASS_TNP_SCAN_JIT=1 — перехват CPUID ВНЕ образа
 * (анонимные exec-регионы: JIT/куча) — скан + интерпозиции
 * mmap/mprotect (аналог IAT-хуков VirtualAlloc/VirtualProtect
 * Windows-shell). Гипотеза B-2051: честный CPUID в куче даёт
 * смешанный feature-профиль → детлок bun 1.4.x.
 *
 * Запуск:  tools/tnp-run [--thresh N] [--eager 0|1] -- prog args
 * ============================================================ */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <pthread.h>
#include <dlfcn.h>
#include <link.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <dirent.h>
#include <errno.h>
#include <stdarg.h>

#include "tnp_core.h"
#include "tnp_stub.h"   /* B-2058: tnp_stub_set_main_base (RVA-режим env) */

/* ── лог ── */
static FILE *g_log;
/* РЕКУРСИВНЫЙ мьютекс: обработчики ловушек держат его во время
 * tnp_trap, а интерпозиции mmap/mprotect (B-2052) и JIT-скан
 * берут его же на вложенных путях (code_writable из скана).   */
static pthread_mutex_t g_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;

/* ──────────── B-2052: SCAN_JIT — общие помощники ────────────
 * (скан/интерпозиции — ниже, после скана модулей)               */
static int tnp_scan_jit_mode = -1;
static int tnp_scan_jit_enabled(void)
{
    if (tnp_scan_jit_mode < 0)
        tnp_scan_jit_mode = (getenv("PASS_TNP_SCAN_JIT") != NULL);
    return tnp_scan_jit_mode;
}

/* диапазоны, которые JIT-скан не трогает: наш RWX-пул стабов */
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

/* маркер потока «идёт JIT-скан» (мprotect/mmap изнутри скана
 * не порождают рекурсию) */
static __thread volatile int tnp_in_jit_scan;

static void tnp_scan_jit_span(uintptr_t lo, uintptr_t hi, const char *why);

static void *(*real_mmap)(void *, size_t, int, int, int, off_t);
static int (*real_mprotect)(void *, size_t, int);
static volatile int tnp_resolving_mem;

static void os_log(tnp_os_t *os, const char *msg)
{
    (void)os;
    if (g_log) { fputs(msg, g_log); fflush(g_log); }
}

/* ── пулы стабов: RWX рядом с near_to ── */
static void *os_pool_alloc(tnp_os_t *os, size_t size, uintptr_t near_to)
{
    (void)os;
    static const uintptr_t hints[] = { 0, 64ull << 20, -(64ull << 20),
                                       1ull << 30, -(1ull << 30),
                                       (2ull << 30), -(2ull << 30) };
    for (unsigned i = 0; i < sizeof(hints) / sizeof(hints[0]); i++) {
        uintptr_t hint = (near_to + hints[i]) & ~0xFFFull;
        void *p = mmap((void *)hint, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) continue;
        tnp_jit_skip_add((uintptr_t)p, (uintptr_t)p + size);   /* B-2052 */
        uintptr_t a = (uintptr_t)p;
        uint64_t d = (a > near_to) ? a - near_to : near_to - a;
        if (d < 0x7F000000ull) return p;
        if (i + 1 == sizeof(hints) / sizeof(hints[0])) return p; /* хоть где */
        munmap(p, size);
    }
    return NULL;
}

/* ── защита страниц: кеш исходных прав ──
 * МНОГОПЛАНИРОВОЧНАЯ защита [addr, addr+len) — как в Windows-shell
 * (фикс B-2042): 2-байтовый ud2 у границы страницы писал во вторую
 * страницу без mprotect → SIGSEGV на bun (сайт на последнем байте
 * X-сегмента). При отказе — откат уже поднятых страниц.          */
#define PGSHIFT 12
#define PGSIZE  (1u << PGSHIFT)
typedef struct { uintptr_t page; int prot; int rw; int ref; } pgent;
static pgent pgcache[2048];

static pgent *pg_find(uintptr_t page)
{
    unsigned h = (unsigned)((page >> PGSHIFT) * 2654435761u) &
                 (sizeof(pgcache) / sizeof(pgcache[0]) - 1);
    for (unsigned i = 0; i < sizeof(pgcache) / sizeof(pgcache[0]); i++) {
        pgent *e = &pgcache[(h + i) & (sizeof(pgcache) / sizeof(pgcache[0]) - 1)];
        if (e->ref == 0 || e->page == page) return e;
    }
    return &pgcache[h]; /* грубая эвристика при переполнении */
}

static int pg_prot_of(uintptr_t page)
{
    /* /proc/self/maps: найти строку с этим адресом */
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return PROT_READ | PROT_EXEC;
    char buf[8192];
    size_t have = 0;
    int prot = PROT_READ | PROT_EXEC;
    char line[256];
    while (1) {
        ssize_t r = read(fd, buf + have, sizeof(buf) - have - 1);
        if (r <= 0) break;
        have += (size_t)r;
        buf[have] = 0;
        char *nl, *cur = buf;
        while ((nl = strchr(cur, '\n')) != NULL) {
            size_t ll = (size_t)(nl - cur);
            if (ll < sizeof(line)) {
                memcpy(line, cur, ll); line[ll] = 0;
                uintptr_t lo, hi;
                char perms[8];
                if (sscanf(line, "%lx-%lx %4s", &lo, &hi, perms) == 3) {
                    if (page >= lo && page < hi) {
                        prot = 0;
                        if (perms[0] == 'r') prot |= PROT_READ;
                        if (perms[1] == 'w') prot |= PROT_WRITE;
                        if (perms[2] == 'x') prot |= PROT_EXEC;
                        close(fd);
                        return prot;
                    }
                }
            }
            cur = nl + 1;
        }
        have = 0;
        size_t left = strlen(cur);
        if (left < sizeof(buf) - 1) { memmove(buf, cur, left + 1); have = left; }
    }
    close(fd);
    return prot;
}

static int os_code_writable(tnp_os_t *os, void *addr, size_t len, int on)
{
    (void)os;
    if (len == 0) len = 1;
    uintptr_t start = (uintptr_t)addr & ~((uintptr_t)PGSIZE - 1);
    uintptr_t stop  = ((uintptr_t)addr + len - 1) & ~((uintptr_t)PGSIZE - 1);
    if (on) {
        /* подъём: страницы по порядку; при отказе откат сделанных */
        uintptr_t done[4]; int ndone = 0;
        for (uintptr_t page = start; ; page += PGSIZE) {
            pgent *e = pg_find(page);
            if (!(e->page == page && e->rw)) {
                int orig = pg_prot_of(page);
                if (mprotect((void *)page, PGSIZE,
                             PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
                    /* откат: вернуть исходные права поднятым страницам */
                    for (int k = 0; k < ndone; k++) {
                        pgent *d = pg_find(done[k]);
                        if (d->page == done[k] && d->rw && --d->ref <= 0) {
                            mprotect((void *)done[k], PGSIZE, d->prot);
                            d->rw = 0; d->ref = 0;
                        }
                    }
                    return 0;
                }
                if (!(e->page == page && e->rw)) {
                    e->page = page; e->prot = orig; e->rw = 1; e->ref = 1;
                } else e->ref++;
                if (ndone < 4) done[ndone++] = page;
            } else e->ref++;
            if (page >= stop) break;
        }
        return 1;
    } else {
        for (uintptr_t page = start; ; page += PGSIZE) {
            pgent *e = pg_find(page);
            if (e->page == page && e->rw) {
                if (--e->ref <= 0) {
                    mprotect((void *)page, PGSIZE, e->prot);
                    e->rw = 0; e->ref = 0;
                }
            }
            if (page >= stop) break;
        }
        return 1;
    }
}

static void os_flush(tnp_os_t *os, void *addr, size_t len)
{
    (void)os; (void)addr; (void)len;   /* x86: I-cache когерентна */
    __builtin___clear_cache((char *)addr, (char *)addr + len);
}

static void os_lock(tnp_os_t *os)   { (void)os; pthread_mutex_lock(&g_lock); }
static void os_unlock(tnp_os_t *os) { (void)os; pthread_mutex_unlock(&g_lock); }

static uint64_t os_now_ms(tnp_os_t *os)
{
    (void)os;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* ── регистровый файл ↔ ucontext ── */
/* gregs: R8=0 R9 R10 R11 R12 R13 R14 R15 RDI=8 RSI RBP RBX RDX RAX RCX RSP RIP EFL */
static const int greg2enc[16] = {
    13, /* RAX */ 14, /* RCX */ 12, /* RDX */ 11, /* RBX */
    15, /* RSP */ 10, /* RBP */  9, /* RSI */  8, /* RDI */
     0, /* R8  */  1, /* R9  */  2, /* R10 */  3, /* R11 */
     4, /* R12 */  5, /* R13 */  6, /* R14 */  7  /* R15 */
};

static void uc_to_regs(tnp_regs *r, ucontext_t *u, int with_xmm)
{
    for (int enc = 0; enc < 16; enc++)
        r->gpr[enc] = (uint64_t)u->uc_mcontext.gregs[greg2enc[enc]];
    r->flags = (uint64_t)u->uc_mcontext.gregs[REG_EFL];
    if (with_xmm) {
        fpregset_t fp = u->uc_mcontext.fpregs;
        if (fp != NULL)
            memcpy(r->xmm, (uint8_t *)fp + offsetof(struct _libc_fpstate, _xmm),
                   16 * 16);
    }
}

static void regs_to_uc(tnp_regs *r, ucontext_t *u, int with_xmm)
{
    for (int enc = 0; enc < 16; enc++)
        u->uc_mcontext.gregs[greg2enc[enc]] = (greg_t)r->gpr[enc];
    u->uc_mcontext.gregs[REG_EFL] = (greg_t)r->flags;
    if (with_xmm) {
        fpregset_t fp = u->uc_mcontext.fpregs;
        if (fp != NULL)
            memcpy((uint8_t *)fp + offsetof(struct _libc_fpstate, _xmm),
                   r->xmm, 16 * 16);
    }
}

/* ── цепочка прикладных обработчиков ── */
/* forward: таблица модулей и lookup (определены в секции HANGWATCH) */
static int lw_nmods;
static const char *lw_mod_of(uintptr_t addr, uintptr_t *base);
static void chain_app(struct sigaction *sa, int sig, siginfo_t *si, void *uc);

static struct sigaction g_app_ill, g_app_trap, g_app_segv;
static int g_have_app_ill, g_have_app_trap, g_have_app_segv;
static volatile unsigned g_segv_seen = 0;
static int g_memfd = -1;

/* диагностический SIGSEGV: лог RIP+стек, затем цепочка к прикладному
 * обработчику (bun печатает свой crash-report)                     */
static void tnp_handler_segv(int sig, siginfo_t *si, void *uc_)
{
    ucontext_t *u = (ucontext_t *)uc_;
    unsigned n = __sync_fetch_and_add(&g_segv_seen, 1);
    if (g_log && n < 8) {
        uintptr_t rip = (uintptr_t)u->uc_mcontext.gregs[REG_RIP];
        fprintf(g_log, "SEGV: rip=%p si_addr=%p rax=%p rbx=%p rcx=%p rdx=%p "
                       "rsi=%p rdi=%p rbp=%p rsp=%p\n",
                (void *)rip, si ? si->si_addr : NULL,
                (void *)u->uc_mcontext.gregs[REG_RAX],
                (void *)u->uc_mcontext.gregs[REG_RBX],
                (void *)u->uc_mcontext.gregs[REG_RCX],
                (void *)u->uc_mcontext.gregs[REG_RDX],
                (void *)u->uc_mcontext.gregs[REG_RSI],
                (void *)u->uc_mcontext.gregs[REG_RDI],
                (void *)u->uc_mcontext.gregs[REG_RBP],
                (void *)u->uc_mcontext.gregs[REG_RSP]);
        if (lw_nmods > 0 && g_memfd >= 0) {
            fprintf(g_log, "SEGV-stack:");
            for (int q = 0; q < 8; q++) {
                uint64_t v;
                uintptr_t sp = (uintptr_t)u->uc_mcontext.gregs[REG_RSP];
                if (pread(g_memfd, &v, 8, (off_t)(sp + (uintptr_t)q * 8)) != 8) break;
                uintptr_t base;
                const char *m = lw_mod_of((uintptr_t)v, &base);
                if (m) {
                    const char *sl = strrchr(m, '/');
                    fprintf(g_log, " %s+0x%lx", sl ? sl + 1 : m,
                            (unsigned long)(v - base));
                }
            }
            fprintf(g_log, "\n");
            fflush(g_log);
        }
    }
    if (g_have_app_segv) chain_app(&g_app_segv, sig, si, uc_);
    else { signal(sig, SIG_DFL); raise(sig); }
}
static int g_have_app_ill, g_have_app_trap;

static void chain_app(struct sigaction *sa, int sig, siginfo_t *si, void *uc)
{
    if (sa->sa_flags & SA_SIGINFO) {
        if (sa->sa_sigaction != NULL) sa->sa_sigaction(sig, si, uc);
    } else if (sa->sa_handler == SIG_DFL || sa->sa_handler == SIG_ERR) {
        signal(sig, SIG_DFL);
        raise(sig);
    } else if (sa->sa_handler != SIG_IGN) {
        sa->sa_handler(sig);
    }
}

/* ── наши обработчики ── */
static int (*real_sigaction)(int, const struct sigaction *, struct sigaction *);
static void tnp_handler_ill(int sig, siginfo_t *si, void *uc_);
static void tnp_handler_trap(int sig, siginfo_t *si, void *uc_);
static void tnp_reassert_handlers(void)
{
    if (real_sigaction == NULL) return;
    struct sigaction ours, cur;
    memset(&ours, 0, sizeof(ours));
    ours.sa_flags = SA_SIGINFO;
    sigemptyset(&ours.sa_mask);
    ours.sa_sigaction = tnp_handler_ill;
    if (real_sigaction(SIGILL, NULL, &cur) == 0 &&
        cur.sa_sigaction != tnp_handler_ill)
        real_sigaction(SIGILL, &ours, NULL);
    ours.sa_sigaction = tnp_handler_trap;
    if (real_sigaction(SIGTRAP, NULL, &cur) == 0 &&
        cur.sa_sigaction != tnp_handler_trap)
        real_sigaction(SIGTRAP, &ours, NULL);
}

static void tnp_handler_ill(int sig, siginfo_t *si, void *uc_)
{
    ucontext_t *u = (ucontext_t *)uc_;
    uintptr_t rip = (uintptr_t)u->uc_mcontext.gregs[REG_RIP];
    tnp_regs r;
    uint64_t next;
    int ok = 0;
    /* lean-путь: сайт известен и GPR-only → без XMM-копирования */
    pthread_mutex_lock(&g_lock);
    const tnp_insn *known = tnp_find_site(rip);
    int xmm = !tnp_form_is_gpr_only(known ? known->form : TNP_F_NONE);
    memset(&r, 0, sizeof(r));
    uc_to_regs(&r, u, xmm);
    ok = tnp_trap(rip, &r, &next);
    /* B-2052: rescan JIT-регионов после CPUID-ловушки — регионы,
     * созданные/дописанные с прошлого скана, латуются до своих
     * первых исполнений (g_lock уже держим; форма — из таблицы
     * ПОСЛЕ tnp_trap: сайт мог быть зарегистрирован динамически). */
    if (ok && tnp_scan_jit_enabled()) {
        const tnp_insn *s2 = tnp_find_site(rip);
        if (s2 != NULL && s2->form == TNP_F_CPUID)
            tnp_scan_jit_span(0, (uintptr_t)-1, "trap");
    }
    pthread_mutex_unlock(&g_lock);
    if (g_log)
        fprintf(g_log, "TRAP: %s rip=%p ok=%d next=%p форма=%d\r\n",
                ok ? "обработан" : "НЕ наш",
                (void *)rip, ok, (void *)next,
                known ? known->form : -1);
    if (ok) {
        regs_to_uc(&r, u, xmm);
        u->uc_mcontext.gregs[REG_RIP] = (greg_t)next;
        tnp_reassert_handlers();
        return;
    }
    if (g_have_app_ill) chain_app(&g_app_ill, sig, si, uc_);
    else { signal(sig, SIG_DFL); raise(sig); }
}

static void tnp_handler_trap(int sig, siginfo_t *si, void *uc_)
{
    ucontext_t *u = (ucontext_t *)uc_;
    uintptr_t rip = (uintptr_t)u->uc_mcontext.gregs[REG_RIP];
    /* int3 — trap-исключение: RIP уже ЗА инструкцией. Семантика
     * доставки гуляет (повторный вход, CD 03, чужой SA_SIGINFO) —
     * разбор кандидатов (Rip-1 / Rip / гонка E9) в ядре (B-2044). */
    uintptr_t pc = tnp_bp_site(rip);
    if (g_log) {   /* фактура для разбора, симметрично BP-FACT Windows */
        char bytes[13 * 3 + 1];
        int o = 0;
        for (int i = -3; i <= 9; i++)
            o += snprintf(bytes + o, sizeof(bytes) - o, "%02x ",
                          ((uint8_t *)(rip + i))[0]);
        fprintf(g_log, "BP-FACT: Rip=%p bytes[%p..]: %s\r\n",
                (void *)rip, (void *)(rip - 3), bytes);
    }
    if (pc == 0) {   /* не наш патч */
        if (g_have_app_trap) chain_app(&g_app_trap, sig, si, uc_);
        else { signal(sig, SIG_DFL); raise(sig); }
        return;
    }
    tnp_regs r;
    uint64_t next;
    int ok = 0;
    pthread_mutex_lock(&g_lock);
    const tnp_insn *known = tnp_find_site(pc);
    int xmm = !tnp_form_is_gpr_only(known ? known->form : TNP_F_NONE);
    memset(&r, 0, sizeof(r));
    uc_to_regs(&r, u, xmm);
    ok = tnp_trap(pc, &r, &next);
    pthread_mutex_unlock(&g_lock);
    if (g_log)
        fprintf(g_log, "TRAP-BP: %s pc=%p ok=%d next=%p форма=%d\r\n",
                ok ? "обработан" : "НЕ наш",
                (void *)pc, ok, (void *)next,
                known ? known->form : -1);
    if (ok) {
        regs_to_uc(&r, u, xmm);
        u->uc_mcontext.gregs[REG_RIP] = (greg_t)next;
        tnp_reassert_handlers();
        return;
    }
    if (g_have_app_trap) chain_app(&g_app_trap, sig, si, uc_);
    else { signal(sig, SIG_DFL); raise(sig); }
}

/* ── перехват sigaction: приложение не должно снять наш обработчик ── */
int sigaction(int sig, const struct sigaction *act, struct sigaction *oact)
{
    if (real_sigaction == NULL)
        real_sigaction = dlsym(RTLD_NEXT, "sigaction");
    if (real_sigaction == NULL)
        return -1;
    if (sig == SIGSEGV && g_log != NULL &&
        getenv("PASS_TNP_NOSEGVLOG") == NULL) {
        if (oact != NULL) {
            if (g_have_app_segv) *oact = g_app_segv;
            else { memset(oact, 0, sizeof(*oact)); oact->sa_handler = SIG_DFL; }
        }
        if (act != NULL) {
            g_app_segv = *act;
            g_have_app_segv = 1;
            struct sigaction ours;
            memset(&ours, 0, sizeof(ours));
            ours.sa_sigaction = tnp_handler_segv;
            ours.sa_flags = SA_SIGINFO;
            sigemptyset(&ours.sa_mask);
            return real_sigaction(sig, &ours, NULL);
        }
        return 0;
    }
    if (sig == SIGILL || sig == SIGTRAP) {
        struct sigaction *slot = (sig == SIGILL) ? &g_app_ill : &g_app_trap;
        int *have = (sig == SIGILL) ? &g_have_app_ill : &g_have_app_trap;
        if (oact != NULL) {
            if (*have) *oact = *slot;
            else { memset(oact, 0, sizeof(*oact)); oact->sa_handler = SIG_DFL; }
        }
        if (act != NULL) {
            /* сохраняем прикладной обработчик, но НЕ устанавливаем его:
             * наш остаётся. Иначе быстрый путь невозможен — приложение
             * (Zig) перебивает SIGILL/SIGTRAP после старта, и ud2-патчи
             * уходят в его crash-reporter. Цепочка: наш обработчик
             * вызывает g_app_* для чужих #UD. Возврат 0 = «успех».   */
            *slot = *act;
            *have = 1;
            return 0;
        }
        return 0;
    }
    return real_sigaction(sig, act, oact);
}

/* ── fallback-границы (PASS_TNP_VERIFY_FILE: addr по одному в строке,
 * из objdump -d): бинарник без unwind-информации → верифицируем по
 * внешнему списку границ инструкций. Ригу это заменяет Windows-.pdata. */
static uint32_t *g_vaddrs;
static size_t g_vcount;

static void load_verify_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return;
    size_t cap = 1 << 22;
    g_vaddrs = (uint32_t *)malloc(cap * sizeof(uint32_t));
    if (!g_vaddrs) { fclose(f); return; }
    size_t n = 0;
    char line[64];
    while (fgets(line, sizeof(line), f)) {
        unsigned long v = strtoul(line, NULL, 16);
        if (v) {
            if (n >= cap) { cap *= 2; g_vaddrs = realloc(g_vaddrs, cap * sizeof(uint32_t)); }
            g_vaddrs[n++] = (uint32_t)v;
        }
    }
    fclose(f);
    /* сортировка (объект уже почти отсортирован) */
    for (size_t i = 1; i < n; i++) {
        uint32_t v = g_vaddrs[i];
        size_t j = i;
        while (j > 0 && g_vaddrs[j-1] > v) { g_vaddrs[j] = g_vaddrs[j-1]; j--; }
        g_vaddrs[j] = v;
    }
    g_vcount = n;
}

static int verify_in_file(uintptr_t addr)
{
    size_t lo = 0, hi = g_vcount;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (g_vaddrs[mid] < addr) lo = mid + 1; else hi = mid;
    }
    return lo < g_vcount && g_vaddrs[lo] == (uint32_t)addr;
}

/* ── verify_start: граница инструкции через .eh_frame ──
 * Аналог Windows-.pdata walk (pass_tnp.c): сайт признаётся только
 * если линейный walk length-декодера от НАЧАЛА функции точно попал
 * в адрес. .eh_frame_hdr — бинарная таблица FDE (PT_GNU_EH_FRAME):
 * [ver, enc x3, eh_frame_ptr, fde_count, N x {init_loc, fde}]
 * init_loc/fde — sdata4 datarel (стандарт для gcc/clang/LLVM).     */
static struct { uintptr_t base, size; } g_eh = { 0, 0 };

/* границы исполнимых сегментов ГЛАВНОГО образа — для быстрого
 * отсечения JIT-адресов в verify_start (B-2052); заполняется в
 * phdr_cb во время init-скана */
static uintptr_t g_mainx_lo, g_mainx_hi;

static int tnp_verify_start(tnp_os_t *os, uintptr_t addr)
{
    (void)os;
    /* B-2052: адрес ВНЕ главного образа — JIT/heap → доверять сразу,
       ДО VERIFY_FILE и eh_frame: оба списка границ покрывают только
       образ; вешать walk по чужой таблице на JIT-адреса нельзя */
    if (g_mainx_lo != 0 && (addr < g_mainx_lo || addr >= g_mainx_hi))
        return 1;
    /* B-2051: внешний список границ (objdump) — ПЕРВИЧНЫЙ источник:
       это точная истина границ инструкции, бинарный поиск O(log n).
       Раньше файл был fallback'ом «только без eh_frame», и скан bun
       (~60МБ текста, гигантские функции) уходил в минуты на каждый
       walk под TCG. Списка нет → eh_frame walk (прежняя логика).   */
    if (g_vcount > 0) return verify_in_file(addr);
    if (g_eh.base == 0 || g_eh.size < 16) {
        return 1;                                     /* не проверить — доверяем */
    }
    uint8_t *h = (uint8_t *)g_eh.base;
    /* стандартные кодировки: eh_frame_ptr sdata4 pcrel (0x1B),
     * fde_count udata4 (0x03), таблица sdata4 datarel (0x3B);
     * иные — вне покрытия, доверяем сайту (FP дальше отбракует walk) */
    if (h[0] != 1 || h[1] != 0x1B || h[2] != 0x03 || h[3] != 0x3B) return 1;
    uint32_t count = *(volatile uint32_t *)(h + 8);
    if (count == 0 || count > (g_eh.size - 12) / 8) return 1;

    /* последняя запись с init_loc <= addr (init_loc datarel от hdr) */
    typedef struct { int32_t loc, fde; } te_t;
    te_t *tab = (te_t *)(h + 12);
    uint32_t lo = 0, hi = count;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        if ((uintptr_t)(g_eh.base + tab[mid].loc) <= addr) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return 1;                            /* до первой функции */
    uintptr_t fstart = g_eh.base + tab[lo - 1].loc;
    uintptr_t fend   = (lo < count) ? (uintptr_t)(g_eh.base + tab[lo].loc)
                                    : fstart + 0x100000;
    if (addr >= fend) return 1;                       /* дыра между FDE — доверяем */

    /* pc_begin из FDE: обычно pcrel sdata4 после (length, CIE_ptr) */
    uint8_t *fde = (uint8_t *)(g_eh.base + tab[lo - 1].fde);
    uint32_t flen = *(volatile uint32_t *)fde;
    if (flen == 0 || flen == 0xFFFFFFFFu) return 1;
    int32_t pcrel = *(volatile int32_t *)(fde + 8);
    uintptr_t real_start = (uintptr_t)(fde + 8) + (int64_t)pcrel;
    if (real_start > fstart && real_start < fend) fstart = real_start;

    if (addr < fstart) return 1;                      /* не в коде функции */

    /* walk от начала функции: точно совпал — сайт; промахнулись — FP */
    uint8_t *p = (uint8_t *)fstart;
    while ((uintptr_t)p < addr) {
        int n = tnp_insn_len(p, (uint8_t *)fend);
        if (n <= 0) return 0;                         /* пробел декодера — ОТКАЗ сайту */
        p += n;
        if ((uintptr_t)p > addr) return 0;            /* байты внутри чужой инструкции */
        if ((uintptr_t)p - fstart > 0x100000) return 1;   /* runaway — доверяем */
    }
    return 1;                                         /* точно совпали */
}

/* ──────────── B-2052: JIT-скан анонимных exec-регионов ────────────
 * Аналог Windows-VirtualQuery walk (pass_tnp.c): читает
 * /proc/self/maps и сканирует tnp_scan_range'ом АНОНИМНЫЕ
 * exec-регионы (без имени файла = куча/JIT), пересекающиеся
 * с [lo,hi), вне skip-листа (наш пул). ЛОК НЕ БЕРЁТ — вызывающий
 * держит g_lock (обработчик ловушки — уже держит; интерпозиции/
 * сторож берут сами).
 *
 * PASS_TNP_SCAN_JIT_MAX (байт) — лимит размера региона (0 = без
 * лимита). ПОД QEMU-TCG ОБЯЗАТЕЛЕН: кодовый буфер TCG — анонимный
 * RWX-регион qemu-процесса (≥32МБ) — сканировать его нельзя
 * (ud2 внутри транслированного кода хоста = крах эмулятора);
 * гостевые JIT-регионы тестов — KB-масштаб. В Windows-shell лимита
 * нет — эмулятора нет, большие JIT-регионы (JSC) легитимны.   */
static size_t tnp_jit_max_region(void)
{
    const char *e = getenv("PASS_TNP_SCAN_JIT_MAX");
    return e ? (size_t)strtoull(e, NULL, 0) : 0;
}

/* Триггеры (PASS_TNP_SCAN_JIT=1): init / mmap / mprotect /
 * trap (после CPUID-ловушки) / тик HANGWATCH — семантика как в
 * Windows-shell: RW→RX патчится ПОСЛЕ записи кода, до первого
 * исполнения; RWX-коммиты с записью ПОСЛЕ закрывают trap-rescan
 * и тик HANGWATCH (осознанное ограничение, см. TNP-REPORT).   */
static void tnp_scan_jit_span(uintptr_t lo, uintptr_t hi, const char *why)
{
    if (!tnp_scan_jit_enabled() || tnp_in_jit_scan) return;
    tnp_in_jit_scan = 1;
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd >= 0) {
        static char buf[1 << 16];
        size_t have = 0;
        char line[512];
        int nreg = 0, nsites = 0;
        while (have + 1 < sizeof(buf)) {
            ssize_t r = read(fd, buf + have, sizeof(buf) - have - 1);
            if (r <= 0) break;
            have += (size_t)r;
            buf[have] = 0;
            char *cur = buf, *nl;
            while ((nl = strchr(cur, '\n')) != NULL) {
                size_t ll = (size_t)(nl - cur);
                if (ll < sizeof(line)) {
                    memcpy(line, cur, ll); line[ll] = 0;
                    uintptr_t mlo, mhi;
                    char perms[8];
                    char path[256];
                    path[0] = 0;
                    /* addr-addr perms off dev inode [path]
                       путь отсутствует → строка кончается на inode →
                       sscanf вернёт 2 → анонимный регион               */
                    if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %255s",
                               &mlo, &mhi, perms, path) >= 2 &&
                        perms[2] == 'x' && path[0] == 0 &&
                        !tnp_jit_skipped(mlo, mhi)) {
                        uintptr_t s = mlo > lo ? mlo : lo;
                        uintptr_t e = mhi < hi ? mhi : hi;
                        size_t rsz = mhi - mlo;
                        if (s < e) {
                            size_t cap = tnp_jit_max_region();
                            if (cap != 0 && rsz > cap) {
                                if (g_log)
                                    fprintf(g_log, "TNP: JIT-скан: skip [%p+%llx) — регион > MAX(%zu)\n",
                                            (void *)mlo,
                                            (unsigned long long)rsz, cap);
                            } else {
                            int n = tnp_scan_range((uint8_t *)s, (uint8_t *)e);
                            if (n > 0) {
                                nreg++;
                                nsites += n;
                                if (g_log)
                                    fprintf(g_log,
                                            "TNP: JIT-скан(%s) [%p+%llx): %d сайтов\n",
                                            why, (void *)s,
                                            (unsigned long long)(e - s), n);
                            }
                            }
                        }
                    }
                }
                cur = nl + 1;
            }
            have = 0;
            size_t left = strlen(cur);
            if (left < sizeof(buf) - 1) { memmove(buf, cur, left + 1); have = left; }
        }
        close(fd);
        if (nreg > 0 && g_log)
            fprintf(g_log, "TNP: JIT-скан(%s): регионов=%d всего сайтов=%d\n",
                    why, nreg, nsites);
    }
    tnp_in_jit_scan = 0;
}

/* ── B-2052: интерпозиция mmap/mprotect — аналог IAT-хуков
 * VirtualAlloc/VirtualProtect Windows-shell: анонимные exec-регионы,
 * созданные ПОСЛЕ init-скана, сканируются при переходе в
 * исполнимость. dlsym-фолбэк на raw-syscall — на случай ре-входа
 * из dlsym (malloc → mmap) до завершения резолва.              */
static void tnp_resolve_memhooks(void)
{
    if (tnp_resolving_mem) return;
    tnp_resolving_mem = 1;
    if (real_mmap == NULL)
        real_mmap = (void *(*)(void *, size_t, int, int, int, off_t))
            dlsym(RTLD_NEXT, "mmap");
    if (real_mprotect == NULL)
        real_mprotect = (int (*)(void *, size_t, int))
            dlsym(RTLD_NEXT, "mprotect");
    tnp_resolving_mem = 0;
}

void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    int via_sys = 0;
    if (real_mmap == NULL) {
        if (tnp_resolving_mem) via_sys = 1;
        else tnp_resolve_memhooks();
    }
    void *r;
    if (via_sys || real_mmap == NULL)
        r = (void *)(uintptr_t)syscall(SYS_mmap, addr, len, (long)prot,
                                       (long)flags, fd, (long)off);
    else
        r = real_mmap(addr, len, prot, flags, fd, off);
    if (r != MAP_FAILED && !via_sys && (prot & PROT_EXEC) &&
        (flags & MAP_ANONYMOUS) && !tnp_in_jit_scan &&
        tnp_scan_jit_enabled()) {
        pthread_mutex_lock(&g_lock);
        tnp_scan_jit_span((uintptr_t)r, (uintptr_t)r + len, "mmap");
        pthread_mutex_unlock(&g_lock);
    }
    return r;
}

int mprotect(void *addr, size_t len, int prot)
{
    int via_sys = 0;
    if (real_mprotect == NULL) {
        if (tnp_resolving_mem) via_sys = 1;
        else tnp_resolve_memhooks();
    }
    int r;
    if (via_sys || real_mprotect == NULL)
        r = (int)syscall(SYS_mprotect, addr, len, (long)prot);
    else
        r = real_mprotect(addr, len, prot);
    if (r == 0 && !via_sys && (prot & PROT_EXEC) &&
        !tnp_in_jit_scan && tnp_scan_jit_enabled()) {
        pthread_mutex_lock(&g_lock);
        tnp_scan_jit_span((uintptr_t)addr, (uintptr_t)addr + len, "mprotect");
        pthread_mutex_unlock(&g_lock);
    }
    return r;
}

/* ── скан исполняемых сегментов ── */
struct scan_ctx { int libs; };

static int phdr_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    struct scan_ctx *ctx = (struct scan_ctx *)data;
    int is_main = (info->dlpi_name == NULL || info->dlpi_name[0] == 0);
    if (!is_main && !ctx->libs) return 0;
    /* B-2058: база главного образа для RVA-режима env-списков
     * (PASS_TNP_CPUID_RAW_RVA / PASS_TNP_XGETBV_RVA) — прежде эти
     * env-ключи читались ТОЛЬКО на Windows, риг не мог тестировать
     * RAW/xgetbv-трамплины вовсе. */
    if (is_main) tnp_stub_set_main_base((uintptr_t)info->dlpi_addr);
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (is_main && ph->p_type == PT_GNU_EH_FRAME) {
            g_eh.base = (uintptr_t)(info->dlpi_addr + ph->p_vaddr);
            g_eh.size = (uintptr_t)ph->p_memsz;
        }
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        uint8_t *b = (uint8_t *)(info->dlpi_addr + ph->p_vaddr);
        if (is_main) {
            uintptr_t e = (uintptr_t)b + ph->p_memsz;
            if (g_mainx_lo == 0 || (uintptr_t)b < g_mainx_lo)
                g_mainx_lo = (uintptr_t)b;
            if (e > g_mainx_hi) g_mainx_hi = e;
        }
        int n = tnp_scan_range(b, b + ph->p_memsz);
        if (g_log)
            fprintf(g_log, "TNP: scan %s seg%d [%p+%llx): %d сайтов\n",
                    is_main ? "(main)" : info->dlpi_name, i,
                    (void *)b, (unsigned long long)ph->p_memsz, n);
    }
    return 0;
}


/* ──────────── HANGWATCH (риг): сторож + дамп стеков потоков ────────────
 * Тот же протокол, что в Windows-shell: тишина ловушек дольше
 * PASS_TNP_HANGSEC секунд → по каждому потоку из /proc/self/task:
 * pc/sp из /proc/<tid>/syscall, скан стека на адреса модулей → лог.
 * Один дамп на эпизод тишины; PASS_TNP_NOHANGWATCH=1 — выключить.   */
typedef struct { uintptr_t lo, hi; char name[64]; } lwmod_t;
static lwmod_t lw_mods[256];
static int lw_nmods;

static void lw_build_module_table(void)
{
    lw_nmods = 0;
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return;
    char buf[1 << 16];
    size_t have = 0;
    char line[512];
    while (have + 1 < sizeof(buf)) {
        ssize_t r = read(fd, buf + have, sizeof(buf) - have - 1);
        if (r <= 0) break;
        have += (size_t)r;
        buf[have] = 0;
        char *cur = buf, *nl;
        while ((nl = strchr(cur, '\n')) != NULL) {
            size_t ll = (size_t)(nl - cur);
            if (ll < sizeof(line)) {
                memcpy(line, cur, ll); line[ll] = 0;
                uintptr_t lo, hi;
                char perms[8], path[256];
                path[0] = 0;
                /* addr-addr perms off dev inode path */
                if (sscanf(line, "%lx-%lx %4s %*s %*s %*s %255s",
                           &lo, &hi, perms, path) >= 2 && path[0] == '/') {
                    /* только r-x/r-- куски образов — достаточно pc */
                    int k = lw_nmods;
                    int merged = 0;
                    for (int i = 0; i < k; i++) {
                        if (strcmp(lw_mods[i].name, path) == 0) {
                            if (lo < lw_mods[i].lo) lw_mods[i].lo = lo;
                            if (hi > lw_mods[i].hi) lw_mods[i].hi = hi;
                            merged = 1;
                            break;
                        }
                    }
                    if (!merged && lw_nmods < (int)(sizeof(lw_mods) / sizeof(lw_mods[0]))) {
                        lw_mods[lw_nmods].lo = lo;
                        lw_mods[lw_nmods].hi = hi;
                        snprintf(lw_mods[lw_nmods].name,
                                 sizeof(lw_mods[0].name), "%s", path);
                        lw_nmods++;
                    }
                }
            }
            cur = nl + 1;
        }
        have = 0;
        size_t left = strlen(cur);
        if (left < sizeof(buf) - 1) { memmove(buf, cur, left + 1); have = left; }
    }
    close(fd);
}

static const char *lw_mod_of(uintptr_t addr, uintptr_t *base)
{
    *base = 0;
    for (int i = 0; i < lw_nmods; i++)
        if (addr >= lw_mods[i].lo && addr < lw_mods[i].hi) {
            *base = lw_mods[i].lo;
            return lw_mods[i].name;
        }
    return NULL;
}

static void lw_log(const char *fmt, ...)
{
    if (g_log == NULL) return;
    va_list ap;
    va_start(ap, fmt);
    fprintf(g_log, "[HANGW] ");
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fflush(g_log);
}

/* скан стека потока: читаем /proc/self/mem [sp, sp+64K) */
static void lw_dump_thread(long tid, uint64_t sp)
{
    lw_log("tid=%ld sp=%p\n", tid, (void *)(uintptr_t)sp);
    if (!sp) return;
    int fd = open("/proc/self/mem", O_RDONLY);
    if (fd < 0) return;
    char line[1024];
    int n = snprintf(line, sizeof(line) - 1, "tid=%ld stack:", tid);
    int shown = 0;
    for (uintptr_t q = (uintptr_t)sp & ~(uintptr_t)7;
         q + 8 <= (uintptr_t)sp + 0x10000 && n < (int)sizeof(line) - 96;
         q += 8) {
        uint64_t v;
        if (pread(fd, &v, 8, (off_t)q) != 8) break;
        uintptr_t base;
        const char *m = lw_mod_of((uintptr_t)v, &base);
        if (m != NULL) {
            const char *slash = strrchr(m, '/');
            int k = snprintf(line + n, sizeof(line) - n - 1,
                             " %s+0x%lx", slash ? slash + 1 : m,
                             (unsigned long)(v - base));
            if (k <= 0) break;
            n += k;
            if (++shown >= 24) break;
        }
    }
    close(fd);
    if (shown > 0) {
        line[n] = 0;
        lw_log("%s\n", line);
    }
}

static void *lw_hangwatch(void *arg)
{
    (void)arg;
    long hangsec = 15;
    const char *e = getenv("PASS_TNP_HANGSEC");
    if (e != NULL) hangsec = atol(e);
    if (hangsec <= 0) return NULL;
    int dumped = 0;
    uint64_t prev_tick = tnp_last_trap_tick();
    uint32_t idx_last = 0;               /* B-2057: только новые записи за тик */
    for (;;) {
        struct timespec ts = { 0, 200 * 1000 * 1000 };  /* 200 мс */
        nanosleep(&ts, NULL);
        /* приложение могло перебить наши обработчики (Zig зовёт
         * rt_sigaction напрямую, мимо перехвата sigaction) — вернуть:
         * на Windows это не нужно — VEH первый в цепи всегда.        */
        tnp_reassert_handlers();
        /* B-2055/B-2057: выгрузка следа CPUID/xgetbv по тику —
         * безусловная (не только в тишине: спин-эксперименты должны
         * дампиться). Запись {leaf, sub, tid, pad}: TID разделяет
         * потоки; маркер-лист 0xF01D0 = xgetbv (sub = XCR0.hi,
         * pad = XCR0.lo). SEQ монотонный глобально (B-2057).        */
        if (g_log != NULL) {
            uint32_t ents[256][4];
            uint32_t cnt = tnp_cpuid_trace_pos();
            uint32_t from = (idx_last < cnt) ? idx_last : cnt;
            uint32_t n = cnt - from;
            if (n > 256) { from = cnt - 256; n = 256; }
            if (n > 0) {
                n = tnp_cpuid_trace_drain(ents, n);
                for (uint32_t i = 0; i < n; i++)
                    fprintf(g_log, "[CPUIDX] seq=%lu tid=%lu leaf=%08x sub=%u pad=%08x\n",
                            (unsigned long)(from + i),
                            (unsigned long)ents[i][2],
                            ents[i][0], ents[i][1], ents[i][3]);
                idx_last = from + n;
                fflush(g_log);
            }
        }
        /* B-2052: тик-скан JIT-регионов — страховка RWX-регионов,
         * где код дописывается ПОСЛЕ коммита (интерпозиции такой
         * переход не видят). Вне skip-листа, g_lock держим.        */
        if (tnp_scan_jit_enabled()) {
            pthread_mutex_lock(&g_lock);
            tnp_scan_jit_span(0, (uintptr_t)-1, "hw");
            pthread_mutex_unlock(&g_lock);
        }
        uint64_t last = tnp_last_trap_tick();
        uint64_t now = os_now_ms(NULL);
        if (last != prev_tick) { prev_tick = last; dumped = 0; continue; }
        if (dumped) continue;
        if (now <= last || now - last < (uint64_t)hangsec * 1000ull) continue;
        dumped = 1;
        lw_build_module_table();
        lw_log("== такт: ловушек нет %lu мс — дамп потоков\n",
               (unsigned long)(now - last));
        DIR *d = opendir("/proc/self/task");
        if (d == NULL) continue;
        struct dirent *de;
        long me = (long)gettid();
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
            long tid = atol(de->d_name);
            if (tid == me) continue;
            char p[128];
            snprintf(p, sizeof(p), "/proc/self/task/%ld/syscall", tid);
            int fd = open(p, O_RDONLY);
            if (fd < 0) continue;
            char sb[256];
            ssize_t r = read(fd, sb, sizeof(sb) - 1);
            close(fd);
            if (r <= 0) continue;
            sb[r] = 0;
            if (strncmp(sb, "running", 7) == 0) {
                lw_log("tid=%ld running (не в сисколле)\n", tid);
                continue;
            }
            /* "nr arg0..arg5 sp pc" — поля 8 и 9, значения 0x-префиксные */
            char *save = sb, *tok;
            int idx = 0;
            uint64_t sp = 0, pc = 0;
            while ((tok = strtok_r(save, " \t\n", &save)) != NULL && idx < 9) {
                if (idx == 7) sp = strtoull(tok, NULL, 0);
                if (idx == 8) pc = strtoull(tok, NULL, 0);
                idx++;
            }
            if (sp) lw_dump_thread(tid, sp);
            else lw_log("tid=%ld pc=%p syscall=%s", tid, (void *)pc, sb);
        }
        closedir(d);
    }
    return NULL;
}

/* ── конструктор ── */
static void tnp_linux_init(void);
__attribute__((constructor(101))) static void tnp_ctor(void) { tnp_linux_init(); }

static void print_stats(void)
{
    if (getenv("PASS_TNP_STAT") == NULL) return;   /* production-silent */
    const tnp_stat_t *st = tnp_stats();
    fprintf(stderr, "TNP: сайты=%u ловушки=%u эмулировано=%u "
            "jmp-латки=%u int3-латки=%u стабы: нативных=%u generic=%u "
            "cpuid-трамплин=%u\n",
            st->n_sites, st->n_traps, st->n_emulated,
            st->n_patched_jmp, st->n_patched_int3,
            st->n_stub_native, st->n_stub_generic, st->n_cpuid_stub);
}

static void tnp_linux_init(void)
{
    const char *e;
    tnp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.eager_all = 1;                        /* риг на новом CPU: всё eager */
    cfg.patch_thresh = 1;
    cfg.stub_native = 1;
    if ((e = getenv("PASS_TNP_EAGER"))   != NULL) cfg.eager_all = atoi(e);
    if ((e = getenv("PASS_TNP_THRESH"))  != NULL) cfg.patch_thresh = atoi(e);
    if ((e = getenv("PASS_TNP_NONATIVE")) != NULL) cfg.stub_native = !atoi(e);

    if ((e = getenv("PASS_TNP_LOG")) != NULL) {
        g_log = fopen(e, "a");
        g_memfd = open("/proc/self/mem", O_RDONLY);
    }
    if ((e = getenv("PASS_TNP_VERIFY_FILE")) != NULL && e[0])
        load_verify_file(e);

    tnp_resolve_memhooks();                  /* B-2052: mmap/mprotect */

    tnp_os_t os;
    memset(&os, 0, sizeof(os));
    os.pool_alloc = os_pool_alloc;
    os.code_writable = os_code_writable;
    os.flush_icache = os_flush;
    os.verify_start = tnp_verify_start;
    os.lock = os_lock;
    os.unlock = os_unlock;
    os.now_ms = os_now_ms;
    os.log = g_log ? os_log : NULL;
    tnp_core_init(&os, &cfg);

    struct scan_ctx ctx = { .libs = 0 };
    if ((e = getenv("PASS_TNP_SCANLIBS")) != NULL) ctx.libs = atoi(e);
    dl_iterate_phdr(phdr_cb, &ctx);

    /* B-2052: init-скан анонимных exec-регионов (созданных ДО
     * конструктора — JIT-память ранних стадий). Пул стабов уже в
     * skip-листе (os_pool_alloc регистрирует каждый диапазон).   */
    if (tnp_scan_jit_enabled()) {
        pthread_mutex_lock(&g_lock);
        tnp_scan_jit_span(0, (uintptr_t)-1, "init");
        pthread_mutex_unlock(&g_lock);
    }

    /* обработчики */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = tnp_handler_ill;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    real_sigaction = dlsym(RTLD_NEXT, "sigaction");
    if (real_sigaction) {
        struct sigaction old;
        if (real_sigaction(SIGILL, NULL, &old) == 0 && old.sa_handler != SIG_DFL) {
            g_app_ill = old; g_have_app_ill = 1;
        }
        if (real_sigaction(SIGTRAP, NULL, &old) == 0 && old.sa_handler != SIG_DFL) {
            g_app_trap = old; g_have_app_trap = 1;
        }
    }
    real_sigaction(SIGILL, &sa, NULL);
    sa.sa_sigaction = tnp_handler_trap;
    real_sigaction(SIGTRAP, &sa, NULL);

    const tnp_stat_t *st = tnp_stats();
    if (g_log)
        fprintf(g_log, "TNP rig: готов, сайтов=%u\n", st->n_sites);
    lw_build_module_table();             /* для SEGV-диагностики */
    if (g_log && getenv("PASS_TNP_NOHANGWATCH") == NULL) {
        pthread_t hw;
        if (pthread_create(&hw, NULL, lw_hangwatch, NULL) == 0)
            pthread_detach(hw);
    }
    atexit(print_stats);
}
