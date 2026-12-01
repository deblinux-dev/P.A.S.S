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
#include <sys/ucontext.h>
#include <unistd.h>
#include <fcntl.h>

#include "tnp_core.h"

/* ── лог ── */
static FILE *g_log;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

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
        uintptr_t a = (uintptr_t)p;
        uint64_t d = (a > near_to) ? a - near_to : near_to - a;
        if (d < 0x7F000000ull) return p;
        if (i + 1 == sizeof(hints) / sizeof(hints[0])) return p; /* хоть где */
        munmap(p, size);
    }
    return NULL;
}

/* ── защита страниц: кеш исходных прав (JIT-страницы не ломаем) ── */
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
    uintptr_t page = (uintptr_t)addr & ~((uintptr_t)PGSIZE - 1);
    pgent *e = pg_find(page);
    if (on) {
        if (e->page == page && e->rw) { e->ref++; return 1; }
        int orig = pg_prot_of(page);
        if (mprotect((void *)page, PGSIZE, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
            return 0;
        if (!(e->page == page && e->rw)) { e->page = page; e->prot = orig; e->rw = 1; e->ref = 1; }
        else e->ref++;
        return 1;
    } else {
        if (e->page == page && e->rw) {
            if (--e->ref <= 0) {
                mprotect((void *)page, PGSIZE, e->prot);
                e->rw = 0; e->ref = 0;
            }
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
static struct sigaction g_app_ill, g_app_trap;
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
    pthread_mutex_unlock(&g_lock);
    if (ok) {
        regs_to_uc(&r, u, xmm);
        u->uc_mcontext.gregs[REG_RIP] = (greg_t)next;
        return;
    }
    if (g_have_app_ill) chain_app(&g_app_ill, sig, si, uc_);
    else { signal(sig, SIG_DFL); raise(sig); }
}

static void tnp_handler_trap(int sig, siginfo_t *si, void *uc_)
{
    ucontext_t *u = (ucontext_t *)uc_;
    uintptr_t rip = (uintptr_t)u->uc_mcontext.gregs[REG_RIP];
    /* int3 — trap-исключение: RIP уже ЗА инструкцией */
    uintptr_t pc = rip - 1;
    if (((uint8_t *)pc)[0] != 0xCC) {   /* не наш патч */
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
    if (ok) {
        regs_to_uc(&r, u, xmm);
        u->uc_mcontext.gregs[REG_RIP] = (greg_t)next;
        return;
    }
    if (g_have_app_trap) chain_app(&g_app_trap, sig, si, uc_);
    else { signal(sig, SIG_DFL); raise(sig); }
}

/* ── перехват sigaction: приложение не должно снять наш обработчик ── */
static int (*real_sigaction)(int, const struct sigaction *, struct sigaction *);

int sigaction(int sig, const struct sigaction *act, struct sigaction *oact)
{
    if (real_sigaction == NULL)
        real_sigaction = dlsym(RTLD_NEXT, "sigaction");
    if (real_sigaction == NULL)
        return -1;
    if (sig == SIGILL || sig == SIGTRAP) {
        struct sigaction *slot = (sig == SIGILL) ? &g_app_ill : &g_app_trap;
        int *have = (sig == SIGILL) ? &g_have_app_ill : &g_have_app_trap;
        if (oact != NULL) {
            if (*have) *oact = *slot;
            else { memset(oact, 0, sizeof(*oact)); oact->sa_handler = SIG_DFL; }
        }
        if (act != NULL) {
            *slot = *act;
            *have = 1;
            /* наш обработчик остаётся установленным */
            struct sigaction ours;
            memset(&ours, 0, sizeof(ours));
            ours.sa_sigaction = (sig == SIGILL) ? tnp_handler_ill : tnp_handler_trap;
            ours.sa_flags = SA_SIGINFO;
            sigemptyset(&ours.sa_mask);
            return real_sigaction(sig, &ours, NULL);
        }
        return 0;
    }
    return real_sigaction(sig, act, oact);
}

/* ── скан исполняемых сегментов ── */
struct scan_ctx { int libs; };

static int phdr_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    struct scan_ctx *ctx = (struct scan_ctx *)data;
    int is_main = (info->dlpi_name == NULL || info->dlpi_name[0] == 0);
    if (!is_main && !ctx->libs) return 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        uint8_t *b = (uint8_t *)(info->dlpi_addr + ph->p_vaddr);
        int n = tnp_scan_range(b, b + ph->p_memsz);
        if (g_log)
            fprintf(g_log, "TNP: scan %s seg%d [%p+%llx): %d сайтов\n",
                    is_main ? "(main)" : info->dlpi_name, i,
                    (void *)b, (unsigned long long)ph->p_memsz, n);
    }
    return 0;
}

/* ── конструктор ── */
static void tnp_linux_init(void);
__attribute__((constructor(101))) static void tnp_ctor(void) { tnp_linux_init(); }

static void print_stats(void)
{
    if (getenv("PASS_TNP_STAT") == NULL) return;   /* production-silent */
    const tnp_stat_t *st = tnp_stats();
    fprintf(stderr, "TNP: сайты=%u ловушки=%u эмулировано=%u "
            "jmp-латки=%u int3-латки=%u стабы: нативных=%u generic=%u\n",
            st->n_sites, st->n_traps, st->n_emulated,
            st->n_patched_jmp, st->n_patched_int3,
            st->n_stub_native, st->n_stub_generic);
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
    }

    tnp_os_t os;
    memset(&os, 0, sizeof(os));
    os.pool_alloc = os_pool_alloc;
    os.code_writable = os_code_writable;
    os.flush_icache = os_flush;
    os.lock = os_lock;
    os.unlock = os_unlock;
    os.log = g_log ? os_log : NULL;
    tnp_core_init(&os, &cfg);

    struct scan_ctx ctx = { .libs = 0 };
    if ((e = getenv("PASS_TNP_SCANLIBS")) != NULL) ctx.libs = atoi(e);
    dl_iterate_phdr(phdr_cb, &ctx);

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
    atexit(print_stats);
}
