/* P.A.S.S. — pass.c
 * Точка входа клиента DynamoRIO: разбор опций, инициализация
 * TLS, профилей, событий; сводная статистика при выходе.        */
#include "pass.h"
#include <stdlib.h>
#ifdef WINDOWS
#include <windows.h>
#endif

/* B-2022: прямой патч опций mimalloc в памяти bun (pass_b2022.c).
 * Вызывается СРАЗУ при разборе опций (см. parse_options) — клиент
 * инициализируется до CRT-старта приложения, патч гарантированно
 * раньше первого malloc; работает независимо от env и глушения
 * вывода writer'а mimalloc. */
extern void pass_b2022_mifix(const char *spec);

/* B-2023: pagemap-fix (pass_b2023.c) — замена статической page-map
 * карты bun (count=1/capacity=0x38: регистрация любой страницы с
 * VA >= 512 МиБ всегда false -> OOM) на динамическую (2 МиБ+64К,
 * VA до ~132 ТиБ, субмапы on-demand). Ставится в dr_client_main
 * сразу после parse_options; -nopagemapfix отключает (бисекция). */
extern void pass_b2023_pagemap_install(void);
/* B-2036: обобщённый фикс дедлока Worker — завершить брошенный
 * page-map init (TEB в claim-ячейке + SRWLock claim+8). */
extern void pass_b2023_threadfix(unsigned long long teb);
/* B-2036: перехват ожидания на брошенном init (из sc_pre SC 464);
 * возвращает 1 = syscall отменить (уже завершён принудительно). */
extern int pass_b2023_waitfix(unsigned long long wait_addr);

/* B-2024: SPINWATCH (pass_b2024.c) — клиентский поток, раз в интервал
 * suspend всех потоков + dr_get_mcontext (app-PC уже переведён DR):
 * ловит user-mode спин после NtTerminateThread (лог B-2023 v0.3.3-diag:
 * «зависает бесконечно, потребляя процессор»). Авто = с -strace.
 * B-2025: старт-задержка первого такта (лог B-2024: internal crash
 * drwrap.dll+0x5534 в мс после первого suspend/resume; сэмплер больше
 * не трогает окно drwrap-интенсивного старта — 5 с по умолчанию).  */
extern void pass_b2024_spinwatch_start(long interval_ms, long delay_ms);

/* B-2032/B-2033 (pass_b2032.c): SCRING+HANGWATCH+EXCSTAT —
 * декларации в pass.h; TLS-поле g_tls_idx_scring регистрируется
 * ниже вместе с g_tls_idx_ring. */

/* ── профиль → human-readable сводка ── */
static void print_banner(void)
{
    PASS_PRINTF(
        "\n"
        "  ╔══════════════════════════════════════════════╗\n"
        "  ║  P.A.S.S. — Performance Adaptive SIMD        ║\n"
        "  ║              Substitution  v0.3.4            ║\n"
        "  ╚══════════════════════════════════════════════╝\n"
        "  target=%s  expose_emulated=%d  inline=%d generic=%d trap=%d\n\n",
        g_cfg.target_name, g_cfg.expose_emulated, g_cfg.enable_inline,
        g_cfg.enable_generic, g_cfg.enable_trap);
}

int g_all_generic;       /* diag: -allgeneric (определение ниже) */
int g_b26_hooks;         /* diag: -b26hooks (определение ниже)   */
int g_no_repair;         /* diag: -norepair (определение ниже)   */

static void parse_options(int argc, const char *argv[])
{
    /* argv[0] — путь клиента, дальше ключи */
    g_cfg.target_name = "core2";
    g_cfg.expose_emulated = 1;
    g_cfg.enable_inline = 1;
    g_cfg.enable_generic = 1;
    g_cfg.enable_trap = 1;
    g_cfg.verbose = 0;
    g_strace = 0;
    for (int k = 1; k < argc; k++) {
        const char *a = argv[k];
        if (strcmp(a, "-target") == 0 && k + 1 < argc) {
            g_cfg.target_name = argv[++k];
        } else if (strcmp(a, "-expose_emulated") == 0 && k + 1 < argc) {
            g_cfg.expose_emulated = atoi(argv[++k]);
        } else if (strcmp(a, "-inline") == 0 && k + 1 < argc) {
            g_cfg.enable_inline = atoi(argv[++k]);
        } else if (strcmp(a, "-generic") == 0 && k + 1 < argc) {
            g_cfg.enable_generic = atoi(argv[++k]);
        } else if (strcmp(a, "-trap") == 0 && k + 1 < argc) {
            g_cfg.enable_trap = atoi(argv[++k]);
        } else if (strcmp(a, "-verbose") == 0 && k + 1 < argc) {
            g_cfg.verbose = atoi(argv[++k]);
        } else if (strcmp(a, "-emu_mask") == 0 && k + 1 < argc) {
            extern uint64_t g_emu_mask_override;
            extern int g_emu_mask_set_;
            g_emu_mask_override = strtoull(argv[++k], NULL, 16);
            g_emu_mask_set_ = 1;
        } else if (strcmp(a, "-expose_avx") == 0 && k + 1 < argc) {
            /* opt-in AVX-семейства в витрине CPUID (см. cpuid_hook.c) */
            extern int g_expose_avx;
            g_expose_avx = atoi(argv[++k]);
        } else if (strcmp(a, "-nospoof") == 0) {
            extern int g_no_spoof; g_no_spoof = 1;
        } else if (strcmp(a, "-no256") == 0) {
            extern int g_disable_256; g_disable_256 = 1;
        } else if (strcmp(a, "-no128") == 0) {
            extern int g_disable_128; g_disable_128 = 1;
        } else if (strcmp(a, "-nospecial") == 0) {
            extern int g_disable_special; g_disable_special = 1;
        } else if (strcmp(a, "-nobcast") == 0) {
            extern int g_disable_bcast; g_disable_bcast = 1;
        } else if (strcmp(a, "-nomsk") == 0) {
            extern int g_disable_msk; g_disable_msk = 1;
        } else if (strcmp(a, "-novz") == 0) {
            extern int g_disable_vz; g_disable_vz = 1;
        } else if (strcmp(a, "-noveh") == 0) {
            g_no_veh = 1;
        } else if (strcmp(a, "-noproxy") == 0) {
            g_no_proxy = 1;
        } else if (strcmp(a, "-stage") == 0 && k + 1 < argc) {
            g_stage_override = atoi(argv[++k]);
        } else if (strcmp(a, "-specialonly") == 0 && k + 1 < argc) {
            g_special_only = atoi(argv[++k]);
        } else if (strcmp(a, "-skipopc") == 0 && k + 1 < argc) {
            /* B-2012: "1067,1064,..." — опкоды оставить нативными (bisect) */
            extern uint8_t g_skip_opc[2048];
            char tmp[256];
            strncpy(tmp, argv[++k], sizeof(tmp) - 1);
            tmp[sizeof(tmp) - 1] = 0;
            for (char *tok = strtok(tmp, ","); tok; tok = strtok(NULL, ",")) {
                int op = atoi(tok);
                if (op > 0 && op < 2048)
                    g_skip_opc[op] = 1;
            }
        } else if (strcmp(a, "-strace") == 0) {
            g_strace = 1;
        } else if (strcmp(a, "-debug") == 0 || strcmp(a, "--debug") == 0) {
            /* B-2038: полный диагностический вывод (иначе клиент молчит) */
            g_debug = 1;
        } else if (strcmp(a, "-nobbrew") == 0) {
            /* B-2039 diag: пропуск BB-прохода клиента (некорректно для
             * эмуляции — только замер цены прохода).                   */
            g_bb_bypass = 1;
        } else if (strncmp(a, "-mifix=", 7) == 0) {
            /* B-2022: патч опций mimalloc СРАЗУ — до любой прочей
             * инициализации. Один токен без пробелов (лаунчер
             * передаёт кавыченный аргумент как есть).              */
            pass_b2022_mifix(a + 7);
        } else if (strcmp(a, "-nopagemapfix") == 0) {
            extern int g_no_pagemapfix; g_no_pagemapfix = 1;
        } else if (strcmp(a, "-probealloc") == 0) {
            g_probe_alloc = 1;
        } else if (strcmp(a, "-noprobealloc") == 0) {
            g_probe_alloc = 0;
        } else if (strcmp(a, "-sampler") == 0 && k + 1 < argc) {
            /* B-2009 diag: PC-сэмплинг (dr_set_itimer), мс */
            g_sampler_ms = atoi(argv[++k]);
        } else if (strcmp(a, "-spinwatch") == 0 && k + 1 < argc) {
            /* B-2024 diag: PC-сэмплер спина (Windows), мс */
            g_spinwatch_ms = atoi(argv[++k]);
        } else if (strcmp(a, "-nospinwatch") == 0) {
            g_no_spinwatch = 1;
        } else if (strcmp(a, "-spinwdelay") == 0 && k + 1 < argc) {
            /* B-2025: задержка первого такта SPINW, мс (0 = как B-2024) */
            g_spinw_delay_ms = atoi(argv[++k]);
        } else if (strcmp(a, "-noraisehook") == 0) {
            /* B-2025: бисекция drwrap-замен RaiseException x3 (trap.c) */
            g_no_raisehook = 1;
        } else if (strcmp(a, "-noifp") == 0) {
            /* B-2025: бисекция IFP-зонда x2 (strace.c) */
            g_no_ifp = 1;
        } else if (strcmp(a, "-noifpspoof") == 0) {
            /* B-2030: гейт спуфа IsProcessorFeaturePresent (strace.c) */
            g_no_ifpspoof = 1;
        } else if (strcmp(a, "-noprobe2") == 0) {
            /* B-2025: бисекция барьер-зондов B-2022 (probe.c) */
            g_no_probe2 = 1;
        } else if (strcmp(a, "-noprobe3") == 0) {
            /* B-2025: бисекция init-зондов B-2023 (probe.c) */
            g_no_probe3 = 1;
        } else if (strcmp(a, "-fuzz") == 0) {
            g_do_fuzz = 1;
        } else if (strcmp(a, "-allgeneric") == 0) {
            /* diag: все special-опкоды -> generic (бисекция спина bun) */
            g_all_generic = 1;
        } else if (strcmp(a, "-b26hooks") == 0) {
            g_b26_hooks = 1;
        } else if (strcmp(a, "-norepair") == 0) {
            g_no_repair = 1;
        } else if (strcmp(a, "-hangwatch") == 0 && k + 1 < argc) {
            /* B-2032: порог тишины syscall-активности, мс (детектор
             * блокировки OpenCode; авто с -strace) */
            g_hangwatch_ms = atoi(argv[++k]);
        } else if (strcmp(a, "-nohangwatch") == 0) {
            /* B-2032: бисекция наблюдателя */
            g_no_hangwatch = 1;
        } else if (strcmp(a, "-hangwdelay") == 0 && k + 1 < argc) {
            /* B-2032: старт-задержка наблюдателя, мс (окно старта
             * drwrap/VEH не трогаем — как -spinwdelay) */
            g_hangw_delay_ms = atoi(argv[++k]);
        } else if (strcmp(a, "-noexcstats") == 0) {
            /* B-2033: бисекция статистики исключений */
            g_no_excstats = 1;
        }
    }
}

int g_all_generic = 0;   /* diag: -allgeneric */
int g_b26_hooks = 0;     /* diag: -b26hooks (opt-in, drwrap-365 нестабилен) */
int g_no_repair = 0;     /* diag: -norepair (SPINW-repair B-2026) */


int g_no_veh = 0;        /* -noveh    */
int g_no_proxy = 0;      /* -noproxy  */
int g_stage_override = -1; /* -stage N */
int g_sampler_ms = 0;     /* -sampler <мс>: PC-сэмплинг (diag B-2009) */
int g_spinwatch_ms = -1;  /* B-2024: -spinwatch <мс>; -1 = авто (вкл с -strace) */
int g_no_spinwatch = 0;   /* B-2024: -nospinwatch (бисекция) */
int g_do_fuzz = 0;       /* -fuzz: перебор карт рерайтера */
int g_strace = 0;        /* -strace: syscall-трейсер (diag B-2010) */
int g_bb_bypass = 0;      /* B-2039 diag: PASS_NOBB=1 — пропустить BB-проход */
int g_debug = 0;         /* B-2038: -debug (--debug): полный вывод; по
                          * умолчанию клиент молчит (PASS_PRINTF no-op)  */
int g_special_only = -1; /* -specialonly N: спец-путь только для одного opc */
int g_probe_alloc = -1;  /* B-2019: -probealloc/-noprobealloc; -1 = авто
                          * (включаются вместе с -strace на Windows)  */
int g_no_pagemapfix = 0; /* B-2023: -nopagemapfix (бисекция pagemap-fix) */
int g_no_raisehook = 0;  /* B-2025: -noraisehook (RaiseException-replace x3) */
int g_no_ifp = 0;        /* B-2025: -noifp (IFP-зонд x2) */
int g_no_ifpspoof = 0;   /* B-2030: -noifpspoof (IFP-спуф) */
int g_no_probe2 = 0;     /* B-2025: -noprobe2 (барьер-зонды B-2022) */
int g_no_probe3 = 0;     /* B-2025: -noprobe3 (init-зонды B-2023) */
int g_spinw_delay_ms = 5000; /* B-2025: задержка 1-го такта SPINW (0 = B-2024) */
int g_hangwatch_ms = -1;  /* B-2032: -hangwatch <мс>; -1 = авто (вкл с -strace) */
int g_no_hangwatch = 0;   /* B-2032: -nohangwatch (бисекция)          */
int g_hangw_delay_ms = 15000; /* B-2032: задержка старта HANGW, мс       */
int g_no_excstats = 0;    /* B-2033: -noexcstats (бисекция EXCSTAT)  */

/* ════ B-2019: per-thread кольцо последних generic-опов ════
 * (переезд из emu.c: глобальное кольцо перемешивало нити — в логе
 * B-2018 кольцо «перед паникой» содержало опы watcher-потока с
 * NtDeviceIoControlFile, а не паникующей нити.)                   */
#define GENERIC_RING_N 32
typedef struct {
    int    opc[GENERIC_RING_N];
    app_pc pc[GENERIC_RING_N];   /* app-PC каждого опа (B-2017) */
    unsigned idx;                /* глобальный счётчик записей нити */
} diag_ring_t;
static int g_tls_idx_ring;
static diag_ring_t *g_main_ring;   /* первое аллоцированное кольцо */
static diag_ring_t *g_last_active; /* последнее кольцо, куда писали —
 * для exit-дампа: DR на exit/init даёт dcontext, отличный от
 * execution-контекста (натурно: ноты шли в 0x...dc0, а ensure на
 * init в 0x...3c8), поэтому dc==NULL берём последнее активное */
static int          g_fallback_ring_opc[GENERIC_RING_N];
static app_pc       g_fallback_ring_pc[GENERIC_RING_N];
static volatile unsigned g_fallback_ring_idx;

void pass_generic_ring_note(int opc, app_pc pc)
{
    void *dc = dr_get_current_drcontext();
    diag_ring_t *r = (dc != NULL)
        ? (diag_ring_t *)drmgr_get_tls_field(dc, g_tls_idx_ring) : NULL;
    if (r == NULL) {
        /* нить без TLS (ранний trap) — общий fallback */
        unsigned i = g_fallback_ring_idx++ & (GENERIC_RING_N - 1);
        g_fallback_ring_opc[i] = opc;
        g_fallback_ring_pc[i]  = pc;
        return;
    }
    unsigned i = r->idx++ & (GENERIC_RING_N - 1);
    r->opc[i] = opc;
    r->pc[i]  = pc;
    g_last_active = r; /* без блокировки: гонка = чужое кольцо в exit-дампе,
                        * что и раньше давал глобальный буфер B-2016 */
}

void pass_diag_ring_get(void *dc, int **opc, app_pc **pc, unsigned *idx,
                        unsigned *is_global)
{
    static diag_ring_t fallback_dummy;
    diag_ring_t *r = NULL;
    if (dc != NULL)
        r = (diag_ring_t *)drmgr_get_tls_field(dc, g_tls_idx_ring);
    else
        r = (g_last_active != NULL) ? g_last_active : g_main_ring;
    if (r != NULL) {
        *opc = r->opc; *pc = r->pc; *idx = r->idx; *is_global = 0;
    } else {
        /* fallback-кольцо — копия в dummy, чтобы вернуть стабильные
         * указатели (печать идёт сразу после вызова — без гонок важнее
         * целостность: snapshot без блокировки, как и раньше).     */
        for (int k = 0; k < GENERIC_RING_N; k++) {
            fallback_dummy.opc[k] = g_fallback_ring_opc[k];
            fallback_dummy.pc[k]  = g_fallback_ring_pc[k];
        }
        fallback_dummy.idx = g_fallback_ring_idx;
        *opc = fallback_dummy.opc; *pc = fallback_dummy.pc;
        *idx = fallback_dummy.idx; *is_global = 1;
    }
}
/* ════ конец B-2019 кольца ════ */

/* Ленивая инициализация TLS: thread-init не вызывается для главного
 * потока (он уже под DR до регистрации события), поэтому первый
 * clean call инициализирует состояние сам.                        */
void pass_ensure_tls(void *dc)
{
    if (drmgr_get_tls_field(dc, g_tls_idx_buf) != NULL)
        return;
    void *raw_base = dr_get_dr_segment_base(g_tls_seg);
    uint8_t *buf = (uint8_t *)dr_thread_alloc(dc, BUF_SIZE);
    memset(buf, 0, BUF_SIZE);
    /* БАГФИКС §6.16: C-код должен видеть РОВНО ту же память, что и
     * inline-доступы raw_opnd(off) = gs:(g_tls_raw_off + off).
     * Раньше сохранялся голый segment base — все чтения/записи тени
     * EY()/emu-путей уходили на 0xe0 байт мимо (тихая порча/крахи). */
    drmgr_set_tls_field(dc, g_tls_idx_raw,
                        (uint8_t *)raw_base + g_tls_raw_off);
    drmgr_set_tls_field(dc, g_tls_idx_buf, buf);
    /* B-2019: per-thread кольцо generic-опов; первая нить = главная */
    diag_ring_t *ring = (diag_ring_t *)dr_thread_alloc(dc, sizeof(diag_ring_t));
    memset(ring, 0, sizeof(*ring));
    drmgr_set_tls_field(dc, g_tls_idx_ring, ring);
    if (g_main_ring == NULL)
        g_main_ring = ring;
}

static void pass_thread_init(void *dc)
{
    pass_ensure_tls(dc);
    /* B-2036: лог жизненного цикла потоков — opencode: родитель создаёт
     * поток (SC 193) и ждёт handshake (address-wait), созданный поток
     * ИСЧЕЗАЕТ не разбудив; дамп покажет init/exit созданных потоков.
     * Только под -strace: dr_fprintf в thread-init DR-внутреннего потока
     * (SPINW-сэмплер) падал в drmgr+0x1bd8 при совместном запуске. */
    if (g_strace) {
        static volatile long thlog;
        if (thlog < 20) {
            thlog++;
            PASS_PRINTF( "[P.A.S.S.][TH] init tid=%llu\n",
                       (unsigned long long)dr_get_thread_id(dc));
        }
    }
    /* B-2036 (обобщённый фикс дедлока Worker): новый поток может
     * заблокироваться навечно на брошенном page-map init. Ищем
     * claim-ячейку (валидный TEB: self+0x18==адрес) рядом с брошенным
     * SRWLock (+8, младший бит) и завершаем init ДО app-кода потока.
     * TEB — интринсик NtCurrentTeb (gs:[0x30]); вызовы OpenThread в
     * thread-init меняли поведение воркера (hang -> exit1) — убраны.
     * Только Windows: NtCurrentTeb не существует на Linux (B-2038: без
     * guard'а ломалась сборка CI Linux).                                  */
#ifdef WINDOWS
    pass_b2023_threadfix((unsigned long long)(uintptr_t)NtCurrentTeb());
#endif
}

static void pass_thread_exit(void *dc)
{
    /* B-2036: см. pass_thread_init — фиксируем КАЖДЫЙ выход потока */
    if (g_strace) {
        static volatile long thlog;
        if (thlog < 20) {
            thlog++;
            PASS_PRINTF( "[P.A.S.S.][TH] exit tid=%llu\n",
                       (unsigned long long)dr_get_thread_id(dc));
        }
    }
    uint8_t *buf = (uint8_t *)drmgr_get_tls_field(dc, g_tls_idx_buf);
    if (buf != NULL)
        dr_thread_free(dc, buf, BUF_SIZE);
    /* B-2019: кольцо НЕ освобождаем — DR вызывает thread-exit РАНЬШЕ
     * exit-события, и dr_thread_free затирает первые 8 байт блока
     * (free-list заголовок): exit-дамп читал opc[0..1]=0 при живых
     * pcs (натурный репрод t_flags). Утечка одного кольца (540Б) на
     * нить до конца процесса — дешевле, чем UAF-дамп.              */
}

static const char *opc_name(int opc)
{
    /* короткое имя через дизассемблер не нужно — печатаем номер */
    static char buf[32];
    dr_snprintf(buf, sizeof(buf), "op#%d", opc);
    return buf;
}

static void pass_exit(void)
{
    uint32_t static_total = 0, generic_total = 0, unsup_total = 0;
    int top[5] = { -1, -1, -1, -1, -1 };
    for (int k = 0; k < OPC_MAX; k++) {
        static_total += g_stat_static[k];
        generic_total += g_stat_generic[k];
        unsup_total += g_stat_unsupported[k];
    }
    /* топ-5 generic по динамике */
    for (int t = 0; t < 5; t++) {
        int best = -1;
        for (int k = 0; k < OPC_MAX; k++) {
            if (g_stat_generic[k] == 0) continue;
            bool taken = false;
            for (int q = 0; q < t; q++) if (top[q] == k) taken = true;
            if (!taken && (best < 0 || g_stat_generic[k] > g_stat_generic[best]))
                best = k;
        }
        top[t] = best;
    }

    PASS_PRINTF(
        "\n[P.A.S.S.] ── итоги ──────────────────────────────────\n"
        "  target            : %s\n"
        "  базовых блоков    : %u\n"
        "  inline-переписано : %u (статически)\n"
        "  generic-эмуляций  : %llu (динамически)\n"
        "  trap-срабатываний : %u\n"
        "  без эмуляции      : %u (статически; поймает trap)\n",
        g_cfg.target_name, g_stat_bbs, static_total,
        (unsigned long long)g_dyn_generic, g_stat_trap, unsup_total);
    if (top[0] >= 0) {
        PASS_PRINTF( "  top generic: ");
        for (int t = 0; t < 5 && top[t] >= 0; t++)
            PASS_PRINTF( "%s=%u ", opc_name(top[t]), g_stat_generic[top[t]]);
        PASS_PRINTF( "\n");
    }
    /* B-2016: последние generic-опы — если процесс умер без итогов
     * (fastfail), у пользователя не будет и этой строки; здесь она для
     * живых прогонов (быстрая видимость хвоста эмуляции). */
    /* B-2019: dc=NULL → кольцо = последнее активное (g_last_active):
     * DR на exit-событии даёт dcontext, отличный от execution — ноты
     * уходили в другое кольцо и exit-дамп печатал пустоту.          */
    pass_diag_dump("exit", NULL);
    /* B-2012: топ-10 статических перезаписей per-opc (бисект inline-пути) */
    if (static_total > 0) {
        int stop[10] = { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 };
        for (int t = 0; t < 10; t++) {
            int best = -1;
            for (int k = 0; k < OPC_MAX; k++) {
                if (g_stat_static[k] == 0) continue;
                bool taken = false;
                for (int q = 0; q < t; q++) if (stop[q] == k) taken = true;
                if (!taken && (best < 0 || g_stat_static[k] > g_stat_static[best]))
                    best = k;
            }
            stop[t] = best;
        }
        PASS_PRINTF( "  top static: ");
        for (int t = 0; t < 10 && stop[t] >= 0; t++)
            PASS_PRINTF( "%s=%u ", opc_name(stop[t]), g_stat_static[stop[t]]);
        PASS_PRINTF( "\n");
    }
    /* §7.3: топ-5 НЕобработанных опкодов (left-native/trap-класс).
     * Пусто в здоровом прогоне; ненулевой — прямое имя виновника
     * класса «молчаливый пропуск → мусор → паника аллокатора».     */
    if (unsup_total > 0) {
        int utop[5] = { -1, -1, -1, -1, -1 };
        for (int t = 0; t < 5; t++) {
            int best = -1;
            for (int k = 0; k < OPC_MAX; k++) {
                if (g_stat_unsupported[k] == 0) continue;
                bool taken = false;
                for (int q = 0; q < t; q++) if (utop[q] == k) taken = true;
                if (!taken && (best < 0 || g_stat_unsupported[k] > g_stat_unsupported[best]))
                    best = k;
            }
            utop[t] = best;
        }
        PASS_PRINTF( "  top unsupported: ");
        for (int t = 0; t < 5 && utop[t] >= 0; t++)
            PASS_PRINTF( "%s=%u ", opc_name(utop[t]), g_stat_unsupported[utop[t]]);
        PASS_PRINTF( "\n");
    }
    PASS_PRINTF( "  recreate: ours=%u skipTG=%u restored=%u nobuf=%u\n",
               g_rs_ours, g_rs_skip_tg, g_rs_restored, g_rs_nobuf);
#ifdef WINDOWS
    {
        extern int g_n_raise_swallowed; /* strace.c: pre-syscall глотание */
        if (g_n_raise_swallowed > 0)
            PASS_PRINTF(
                       "  исключений thread-name/ODS проглочено: %d "
                       "(B-2015: без этого Godot и драйверы графики умирали)\n",
                       g_n_raise_swallowed);
    }
#endif
    /* B-2033: EXCSTAT — полная статистика исключений (коды + топ-сайты);
     * пустая не печатается (конфигурации без исключений не шумят) */
    if (pass_excstat_total() > 0)
        pass_excstat_dump();
    PASS_PRINTF( "[P.A.S.S.] ─────────────────────────────────────────\n\n");
}

DR_EXPORT
void dr_client_main(client_id_t id, int argc, const char *argv[])
{
#ifdef WINDOWS
    /* DBG B-2030: маркер старта клиента в файл PASS_IFP_LOG (GUI-проценты
     * вроде blender.exe теряют STDERR — проверяем живость клиента файлом). */
    {
        char mbuf[MAX_PATH];
        DWORD mn = GetEnvironmentVariableA("PASS_IFP_LOG", mbuf, sizeof(mbuf));
        if (mn > 0 && mn < sizeof(mbuf)) {
            file_t mf = dr_open_file(mbuf, DR_FILE_WRITE_APPEND);
            if (mf != INVALID_FILE) {
                dr_fprintf(mf, "dr_client_main reached (pid=%d)\n",
                           dr_get_process_id());
                dr_close_file(mf);
            }
        }
    }
#endif
    PASS_PRINTF( "[P.A.S.S.] client base " PIFX "\n",
               (ptr_uint_t)dr_get_client_base(id));
#ifdef LINUX
    /* §7.3: DR загружен кастомным лоадером (анонимно в maps) — печатаем
     * все exec-регионы для привязки crash PC к rva libdynamorio */
    {
        FILE *mf = fopen("/proc/self/maps", "r");
        if (mf != NULL) {
            char line[512];
            while (fgets(line, sizeof(line), mf) != NULL)
                if (strstr(line, "r-xp") != NULL)
                    PASS_PRINTF( "[MAP] %s", line);
            fclose(mf);
        }
    }
#endif
#ifdef WINDOWS
    /* B-2015: modmap переехал НИЖЕ (после parse_options, гейт -verbose 2) */
#endif
    (void)id;
    dr_set_client_name("P.A.S.S.", "https://example.invalid/pass");
    PASS_PRINTF( "[P.A.S.S.] build stamp B-2032 (v0.3.7-diag)\n");
    /* B-2020: bitrace tzcnt/popcnt/lzcnt + seg-форензика (pass_b2020.c) */
    {
        extern void pass_b2020_enable(void);
        pass_b2020_enable();
    }

    /* СНАЧАЛА опции: гейты (-noveh/-noproxy/-stage) влияют на всё ниже */
    memset(&g_cfg, 0, sizeof(g_cfg));
    parse_options(argc, argv);

#ifdef WINDOWS
    /* B-2023: pagemap-fix — до первого malloc приложения (клиент
     * инициализируется на инъекции). Статическая карта bun
     * (count=1/cap=0x38) не может регистрировать страницы с
     * VA >= 512 МиБ — корень OOM bun под P.A.S.S. (B-2022 логи). */
    if (!g_no_pagemapfix)
        pass_b2023_pagemap_install();
#endif

#ifdef LINUX
    /* временная диагностика: перехват SIGSEGV для скана стека краша —
     * только при PASS_SEGVDUMP=1 (иначе подменяет обработчик DR)     */
    {
        const char *sv = getenv("PASS_SEGVDUMP");
        if (sv != NULL) {
            extern void pass_segv_dump_install(void);
            pass_segv_dump_install();
        }
    }
#else
    {
        /* §7.3: VEH без env-гейта — getenv в инжектируемом процессе
         * ненадёжен (diag: PASS_SEGVDUMP/PASS_EXCLOG не доходили);
         * фильтр дешёвый, лог через WriteFile напрямую (не dr_fprintf —
         * vsnprintf-машинария DR — сам участок fault#1).
         * -noveh — бисекция fault#1 без VEH-перехватчика.            */
        extern void pass_veh_install(void *, size_t);
        if (!g_no_veh)
            pass_veh_install((void *)dr_get_client_base(id), 0x30000);
    }
    /* B-2015: перехват RaiseException в источнике (drwrap-замена):
     * 0x406D1388/ODS глотаются до любой OS-механики (фикс Godot) */
    {
        extern void pass_raise_hook_install(void);
        pass_raise_hook_install();
    }
#endif

    features_init();
    g_cfg.profile = profile_from_name(g_cfg.target_name);

    /* TLS */
    drmgr_init();
    g_tls_idx_raw = drmgr_register_tls_field();
    g_tls_idx_buf = drmgr_register_tls_field();
    g_tls_idx_ring = drmgr_register_tls_field(); /* B-2019: кольцо diag */
    g_tls_idx_scring = drmgr_register_tls_field(); /* B-2032: кольцо syscall */
    uint align = 16;
    if (!dr_raw_tls_calloc(&g_tls_seg, &g_tls_raw_off,
                           RAW_SIZE / 8, align)) {
        PASS_PRINTF( "[P.A.S.S.] FATAL: dr_raw_tls_calloc failed\n");
        dr_abort();
    }
    /* главный поток: thread-init для него уже не придёт — инициализируем сейчас */
    pass_ensure_tls(dr_get_current_drcontext());

    cpuid_init();
    pass_rewrite_init();
    /* B-2009: restore_state — корректная рекреация app-контекста
     * переписанных последовательностей (SMC-flush/deletion-redirect;
     * заморозка bun/JSC на холодном патчировании JIT-страниц) */
    pass_restore_state_init();
    /* §7.3: перебор карт рерайтера (ловушка UNENCODABLE без bun).
     * ТОЛЬКО клиентская опция: getenv в инжектируемом процессе
     * ненадёжен даже на Linux (возвращал мусор → ложный запуск).   */
    if (g_do_fuzz) {
        extern void pass_fuzz_run(void);
        pass_fuzz_run();
    }
    if (g_cfg.enable_trap)
        trap_init();
    /* B-2026 diag: SPINW-repair включён по умолчанию (см. pass_b2024.c).
     * drwrap-хуки на 365 scan-функции — ТОЛЬКО по -b26hooks (известная
     * нестабильность drwrap в этом окружении: B-2024).              */
    if (g_b26_hooks) {
        extern void pass_b2026_repair_install(void);
        pass_b2026_repair_install();
    }
    /* B-2010 diag: syscall-трейсер (опция -strace) */
    /* B-2013: безусловно — модуль содержит не только diag-трейсер
     * (-strace), но и постоянный фикс close_range (см. strace.c) */
#ifdef WINDOWS
    {
        char mbuf[MAX_PATH];
        DWORD mn = GetEnvironmentVariableA("PASS_IFP_LOG", mbuf, sizeof(mbuf));
        if (mn > 0 && mn < sizeof(mbuf)) {
            file_t mf = dr_open_file(mbuf, DR_FILE_WRITE_APPEND);
            if (mf != INVALID_FILE) {
                dr_fprintf(mf, "before pass_strace_init\n");
                dr_close_file(mf);
            }
        }
    }
#endif
    pass_strace_init();

#ifdef WINDOWS
    /* B-2019: точечные зонды аллокатора bun (drwrap по RVA стандартной
     * сборки 1.4.5). Авто = вместе с -strace; форс -probealloc / гейт
     * -noprobealloc. Тело pass_probe_install: только Windows.        */
    {
        extern void pass_probe_install(void);
        int on = (g_probe_alloc < 0) ? (g_strace ? 1 : 0) : g_probe_alloc;
        if (on)
            pass_probe_install();
    }
#endif

#ifdef WINDOWS
    /* B-2024: SPINWATCH — см. pass_b2024.c. Нулевое поведенческое
     * вмешательство: одно-переменный эксперимент поверх B-2023.1. */
    {
        int on = (g_spinwatch_ms >= 0) ? (g_spinwatch_ms > 0)
                                       : (g_strace ? 1 : 0);
        if (on && !g_no_spinwatch)
            pass_b2024_spinwatch_start(
                (g_spinwatch_ms > 0) ? g_spinwatch_ms : 1000,
                g_spinw_delay_ms);
    }
#endif

    /* B-2032: HANGWATCH — детектор ЗАБЛОКИРОВАННОГО процесса
     * (OpenCode: CPU стоит, не спин; SCRING включается вместе с
     * наблюдателем). Кросс-платформенный; авто = с -strace. */
    {
        int on = (g_hangwatch_ms >= 0) ? (g_hangwatch_ms > 0)
                                      : (g_strace ? 1 : 0);
        if (on && !g_no_hangwatch)
            pass_b2032_hangwatch_start(
                (g_hangwatch_ms > 0) ? g_hangwatch_ms : 8000,
                g_hangw_delay_ms);
    }

#ifdef WINDOWS
    /* B-2015: modmap после parse_options (нужен g_cfg.verbose) */
    if (g_cfg.verbose >= 2) {
        file_t f = dr_open_file("modmap.txt", DR_FILE_WRITE_OVERWRITE);
        if (f != INVALID_FILE) {
            dr_module_iterator_t *mi = dr_module_iterator_start();
            while (dr_module_iterator_hasnext(mi)) {
                module_data_t *md = dr_module_iterator_next(mi);
                dr_fprintf(f, "[MOD] " PIFX ".." PIFX " %s\n",
                           (ptr_uint_t)md->start, (ptr_uint_t)md->end,
                           dr_module_preferred_name(md) != NULL
                               ? dr_module_preferred_name(md) : "?");
                dr_free_module_data(md);
            }
            dr_module_iterator_stop(mi);
            dr_close_file(f);
        }
    }
#endif

    /* B-2009 diag: сэмплер app-PC (dr_set_itimer); getenv в инжектируемом
     * процессе ненадёжен — только клиентская опция -sampler <мс>. */
#ifdef LINUX
    if (g_sampler_ms > 0) {
        extern void pass_sampler_start(long interval_ms);
        pass_sampler_start(g_sampler_ms);
    }
#endif

    drmgr_register_thread_init_event(pass_thread_init);
    drmgr_register_thread_exit_event(pass_thread_exit);
    /* PASS_STAGE: 1 = без bb-события (диагностика). env в инжектируемом
     * процессе ненадёжен — дублируем клиентской опцией -stage N.     */
    int stage = 2;
    {
        const char *st = getenv("PASS_STAGE");
        if (st != NULL) stage = atoi(st);
    }
    if (g_stage_override >= 0)
        stage = g_stage_override;
    if (stage >= 2)
        drmgr_register_bb_app2app_event(pass_bb_event, NULL);
    drmgr_register_exit_event(pass_exit);

    if (g_cfg.verbose)
        print_banner();
}
