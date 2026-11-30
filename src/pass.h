/* ============================================================
 * P.A.S.S. — Performance Adaptive SIMD Substitution
 * ------------------------------------------------------------
 * Клиент DynamoRIO: выборочная эмуляция неподдерживаемых
 * инструкций (SSE4.1/4.2, AVX/AVX2, FMA, BMI1/2, AES-NI и пр.)
 * поверх старых CPU. Поддерживаемые инструкции проходят
 * нативно (passthrough через кодовый кэш DR).
 *
 * Гибридная стратегия:
 *   1. Статический рескрайнинг при трансляции базовых блоков.
 *   2. Trap-fallback: SIGILL/exception → эмуляция по месту
 *      (страховка для JIT-кода и пропущенных случаев).
 *   3. Маскирование CPUID/XGETBV — диспетчеры (glibc ifunc,
 *      компиляторные multiversion-ветки) сами выбирают пути,
 *      которые мы умеем исполнять.
 * ============================================================ */
#ifndef PASS_H
#define PASS_H

#include "dr_api.h"
#include "drmgr.h"
#include <stdint.h>
#include <string.h>

/* ────────────────────── портируемость ──────────────────────
 * GCC/Clang: C11-атомики + cpuid.h; MSVC: Interlocked + __cpuid. */
#ifdef _MSC_VER
#include <intrin.h>
#define PASS_ATOMIC_INC32(p) \
    _InterlockedExchangeAdd((volatile long *)(p), 1)
static __inline int pass_cpuid(uint32_t leaf, uint32_t *a, uint32_t *b,
                               uint32_t *c, uint32_t *d)
{
    int info[4] = { 0, 0, 0, 0 };
    __cpuid(info, (int)leaf);
    *a = (uint32_t)info[0]; *b = (uint32_t)info[1];
    *c = (uint32_t)info[2]; *d = (uint32_t)info[3];
    return 1;
}
static __inline int pass_cpuid_count(uint32_t leaf, uint32_t sub,
                                     uint32_t *a, uint32_t *b,
                                     uint32_t *c, uint32_t *d)
{
    int info[4] = { 0, 0, 0, 0 };
    __cpuidex(info, (int)leaf, (int)sub);
    *a = (uint32_t)info[0]; *b = (uint32_t)info[1];
    *c = (uint32_t)info[2]; *d = (uint32_t)info[3];
    return 1;
}
#else
#define PASS_ATOMIC_INC32(p) __atomic_fetch_add((p), 1, __ATOMIC_RELAXED)
#include <cpuid.h>
static __inline int pass_cpuid(uint32_t leaf, uint32_t *a, uint32_t *b,
                               uint32_t *c, uint32_t *d)
{
    return __get_cpuid(leaf, a, b, c, d);
}
static __inline int pass_cpuid_count(uint32_t leaf, uint32_t sub,
                                     uint32_t *a, uint32_t *b,
                                     uint32_t *c, uint32_t *d)
{
    return __get_cpuid_count(leaf, sub, a, b, c, d);
}
#endif

/* ────────────────────────── Фичи ────────────────────────── */

typedef enum {
    F_SSE3 = 0, F_SSSE3, F_SSE41, F_SSE42, F_POPCNT, F_AES, F_PCLMUL,
    F_AVX, F_AVX2, F_FMA, F_BMI1, F_BMI2, F_MOVBE, F_LZCNT, F_F16C,
    F_XSAVE, F_OSXSAVE, F_PREFW,
    F_COUNT
} feat_t;

#define FEATSET_MAX 64
typedef uint64_t featset_t;

static inline featset_t FEAT(feat_t f) { return ((featset_t)1) << (int)f; }
static inline int       has(featset_t s, feat_t f) { return (int)((s >> (int)f) & 1); }

/* ────────────────────── Конфигурация ────────────────────── */

typedef struct {
    const char *target_name;
    featset_t   profile;        /* что «имеет» целевой (старый) CPU   */
    featset_t   host;           /* реальный хост                      */
    int         expose_emulated;/* светить эмулируемые фичи в CPUID   */
    int         enable_inline;  /* inline-эмуляция                    */
    int         enable_generic; /* clean-call эмуляция                */
    int         enable_trap;    /* SIGILL/VEH fallback                */
    int         verbose;
    int         shadow_active;  /* ymm-shadow включён (после 1-го VEX.256) */
    int         shadow_flushed; /* кэш сброшен после активации        */
} pass_config_t;

extern pass_config_t g_cfg;
extern int   g_tls_idx_raw;   /* drmgr TLS: база RAW TLS (segment base)  */
extern int   g_tls_idx_buf;   /* drmgr TLS: per-thread BUF               */
extern int   g_tls_idx_scring; /* drmgr TLS: B-2032 SCRING-слот потока   */
extern reg_id_t g_tls_seg;    /* сегмент RAW TLS (gs на Linux x64)       */
extern uint  g_tls_raw_off;   /* смещение RAW TLS                        */

/* Статистика */
#define OPC_MAX 2048
extern uint32_t g_stat_static[OPC_MAX];   /* переписано при трансляции  */
extern uint32_t g_stat_generic[OPC_MAX];  /* исполнено через clean call */
extern uint32_t g_stat_unsupported[OPC_MAX];
extern uint32_t g_stat_trap;              /* срабатываний trap-fallback */
extern uint32_t g_stat_bbs;
extern uint g_bb_rwseq;  /* B-2009: переписывания в текущем bb (STORE_TRANSLATIONS) */

/* B-2012: -skipopc — опкоды, исключённые из перезаписи (passthrough).
 * Диагностика бисекта: под CPU с реальной фичей оп исполняется нативно;
 * восстановление поведения приложения указывает на виновный оп.       */
extern uint8_t g_skip_opc[OPC_MAX];

/* B-2012: счётчики recreate-пути (restore_state.c) */
extern uint32_t g_rs_ours, g_rs_skip_tg, g_rs_restored, g_rs_nobuf;

/* ─────────── RAW TLS (быстрые inline-доступы через gs:) ───────────
 * hi-половины ymm + временные слоты. Инвариант shadow-режима:
 *   hardware xmm_r = младшие 128 бит логического ymm_r,
 *   RAW_YHI(r)     = старшие 128 бит логического ymm_r.
 * Legacy-SSE запись в xmm_r сохраняет старшие биты (действий нет);
 * VEX.128 запись обнуляет RAW_YHI(r) (2 mov-imm, без регистров);
 * VEX.256 читает/пишет обе половины.                               */
#define RAW_YHI(i)  (0u   + (i)*16u)   /* 16 × 16Б: 0..383  */
#define RAW_T0      384u              /* staging mem-операндов   */
#define RAW_T1      400u
#define RAW_S15     416u              /* спил xmm15              */
#define RAW_TG      432u              /* спил временного GPR     */
#define RAW_TG2     440u              /* второй GPR-темп         */
#define RAW_TG3     448u              /* образ eflags            */
#define RAW_SV10    456u              /* спил носителя r10 (generic-путь).
                                         ВАЖНО: в v0.1 r10 спилился в
                                         RAW_YHI(0) — порча тени ymm0  */
#define RAW_T2      464u              /* третий staging (алиасинг dst==src) */
#define RAW_FAULT   472u              /* §7.3: адрес недоступной памяти (фолт
                                       * generic-пути; код в RAW_TG: bit0=фолт,
                                       * bit1=запись). Прокси в rewrite.c. */
/* ── B-2010: красная зона x86-64 ── clean call DR и pushf-захваты писали
 * под app rsp (rsp-8..rsp-400) — в КРАСНУЮ ЗОНУ (128Б живых данных
 * листовых функций clang/gcc). Симптом: Math.max/parseInt/JSON.* у bun
 * возвращали undefined, console.log молчал (t_redzone: 45 vs 44).
 * Решение: собственный per-thread scratch-стек; весь стаб (pushf,
 * DR-clean-call, прокси) исполняется на нём, app-стек не трогается. */
#define RAW_SIZE    480u              /* 60 слотов по 8Б                      */

/* ───────────── per-thread BUF (доступ C-кода через r10) ─────────────
 * Спил-образ регистров для generic-пути (clean call).               */
#define BUF_GPR(i)  (0u   + (i)*8u)    /* RAX..R15 → 0..15         */
#define BUF_XMM(i)  (128u + (i)*16u)   /* образ xmm: 128..383      */
#define BUF_FLAGS   384u               /* образ eflags             */
#define BUF_CPU     392u               /* cpuid scratch 6×8Б       */
#define BUF_TG      440u               /* §7.3: код фолта generic-пути
                                          (bit0=фолт, bit1=запись)   */
#define BUF_FAULT   448u               /* адрес недоступной памяти   */
#define BUF_R10     456u               /* app-значение r10 (обёртка) */
#define BUF_RC      464u               /* §7.3: код возврата emu_generic.
                                          rax после clean call ненадёжен
                                          (DR-эпилог с fp=1 его затирает),
                                          гард стаба читает СЛОТ.     */
/* §B-2009: пред-оп банки для restore_state (SMC-flush/deletion
 * redirect по переписанным последовательностям). BUF_FLAGS перезаписывается
 * обёрткой emu_generic ПОСЛЕ-оп флагами, BUF_GPR(k)/BUF_XMM(k) — результатами
 * для dst — поэтому пред-оп образ живёт отдельно:                    */
#define BUF_FLAGS0  472u               /* пред-оп образ eflags (B-2011: кладёт
                                          обёртка emu_generic из mc.xflags;
                                          раньше — стековый захват (2))       */
#define BUF_GPRD(i) (480u + (i)*8u)    /* пред-оп спил GPR-dst + rax         */
#define BUF_XMMD(i) (608u + (i)*16u)   /* пред-оп спил xmm-dst               */
#define BUF_STG     864u               /* B-2011: staging для стеклесного
                                          рестора флагов (sahf-трюк: копия
                                          образа на время shl/add)           */
#define BUF_SIZE    872u               /* 864+8 — ровно впритык               */

/* ────────── B-2009: restore_state (рекреация app-контекста) ────────── */
#define PASS_META_NOTE ((void *)(ptr_int_t)1)   /* note наших мета-инструкций */
void pass_rw_record(void *pc, uint32_t gpr_dst, uint32_t xmm_dst, int cap_flags);
void pass_restore_state_init(void);

/* Индексы регистров (xmm_idx принимает и XMM, и YMM; gpr_idx
 * нормализует любой ширинный GPR — EAX/AX/AL → RAX)               */
static inline reg_id_t gpr_norm(reg_id_t r) {
    /* B-2009: reg_resize_to_opsz роняет debug-DR на НЕ-GPR регистрах
     * (DR_REG_INVALID от opnd_get_reg(memref), сегментные, XFLAGS):
     * «unsupported reg»/«invalid size for simd register». Фильтр ДО
     * ресайза; прочие регры возвращаются как есть — вызывающий обязан
     * проверять is_gpr_reg. */
    if (reg_is_gpr(r))
        return reg_resize_to_opsz(r, OPSZ_8);
    return r;
}
static inline int gpr_idx(reg_id_t r) { return (int)(gpr_norm(r) - DR_REG_RAX); }
static inline int is_gpr_reg(reg_id_t r) {
    /* B-2009: только настоящие GPR (reg_is_gpr отсекает INVALID/SIMD/seg —
     * раньше reg_resize_to_opsz(simd, OPSZ_8) был debug-assert'ом
     * «invalid size for simd register» (vpbroadcastb-блок glibc-ifunc),
     * а в release — UB. */
    if (!reg_is_gpr(r))
        return 0;
    reg_id_t n = gpr_norm(r);
    return n >= DR_REG_RAX && n <= DR_REG_R15;
}
static inline int xmm_idx(reg_id_t r) {
    if (r >= DR_REG_YMM0 && r <= DR_REG_YMM15)
        return (int)(r - DR_REG_YMM0);
    return (int)(r - DR_REG_XMM0);
}

/* ── определение VEX/EVEX по сырым байтам (в DR 11.9x нет
 * публичного instr_is_vex/evex): C4/C5 = VEX, 62 = EVEX ── */
static inline int instr_bytes_vex(instr_t *i)
{
    const byte *b = instr_get_raw_bits(i);
    return b != NULL && (b[0] == 0xC4 || b[0] == 0xC5);
}
static inline int instr_bytes_evex(instr_t *i)
{
    const byte *b = instr_get_raw_bits(i);
    return b != NULL && b[0] == 0x62;
}

/* ─────────────────────── features.c ─────────────────────── */
void      features_init(void);
featset_t profile_from_name(const char *name);
const char *feat_name(int f);
int       opc_supported(int opc, opnd_size_t dsz);
int       pass_is_generic_opc(int opc);   /* опкод эмулируется generic-путём */

/* ─────────────────────── cpuid_hook.c ────────────────────── */
void cpuid_init(void);
extern int g_no_spoof;
extern int g_no_veh;          /* -noveh: без VEH-логгера (бисекция)      */
extern int g_no_proxy;        /* -noproxy: без прокси фолта (бисекция)   */
extern int g_stage_override;  /* -stage N: переопределяет PASS_STAGE     */
extern int g_sampler_ms;      /* -sampler <мс>: PC-сэмплинг (diag)        */
extern int g_spinwatch_ms;    /* B-2024: -spinwatch <мс>; -1=авто (с -strace) */
extern int g_no_spinwatch;    /* B-2024: -nospinwatch (бисекция)          */
extern int g_spinw_delay_ms;  /* B-2025: -spinwdelay <мс> (задержка 1-го такта) */
extern int g_hangwatch_ms;    /* B-2032: -hangwatch <мс>; -1=авто (с -strace) */
extern int g_no_hangwatch;    /* B-2032: -nohangwatch (бисекция)            */
extern int g_hangw_delay_ms;  /* B-2032: -hangwdelay <мс> (старт-задержка)   */
extern int g_no_excstats;     /* B-2033: -noexcstats (бисекция EXCSTAT)    */
extern int g_no_raisehook;    /* B-2025: -noraisehook (RaiseException-replace x3) */
extern int g_no_ifp;          /* B-2025: -noifp (IFP-зонд x2)             */
extern int g_no_ifpspoof;     /* B-2030: -noifpspoof (IFP-спуф)           */
extern int g_no_probe2;       /* B-2025: -noprobe2 (барьер-зонды B-2022)  */
extern int g_no_probe3;       /* B-2025: -noprobe3 (init-зонды B-2023)    */
extern int g_do_fuzz;         /* -fuzz: перебор карт рерайтера           */
extern int g_strace;          /* -strace: трассировка syscall'ов (diag)  */
extern int g_debug;           /* B-2038: -debug (--debug): полный вывод  */
extern int g_bb_bypass;       /* B-2039 diag: -nobbrew — пропуск BB-прохода */

/* ── B-2038: продакшен-тишина ──
 * Весь диагностический вывод клиента идёт через PASS_PRINTF: при
 * --debug / -strace / -verbose>0 это STDERR (как раньше), иначе —
 * вывод не выполняется вовсе (клиент молчит, пользователь видит
 * только вывод приложения).                                */
static int pass_out_dbg(void)
{
    return g_debug || g_strace || g_cfg.verbose > 0;
}
#define PASS_PRINTF(...) \
    do { if (pass_out_dbg()) dr_fprintf(STDERR, __VA_ARGS__); } while (0)

extern int g_probe_alloc;     /* -probealloc/-noprobealloc (B-2019); -1=авто */
extern int g_special_only;    /* -specialonly N: special только для opc N (diag) */
featset_t exposed_features(void);
void emu_cpuid(void);                                   /* clean call */
void rewrite_cpuid(void *dc, instrlist_t *bb, instr_t *where);
void rewrite_xgetbv(void *dc, instrlist_t *bb, instr_t *where);

/* ────────────────────────── pass_b2023.c ───────────────────── */
/* B-2036: форс-завершение брошенного page-map init (Windows) и
 * перехват ожидания на нём (strace.c sc_pre). Объявление здесь —
 * gcc 14 считает implicit declaration ошибкой (сборка CI Linux/MinGW). */
void pass_b2023_threadfix(unsigned long long teb);
int  pass_b2023_waitfix(unsigned long long wait_addr);

/* ────────────────────────── emu.c ────────────────────────── */
typedef struct {
    int      opc;
    int      nsrc, ndst;
    opnd_t   srcs[5];       /* pcmpestri/strm: 5 источников (EAX/EDX) */
    opnd_t   dsts[2];
    uint32_t gpr_src, gpr_dst;   /* битовые маски индексов RAX..R15 */
    uint32_t xmm_src, xmm_dst;   /* битовые маски индексов XMM0..15 */
    uint8_t  flags_use, flags_def;
    uint8_t  uses_xmm0;          /* implicit xmm0 (blendv, pcmp*str*) */
    uint8_t  is_ymm;             /* 256-битная операция               */
    uint8_t  is_vex;             /* VEX-форма: xmm-dst обнуляет верх YMM */
    app_pc   pc_next;            /* app-PC следующей инструкции (для
                                  * rip-относительных mem-операндов)  */
} emu_desc_t;

int  emu_generic(emu_desc_t *d);            /* clean call, 1 = обработано */
void emu_stub_unsupported(emu_desc_t *d);   /* гард тихого пропуска (§7.3) */
void emu_vzeroupper(void);                  /* clean call */
void emu_vzeroall(void);                    /* clean call */

extern uint64_t g_dyn_generic;
extern uint64_t g_dyn_trap;

/* ── B-2016/B-2017: диагностика последних generic-опов (emu.c) ──
 * fastfail (0xC0000409, Rust OOM abort) обходит user-mode обработчики —
 * единственные окна увидеть состояние: OOM-детект в pre-syscall,
 * diag-исключения (#UD) и итоги.
 * B-2019: кольцо per-thread (TLS в pass.c) — глобальное перемешивало
 * нити; pass_diag_dump печатает кольцо ТЕКУЩЕЙ (паникующей) нити. */
#define PASS_GENERIC_RING_N 32
void pass_generic_ring_note(int opc, app_pc pc);      /* hot path, без блокировок */
void pass_diag_dump(const char *why, void *dc);       /* dc=NULL → без регистров */
/* доступ к кольцу ТЕКУЩЕЙ нити (dc) или к общему fallback (is_global=1) */
void pass_diag_ring_get(void *dc, int **opc, app_pc **pc, unsigned *idx,
                        unsigned *is_global);

/* ───────────────────────── rewrite.c ─────────────────────── */
void pass_ensure_tls(void *dc);
void pass_rewrite_init(void);
dr_emit_flags_t pass_bb_event(void *dc, void *tag, instrlist_t *bb,
                              bool for_trace, bool translating);
int  rewrite_generic_instr(void *dc, instrlist_t *bb, instr_t *i);

/* Хелперы генерации кода (реализация в rewrite.c) */
void pass_ins(void *dc, instrlist_t *bb, instr_t *at, instr_t *in);
opnd_t mem_off16(opnd_t mem, int disp_add, opnd_size_t sz); /* копия mem-операнда со сдвигом */
opnd_t buf_opnd(uint off, opnd_size_t sz);                  /* [r10 + off]        */
opnd_t raw_opnd(uint off, opnd_size_t sz);                  /* [gs: raw_off+off]  */
int  opnd_uses_r10(opnd_t o);                               /* §7.3: r10 в операнде? */
void   carrier_begin(void *dc, instrlist_t *bb, instr_t *at); /* r10 ← база BUF  */
void   carrier_end(void *dc, instrlist_t *bb, instr_t *at, uint32_t gpr_dst);
void   zero_yhi(void *dc, instrlist_t *bb, instr_t *at, int xmm_idx); /* RAW_YHI[x] = 0 */

/* Таблицы (реализация в rewrite_vex.c / rewrite_special.c / emu.c) */
typedef struct {
    int vex_op;      /* OP_vxxx */
    int legacy_op;   /* OP_xxx  */
    int form;        /* VF_*    */
    feat_t req;      /* требуемая фича для нативного исполнения */
} vex_map_ent_t;

enum { VF_NDS = 0, VF_ND2, VF_SHIFT, VF_DIR, VF_SPECIAL, VF_EXTR, VF_INS };
const vex_map_ent_t *vex_map_lookup(int opc);
/* §7.3 fuzz */
const vex_map_ent_t *vex_map_all(int *count);
const void *fma_tab_all(int *count);   /* fma_ent_t* — тип объявлен ниже */
void pass_fuzz_run(void);
void pass_strace_init(void);  /* B-2010 diag: syscall-трейсер            */
void pass_diag_stack_scan(void *dc); /* B-2018 (Windows): скан стека
                                      * на module+RVA перед смертью    */
int  try_rewrite_vex(void *dc, instrlist_t *bb, instr_t *i);
int  try_rewrite_special(void *dc, instrlist_t *bb, instr_t *i);
int  special_req_ok(int opc);   /* есть ли вообще обработчик */

/* ───────────────── pass_b2032.c (B-2032/B-2033) ─────────────────
 * SCRING — пер-поточное кольцо последних syscall'ов (запись из
 * strace.c sc_pre/sc_post, печать на hangwatch-такте);
 * HANGWATCH — детектор заблокированного процесса (стоп
 * syscall-активности = блок в syscall'е либо спин без syscall);
 * EXCSTAT — статистика исключений по кодам/сайтам (запись из
 * trap.c exception/signal event). */
void pass_scring_note_pre(void *drcontext, int sysnum,
                          ptr_int_t a0, ptr_int_t a1, ptr_int_t a2);
void pass_scring_note_post(void *drcontext, int sysnum, ptr_int_t res);
void pass_scring_dump(void);
uint64_t pass_scring_seq(void);
void pass_excstat_note(unsigned code, app_pc site);
void pass_excstat_dump(void);
uint64_t pass_excstat_total(void);
void pass_b2032_hangwatch_start(long stall_ms, long delay_ms);

/* ────────────────────────── trap.c ────────────────────────── */
void trap_init(void);
void trap_exit(void);
/* B-2018: идемпотентная инициализация drwrap — используется и
 * pass_raise_hook_install, и зондом IsProcessorFeaturePresent (strace.c) */
int  pass_drwrap_ensure(void);

/* ── трассировка доступа к операндам (диагностика краша NULL dsts) ──
 * Клиент зовёт DR-экспорт instr_get_dst/instr_get_src; в релизной
 * сборке DR CLIENT_ASSERT вырезан и вызов по инструкции без
 * операндов (dsts==NULL) даёт SIGSEGV без внятного стека. Обёртка
 * печатает opc/num/ra и обрывает процесс ДО краша (PASS_OPND_TRACE).
 * ra: GCC/MinGW — __builtin_return_address, MSVC — _ReturnAddress.  */
#ifdef _MSC_VER
#include <intrin.h>
#define PASS_RA() _ReturnAddress()
#else
#define PASS_RA() __builtin_return_address(0)
#endif
opnd_t pass_traced_get_dst(instr_t *in, uint pos, void *ra);
opnd_t pass_traced_get_src(instr_t *in, uint pos, void *ra);
#undef instr_get_dst
#undef instr_get_src
#define instr_get_dst(in, pos) pass_traced_get_dst((in), (pos), PASS_RA())
#define instr_get_src(in, pos) pass_traced_get_src((in), (pos), PASS_RA())

#endif /* PASS_H */
