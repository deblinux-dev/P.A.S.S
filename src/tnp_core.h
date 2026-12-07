/* ============================================================
 * P.A.S.S. TNP-core — портативное ядро режима trap-and-patch.
 * ------------------------------------------------------------
 * НЕ зависит от ОС: декодер форм, эмуляторы (эталонная модель
 * флагов из src/emu.c, KAT-сверенная на железе), генератор
 * стабов (нативные для простых форм + generic C-стаб), таблица
 * сайтов, eager-сканер, CPUID-спуф, атомарный протокол латания
 * (int3-танец). ОС-зависимые операции — через tnp_os_t.
 *
 * Раскладка tnp_regs СОВПАДАЕТ с кадром generic-стаба
 * (см. tnp_emit_generic_stub): стаб передаёт указатель на свой
 * кадр напрямую как tnp_regs*.
 * ============================================================ */
#ifndef TNP_CORE_H
#define TNP_CORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── формы ── */
enum {
    TNP_F_NONE = 0,
    TNP_F_CPUID,                    /* ud2-патч места cpuid            */
    TNP_F_POPCNT,                   /* [66] F2/F3 0F B8 /r             */
    TNP_F_TZCNT,                    /* F3 0F BC /r                     */
    TNP_F_LZCNT,                    /* F3 0F BD /r                     */
    TNP_F_MOVBE_LD,                 /* 0F 38 F0 /r                     */
    TNP_F_MOVBE_ST,                 /* 0F 38 F1 /r                     */
    TNP_F_CRC32,                    /* F2 [66] 0F 38 F0/F1 /r          */
    TNP_F_PCMPESTRI,                /* [66] 0F 3A 61 /r ib             */
    TNP_F_PCMPESTRM,                /* [66] 0F 3A 60 /r ib             */
    TNP_F_PCMPISTRI,                /* [66] 0F 3A 63 /r ib             */
    TNP_F_PCMPISTRM,                /* [66] 0F 3A 62 /r ib             */
    TNP_F_AESENC,                   /* 66 0F 38 DC /r                  */
    TNP_F_AESENCLAST,               /* 66 0F 38 DD /r                  */
    TNP_F_AESDEC,                   /* 66 0F 38 DE /r                  */
    TNP_F_AESDECLAST,               /* 66 0F 38 DF /r                  */
    TNP_F_AESIMC,                   /* 66 0F 38 DB /r                  */
    TNP_F_AESKEYGENASSIST,          /* 66 0F 3A DF /r ib               */
    TNP_F_PCLMULQDQ,                /* 66 0F 3A 44 /r ib               */
    /* ── SSE4.1/4.2: естественный #UD на Penryn → ловушка → emu.
     * Витрина CPUID их заявляет (как DR-режим) — покрыть ОБЯЗАТЕЛЬНО,
     * иначе «missing SSE4.2» превращается в необработанный #UD.     */
    TNP_F_PTEST,                    /* 66 0F 38 17 /r                  */
    TNP_F_PCMPEQQ,                  /* 66 0F 38 29 /r                  */
    TNP_F_PCMPGTQ,                  /* 66 0F 38 37 /r                  */
    TNP_F_PMULDQ,                   /* 66 0F 38 28 /r                  */
    TNP_F_PMULLD,                   /* 66 0F 38 40 /r                  */
    TNP_F_PACKUSDW,                 /* 66 0F 38 2B /r                  */
    TNP_F_PHMINPOSUW,               /* 66 0F 38 41 /r                  */
    TNP_F_MOVNTDQA,                 /* 66 0F 38 2A /r                  */
    TNP_F_PBLENDVB,                 /* 66 0F 38 10 /r (маска XMM0)     */
    TNP_F_BLENDVPS,                 /* 66 0F 38 14 /r (маска XMM0)     */
    TNP_F_BLENDVPD,                 /* 66 0F 38 15 /r (маска XMM0)     */
    TNP_F_ROUNDPS,                  /* 66 0F 3A 08 /r ib               */
    TNP_F_ROUNDPD,                  /* 66 0F 3A 09 /r ib               */
    TNP_F_ROUNDSS,                  /* 66 0F 3A 0A /r ib               */
    TNP_F_ROUNDSD,                  /* 66 0F 3A 0B /r ib               */
    TNP_F_BLENDPS,                  /* 66 0F 3A 0C /r ib               */
    TNP_F_BLENDPD,                  /* 66 0F 3A 0D /r ib               */
    TNP_F_DPPS,                     /* 66 0F 3A 40 /r ib               */
    TNP_F_DPPD,                     /* 66 0F 3A 41 /r ib               */
    TNP_F_MPSADBW,                  /* 66 0F 3A 42 /r ib               */
    TNP_F_INSERTPS,                 /* 66 0F 3A 21 /r ib               */
    TNP_F_EXTRACTPS,                /* 66 0F 3A 17 /r                  */
    TNP_F_PEXTRB,                   /* 66 0F 3A 14 /r ib               */
    TNP_F_PEXTRW,                   /* 66 0F 3A 15 /r ib               */
    TNP_F_PEXTRD,                   /* 66 0F 3A 16 /r ib               */
    TNP_F_PEXTRQ,                   /* 66 REX.W 0F 3A 16 /r ib         */
    TNP_F_PINSRB,                   /* 66 0F 3A 20 /r ib               */
    TNP_F_PINSRD,                   /* 66 0F 3A 22 /r ib               */
    TNP_F_PINSRQ,                   /* 66 REX.W 0F 3A 22 /r ib         */
    TNP_F_XGETBV,                   /* 0F 01 D0 (без префиксов/REX)    */
    TNP_F_MAX
};

/* декодированная инструкция */
typedef struct {
    uint8_t  form;
    uint8_t  len;                   /* длина в байтах                  */
    uint8_t  rex;                   /* REX-биты: W=8 R=4 X=2 B=1       */
    uint8_t  reg;                   /* modrm.reg 0..15 (GPR или XMM)   */
    uint8_t  imm;                   /* imm8 (string/aeskeygen/pclmul)  */
    uint8_t  opsize;                /* разрядность GPR-операндов: 2/4/8*/
    uint8_t  rm_is_reg;
    uint8_t  rm_reg;                /* 0..15                           */
    uint8_t  mem_base;              /* 0xFF = нет базы                 */
    uint8_t  mem_index;             /* 0xFF = нет индекса              */
    uint8_t  mem_scale;             /* 0..3 (scale=1<<это)             */
    uint8_t  mem_riprel;            /* disp32 относительно next_ip     */
    uint8_t  srcsize;               /* CRC32: размер источника 1/2/4/8 */
    int32_t  mem_disp;
    uint64_t next_ip;               /* RIP после инструкции            */
    uint8_t  orig[16];              /* оригинальные байты (для сайтов) */
} tnp_insn;

/* Нейтральный регистровый файл (порядок кодировки 0..15):
 * 0=rax 1=rcx 2=rdx 3=rbx 4=rsp 5=rbp 6=rsi 7=rdi 8..15=r8..r15 */
typedef struct {
    uint64_t gpr[16];
    uint8_t  xmm[16][16];           /* младшие 128 бит                 */
    uint64_t flags;
} tnp_regs;

/* ── ОС-адаптер ── */
typedef struct tnp_os {
    /* пул стабов: RWX-память НЕ ДАЛЬШЕ 2 ГБ от near_to (если возможно) */
    void  *(*pool_alloc)(struct tnp_os *os, size_t size, uintptr_t near_to);
    /* участок кода сделать перезаписываемым и обратно (по странице) */
    int    (*code_writable)(struct tnp_os *os, void *addr, size_t len, int on);
    /* сброс I-cache (x86: пусто) */
    void   (*flush_icache)(struct tnp_os *os, void *addr, size_t len);
    /* проверка границы инструкции (скан): 1 = addr может быть началом
       инструкции, 0 = ложно-позитивный сайт (байты внутри чужой
       инструкции/данных), NULL = не проверять */
    int    (*verify_start)(struct tnp_os *os, uintptr_t addr);
    /* замок (многопоточные ловушки) */
    void   (*lock)(struct tnp_os *os);
    void   (*unlock)(struct tnp_os *os);
    /* монотонные миллисекунды (для HANGWATCH; может быть NULL) */
    uint64_t (*now_ms)(struct tnp_os *os);
    /* лог готовой строки (может быть NULL) */
    void   (*log)(struct tnp_os *os, const char *msg);
    void   *ctx;
} tnp_os_t;

/* конфигурация ядра */
typedef struct {
    int      eager_all;      /* eager-патч ВСЕХ форм (тест на новом CPU);
                              * 0 = только обязательные (cpuid, tzcnt, lzcnt) */
    int      patch_thresh;   /* латать после N срабатываний (по умолч. 1) */
    int      stub_native;    /* генерировать нативные стабы простых форм */
} tnp_cfg_t;

/* ── API ядра ── */

/* инициализация (однократно) */
void tnp_core_init(const tnp_os_t *os, const tnp_cfg_t *cfg);

/* декодер: p — байты (оригинальные!), pc — адрес инструкции.
 * Возвращает 1 и заполняет d. Декодирует ТОЛЬКО эмулируемые формы. */
int tnp_decode(const uint8_t *p, uint64_t pc, tnp_insn *d);

/* эмуляция из нейтрального файла регистров; 1 = успех */
int tnp_emulate_regs(tnp_regs *r, const tnp_insn *d);

/* адрес памяти rm-операнда (NULL для регистра) */
uint8_t *tnp_rm_addr(const tnp_regs *r, const tnp_insn *d);

/* CPUID-спуф (модель DR-режима: SSE4.1/4.2, POPCNT, AES, PCLMUL,
 * MOVBE, LZCNT; AVX/BMI гашатся всегда) */
void tnp_cpuid_spoof(uint32_t leaf, uint32_t sub,
                     uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *dd);

/* B-2051: хелпер CPUID-трамплина (вызывается ИЗ стаба, не из VEH).
 * out[4] = {RAX, RBX, RCX, RDX} — ровно выходы инструкции CPUID. */
void tnp_cpuid_trap_helper(uint32_t leaf, uint32_t sub, uint32_t out[4]);

/* ── B-2055/B-2057: след CPUID/xgetbv (PASS_TNP_CPUID_TRACE=1) ──
 * Кольцевой буфер в .data libtnp: E9-трамплин пишет инлайн-асмом,
 * C-путь (generic-стаб/эмуляция) — tnp_trace_push. Выгрузка —
 * по тику HANGWATCH (оболочки), чтобы не ломать ABI трамплина.
 * Запись = {leaf, sub, tid, pad} (16 байт; B-2057: tid = TEB
 * ClientId.UniqueThread — разделяет потоки в следе). Маркер-лист
 * 0xF01D0 = запись xgetbv (sub = XCR0.hi, pad = XCR0.lo; B-2057:
 * xgetbv-трамплин, PASS_TNP_XGETBV_RVA).                       */
void     tnp_trace_push(uint32_t leaf, uint32_t sub);
/* скопировать до max записей (от самой старой доступной);
 * возвращает число скопированных. seq восстанавливается по порядку. */
uint32_t tnp_cpuid_trace_drain(uint32_t (*dst)[4], uint32_t max);
/* монотонный счётчик записей (для анализа дыр последовательности)   */
uint32_t tnp_cpuid_trace_pos(void);

/* B-2055: deliberate-замедлитель пути детекта (PASS_TNP_CPUID_SPIN=N).
 * Единая точка для C-путей доставки CPUID (эмуляция/хелпер).        */
void tnp_cpuid_spin(void);

/* length-декодер x86-64: длина инструкции от p до конца функции end
 * (0 = не смог декодировать). Единый для verify_start Windows/.pdata
 * и Linux/.eh_frame. */
int tnp_insn_len(const uint8_t *p, const uint8_t *end);

/* eager-скан диапазона [begin,end): найти и зарегистрировать сайты,
 * залатать первые байты на ud2. Возвращает число сайтов. */
int tnp_scan_range(uint8_t *begin, uint8_t *end);

/* CRC-32C таблица (для нативных стабов CRC32) */
void tnp_crc32c_init(void);
const uint32_t *tnp_crc32c_table(void);

/* ── ловушки (вызывается из VEH/signal-обработчика ОС-оболочки) ──
 * pc  — RIP исключения;
 * regs — регистровый файл ОС-оболочки (gpr/xmm/flags; rip не нужен);
 * orig_pc — *вход*: 1 если обработчик УЖЕ знает, что это наш сайт
 * Возвращает:
 *   1 = обработано (эмулировано; *next_ip = новый RIP), продолжить
 *   0 = не наше (передать дальше)                                 */
int tnp_trap(uintptr_t pc, tnp_regs *regs, uint64_t *next_ip);

/* Разбор #BP (int3): вернуть pc НАШЕГО сайта для данного Rip либо 0.
 * Единая логика для обеих оболочек: кандидат Rip-1 (байт CC или
 * JMP-гонка перехода) и кандидат Rip (экзотика доставки, байт CC
 * и Rip-1 ≠ CC). Вызывается ДО tnp_trap.                        */
uintptr_t tnp_bp_site(uintptr_t rip);

/* статистика */
typedef struct {
    uint32_t n_sites, n_traps, n_emulated, n_patched_jmp, n_patched_int3;
    uint32_t n_stub_native, n_stub_generic;
    uint32_t n_cpuid_stub;      /* B-2051: ловушек CPUID, ушедших в трамплин */
} tnp_stat_t;
const tnp_stat_t *tnp_stats(void);

/* сброс статистики (для тестов) */
void tnp_reset_stats(void);

/* тик последней ловушки (мс; для сторожа hang-watch) */
uint64_t tnp_last_trap_tick(void);

/* форма не трогает XMM (lean-путь обработчика без 512Б копии) */
int tnp_form_is_gpr_only(int form);

/* генерация стаба для сайта (экспортировано для юнит-тестов);
 * возвращает 1 если сайт запатчен (jmp или int3) */
int tnp_patch_site(uintptr_t pc);

/* прямой доступ к сайту (тесты): найти по pc */
const tnp_insn *tnp_find_site(uintptr_t pc);

#ifdef __cplusplus
}
#endif
#endif /* TNP_CORE_H */
