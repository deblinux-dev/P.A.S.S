/* ============================================================
 * tnp_stub.h — внутренний интерфейс генератора стабов (TNP-core)
 * ============================================================ */
#ifndef TNP_STUB_H
#define TNP_STUB_H

#include "tnp_core.h"

/* ── маски CPUID-спуфа (ДОЛЖНЫ совпадать с tnp_core.c; вынесены для
 * B-2053: E9-трамплин CPUID с инлайн-масками — без #UD/VEH вовсе).
 * Референсная семантика: tnp_cpuid_spoof (дефолтный профиль, без
 * PASS_TNP_LZCNT_LEAF/LEAF7/LEAFD — с ними сайт остаётся на ud2).   */
/* B-2068: биты 1 (PCLMULQDQ) и 25 (AES-NI) УДАЛЕНЫ из витрины —
 * TNP их не эмулирует, а честный Penryn их не имеет; реклама без
 * эмуляции = BoringSSL/aesni-x86_64-win.asm падает на первом TLS
 * (server-mode), см. bun.report aes_hw_ctr32_encrypt_blocks.
 * Отступление от байт-в-байт DR-витрины: у DR та же латентная мина
 * (DR проверялся только на --version, где крипто не вызывается).     */
#define TNP_L1_ECX_KEEP   0x0000E3FDu
#define TNP_L1_ECX_EMU    ((1u << 19) | (1u << 20) | \
                           (1u << 22) | (1u << 23))
#define TNP_EXT_EDX_CLR   (((1u << 16) - 1u) << 16)   /* EDX 16..31 */

/* тип латы на сайте */
enum {
    TNP_PK_NONE = 0,   /* байты оригинальные (натуральный #UD)      */
    TNP_PK_UD2,        /* eager: первые 2 байта = 0F 0B             */
    TNP_PK_INT3,       /* байт 0 = CC (быстрая ловушка)             */
    TNP_PK_JMP         /* E9 rel32 → стаб (быстрый путь)            */
};

/* сайт (внутреннее; в заголовке только tnp_insn наружу) */
typedef struct tnp_site {
    uintptr_t  pc;
    uintptr_t  stub;         /* адрес сгенерированного стаба */
    uint32_t   count;
    uint8_t    patch_kind;
    uint8_t    patch_len;    /* B-2053: фактическая длина E9-латки   */
    tnp_insn   d;
} tnp_site;

/* пул стабов */
typedef struct tnp_pool {
    uint8_t          *base;
    size_t            size;
    size_t            used;
    struct tnp_pool  *next;
} tnp_pool;

/* доступ ядра (tnp_core.c) → стабам (tnp_stub.c) */
tnp_site *tnp_site_lookup(uintptr_t pc);          /* NULL если нет  */
tnp_site *tnp_site_register(uintptr_t pc, const tnp_insn *d);
uint32_t  tnp_site_count(void);
void     *tnp_pool_alloc_for(uintptr_t near_pc, size_t size);
int       tnp_emit_stub(tnp_site *s);             /* 1 = стаб готов */
int       tnp_write_jmp_patch(tnp_site *s);       /* атомарный CC→E9 */
int       tnp_write_int3_patch(tnp_site *s);
int       tnp_write_cpuid_jmp_patch(tnp_site *s, int window); /* B-2053 */
void      tnp_stub_reset(void);                   /* тесты          */

/* B-2058: база главного образа для RVA-режима env-списков
 * (PASS_TNP_CPUID_RAW_RVA / PASS_TNP_XGETBV_RVA) на Linux-риге.
 * Windows-оболочка базу не задаёт (использует GetModuleHandleA(NULL)
 * внутри tnp_stub.c). База 0 = значения env трактуются как АБСОЛЮТ-
 * ные адреса (режим тестов stub_validate).                        */
void      tnp_stub_set_main_base(uintptr_t base);

/* привязка ОС-адаптера (вызывает tnp_core_init) */
void      tnp_stub_bind_os(const tnp_os_t *os);
/* коммит использованной части резерва пула */
void      tnp_stub_commit(uint8_t *at, size_t used);

#endif
