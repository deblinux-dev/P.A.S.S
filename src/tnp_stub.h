/* ============================================================
 * tnp_stub.h — внутренний интерфейс генератора стабов (TNP-core)
 * ============================================================ */
#ifndef TNP_STUB_H
#define TNP_STUB_H

#include "tnp_core.h"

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
void      tnp_stub_reset(void);                   /* тесты          */

/* привязка ОС-адаптера (вызывает tnp_core_init) */
void      tnp_stub_bind_os(const tnp_os_t *os);
/* коммит использованной части резерва пула */
void      tnp_stub_commit(uint8_t *at, size_t used);

#endif
