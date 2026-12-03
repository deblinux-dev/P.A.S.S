/* ============================================================
 * P.A.S.S. TNP — генератор стабов и латание сайтов.
 * ------------------------------------------------------------
 * Два класса стабов:
 *  1. НАТИВНЫЕ (без вызова C) для простых форм: TZCNT/LZCNT
 *     (bsf/bsr + флаговый фикс lahf/sahf), POPCNT (SWAR),
 *     MOVBE (mov+bswap), CRC32 (таблица). Флаги — ровно как у
 *     железа (проба scripts/flags_probe.c: ZF=(res==0),
 *     CF=(src==0), PF=AF=SF=OF=0).
 *  2. GENERIC C-стаб: кадр = tnp_regs (rbp-относительный),
 *     вызов tnp_stub_c_entry(regs, insn). Для строк/AES/PCLMUL/
 *     16-битных форм.
 *
 * Латание сайта (len>=5) — атомарный протокол:
 *   байт0 = CC (int3, атомарная запись) → хвост rel32 → байт0 = E9
 *   → остаток в nop. Любой поток в окне видит либо оригинал+ловушку
 *   (int3 → эмуляция по len оригинала), либо готовый jmp.
 *   x86-TSO: стори видны в порядке программы (нужен лишь
 *   компиляторный барьер).
 * ============================================================ */
#include "tnp_core.h"
#include "tnp_stub.h"
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER)
  #define TNP_NOINLINE __declspec(noinline)
  #define TNP_BARRIER() _ReadWriteBarrier()
#else
  #define TNP_NOINLINE __attribute__((noinline))
  #define TNP_BARRIER() __asm__ __volatile__("" ::: "memory")
#endif

/* ──────────── пулы стабов ──────────── */
#define TNP_POOL_SIZE   (4u * 1024u * 1024u)
#define TNP_STUB_MAX    2048            /* резерв на стаб+дескриптор */

static tnp_pool *tnp_pools;

/* доступ к адаптеру ядра: tnp_core_init привязывает его */
tnp_os_t tnp__os;

void tnp_stub_bind_os(const tnp_os_t *os)
{
    tnp__os = *os;
}

/* резервирует до max_size байт в пуле не далее 2 ГБ от near_to */
static uint8_t *tnp_pool_reserve(uintptr_t near_to, size_t max_size)
{
    tnp_os_t *os = &tnp__os;
    for (tnp_pool *p = tnp_pools; p != NULL; p = p->next) {
        if (p->used + max_size > p->size) continue;
        uintptr_t lo = (uintptr_t)p->base, hi = lo + p->used;
        uint64_t d1 = (lo > near_to) ? lo - near_to : near_to - lo;
        uint64_t d2 = (hi > near_to) ? hi - near_to : near_to - hi;
        if (d1 < 0x7F000000ull && d2 < 0x7F000000ull)
            return p->base + p->used;
    }
    void *b = os->pool_alloc(os, TNP_POOL_SIZE, near_to);
    if (b == NULL) return NULL;
    tnp_pool *p = (tnp_pool *)malloc(sizeof(tnp_pool));
    if (p == NULL) return NULL;
    p->base = (uint8_t *)b; p->size = TNP_POOL_SIZE; p->used = 0;
    p->next = tnp_pools; tnp_pools = p;
    return p->base;
}

void *tnp_pool_alloc_for(uintptr_t near_to, size_t size)
{
    uint8_t *r = tnp_pool_reserve(near_to, size);
    if (r == NULL) return NULL;
    /* коммит сразу: используется только дескрипторами */
    for (tnp_pool *p = tnp_pools; p; p = p->next)
        if (r >= p->base && r < p->base + p->size) {
            p->used += (size + 15) & ~(size_t)15;
            break;
        }
    return r;
}

static void tnp_pool_commit(uint8_t *at, size_t used)
{
    for (tnp_pool *p = tnp_pools; p; p = p->next)
        if (at >= p->base && at < p->base + p->size) {
            size_t want = (uintptr_t)at - (uintptr_t)p->base + used;
            if (want > p->used) p->used = want;
            return;
        }
}

void tnp_stub_commit(uint8_t *at, size_t used)
{
    tnp_pool_commit(at, used);
}

void tnp_stub_reset(void)
{
    /* тесты: пул не освобождаем (стабы могут быть живы) */
}

/* ──────────── писатель байтов ──────────── */
typedef struct { uint8_t *b; size_t n; } wr_t;
static void e8(wr_t *w, uint8_t v)  { w->b[w->n++] = v; }
static void e32(wr_t *w, uint32_t v){ memcpy(w->b + w->n, &v, 4); w->n += 4; }
static void e64(wr_t *w, uint64_t v){ memcpy(w->b + w->n, &v, 8); w->n += 8; }

static uint8_t rex(int W, int R, int X, int B)
{
    int r = (W ? 8 : 0) | (R ? 4 : 0) | (X ? 2 : 0) | (B ? 1 : 0);
    return (uint8_t)(r ? 0x40 + r : 0);
}

/* ── пере-кодирование rm-операнда ──
 * Две фазы: emit_rm_rex (REX — ДО опкода), затем emit_rm_operand
 * (modrm/sib/disp — после опкода). reg_field — поле reg.          */
static void emit_rm_rex(wr_t *w, const tnp_insn *d, uint8_t reg_field,
                        uint8_t rexbits)
{
    int W = (rexbits & 8) != 0;
    if (d->rm_is_reg) {
        uint8_t r = rex(W, reg_field >= 8, 0, d->rm_reg >= 8);
        if (r) e8(w, r);
        return;
    }
    if (d->mem_riprel) {
        uint8_t r = rex(W, reg_field >= 8, 0, 0);
        if (r) e8(w, r);
        return;
    }
    if (d->mem_base == 0xFF) {                 /* [index*scale+disp32] */
        uint8_t r = rex(W, reg_field >= 8,
                        d->mem_index != 0xFF && d->mem_index >= 8, 0);
        if (r) e8(w, r);
        return;
    }
    uint8_t r = rex(W, reg_field >= 8,
                    d->mem_index != 0xFF && d->mem_index >= 8,
                    d->mem_base >= 8);
    if (r) e8(w, r);
}

static void emit_rm_operand(wr_t *w, const tnp_insn *d, uint8_t reg_field,
                            uint64_t stub_base)
{
    if (d->rm_is_reg) {
        e8(w, 0xC0 | ((reg_field & 7) << 3) | (d->rm_reg & 7));
        return;
    }
    int64_t disp = d->mem_disp;
    if (d->mem_riprel) {
        uint64_t target = d->next_ip + (int64_t)d->mem_disp;
        e8(w, 0x05 | ((reg_field & 7) << 3));   /* mod=00 rm=101 riprel */
        uint64_t end = stub_base + w->n + 4;
        e32(w, (uint32_t)(int64_t)(target - end));
        return;
    }
    if (d->mem_base == 0xFF) {                  /* [index*scale + disp32] */
        e8(w, 0x04 | ((reg_field & 7) << 3));   /* mod=00 rm=100 SIB */
        uint8_t idx = (d->mem_index == 0xFF) ? 4 : (d->mem_index & 7);
        e8(w, (uint8_t)((d->mem_scale << 6) | (idx << 3) | 5));
        e32(w, (uint32_t)disp);
        return;
    }
    uint8_t base_enc = d->mem_base;
    int mod;
    if (disp == 0 && (base_enc & 7) != 5) mod = 0;
    else if (disp >= -128 && disp <= 127) mod = 1;
    else mod = 2;
    int use_sib = (d->mem_index != 0xFF) || ((base_enc & 7) == 4);
    if (use_sib) {
        e8(w, (uint8_t)((mod << 6) | ((reg_field & 7) << 3) | 4));
        uint8_t idx = (d->mem_index == 0xFF) ? 4 : (d->mem_index & 7);
        e8(w, (uint8_t)((d->mem_scale << 6) | (idx << 3) | (base_enc & 7)));
    } else {
        e8(w, (uint8_t)((mod << 6) | ((reg_field & 7) << 3) | (base_enc & 7)));
    }
    if (mod == 1) e8(w, (uint8_t)(int8_t)disp);
    else if (mod == 2) e32(w, (uint32_t)disp);
}

/* MOV reg, rm  (size 1/2/4/8; 1/2 → movzx).
 * REX кодирует ТОЛЬКО emit_rm (один раз!), тут — только опкод. */
static void emit_load(wr_t *w, int dst, const tnp_insn *d, int size,
                      uint64_t stub_base)
{
    uint8_t rexb = (uint8_t)(size == 8 ? 8 : 0);
    if (size == 1) {
        if (d->rm_is_reg) {
            /* байтовые rsp..rdi/r8-15 требуют REX (иначе AH..BH) */
            if (dst >= 8 || d->rm_reg >= 4) {
                uint8_t r = (uint8_t)(0x40 | (dst >= 8 ? 4 : 0) |
                                      (d->rm_reg >= 8 ? 1 : 0));
                e8(w, r);
            }
            e8(w, 0x0F); e8(w, 0xB6);
            e8(w, 0xC0 | ((dst & 7) << 3) | (d->rm_reg & 7));
            return;
        }
        emit_rm_rex(w, d, (uint8_t)(dst & 15), 0);
        e8(w, 0x0F); e8(w, 0xB6);
        emit_rm_operand(w, d, (uint8_t)(dst & 15), stub_base);
        return;
    }
    if (size == 2) {
        emit_rm_rex(w, d, (uint8_t)(dst & 15), 0);
        e8(w, 0x0F); e8(w, 0xB7);
        emit_rm_operand(w, d, (uint8_t)(dst & 15), stub_base);
        return;
    }
    /* 32/64: MOV reg, r/m (8B) */
    emit_rm_rex(w, d, (uint8_t)(dst & 15), rexb);
    e8(w, 0x8B);
    emit_rm_operand(w, d, (uint8_t)(dst & 15), stub_base);
}

/* MOV rm, reg (size 4/8; 2 → 66 89). REX — в emit_rm. */
static void emit_store(wr_t *w, int src, const tnp_insn *d, int size,
                       uint64_t stub_base)
{
    uint8_t rexb = (uint8_t)(size == 8 ? 8 : 0);
    if (size == 2) e8(w, 0x66);
    emit_rm_rex(w, d, (uint8_t)(src & 15), rexb);
    e8(w, 0x89);
    emit_rm_operand(w, d, (uint8_t)(src & 15), stub_base);
}

/* mov reg, reg (89-форма: reg=источник) */
static void emit_mov_rr(wr_t *w, int dst, int src, int size)
{
    uint8_t r = rex(size == 8, src >= 8, 0, dst >= 8);
    if (r) e8(w, r);
    e8(w, 0x89);
    e8(w, 0xC0 | ((src & 7) << 3) | (dst & 7));
}

static void emit_bswap(wr_t *w, int r_, int size)
{
    if (size == 2) e8(w, 0x66);
    uint8_t r = rex(size == 8, 0, 0, r_ >= 8);
    if (r) e8(w, r);
    e8(w, 0x0F); e8(w, (uint8_t)(0xC8 + (r_ & 7)));
}

/* bsf/bsr reg, reg */
static void emit_bsf(wr_t *w, int dst, int src, int size, int is_bsr)
{
    uint8_t r = rex(size == 8, dst >= 8, 0, src >= 8);
    if (r) e8(w, r);
    e8(w, 0x0F); e8(w, is_bsr ? 0xBD : 0xBC);
    e8(w, 0xC0 | ((dst & 7) << 3) | (src & 7));
}

/* movzx r32, r8-байт регистра (учёт SPL/BPL/SIL/DIL → REX) */
static void emit_movzx_r8(wr_t *w, int dst, int srcb)
{
    uint8_t r = rex(0, dst >= 8, 0, srcb >= 4);
    if (r) e8(w, r);
    e8(w, 0x0F); e8(w, 0xB6);
    e8(w, 0xC0 | ((dst & 7) << 3) | (srcb & 7));
}

static void emit_push(wr_t *w, int r_)
{
    if (r_ >= 8) e8(w, 0x41);
    e8(w, (uint8_t)(0x50 + (r_ & 7)));
}
static void emit_pop(wr_t *w, int r_)
{
    if (r_ >= 8) e8(w, 0x41);
    e8(w, (uint8_t)(0x58 + (r_ & 7)));
}

/* mov r, imm32 (C7 /0 id); size 8 → sign-extend (значения малы) */
static void emit_mov_imm(wr_t *w, int r_, int size, uint32_t v)
{
    /* C7 /0 «mov r/m, imm32»: приёмник — RM-поле ModRM → расширяется
     * REX.B (а не REX.R: reg-поле у C7 /0 — расширение опкода, оно
 * равно 0 и REX.R игнорируется). Баг B-2046: для dst=r8..r15 стаб
     * писал в rax/rdi/... (rm&7) вместо dst — tzcnt %r11d,%r15d клал
     * 0x20 (ширину) в EDI → SIGSEGV opencode на mov 0x20(%rdi).   */
    uint8_t r = rex(size == 8, 0, 0, r_ >= 8);
    if (r) e8(w, r);
    e8(w, 0xC7);
    e8(w, (uint8_t)(0xC0 + (r_ & 7)));
    e32(w, v);
}

/* вход/выход стаба: обойти RED ZONE (128 Б под rsp) — пуши стаба
 * обязаны писать НИЖЕ [rsp-128]. sub/add rsp — регистровые оп-ции,
 * памяти не трогают.                                                          */
static void emit_sub_rsp(wr_t *w)
{
    e8(w, 0x48); e8(w, 0x81); e8(w, 0xEC); e32(w, 0x88);
}
static void emit_add_rsp(wr_t *w)
{
    /* lea rsp,[rsp+0x88]: возврат rsp БЕЗ изменения флагов (add бы
     * затёр результат флагового фикса lahf/sahf)                    */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0xA4); e8(w, 0x24); e32(w, 0x88);
}

static void emit_jmp_rel32(wr_t *w, uint64_t stub_base, uint64_t target)
{
    e8(w, 0xE9);
    uint64_t end = stub_base + w->n + 4;
    e32(w, (uint32_t)(int64_t)((int64_t)target - (int64_t)end));
}

/* jcc rel8 с бэмпатчем: возвращает смещение rel8 в стабе */
static size_t emit_jcc_rel8(wr_t *w, int cond /*0=O..7=BE*/)
{
    e8(w, (uint8_t)(0x70 + cond));
    size_t off = w->n;
    e8(w, 0);                                   /* placeholder */
    return off;
}
/* jmp rel8 (безусловный) с бэмпатчем */
static size_t emit_jmp_rel8(wr_t *w)
{
    e8(w, 0xEB);
    size_t off = w->n;
    e8(w, 0);
    return off;
}
static void patch_rel8(wr_t *w, size_t off, uint64_t stub_base, uint64_t target)
{
    int8_t rel = (int8_t)((int64_t)target - (int64_t)(stub_base + off + 1));
    w->b[off] = (uint8_t)rel;
}

/* флаговый фикс: сохранить ZF, обнулить SF/AF/PF/CF (keepZF: маска 0x42,
 * иначе 0x02), опционально установить CF (0x01). lahf/sahf не трогают OF;
 * OF обнулён предыдущим bsf (эмпирика: bsf гасит все шесть).           */
static void emit_flag_fix(wr_t *w, int keep_zf, int set_cf)
{
    e8(w, 0x50);                                /* push rax          */
    e8(w, 0x9F);                                /* lahf              */
    e8(w, 0x80); e8(w, 0xE4); e8(w, keep_zf ? 0x42 : 0x02);  /* and ah */
    if (set_cf) { e8(w, 0x80); e8(w, 0xCC); e8(w, 0x01); }   /* or ah,1 */
    e8(w, 0x9E);                                /* sahf              */
    e8(w, 0x58);                                /* pop rax           */
}

/* shr r, imm8 */
static void emit_shr(wr_t *w, int r_, int size, uint8_t v)
{
    uint8_t r = rex(size == 8, 0, 0, r_ >= 8);
    if (r) e8(w, r);
    e8(w, 0xC1);
    e8(w, 0xE8 | (r_ & 7));
    e8(w, v);
}

/* xor r32, r32 */
static void emit_xor32(wr_t *w, int a, int b)
{
    uint8_t r = rex(0, a >= 8, 0, b >= 8);
    if (r) e8(w, r);
    e8(w, 0x31);
    e8(w, 0xC0 | ((a & 7) << 3) | (b & 7));
}

/* ──────────── generic C-стаб ────────────
 * rbp-относительный кадр, совпадающий с tnp_regs (base = rbp-0x188):
 *   gpr[i]  @ rbp-0x188+i*8,  xmm[i] @ rbp-0x108+i*16,  flags @ rbp-0x08 */
TNP_NOINLINE void tnp_stub_c_entry(tnp_regs *r, const tnp_insn *d)
{
    tnp_emulate_regs(r, d);
}

static void emit_generic_stub(wr_t *w, tnp_site *s, uint64_t stub_base)
{
    const int64_t FR = -0x188;                  /* база tnp_regs от rbp */
    emit_sub_rsp(w);                            /* обойти red zone    */
    e8(w, 0x55);                                /* push rbp           */
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xE5);      /* mov rbp, rsp       */
    e8(w, 0x48); e8(w, 0x81); e8(w, 0xEC); e32(w, 0x188); /* sub rsp */
    /* сохранить 16 GPR: mov [rbp+d32], reg.
     * NB: rbp уже якорь — app-rbp лежит на стеке [rbp]; app-rsp = rbp+8
     * (до push rbp). Оба слота чиним отдельными инструкциями ниже.   */
    for (int i = 0; i < 16; i++) {
        uint8_t r = rex(1, i >= 8, 0, 0);
        e8(w, r); e8(w, 0x89);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + i * 8));
    }
    /* gpr[5] (rbp) = app-rbp: mov rax,[rbp]; mov [rbp-0x160],rax */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0x45); e8(w, 0x00);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0x85); e32(w, (uint32_t)(FR + 5 * 8));
    /* gpr[4] (rsp) = app-rsp = rbp+0x90 (0x88 sub + слот push rbp) */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0x85); e32(w, 0x90);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0x85); e32(w, (uint32_t)(FR + 4 * 8));
    /* сохранить 16 XMM: movdqu [rbp+d32], xmm */
    for (int i = 0; i < 16; i++) {
        e8(w, 0xF3);
        if (i >= 8) e8(w, 0x44);                 /* REX строго последним */
        e8(w, 0x0F); e8(w, 0x7F);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + 0x80 + i * 16));
    }
    /* флаги: pushfq; pop [rbp-8] */
    e8(w, 0x9C);
    e8(w, 0x8F); e8(w, 0x85); e32(w, (uint32_t)(FR + 0x180));
    /* выравнивание стека под вызов + cld (DF мог быть 1 у приложения) */
    e8(w, 0x48); e8(w, 0x83); e8(w, 0xE4); e8(w, 0xF0); /* and rsp,-16 */
    e8(w, 0xFC);                                /* cld                */
    /* дескриптор формы — сразу после кода (выравнен на 8); адрес
     * дописываем бэмпатчем после того, как код дописан                */
    /* аргументы (imm64 адреса дескриптора — бэмпатч) */
    size_t imm_off;
#if defined(_WIN32)
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0x8D); e32(w, (uint32_t)FR);   /* lea rcx */
    e8(w, 0x48); e8(w, 0xBA); imm_off = w->n; e64(w, 0);            /* mov rdx */
#else
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0xBD); e32(w, (uint32_t)FR);   /* lea rdi */
    e8(w, 0x48); e8(w, 0xBE); imm_off = w->n; e64(w, 0);            /* mov rsi */
#endif
    e8(w, 0x48); e8(w, 0xB8); e64(w, (uint64_t)(uintptr_t)tnp_stub_c_entry);
    e8(w, 0xFF); e8(w, 0xD0);                   /* call rax          */
    /* восстановить GPR (кроме rsp И rbp: якорь ещё нужен!) */
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 5) continue;
        uint8_t r = rex(1, i >= 8, 0, 0);
        e8(w, r); e8(w, 0x8B);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + i * 8));
    }
    /* восстановить XMM */
    for (int i = 0; i < 16; i++) {
        e8(w, 0xF3);
        if (i >= 8) e8(w, 0x44);                 /* REX строго последним */
        e8(w, 0x0F); e8(w, 0x6F);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + 0x80 + i * 16));
    }
    /* флаги: push [rbp-8]; popfq */
    e8(w, 0xFF); e8(w, 0xB5); e32(w, (uint32_t)(FR + 0x180));
    e8(w, 0x9D);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xEC);      /* mov rsp, rbp       */
    /* app-rbp — ПОСЛЕДНИМ: mov rbp,[rbp-0x160] (чтение до записи) */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0xAD); e32(w, (uint32_t)(FR + 5 * 8));
    /* вернуть rsp: sub 0x88 + брошенный слот push rbp = +0x90 */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0xA4); e8(w, 0x24); e32(w, 0x90);
    emit_jmp_rel32(w, stub_base, s->pc + s->d.len);
    /* дескриптор формы — за кодом, выравнен на 8 */
    uint64_t insn_addr = (stub_base + w->n + 7) & ~(uint64_t)7;
    memcpy(w->b + imm_off, &insn_addr, 8);      /* бэмпатч mov-imm64  */
    memcpy(w->b + (size_t)(insn_addr - stub_base), &s->d, sizeof(tnp_insn));
    size_t end_off = (size_t)(insn_addr - stub_base) + sizeof(tnp_insn);
    if (w->n < end_off) w->n = end_off;
}

/* ──────────── нативные стабы ──────────── */

/* TZCNT/LZCNT; возвращает смещение точки входа (0) */
static int emit_cnt_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    int dst = s->d.reg;
    if (s->d.opsize == 2) return -1;
    if (dst == 4) return -1;                     /* rsp — патология */
    int scratch = (dst == 10) ? 11 : 10;
    int size = s->d.opsize;                      /* байты 4/8 */
    int wb = size * 8;                           /* биты */
    emit_sub_rsp(w);
    emit_push(w, scratch);
    emit_load(w, scratch, &s->d, size, base);   /* scratch = src    */
    emit_bsf(w, dst, scratch, size, s->d.form == TNP_F_LZCNT);
    size_t jnz = emit_jcc_rel8(w, 5 /*NZ*/);
    /* cold: src==0 → dst = width(в битах); ZF=0, CF=1 */
    emit_mov_imm(w, dst, size, (uint32_t)wb);
    emit_bsf(w, scratch, dst, size, 0);         /* ZF=0, флаги обнулены */
    emit_flag_fix(w, 0, 1);
    size_t jdone = emit_jmp_rel8(w);           /* jmp done */
    /* hot */
    size_t hot = w->n;
    if (s->d.form == TNP_F_LZCNT) {
        /* dst = -(bsr) + (width-1): neg и add с REX.W при 64 бит */
        uint8_t r = rex(size == 8, 0, 0, dst >= 8);
        if (r) e8(w, r);
        e8(w, 0xF7); e8(w, 0xD8 | (dst & 7));   /* neg dst */
        if (r) e8(w, r);
        e8(w, 0x83); e8(w, 0xC0 | (dst & 7)); e8(w, (uint8_t)(wb - 1)); /* add dst,wb-1 */
    }
    emit_bsf(w, scratch, dst, size, 0);         /* ZF=(dst==0) */
    emit_flag_fix(w, 1, 0);
    size_t done = w->n;
    emit_pop(w, scratch);
    emit_add_rsp(w);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    patch_rel8(w, jnz, base, base + hot);
    patch_rel8(w, jdone, base, base + done);
    return 0;
}

/* POPCNT: SWAR + флаговый фикс; вход = +0x20 (константы в начале) */
static int emit_popcnt_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    int dst = s->d.reg;
    if (s->d.opsize == 2) return -1;
    if (dst == 4 || dst == 10 || dst == 11) return -1;
    int size = s->d.opsize;
    /* константы — в начале стаба (rip-rel) */
    size_t k55 = w->n; e64(w, 0x5555555555555555ull);
    size_t k33 = w->n; e64(w, 0x3333333333333333ull);
    size_t k0f = w->n; e64(w, 0x0F0F0F0F0F0F0F0Full);
    size_t k01 = w->n; e64(w, 0x0101010101010101ull);
    size_t entry = w->n;                         /* точка входа    */
    emit_sub_rsp(w);                             /* red zone обход */
    emit_push(w, 10); emit_push(w, 11);
    emit_load(w, 10, &s->d, size, base);        /* r10 = v */
    emit_mov_rr(w, 11, 10, 8);
    emit_shr(w, 11, 8, 1);
    /* and r11, [rip+k55] */
    e8(w, 0x4C); e8(w, 0x23); e8(w, 0x1D);
    e32(w, (uint32_t)((int64_t)(base + k55) - (int64_t)(base + w->n + 4)));
    /* sub r10, r11 (REX.W|R|B) */
    e8(w, 0x4D); e8(w, 0x29); e8(w, 0xDA);
    emit_mov_rr(w, 11, 10, 8);
    emit_shr(w, 11, 8, 2);
    e8(w, 0x4C); e8(w, 0x23); e8(w, 0x1D);
    e32(w, (uint32_t)((int64_t)(base + k33) - (int64_t)(base + w->n + 4)));
    e8(w, 0x4C); e8(w, 0x23); e8(w, 0x15);
    e32(w, (uint32_t)((int64_t)(base + k33) - (int64_t)(base + w->n + 4)));
    /* add r10, r11 (REX.W|R|B) */
    e8(w, 0x4D); e8(w, 0x01); e8(w, 0xDA);
    emit_mov_rr(w, 11, 10, 8);
    emit_shr(w, 11, 8, 4);
    e8(w, 0x4D); e8(w, 0x01); e8(w, 0xDA);
    e8(w, 0x4C); e8(w, 0x23); e8(w, 0x15);
    e32(w, (uint32_t)((int64_t)(base + k0f) - (int64_t)(base + w->n + 4)));
    /* imul r10, [rip+k01] */
    e8(w, 0x4C); e8(w, 0x0F); e8(w, 0xAF); e8(w, 0x15);
    e32(w, (uint32_t)((int64_t)(base + k01) - (int64_t)(base + w->n + 4)));
    emit_shr(w, 10, 8, 56);
    emit_mov_rr(w, dst, 10, size);              /* 32-бит: нул-расшир. */
    emit_bsf(w, 11, dst, size, 0);              /* ZF=(dst==0) */
    emit_flag_fix(w, 1, 0);
    emit_pop(w, 11); emit_pop(w, 10);
    emit_add_rsp(w);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    return (int)entry;
}

/* MOVBE */
static int emit_movbe_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    if (s->d.opsize == 2) return -1;
    int size = s->d.opsize;
    if (s->d.form == TNP_F_MOVBE_LD) {
        emit_load(w, s->d.reg, &s->d, size, base);
        emit_bswap(w, s->d.reg, size);
        emit_jmp_rel32(w, base, s->pc + s->d.len);
        return -1;
    }
    /* store: нужен скрэч не из {src, base, index} */
    int src = s->d.reg;
    if (src == 4) return -1;
    int scratch = -1;
    for (int c = 10; c <= 11; c++) {
        if (c == src) continue;
        if (s->d.mem_base == c || s->d.mem_index == c) continue;
        scratch = c; break;
    }
    if (scratch < 0) return -1;
    emit_sub_rsp(w);
    emit_push(w, scratch);
    emit_mov_rr(w, scratch, src, size);
    emit_bswap(w, scratch, size);
    emit_store(w, scratch, &s->d, size, base);
    emit_pop(w, scratch);
    emit_add_rsp(w);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    return 0;
}

/* CRC32: таблично, флаги полностью сохранены (pushfq/popfq) */
static int emit_crc32_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    int dst = s->d.reg;
    int sb = s->d.srcsize;
    if (dst == 0 || dst == 4 || dst == 10 || dst == 11) return -1;
    if (s->d.rm_is_reg && s->d.rm_reg == 0) return -1;   /* rax = таблица */
    emit_sub_rsp(w);
    e8(w, 0x9C);                                /* pushfq */
    emit_push(w, 0); emit_push(w, 10); emit_push(w, 11);
    /* rax = таблица */
    e8(w, 0x48); e8(w, 0xB8);
    e64(w, (uint64_t)(uintptr_t)tnp_crc32c_table());
    emit_load(w, 11, &s->d, sb, base);          /* r11 = src */
    for (int k = 0; k < sb; k++) {
        emit_movzx_r8(w, 10, 11);               /* r10d = байт k */
        /* r10 = r10 ^ crc: ПРИЁМНИК r10 (reg=dst, rm=r10) —
         * аккумулятор dst не трогаем до shr!                     */
        emit_xor32(w, dst, 10);
        emit_movzx_r8(w, 10, 10);               /* индекс */
        /* mov r10d, [rax + r10*4] */
        e8(w, 0x46); e8(w, 0x8B); e8(w, 0x14); e8(w, 0x90);
        emit_shr(w, dst, 4, 8);                 /* crc >>= 8 (32-бит шаг) */
        /* xor dstd, r10d */
        {
            uint8_t r = rex(0, 10 >= 8, 0, dst >= 8);
            if (r) e8(w, r);
            e8(w, 0x31);
            e8(w, 0xC0 | ((10 & 7) << 3) | (dst & 7));
        }
        if (k + 1 < sb) emit_shr(w, 11, 8, 8);  /* следующий байт */
    }
    emit_pop(w, 11); emit_pop(w, 10); emit_pop(w, 0);
    e8(w, 0x9D);                                /* popfq */
    emit_add_rsp(w);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    return 0;
}

/* ──────────── CPUID-трамплин (B-2051) ────────────
 * Заменяет in-context-эмуляцию CPUID в VEH (диагноз B-2050: правка
 * CONTEXT держателя Zig GPA-мутекса → самодедлок bun 1.4.x; NOCPUID
 * чист, 13.8K TZCNT-стабов OK). Вход — RIP-redirect из ловушки:
 * обработчик ставит Rip = стаб и ВСЕ регистры остаются
 * прикладными. Стаб:
 *   1) обходит red zone (sub 0x88), строит rbp-кадр (как generic),
 *      сохраняет ВСЕ 16 GPR + 16 XMM + флаги;
 *   2) выравнивает RSP по ABI (and -16), cld, снимает 0x30
 *      (тень Win 0x20 + буфер out[4] 0x10);
 *   3) грузит аргументы ИЗ кадра (leaf = app-RAX, sub = app-RCX),
 *      вызывает tnp_cpuid_trap_helper(buf);
 *   4) разгружает buf в RAX/RBX/RCX/RDX (нуль-расширение 32 бит —
 *      точная семантика CPUID), восстанавливает всё остальное,
 *      jmp на site+2.
 * Несохранённые регистры: только четыре выхода CPUID. Флаги —
 * pushfq/popfq: реальный CPUID флаги не меняет.                  */
static int emit_cpu_stub(wr_t *w, tnp_site *s, uint64_t base)
{
    const int64_t FR = -0x188;                  /* база кадра от rbp  */
    emit_sub_rsp(w);                            /* обойти red zone    */
    e8(w, 0x55);                                /* push rbp           */
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xE5);      /* mov rbp, rsp       */
    e8(w, 0x48); e8(w, 0x81); e8(w, 0xEC); e32(w, 0x188); /* sub rsp */
    /* сохранить 16 GPR: mov [rbp+d32], reg (rax/rcx — входы, читаем
     * их потом из кадра; rbx/rdx — выходы, кадр для них не нужен,
     * сохраняем единообразно)                                      */
    for (int i = 0; i < 16; i++) {
        uint8_t r = rex(1, i >= 8, 0, 0);
        e8(w, r); e8(w, 0x89);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + i * 8));
    }
    /* gpr[5] (rbp) = app-rbp: mov rax,[rbp]; mov [rbp-0x160],rax */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0x45); e8(w, 0x00);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0x85); e32(w, (uint32_t)(FR + 5 * 8));
    /* gpr[4] (rsp) = app-rsp = rbp+0x90 (0x88 sub + слот push rbp) */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0x85); e32(w, 0x90);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0x85); e32(w, (uint32_t)(FR + 4 * 8));
    /* сохранить 16 XMM: movdqu [rbp+d32], xmm (C-хелпер волен
     * использовать xmm: memcpy/спиллы компилятора)                 */
    for (int i = 0; i < 16; i++) {
        e8(w, 0xF3);
        if (i >= 8) e8(w, 0x44);                 /* REX строго последним */
        e8(w, 0x0F); e8(w, 0x7F);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + 0x80 + i * 16));
    }
    /* флаги: pushfq; pop [rbp-8] — реальный CPUID флаги не меняет,
     * но call/арг-загрузка стаба обязаны их не трогать              */
    e8(w, 0x9C);
    e8(w, 0x8F); e8(w, 0x85); e32(w, (uint32_t)(FR + 0x180));
    /* выравнивание под ABI + cld (DF мог быть 1 у приложения)      */
    e8(w, 0x48); e8(w, 0x83); e8(w, 0xE4); e8(w, 0xF0); /* and rsp,-16 */
    e8(w, 0xFC);                                /* cld                */
    e8(w, 0x48); e8(w, 0x83); e8(w, 0xEC); e8(w, 0x30); /* sub rsp,0x30:
                                                   buf 0x10 + тень 0x20 */
    /* аргументы из кадра (rbp-относительно — rsp уже сдвинут):
     *   leaf = app-RAX = [rbp+FR+0], sub = app-RCX = [rbp+FR+8]     */
#if defined(_WIN32)
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0x8D); e32(w, (uint32_t)FR);        /* mov rcx,[..] */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0x95); e32(w, (uint32_t)(FR + 8));  /* mov rdx,[..] */
    e8(w, 0x49); e8(w, 0x89); e8(w, 0xE0);                              /* mov r8,rsp   */
#else
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0xBD); e32(w, (uint32_t)FR);        /* mov rdi,[..] */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0xB5); e32(w, (uint32_t)(FR + 8));  /* mov rsi,[..] */
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xE2);                              /* mov rdx,rsp  */
#endif
    e8(w, 0x48); e8(w, 0xB8); e64(w, (uint64_t)(uintptr_t)tnp_cpuid_trap_helper);
    e8(w, 0xFF); e8(w, 0xD0);                   /* call rax          */
    /* выходы из buf (rsp-relative, ДО снятия): нуль-расширение 32 —
     * точная семантика записи CPUID в RAX/RBX/RCX/RDX              */
    e8(w, 0x8B); e8(w, 0x04); e8(w, 0x24);                          /* mov eax,[rsp]   */
    e8(w, 0x8B); e8(w, 0x5C); e8(w, 0x24); e8(w, 0x04);             /* mov ebx,[rsp+4] */
    e8(w, 0x8B); e8(w, 0x4C); e8(w, 0x24); e8(w, 0x08);             /* mov ecx,[rsp+8] */
    e8(w, 0x8B); e8(w, 0x54); e8(w, 0x24); e8(w, 0x0C);             /* mov edx,[rsp+12]*/
    e8(w, 0x48); e8(w, 0x83); e8(w, 0xC4); e8(w, 0x30); /* add rsp,0x30 */
    /* восстановить GPR КРОМЕ выходов CPUID (0=rax 1=rcx 2=rdx 3=rbx)
     * и rsp/rbp (4/5 — как generic: якорь нужен до конца)          */
    for (int i = 6; i < 16; i++) {
        uint8_t r = rex(1, i >= 8, 0, 0);
        e8(w, r); e8(w, 0x8B);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + i * 8));
    }
    /* восстановить XMM */
    for (int i = 0; i < 16; i++) {
        e8(w, 0xF3);
        if (i >= 8) e8(w, 0x44);                 /* REX строго последним */
        e8(w, 0x0F); e8(w, 0x6F);
        e8(w, 0x85 | ((i & 7) << 3));
        e32(w, (uint32_t)(FR + 0x80 + i * 16));
    }
    /* флаги: push [rbp-8]; popfq */
    e8(w, 0xFF); e8(w, 0xB5); e32(w, (uint32_t)(FR + 0x180));
    e8(w, 0x9D);
    e8(w, 0x48); e8(w, 0x89); e8(w, 0xEC);      /* mov rsp, rbp       */
    /* app-rbp — ПОСЛЕДНИМ: mov rbp,[rbp-0x160] (чтение до записи) */
    e8(w, 0x48); e8(w, 0x8B); e8(w, 0xAD); e32(w, (uint32_t)(FR + 5 * 8));
    /* вернуть rsp: sub 0x88 + брошенный слот push rbp = +0x90 */
    e8(w, 0x48); e8(w, 0x8D); e8(w, 0xA4); e8(w, 0x24); e32(w, 0x90);
    emit_jmp_rel32(w, base, s->pc + s->d.len);
    return 0;
}

/* дамп стаба в момент генерации (PASS_TNP_DUMP=файл): дописывает
 * [32-байтный заголовок: pc, stub, form, len][байты стаба].
 * Только сисколлы open/write — безопасно внутри ловушки.          */
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
static int tnp_dump_fd = -2;             /* -2 = не проверяли */
static void tnp_dump_stub(uintptr_t pc, uintptr_t stub, int form,
                          const uint8_t *bytes, size_t n)
{
    if (tnp_dump_fd == -2) {
        const char *p = getenv("PASS_TNP_DUMP");
        tnp_dump_fd = (p && p[0]) ? open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644) : -1;
    }
    if (tnp_dump_fd < 0) return;
    uint64_t hdr[4] = { pc, stub, (uint64_t)(unsigned)form, (uint64_t)n };
    ssize_t w1 = write(tnp_dump_fd, hdr, 32);
    ssize_t w2 = write(tnp_dump_fd, bytes, n);
    (void)w1; (void)w2;
}
#else
static void tnp_dump_stub(uintptr_t pc, uintptr_t stub, int form,
                          const uint8_t *bytes, size_t n) { (void)pc; (void)stub; (void)form; (void)bytes; (void)n; }
#endif

/* ──────────── диспетчер генерации ──────────── */
extern const tnp_cfg_t *tnp_cfg_ptr(void);      /* из tnp_core.c */
extern void tnp_stat_add_native(void);
extern void tnp_stat_add_generic(void);

int tnp_emit_stub(tnp_site *s)
{
    uint8_t *mem;
    wr_t w;
    uint64_t base;
    int native_ok = -1;
    const tnp_cfg_t *cfg;
    /* B-2051: CPUID (len=2) живёт ТОЛЬКО трамплином — вход по
     * RIP-redirect из ловушки, E9 не нужен: проверка len<5 ниже
     * к нему неприменима                                        */
    if (s->d.form == TNP_F_CPUID) {
        mem = tnp_pool_reserve(s->pc, TNP_STUB_MAX);
        if (mem == NULL) return 0;
        w.b = mem; w.n = 0;
        base = (uint64_t)(uintptr_t)mem;
        if (emit_cpu_stub(&w, s, base) != 0) return 0;
        tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
        s->stub = (uintptr_t)mem;
        tnp_dump_stub(s->pc, s->stub, s->d.form, mem, w.n);
        tnp_stat_add_native();
        return 1;
    }
    if (s->d.len < 5) return 0;                 /* jmp не влезет */
    mem = tnp_pool_reserve(s->pc, TNP_STUB_MAX);
    if (mem == NULL) return 0;
    w.b = mem; w.n = 0;
    base = (uint64_t)(uintptr_t)mem;
    native_ok = -1;
    cfg = tnp_cfg_ptr();
    if (cfg->stub_native) {
        switch (s->d.form) {
        case TNP_F_TZCNT: case TNP_F_LZCNT:
            native_ok = emit_cnt_stub(&w, s, base); break;
        case TNP_F_POPCNT:
            native_ok = emit_popcnt_stub(&w, s, base); break;
        case TNP_F_MOVBE_LD: case TNP_F_MOVBE_ST:
            native_ok = emit_movbe_stub(&w, s, base); break;
        case TNP_F_CRC32:
            native_ok = emit_crc32_stub(&w, s, base); break;
        default: break;
        }
        if (native_ok >= 0) {
            tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
            s->stub = (uintptr_t)mem + (size_t)native_ok;   /* точка входа */
            tnp_dump_stub(s->pc, s->stub, s->d.form, mem, w.n);
            tnp_stat_add_native();
            return 1;
        }
    }
    w.n = 0;
    emit_generic_stub(&w, s, base);
    if (w.n == 0 || w.n + 64 > TNP_STUB_MAX) return 0;
    tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
    s->stub = (uintptr_t)mem;
    tnp_dump_stub(s->pc, s->stub, s->d.form, mem, w.n);
    tnp_stat_add_generic();
    return 1;
}

/* ──────────── латание сайтов ──────────── */
int tnp_write_jmp_patch(tnp_site *s)
{
    if (s->stub == 0 || s->d.len < 5) return 0;
    int64_t delta = (int64_t)s->stub - (int64_t)(s->pc + 5);
    if (delta > 0x7FFFFFFFll || delta < -0x7FFFFFFFll) return 0;
    tnp_os_t *os = &tnp__os;
    volatile uint8_t *p = (volatile uint8_t *)s->pc;
    if (!os->code_writable(os, (void *)s->pc, s->d.len, 1)) return 0;
    p[0] = 0xCC;                                /* 1) атомарный int3  */
    TNP_BARRIER();
    memcpy((void *)(s->pc + 1), &(uint32_t){ (uint32_t)delta }, 4);
    TNP_BARRIER();
    p[0] = 0xE9;                                /* 3) полный jmp      */
    TNP_BARRIER();
    for (int i = 5; i < s->d.len; i++) p[i] = 0x90;
    os->flush_icache(os, (void *)s->pc, s->d.len);
    os->code_writable(os, (void *)s->pc, s->d.len, 0);
    s->patch_kind = TNP_PK_JMP;
    return 1;
}

int tnp_write_int3_patch(tnp_site *s)
{
    if (s->patch_kind == TNP_PK_JMP) return 0;
    tnp_os_t *os = &tnp__os;
    volatile uint8_t *p = (volatile uint8_t *)s->pc;
    if (!os->code_writable(os, (void *)s->pc, 1, 1)) return 0;
    p[0] = 0xCC;
    TNP_BARRIER();
    os->flush_icache(os, (void *)s->pc, 1);
    os->code_writable(os, (void *)s->pc, 1, 0);
    s->patch_kind = TNP_PK_INT3;
    return 1;
}

/* доступ к списку пулов для диагностики (PASS_TNP_DUMP) */
tnp_pool *tnp_pools_debug(void) { return tnp_pools; }

