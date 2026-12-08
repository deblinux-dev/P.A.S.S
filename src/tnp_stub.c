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
#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
#endif
#ifdef _WIN32
#include <windows.h>
#endif

#if defined(_MSC_VER)
  #define TNP_NOINLINE __declspec(noinline)
  #define TNP_BARRIER() _ReadWriteBarrier()
#else
  #define TNP_NOINLINE __attribute__((noinline))
  #define TNP_BARRIER() __asm__ __volatile__("" ::: "memory")
  /* B-2055: риг-сборка libtnp_linux не проходила вовсе — tnp_emit_cpuid_e9
   * (B-2053) вызывал только _snprintf (MSVC); glibc его не знает.
   * Мапим на C99 snprintf. MSVC-gotcha B-2054 (отрицательный возврат
   * при усечении → строка целиком отбрасывается) в этой форме кода
   * дампа уже обработан проверкой k>0 — на риге snprintf возвращает
   * would-be длину, проверки остаются корректными.               */
  #define _snprintf snprintf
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

/* ──────────── след CPUID/xgetbv (B-2055/B-2057) ────────────
 * PASS_TNP_CPUID_TRACE=1: E9-трамплин пишет каждый вызов
 * {leaf, sub, tid, pad} в кольцевой буфер в .data libtnp ЧИСТЫМ
 * АСМОМ (mov/lea/and внутри окна pushfq/popfq; rax/rcx = входы
 * cpuid не трогаются, rbx/rdx = выходы — их прикладные значения
 * cpuid затирает сам, r10/r11 — под push/pop).
 * Выгрузка буфера — tnp_cpuid_trace_drain() по тику HANGWATCH
 * (отдельный поток оболочки) — вывод в лог не ломает ABI трамплина.
 * Счётчик МОНОТОННЫЙ ГЛОБАЛЬНО (u32, сброс только при перезагрузке
 * DLL; B-2057: прежний вариант хранил в счётчике ЗАМАСКИРОВАННЫЙ
 * индекс слота — seq обнулялся каждые RING вызовов). Слот =
 * raw & (RING-1) вычисляется отдельно (r11d-скретч).
 * Дыры в последовательности номеров = пропуски/гонка
 * многопоточных вызовов.
 * C-путь (generic-стаб → tnp_emulate_regs, INCTX) пишет ТОТ ЖЕ
 * буфер через tnp_trace_push — единый след для обоих путей доставки.
 * Маркер-лист 0xF01D0 = запись xgetbv (sub = XCR0.hi, pad-слово =
 * XCR0.lo): PASS_TNP_XGETBV_RVA — E9-трамплин на указанных сайтах. */
#define TNP_TRACE_RING 16384          /* записей {leaf,sub,tid,pad} = 256 КБ */
#define TNP_TRACE_XGETBV 0xF01D0u     /* маркер-лист xgetbv-записей      */
static volatile uint32_t tnp_trace_cnt;
static uint32_t tnp_trace_ring[TNP_TRACE_RING][4];
static int tnp_trace_mode = -1;       /* -1 = env не читан              */
static int tnp_trace_on(void)
{
    if (tnp_trace_mode < 0)
        tnp_trace_mode = (getenv("PASS_TNP_CPUID_TRACE") != NULL);
    return tnp_trace_mode;
}

static uint32_t tnp_trace_tid(void)
{
#ifdef _WIN32
    return (uint32_t)(uintptr_t)GetCurrentThreadId();
#else
    return 0;
#endif
}

void tnp_trace_push(uint32_t leaf, uint32_t sub)
{
    uint32_t i = tnp_trace_cnt;
    uint32_t *e = tnp_trace_ring[i & (TNP_TRACE_RING - 1)];
    e[0] = leaf;
    e[1] = sub;
    e[2] = tnp_trace_tid();
    e[3] = 0;
    tnp_trace_cnt = i + 1;             /* release-подобная последовательность */
}

uint32_t tnp_cpuid_trace_drain(uint32_t (*dst)[4], uint32_t max)
{
    uint32_t cnt = tnp_trace_cnt;      /* один снимок на дрейн           */
    uint32_t start = (cnt > max) ? cnt - max : 0;
    uint32_t n = cnt - start;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t idx = (start + i) & (TNP_TRACE_RING - 1);
        for (int k = 0; k < 4; k++) dst[i][k] = tnp_trace_ring[idx][k];
    }
    return n;
}

uint32_t tnp_cpuid_trace_pos(void) { return tnp_trace_cnt; }

/* ── B-2055: deliberate-замедлитель пути детекта (вектор 5 инструкции:
 * TNP-детект медленнее/быстрее нативного → возможна гонка В САМОМ bun;
 * PASS_TNP_CPUID_SPIN=N — N итераций пустого цикла на каждый CPUID-
 * вызов (E9-трамплин: инлайн-асм; generic/INCTX: tnp_cpuid_spin).  */
static int tnp_spin_mode = -1;
static int tnp_spin_count(void)
{
    if (tnp_spin_mode < 0) {
        const char *e = getenv("PASS_TNP_CPUID_SPIN");
        tnp_spin_mode = (e != NULL) ? atoi(e) : 0;
        if (tnp_spin_mode < 0) tnp_spin_mode = 0;
    }
    return tnp_spin_mode;
}

void tnp_cpuid_spin(void)
{
    int n = tnp_spin_count();
    /* volatile-цикл — компилятор не выкинет; точка детекта замедляется
     * равномерно на КАЖДЫЙ вызов (порядок и значения не меняются)     */
    while (n-- > 0) TNP_BARRIER();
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

/* класс relocated-инструкции: 0 = как есть; 1 = ветвление (перекодировать
 * в rel32 с новым смещением); -1 = релокация невозможна (rip-relative,
 * нераспознанная форма)                                                  */
static int tnp_reloc_classify(const uint8_t *ins, int l)
{
    int i = 0;
    while (i < l && (ins[i] == 0x66 || ins[i] == 0xF2 || ins[i] == 0xF3 ||
           ins[i] == 0x2E || ins[i] == 0x3E || ins[i] == 0x26 ||
           ins[i] == 0x36 || ins[i] == 0x64 || ins[i] == 0x65 ||
           ins[i] == 0x67 || (ins[i] >= 0x40 && ins[i] <= 0x4F))) i++;
    if (i >= l) return -1;
    uint8_t op = ins[i];
    if (op == 0x0F) {
        if (i + 1 >= l) return -1;
        uint8_t op2 = ins[i + 1];
        if (op2 >= 0x80 && op2 <= 0x8F) return 1;        /* jcc rel32     */
        if (op2 == 0x0B || op2 == 0xA2 || op2 == 0x77 ||
            op2 == 0x31 || op2 == 0x32 || op2 == 0x33 ||
            op2 == 0xA0 || op2 == 0xA1 || op2 == 0xA2 ||
            op2 == 0xA3 || op2 == 0xA8 || op2 == 0xA9 ||
            op2 == 0xAA) return 0;                        /* без ModRM    */
        int m = i + 2;
        if (m >= l) return -1;
        uint8_t mm = ins[m];
        if ((mm >> 6) == 0 && (mm & 7) == 5) return -1;   /* rip-rel      */
        return 0;
    }
    if (op >= 0x70 && op <= 0x7F) return 1;                  /* jcc rel8     */
    if (op == 0xEB || op == 0xE8 || op == 0xE9) return 1;    /* jmp/call     */
    if (op >= 0xB8 && op <= 0xBF) return 0;                  /* mov reg,imm  */
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90 || op == 0x98 ||
        op == 0x99 || op == 0x9C || op == 0x9D || op == 0xFC ||
        op == 0xF8 || op == 0xF9 || op == 0xC3) return 0;
    int m = i + 1;
    if (m >= l) return -1;
    uint8_t mm = ins[m];
    if ((mm >> 6) == 0 && (mm & 7) == 5) return -1;          /* rip-rel      */
    return 0;
}

/* новая позиция relocated-инструкции idx: возвращает смещение в трамплине,
 * перекодируя ветвления. orig_addr — адрес инструкции в исходном образе.  */
static void emit_reloc_insn(wr_t *w, const uint8_t *ins, int l, int cls,
                            uint64_t orig_addr, uint64_t tramp_base)
{
    if (cls == 0) { for (int i = 0; i < l; i++) e8(w, ins[i]); return; }
    uint64_t target;
    int opc_i = 0;
    while (ins[opc_i] == 0x66 || ins[opc_i] == 0xF2 || ins[opc_i] == 0xF3 ||
           ins[opc_i] == 0x2E || ins[opc_i] == 0x3E || ins[opc_i] == 0x26 ||
           ins[opc_i] == 0x36 || ins[opc_i] == 0x64 || ins[opc_i] == 0x65 ||
           ins[opc_i] == 0x67 || (ins[opc_i] >= 0x40 && ins[opc_i] <= 0x4F))
        opc_i++;
    uint8_t op = ins[opc_i];
    if (op == 0x0F) {                       /* 0F 8x rel32: длина та же     */
        for (int i = 0; i < l; i++) e8(w, ins[i]);
        uint32_t disp;
        memcpy(&disp, ins + l - 4, 4);
        target = orig_addr + (uint64_t)l + (int64_t)(int32_t)disp;
        uint32_t nd = (uint32_t)(int64_t)(target - (tramp_base + w->n));
        memcpy(w->b + w->n - 4, &nd, 4);
        return;
    }
    if (op == 0xE8 || op == 0xE9) {         /* rel32: длина та же           */
        for (int i = 0; i < l; i++) e8(w, ins[i]);
        uint32_t disp;
        memcpy(&disp, ins + l - 4, 4);
        target = orig_addr + (uint64_t)l + (int64_t)(int32_t)disp;
        uint32_t nd = (uint32_t)(int64_t)(target - (tramp_base + w->n));
        memcpy(w->b + w->n - 4, &nd, 4);
        return;
    }
    /* jcc rel8 (70..7F, EB) → перекодировать в rel32                   */
    if (op >= 0x70 && op <= 0x7F) {
        int64_t disp8 = (int8_t)ins[l - 1];
        target = orig_addr + (uint64_t)l + disp8;
        e8(w, 0x0F); e8(w, (uint8_t)(0x80 + (op & 15)));
        uint32_t nd = (uint32_t)(int64_t)(target - (tramp_base + w->n + 4));
        e32(w, nd);
        return;
    }
    if (op == 0xEB) {                       /* jmp rel8 → jmp rel32         */
        int64_t disp8 = (int8_t)ins[l - 1];
        target = orig_addr + (uint64_t)l + disp8;
        e8(w, 0xE9);
        uint32_t nd = (uint32_t)(int64_t)(target - (tramp_base + w->n + 4));
        e32(w, nd);
        return;
    }
    for (int i = 0; i < l; i++) e8(w, ins[i]);   /* непонятное — как есть  */
}

/* ──────────── B-2056/B-2058: site-зависимые списки RVA ────────────
 * PASS_TNP_CPUID_RAW_RVA / PASS_TNP_XGETBV_RVA = "rva1,rva2,..."
 * (hex, через запятую). B-2058:
 *  • списки работают НА ОБЕИХ платформах (прежде env читался
 *    только на Windows — риг НЕ МОГ тестировать RAW/xgetbv
 *    трамплины вовсе);
 *  • на Windows rva считается от базы главного образа
 *    (GetModuleHandleA(NULL)); на Linux — от базы, заданной
 *    оболочкой через tnp_stub_set_main_base() (риг = база
 *    главного образа из dl_iterate_phdr); если база НЕ задана
 *    (0) — значения трактуются как АБСОЛЮТНЫЕ адреса (тесты
 *    stub_validate/e2e так адресуют свои слоты);
 *  • ЗАЩИТА ОТ ЧУЖОГО БИНАРЯ: список применяется только если
 *    байты сайта ДЕЙСТВИТЕЛЬНО соответствуют форме (0F A2 /
 *    0F 01 D0) — иначе патч ушёл бы по неверному RVA в середину
 *    живой инструкции (гипотеза AV на машине user).          */
static uintptr_t tnp_main_base;      /* Linux: база образа для RVA-режима */
void tnp_stub_set_main_base(uintptr_t base) { tnp_main_base = base; }

static int tnp_env_rva_list(const char *name, uintptr_t *out, int max)
{
    char buf[512];
#ifdef _WIN32
    if (GetEnvironmentVariableA(name, buf, sizeof(buf)) == 0 ||
        buf[0] == 0) return 0;
#else
    const char *env = getenv(name);
    if (env == NULL || env[0] == 0) return 0;
    snprintf(buf, sizeof(buf), "%s", env);
#endif
    char *p = buf;
    int n = 0;
    while (*p && n < max) {
        char *end = p;
        unsigned long v = strtoul(p, &end, 16);
        if (end == p) break;
        out[n++] = (uintptr_t)v;
        p = end;
        if (*p == ',') p++; else break;
    }
    return n;
}

static uintptr_t tnp_env_base(void)
{
#ifdef _WIN32
    return (uintptr_t)GetModuleHandleA(NULL);
#else
    return tnp_main_base;
#endif
}

/* байты сайта соответствуют форме? (защита от несовпадения бинаря) */
static int tnp_bytes_match_form(const tnp_insn *d, const uint8_t *pc)
{
    if (d->len == 2)  return pc[0] == 0x0F && pc[1] == 0xA2;      /* cpuid */
    if (d->len == 3)  return pc[0] == 0x0F && pc[1] == 0x01 && pc[2] == 0xD0;
    return 0;
}

/* PASS_TNP_CPUID_RAW_RVA="rva,.." — перечисленные CPUID-сайты
 * получают RAW-трамплин (честный cpuid + релокация, БЕЗ масок).
 * Мотив B-2056: mimalloc-детект bun со спуфнутым SSE4.2 уходит в
 * рекурсивный SRW-самодедлок; с честными значениями — работает. */
static int tnp_site_is_raw(uintptr_t pc, const tnp_insn *d)
{
    static int inited = 0;
    static uintptr_t rvas[64];
    static int nrvas;
    if (!inited) {
        inited = 1;
        nrvas = tnp_env_rva_list("PASS_TNP_CPUID_RAW_RVA", rvas, 64);
    }
    if (nrvas == 0 || !tnp_bytes_match_form(d, (const uint8_t *)pc)) return 0;
    uintptr_t rva = pc - tnp_env_base();
    for (int i = 0; i < nrvas; i++)
        if (rvas[i] == rva) return 1;
    return 0;
}

static int emit_cpuid_e9(wr_t *w, tnp_site *s, uint64_t base, int *window)
{
    uint8_t reloc[16];
    int rcls[8], roff[8], rlen[8], rcount = 0;
    int trace = tnp_trace_on();          /* PASS_TNP_CPUID_TRACE: кольцо  */
    int spin = tnp_spin_count();         /* PASS_TNP_CPUID_SPIN: замедлитель */
    const uint8_t *p = (const uint8_t *)(s->pc + 2);
    /* соседний сайт внутри окна → отказ (релокация чужого ud2)         */
    for (uintptr_t q = s->pc + 2; q < s->pc + 6; q++)
        if (tnp_site_lookup(q) != NULL) return 0;
    /* накопить ЦЕЛЫЕ инструкции, пока окно (2+total) не станет ≥5      */
    int total = 2, rn = 0;
    while (total < 5 && rcount < 8) {
        int l = tnp_insn_len(p + rn, p + rn + 16);
        if (l <= 0 || l > 15 || rn + l > 15) return 0;
        int cls = tnp_reloc_classify(p + rn, l);
        if (cls < 0) return 0;
        memcpy(reloc + rn, p + rn, l);
        rcls[rcount] = cls; roff[rcount] = rn; rlen[rcount] = l;
        rcount++; rn += l; total += l;
    }
    if (total > 15) return 0;
    *window = total;

    /* ── B-2056: RAW-сайты (PASS_TNP_CPUID_RAW_RVA) — честный cpuid,
     * БЕЗ масок. Мотив: mimalloc-детект bun (0x51DADF8-кластер) со
     * спуфнутым SSE4.2 уходит в рекурсивный SRW GPA-самодедлок
     * (rcx=0x6AC8170 подтверждён HANGW), с честными значениями
     * mimalloc работает (NOCPUID, 12с стартапа). Zig-детект
     * (0x6510/0x6555/0xcfb0) продолжает получать спуф.               */
    if (tnp_site_is_raw(s->pc, &s->d)) {
        e8(w, 0x0F); e8(w, 0xA2);            /* cpuid — честный            */
        for (int i = 0; i < rcount; i++)
            emit_reloc_insn(w, reloc + roff[i], rlen[i], 0,
                            (uint64_t)(uintptr_t)(s->pc + 2) + roff[i], base);
        e8(w, 0xE9);                         /* jmp site+total             */
        int64_t back = (int64_t)(s->pc + total) -
                       (int64_t)(base + w->n + 4);
        if (back > 0x7FFFFFFFll || back < -0x7FFFFFFFll) return 0;
        e32(w, (uint32_t)back);
        return 1;
    }

    e8(w, 0x41); e8(w, 0x52);            /* push r10                     */
    e8(w, 0x41); e8(w, 0x53);            /* push r11 — скретч (трейс/саблиф) */
    if (!trace) {
        e8(w, 0x41); e8(w, 0x89); e8(w, 0xC2); /* mov r10d,eax (ЛЕАФ —
                                     * до cpuid: cpuid затирает EAX!)  */
    }
    e8(w, 0x9C);                         /* pushfq — РЕАЛЬНЫЙ CPUID СОХРА-
                                     * НЯЕТ EFLAGS (несмотря на «unde-
                                     * fined»), компиляторы (Zig) кладут
                                     * cmov/cmovs ПОСЛЕ cpuid с флагами
                                     * ДО него — диспетчер и маски ниже
                                     * обязаны не менять флаги приложения */
    /* ── B-2055: след CPUID в кольцевой буфер (PASS_TNP_CPUID_TRACE) ──
     * Чистый асм, флаги свободны (окно pushfq/popfq), регистры:
     *   rax/rcx — входы cpuid (leaf/sub, НЕ трогаем до cpuid);
     *   rbx/rdx — выходы cpuid (их прикладные значения всё равно
     *             затираются cpuid — свобода до cpuid);
     *   r10/r11 — сохранены push/pop выше.                          */
    if (trace) {
        /* B-2057/B-2058: SEQ = глобально монотонный счётчик (u32, сброс
         * только при перезагрузке DLL). Запись {leaf, sub, tid, pad}:
         * TID = gs:[0x48] (TEB ClientId.UniqueThread) — разделяет 5
         * потоков фазы A. EDX = скретч (выход cpuid, свобода до
         * cpuid), EBX тоже.
         * B-2058-ФИКСЫ адресации (доказано tests/trace_seq_probe.c):
         *  1) слот = (raw & RING-1)*16: shl r11d,1 + [r10+r11*8] с
         *     REX 0x43 (X+B). Прежний REX 0x41 не содержал REX.X —
         *     индексом служил СЫРОЙ rbx: записи смешивались парами
         *     (каждая чётная затирала поле tid предыдущей), а после
         *     32768 вызовов смещение raw*8 ВЫХОДИЛО за 256КБ кольца
         *     — порча соседних статик libtnp (латентный краш
         *     длинных трейс-прогонов);
         *  2) TID: АБСОЛЮТНАЯ gs-адресация (65 8B 14 25 48 00 00 00);
         *     прежние байты 65 8B 15 48 00 00 00 декодируются как
         *     gs-префикс к RIP-относительному чтению (сегмент при
         *     RIP-relative игнорируется) — читались байты САМОГО
         *     трамплина, tid= был константным мусором. На Linux
         *     (база GS=0) абсолютное чтение = SIGSEGV → tid=0
         *     (согласовано с C-путём tnp_trace_push);
         *  3) pad (+12) теперь записывается нулём явно — раньше поле
         *     оставалось со значением от прошлой записи кольца.      */
        e8(w, 0x49); e8(w, 0xBA);                    /* movabs r10, ring  */
        e64(w, (uint64_t)(uintptr_t)tnp_trace_ring);
        e8(w, 0x49); e8(w, 0xBB);                    /* movabs r11, cnt   */
        e64(w, (uint64_t)(uintptr_t)&tnp_trace_cnt);
        e8(w, 0x41); e8(w, 0x8B); e8(w, 0x1B);       /* mov ebx,[r11] raw */
        e8(w, 0x8D); e8(w, 0x53); e8(w, 0x01);       /* lea edx,[rbx+1]   */
        e8(w, 0x41); e8(w, 0x89); e8(w, 0x13);       /* mov [r11],edx —
                                     * СЧЁТЧИК БЕЗ МАСКИ (монотонный)  */
        e8(w, 0x41); e8(w, 0x89); e8(w, 0xDB);       /* mov r11d,ebx      */
        e8(w, 0x41); e8(w, 0x81); e8(w, 0xE3);       /* and r11d,RING-1   */
        e32(w, TNP_TRACE_RING - 1);
        e8(w, 0x41); e8(w, 0xC1); e8(w, 0xE3); e8(w, 0x01); /* shl r11d,1 */
        e8(w, 0x43); e8(w, 0x89); e8(w, 0x04);       /* mov [r10+r11*8],  */
        e8(w, 0xDA);                                 /*      eax (leaf)   */
        e8(w, 0x43); e8(w, 0x89); e8(w, 0x4C);       /* mov [r10+r11*8+4],*/
        e8(w, 0xDA); e8(w, 0x04);                    /*      ecx (sub)    */
#ifdef _WIN32
        e8(w, 0x65); e8(w, 0x8B); e8(w, 0x14);       /* mov edx,gs:[0x48] */
        e8(w, 0x25); e32(w, 0x48);                   /*  (АБСОЛЮТНО=TID)  */
#else
        e8(w, 0x31); e8(w, 0xD2);                    /* xor edx,edx (tid=0) */
#endif
        e8(w, 0x43); e8(w, 0x89); e8(w, 0x54);       /* mov [r10+r11*8+8],*/
        e8(w, 0xDA); e8(w, 0x08);                    /*      edx (tid)    */
        e8(w, 0x43); e8(w, 0xC7); e8(w, 0x44);       /* mov [r10+r11*8+12],*/
        e8(w, 0xDA); e8(w, 0x0C); e32(w, 0);         /*      0 (pad)      */
        e8(w, 0x41); e8(w, 0x89); e8(w, 0xC2);       /* mov r10d,eax —
                                     * перезагрузка ЛЕАФА диспетчеру   */
    }
    /* ── B-2055: deliberate-замедлитель пути детекта (A/B гонки) ──
     * PASS_TNP_CPUID_SPIN=N: каждый CPUID-вызов тратит N итераций
     * пустого цикла (rdx — выход cpuid, свобода до cpuid; флаги
     * восстановятся popfq). Порядок/значения не меняет.            */
    if (spin > 0) {
        e8(w, 0xBA); e32(w, (uint32_t)spin);         /* mov edx,imm32     */
        e8(w, 0x85); e8(w, 0xD2);                    /* test edx,edx      */
        size_t js = w->n; e8(w, 0x74); e8(w, 0);     /* je skip (js..js+1)*/
        size_t lb = w->n;                            /* метка L: sub тут  */
        e8(w, 0x83); e8(w, 0xEA); e8(w, 0x01);       /* L: sub edx,1      */
        e8(w, 0x75);                                 /* jnz L             */
        e8(w, (uint8_t)(int8_t)(lb - (w->n + 1)));   /* rel8 = L - next   */
        w->b[js + 1] = (uint8_t)(w->n - (js + 2));   /* je → за цикл      */
    }
    /* саблиф → r11d (СОХРАНЁННЫЙ push/pop регистр — cpuid его
     * НЕ трогает!). B-2055: первая попытка — через EBX — повторила
     * класс ошибки B-2053 (EBX/ECX/EDX = выходы cpuid, затираются);
     * живой прототип int3-пробником: на входе диспетчера после cpuid
     * rbx/rcx/rdx = ВЫХОДЫ, саблиф мёртв. Только r10 (leaf) и r11
     * (саблиф) переживают cpuid.                                   */
    e8(w, 0x41); e8(w, 0x89); e8(w, 0xCB);           /* mov r11d,ecx      */
    e8(w, 0x0F); e8(w, 0xA2);            /* cpuid (честный, в пуле)      */
    /* диспетчер листьев ПО КОПИИ leaf (r10d), не по выходу cpuid       */
    e8(w, 0x41); e8(w, 0x81); e8(w, 0xFA); e32(w, 1);   /* cmp r10d,1   */
    size_t j1 = w->n; e8(w, 0x74); e8(w, 0);   /* je L1                  */
    e8(w, 0x41); e8(w, 0x81); e8(w, 0xFA); e32(w, 7);   /* cmp r10d,7   */
    size_t j7 = w->n; e8(w, 0x74); e8(w, 0);   /* je L7                  */
    e8(w, 0x41); e8(w, 0x81); e8(w, 0xFA); e32(w, 0x80000001);
    size_t j81 = w->n; e8(w, 0x74); e8(w, 0);  /* je L81                 */
    e8(w, 0x41); e8(w, 0x81); e8(w, 0xFA); e32(w, 0xD); /* cmp r10d,0xD */
    size_t jD = w->n; e8(w, 0x74); e8(w, 0);   /* je LD                  */
    size_t d1 = w->n; e8(w, 0xE9); e32(w, 0);  /* jmp Ldone              */

    size_t L1 = w->n;                    /* L1: ecx = (ecx&KEEP)|EMU     */
    e8(w, 0x81); e8(w, 0xE1); e32(w, TNP_L1_ECX_KEEP);
    e8(w, 0x81); e8(w, 0xC9); e32(w, TNP_L1_ECX_EMU);
    size_t d2 = w->n; e8(w, 0xE9); e32(w, 0);

    size_t L7 = w->n;                    /* L7: subleaf0 → нули          */
    e8(w, 0x45); e8(w, 0x85); e8(w, 0xDB);     /* test r11d,r11d —
                                     * СОХРАНЁННЫЙ саблиф (не выход!) */
    size_t jnz7 = w->n; e8(w, 0x75); e8(w, 0); /* jnz Ldone              */
    e8(w, 0x31); e8(w, 0xDB);            /* xor ebx,ebx                  */
    e8(w, 0x31); e8(w, 0xC9);            /* xor ecx,ecx                  */
    e8(w, 0x31); e8(w, 0xD2);            /* xor edx,edx                  */
    size_t d3 = w->n; e8(w, 0xE9); e32(w, 0);

    size_t L81 = w->n;                   /* L81: LZCNT on, EDX 16..31 =0 */
    e8(w, 0x83); e8(w, 0xC9); e8(w, 0x20);     /* or ecx,0x20            */
    /* B-2055: маска EDX ПРЯМО (and edx,imm32 = 81 /4), БЕЗ скретча.
     * Прежний вариант через EBX (mov imm/not/and/xor) имел ЛАТЕНТНУЮ
     * дыру паритета: xor ebx,ebx занулял EBX, тогда как DR
     * (emu_cpuid) и tnp_cpuid_spoof проходят EBX leaf 0x80000001
     * RAW — при EBX хоста ≠ 0 витрина TNP-E9 расходилась бы с DR.
     * ВАЖНО (поймано e2e-матрицей sandbox-хоста): маска — ~CLR
     * (and edx,0x0000FFFF ЧИСТИТ 16..31, включая LM). Первый вариант
     * правки «and edx, TNP_EXT_EDX_CLR» ИНВЕРТИРОВАЛ семантику
     * (сохранял старшую половину!) — на Penryn это бы вернуло LM.   */
    e8(w, 0x81); e8(w, 0xE2); e32(w, ~TNP_EXT_EDX_CLR); /* and edx,0x0000FFFF */
    size_t d4 = w->n; e8(w, 0xE9); e32(w, 0);

    size_t LD = w->n;                    /* LD: XSAVE скрыт              */
    e8(w, 0x31); e8(w, 0xC0);
    e8(w, 0x31); e8(w, 0xDB);
    e8(w, 0x31); e8(w, 0xC9);
    e8(w, 0x31); e8(w, 0xD2);

    size_t Ldone = w->n;
    e8(w, 0x9D);                         /* popfq — исходные флаги приложения */
    e8(w, 0x41); e8(w, 0x5B);            /* pop r11 (LIFO: r11 до r10)   */
    e8(w, 0x41); e8(w, 0x5A);            /* pop r10                      */
    /* релокация накопленных инструкций (ветвления перекодируются)      */
    for (int i = 0; i < rcount; i++)
        emit_reloc_insn(w, reloc + roff[i], rlen[i], rcls[i],
                        (uint64_t)(uintptr_t)(s->pc + 2) + roff[i], base);
    e8(w, 0xE9);                         /* jmp site+total (total уже
                                         * включает cpuid: 2+reloc)      */
    int64_t back = (int64_t)(s->pc + total) -
                   (int64_t)(base + w->n + 4);
    if (back > 0x7FFFFFFFll || back < -0x7FFFFFFFll) return 0;
    e32(w, (uint32_t)back);

    /* фикспы */
    w->b[j1 + 1] = (uint8_t)(L1 - (j1 + 2));
    w->b[j7 + 1] = (uint8_t)(L7 - (j7 + 2));
    w->b[j81 + 1] = (uint8_t)(L81 - (j81 + 2));
    w->b[jD + 1] = (uint8_t)(LD - (jD + 2));
    w->b[jnz7 + 1] = (uint8_t)(Ldone - (jnz7 + 2));
    *(uint32_t *)(w->b + d1 + 1) = (uint32_t)(Ldone - (d1 + 5));
    *(uint32_t *)(w->b + d2 + 1) = (uint32_t)(Ldone - (d2 + 5));
    *(uint32_t *)(w->b + d3 + 1) = (uint32_t)(Ldone - (d3 + 5));
    *(uint32_t *)(w->b + d4 + 1) = (uint32_t)(Ldone - (d4 + 5));
    return 1;
}

/* ── B-2057/B-2058: xgetbv в трассу (B-2055 п.4) ──
 * XCR0 — единственная ЧЕСТНАЯ величина в спуфнутой среде, детекты
 * ветвятся по ней, но xgetbv невидим CPUID-кольцу. Записи с маркер-
 * листом 0xF01D0: sub = XCR0.hi, pad = XCR0.lo, tid — от какой нити.
 * PASS_TNP_XGETBV_RVA="rva,..." (hex, RVA главного образа) — список
 * сайтов 0F 01 D0 для E9-трамплина (bun 1.4.5: mi-детект 0x51daf2d).
 * Без env сайты xgetbv НЕ трогаются (выполняются честно).
 * B-2058: env работает на ОБЕИХ платформах (Linux-риг раньше вообще
 * не мог тестировать этот трамплин — env читался только на Windows). */
static int tnp_site_is_xg(uintptr_t pc, const tnp_insn *d)
{
    static int inited = 0;
    static uintptr_t rvas[64];
    static int nrvas;
    if (!inited) {
        inited = 1;
        nrvas = tnp_env_rva_list("PASS_TNP_XGETBV_RVA", rvas, 64);
    }
    if (nrvas == 0 || !tnp_bytes_match_form(d, (const uint8_t *)pc)) return 0;
    uintptr_t rva = pc - tnp_env_base();
    for (int i = 0; i < nrvas; i++)
        if (rvas[i] == rva) return 1;
    return 0;
}

static int emit_xgetbv_e9(wr_t *w, tnp_site *s, uint64_t base, int *window)
{
    uint8_t reloc[16];
    int rcls[8], roff[8], rlen[8], rcount = 0;
    int trace = tnp_trace_on();
    const uint8_t *p = (const uint8_t *)(s->pc + 3);
    /* соседний сайт внутри окна → отказ (релокация чужого ud2)         */
    for (uintptr_t q = s->pc + 3; q < s->pc + 6; q++)
        if (tnp_site_lookup(q) != NULL) return 0;
    /* накопить ЦЕЛЫЕ инструкции, пока окно (3+total) не станет ≥5      */
    int total = 3, rn = 0;
    while (total < 5 && rcount < 8) {
        int l = tnp_insn_len(p + rn, p + rn + 16);
        if (l <= 0 || l > 15 || rn + l > 15) return 0;
        int cls = tnp_reloc_classify(p + rn, l);
        if (cls < 0) return 0;
        memcpy(reloc + rn, p + rn, l);
        rcls[rcount] = cls; roff[rcount] = rn; rlen[rcount] = l;
        rcount++; rn += l; total += l;
    }
    if (total > 15) return 0;
    *window = total;

    /* B-2058-ФИКС КАДРА: rax/rdx — ВЫХОДЫ xgetbv (XCR0.lo/hi) — их
     * НЕЛЬЗЯ push/pop вокруг инструкции: прежний кадр восстанавливал
     * ДО-xgetbv значения, и релоцированный хвост (shl rdx,0x20 /
     * or rdx,rax — как в mi-детекте bun 0x51daf30) считал МУСОР,
     * теряя XCR0 полностью. Скетчи теперь ТОЛЬКО r10/r11/rbx/rcx
     * (все push'нуты и восстановлены).                          */
    e8(w, 0x9C);                         /* pushfq — and/shl ниже меняют флаги */
    e8(w, 0x41); e8(w, 0x52);            /* push r10                     */
    e8(w, 0x41); e8(w, 0x53);            /* push r11                     */
    e8(w, 0x53);                         /* push rbx                     */
    e8(w, 0x51);                         /* push rcx                     */
    e8(w, 0x0F); e8(w, 0x01); e8(w, 0xD0);  /* xgetbv: edx:eax = XCR0    */
    if (trace) {
        /* запись {0xF01D0, XCR0.hi, tid, XCR0.lo}: edx/eax (XCR0)
         * живы до конца блока; счётчик/слот — ebx/r11; rcx — raw+1
         * (push'нут, восстановится); tid — ebx (Windows: gs:[0x48]
         * АБСОЛЮТНО; Linux: 0). B-2058-ФИКС: слот = (raw & RING-1)*16
         * через [r10+r11*8] с REX 0x43 (X+B) — индекс r11, НЕ сырой
         * rbx (прежний REX 0x41 без REX.X индексировал сырым счёт-
         * чиком: записи смешивались парами, после 32768 вызовов —
         * выход за пределы кольца, порча соседних статик libtnp).  */
        e8(w, 0x49); e8(w, 0xBA);                    /* movabs r10, ring  */
        e64(w, (uint64_t)(uintptr_t)tnp_trace_ring);
        e8(w, 0x49); e8(w, 0xBB);                    /* movabs r11, cnt   */
        e64(w, (uint64_t)(uintptr_t)&tnp_trace_cnt);
        e8(w, 0x41); e8(w, 0x8B); e8(w, 0x1B);       /* mov ebx,[r11] raw */
        e8(w, 0x8D); e8(w, 0x4B); e8(w, 0x01);       /* lea ecx,[rbx+1]   */
        e8(w, 0x41); e8(w, 0x89); e8(w, 0x0B);       /* mov [r11],ecx —
                                     * счётчик без маски (монотонный) */
        e8(w, 0x41); e8(w, 0x89); e8(w, 0xDB);       /* mov r11d,ebx      */
        e8(w, 0x41); e8(w, 0x81); e8(w, 0xE3);       /* and r11d,RING-1   */
        e32(w, TNP_TRACE_RING - 1);
        e8(w, 0x41); e8(w, 0xC1); e8(w, 0xE3); e8(w, 0x01); /* shl r11d,1 */
        e8(w, 0x43); e8(w, 0xC7); e8(w, 0x04);       /* mov [r10+r11*8],  */
        e8(w, 0xDA);                                 /*      imm32:       */
        e32(w, TNP_TRACE_XGETBV);                    /*      маркер       */
        e8(w, 0x43); e8(w, 0x89); e8(w, 0x54);       /* mov [r10+r11*8+4],*/
        e8(w, 0xDA); e8(w, 0x04);                    /*      edx (XCR0.hi)*/
#ifdef _WIN32
        e8(w, 0x65); e8(w, 0x8B); e8(w, 0x1C);       /* mov ebx,gs:[0x48] */
        e8(w, 0x25); e32(w, 0x48);                   /*  (АБСОЛЮТНО)      */
#else
        e8(w, 0x31); e8(w, 0xDB);                    /* xor ebx,ebx (tid=0) */
#endif
        e8(w, 0x43); e8(w, 0x89); e8(w, 0x5C);       /* mov [r10+r11*8+8],*/
        e8(w, 0xDA); e8(w, 0x08);                    /*      ebx (tid)    */
        e8(w, 0x43); e8(w, 0x89); e8(w, 0x44);       /* mov [r10+r11*8+12],*/
        e8(w, 0xDA); e8(w, 0x0C);                    /*      eax (XCR0.lo)*/
    }
    e8(w, 0x59);                         /* pop rcx                      */
    e8(w, 0x5B);                         /* pop rbx                      */
    e8(w, 0x41); e8(w, 0x5B);            /* pop r11                      */
    e8(w, 0x41); e8(w, 0x5A);            /* pop r10                      */
    e8(w, 0x9D);                         /* popfq                        */
    /* релокация накопленных инструкций (ветвления перекодируются)      */
    for (int i = 0; i < rcount; i++)
        emit_reloc_insn(w, reloc + roff[i], rlen[i], rcls[i],
                        (uint64_t)(uintptr_t)(s->pc + 3) + roff[i], base);
    e8(w, 0xE9);                         /* jmp site+total               */
    int64_t back = (int64_t)(s->pc + total) -
                   (int64_t)(base + w->n + 4);
    if (back > 0x7FFFFFFFll || back < -0x7FFFFFFFll) return 0;
    e32(w, (uint32_t)back);
    return 1;
}

int tnp_write_cpuid_jmp_patch(tnp_site *s, int window)
{
    /* B-2057: форма разрешена TNP_F_CPUID и TNP_F_XGETBV (E9-патч
     * одинаков: jmp rel32 поверх окна ≥5 байт)                   */
    if (s->stub == 0 ||
        (s->d.form != TNP_F_CPUID && s->d.form != TNP_F_XGETBV) ||
        s->patch_kind == TNP_PK_JMP) return 0;
    if (window < 5 || window > 15) return 0;
    int64_t delta = (int64_t)s->stub - (int64_t)(s->pc + 5);
    if (delta > 0x7FFFFFFFll || delta < -0x7FFFFFFFll) return 0;
    tnp_os_t *os = &tnp__os;
    volatile uint8_t *p = (volatile uint8_t *)s->pc;
    if (!os->code_writable(os, (void *)s->pc, window, 1)) return 0;
    p[0] = 0xCC;                                /* атомарный int3       */
    TNP_BARRIER();
    memcpy((void *)(s->pc + 1), &(uint32_t){ (uint32_t)delta }, 4);
    TNP_BARRIER();
    p[0] = 0xE9;                                /* полный jmp           */
    TNP_BARRIER();
    for (int i = 5; i < window; i++) p[i] = 0x90;   /* NOP-хвост        */
    os->flush_icache(os, (void *)s->pc, window);
    os->code_writable(os, (void *)s->pc, window, 0);
    s->patch_kind = TNP_PK_JMP;
    s->patch_len = (uint8_t)window;
    return 1;
}

/* B-2053: CPUID-трамплин без исключений: генерация + E9-патч.
 * 1 = сайт запатчен E9 (ловушка не нужна); 0 = откат на ud2-путь.    */
static int tnp_emit_cpuid_e9(tnp_site *s)
{
    /* env-варианты спуфа меняют маски — трамплин только для дефолта */
    if (getenv("PASS_TNP_LZCNT_LEAF") != NULL ||
        getenv("PASS_TNP_LEAF7") != NULL ||
        getenv("PASS_TNP_LEAFD") != NULL ||
        getenv("PASS_TNP_CPUID_UD2") != NULL) return 0;
    uint8_t *mem = tnp_pool_reserve(s->pc, TNP_STUB_MAX);
    if (mem == NULL) {
        if (tnp__os.log != NULL) tnp__os.log(&tnp__os, "TNP: E9fail reserve\n");
        return 0;
    }
    wr_t w; w.b = mem; w.n = 0;
    int window = 0;
    if (!emit_cpuid_e9(&w, s, (uint64_t)(uintptr_t)mem, &window)) {
        tnp_stub_commit(mem, 0);
        if (tnp__os.log != NULL) tnp__os.log(&tnp__os, "TNP: E9fail emit\n");
        return 0;
    }
    tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
    uintptr_t old = s->stub;
    s->stub = (uintptr_t)mem;
    if (!tnp_write_cpuid_jmp_patch(s, window)) {
        s->stub = old;
        if (tnp__os.log != NULL) tnp__os.log(&tnp__os, "TNP: E9fail patch\n");
        return 0;
    }
    /* дамп трамплина (B-2053 отладка). B-2055: gвард tnp__os.log —
     * без PASS_TNP_LOG os.log == NULL, вызов через NULL = SIGSEGV на
     * первом E9-сайте ЕЩЁ НА СКАНЕ (процесс гиб до main; на Windows
     * баг маскировался тем, что прогоны шли всегда с PASS_TNP_LOG,
     * а риг-сборка с B-2053 вообще не собиралась — _snprintf)       */
    if (tnp__os.log != NULL) {
        char hex[1024];
        int k = _snprintf(hex, sizeof(hex) - 1, "TNP: E9tramp site=%p stub=%p len=%zu:",
                          (void *)(uintptr_t)s->pc, (void *)(uintptr_t)mem, w.n);
        for (size_t i = 0; i < w.n && k > 0 && k < (int)sizeof(hex) - 3; i++)
            k += _snprintf(hex + k, sizeof(hex) - (size_t)k - 1, " %02x", mem[i]);
        if (k > 0) { hex[k] = 0; tnp__os.log(&tnp__os, hex); }
    }
    tnp_dump_stub(s->pc, s->stub, s->d.form, mem, w.n);
    tnp_stat_add_native();
    return 1;
}

/* B-2057: xgetbv-трамплин без исключений — ТОЛЬКО по env-списку
 * PASS_TNP_XGETBV_RVA. 1 = сайт запатчен E9; 0 = сайт не тронут
 * (выполняется честно, ud2-ловушка НЕ ставится).                  */
static int tnp_emit_xgetbv_e9(tnp_site *s)
{
    if (!tnp_site_is_xg(s->pc, &s->d)) return 0;
    uint8_t *mem = tnp_pool_reserve(s->pc, TNP_STUB_MAX);
    if (mem == NULL) return 0;
    wr_t w; w.b = mem; w.n = 0;
    int window = 0;
    if (!emit_xgetbv_e9(&w, s, (uint64_t)(uintptr_t)mem, &window)) {
        tnp_stub_commit(mem, 0);
        return 0;
    }
    tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
    uintptr_t old = s->stub;
    s->stub = (uintptr_t)mem;
    if (!tnp_write_cpuid_jmp_patch(s, window)) { s->stub = old; return 0; }
    if (tnp__os.log != NULL) {
        char hex[1024];
        int k = _snprintf(hex, sizeof(hex) - 1, "TNP: XGetBVtramp site=%p stub=%p len=%zu:",
                          (void *)(uintptr_t)s->pc, (void *)(uintptr_t)mem, w.n);
        for (size_t i = 0; i < w.n && k > 0 && k < (int)sizeof(hex) - 3; i++)
            k += _snprintf(hex + k, sizeof(hex) - (size_t)k - 1, " %02x", mem[i]);
        if (k > 0) { hex[k] = 0; tnp__os.log(&tnp__os, hex); }
    }
    tnp_dump_stub(s->pc, s->stub, s->d.form, mem, w.n);
    return 1;
}

int tnp_emit_stub(tnp_site *s)
{
    uint8_t *mem;
    wr_t w;
    uint64_t base;
    int native_ok = -1;
    const tnp_cfg_t *cfg;
    /* B-2053: CPUID (len=2) — сначала попытка E9-трамплина БЕЗ исключений:
     * перезаписывается cpuid+3 следующих байта (они релоцируются в стаб).
     * Вход трамплина: RAX=leaf, RCX=sub — setup-инструкции перед сайтом
     * исполнились как обычно. Внутри — честный cpuid + инлайн-маски
     * (дефолтный профиль, константы = tnp_cpuid_spoof). Ожидание B-2052:
     * самодедлок bun 1.4.x вызывает VEH-диспетч — здесь его нет вовсе. */
    if (s->d.form == TNP_F_CPUID) {
        if (tnp_emit_cpuid_e9(s)) return 1;
        /* B-2054/B-2055: спец-кадр emit_cpu_stub (B-2051) на bun 1.4.5
         * давал дикий прыжок в середину стаба (AV W->0 / #UD на 0x25EC)
         * и УДАЛЁН целиком (генерик-стаб покрывает CPUID — тот же путь,
         * что у popcnt/tzcnt, баттл-тест; на риге e2e не деградировал) */
        mem = tnp_pool_reserve(s->pc, TNP_STUB_MAX);
        if (mem == NULL) return 0;
        w.b = mem; w.n = 0;
        base = (uint64_t)(uintptr_t)mem;
        emit_generic_stub(&w, s, base);
        if (w.n == 0 || w.n + 64 > TNP_STUB_MAX) return 0;
        tnp_stub_commit(mem, (w.n + 15) & ~(size_t)15);
        s->stub = (uintptr_t)mem;
        tnp_stat_add_generic();
        return 1;
    }
    /* B-2057: xgetbv — только E9-трамплин по env-списку; без env или
     * при отказе генерации сайт остаётся ЧЕСТНЫМ (ud2 не ставится:
     * len=3, ud2-патч 2 байтами оставил бы хвостовой байт)         */
    if (s->d.form == TNP_F_XGETBV) {
        tnp_emit_xgetbv_e9(s);
        return 0;                    /* ud2-путь не продолжаем */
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


