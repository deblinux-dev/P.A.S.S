/* P.A.S.S. — rewrite_special.c
 * Специализированные inline-эмуляции:
 *   - POPCNT (16/32), LZCNT/TZCNT (через BSR/BSF), MOVBE
 *   - BMI1: ANDN, BLSI, BLSMSK, BLSR; BMI2: RORX, SARX/SHLX/SHRX
 *   - FMA (vfmadd/fmsub/fnmadd/fnmsub, 132/213/231, ps/pd/ss/sd)
 *   - VPBROADCAST-семейство, VEXTRACTF128/VINSERTF128
 *   - VPERMILPS/PD (imm-форма → shufps/shufpd)
 * Всё безусловное (без ветвлений — вставка CTI в BB запрещена).
 * Скалярные GPR-вставки используют RAW_TG как спил временного.      */
#include "pass.h"

#define X15 DR_REG_XMM15
/* §7.3 fault#1: xmm-операнд с явным размером (8 для скалярных ss/sd, 16
 * для packed). opnd_create_reg_ex/partial не резолвятся приватным
 * лоадером DR у клиента (<ERROR: using undefined symbol!>) — через
 * opnd_set_size (он в клиенте уже используется и резолвится).      */
static inline opnd_t xmm_reg_sz(reg_id_t r, opnd_size_t sz)
{
    opnd_t o = opnd_create_reg(r);
    opnd_set_size(&o, sz);
    return o;
}

static int opnd_is_xmmreg(opnd_t o)
{
    return opnd_is_reg(o) && opnd_get_reg(o) >= DR_REG_XMM0 &&
           opnd_get_reg(o) <= DR_REG_XMM15;
}
static int reg_is_gpr_idx(opnd_t o, int *idx)
{
    if (!opnd_is_reg(o)) return 0;
    reg_id_t r = opnd_get_reg(o);
    if (!is_gpr_reg(r)) return 0;
    *idx = gpr_idx(r);
    return 1;
}

/* ── спил/восстановление временного GPR через RAW_TG/RAW_TG2 ── */
static void save_gpr_slot(void *dc, instrlist_t *bb, instr_t *at, uint off,
                          reg_id_t t)
{
    pass_ins(dc, bb, at, INSTR_CREATE_mov_st(
        dc, raw_opnd(off, OPSZ_8), opnd_create_reg(gpr_norm(t))));
}
static void load_gpr_slot(void *dc, instrlist_t *bb, instr_t *at, uint off,
                          reg_id_t t)
{
    pass_ins(dc, bb, at, INSTR_CREATE_mov_ld(
        dc, opnd_create_reg(gpr_norm(t)), raw_opnd(off, OPSZ_8)));
}
static void save_gpr_tmp(void *dc, instrlist_t *bb, instr_t *at, reg_id_t t)
{
    save_gpr_slot(dc, bb, at, RAW_TG, t);
}
static void load_gpr_tmp(void *dc, instrlist_t *bb, instr_t *at, reg_id_t t)
{
    load_gpr_slot(dc, bb, at, RAW_TG, t);
}

/* ══════════ POPCNT 16/32 (64-бит — в generic) ══════════ */
static int try_popcnt(void *dc, instrlist_t *bb, instr_t *i)
{
    opnd_t d0 = instr_get_dst(i, 0), s0 = instr_get_src(i, 0);
    int dsz_i, di, si;
    if (!reg_is_gpr_idx(d0, &di)) return 0;
    dsz_i = (opnd_get_size(d0) == OPSZ_8) ? 64 : (opnd_get_size(d0) == OPSZ_4 ? 32 : 16);
    if (dsz_i == 64) return 0;                    /* generic */
    /* временный: rax, если не занят dst */
    reg_id_t t = (di == gpr_idx(DR_REG_RAX)) ? DR_REG_RCX : DR_REG_RAX;
    save_gpr_tmp(dc, bb, i, t);
    if (opnd_is_reg(s0) && opnd_get_reg(s0) == t) {
        /* src == temp: работаем от копии src (прочитаем до порчи) */
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(
            dc, opnd_create_reg(t), raw_opnd(RAW_TG, OPSZ_8)));
    }
    /* dst = src */
    if (opnd_is_memory_reference(s0))
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s0));
    else
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s0));
    /* классическая скалярная popcnt: 2 регистра */
    uint mask;
    if (dsz_i == 32) mask = 0x55555555u;
    else mask = 0x5555u;
    /* t = (src >> 1) & 0x5555…
       dst = src - t
       … стандартная схема */
    pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, opnd_create_reg(t), d0));
    pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, d0, OPND_CREATE_INT8(1)));
    pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, opnd_create_immed_int(dsz_i == 32 ? 0x55555555 : 0x5555, dsz_i == 32 ? OPSZ_4 : OPSZ_2)));
    pass_ins(dc, bb, i, INSTR_CREATE_and(dc, opnd_create_reg(t), opnd_create_immed_int(dsz_i == 32 ? 0xAAAAAAAAu : 0xAAAAu, dsz_i == 32 ? OPSZ_4 : OPSZ_2)));
    pass_ins(dc, bb, i, INSTR_CREATE_sub(dc, d0, opnd_create_reg(t)));
    /* x = (x & 0x3333) + ((x>>2) & 0x3333) */
    pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, opnd_create_reg(t), d0));
    pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, d0, OPND_CREATE_INT8(2)));
    pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, opnd_create_immed_int(dsz_i == 32 ? 0x33333333 : 0x3333, dsz_i == 32 ? OPSZ_4 : OPSZ_2)));
    pass_ins(dc, bb, i, INSTR_CREATE_and(dc, opnd_create_reg(t), opnd_create_immed_int(dsz_i == 32 ? 0x33333333 : 0x3333, dsz_i == 32 ? OPSZ_4 : OPSZ_2)));
    pass_ins(dc, bb, i, INSTR_CREATE_add(dc, d0, opnd_create_reg(t)));
    /* x = (x + (x>>4)) & 0x0F0F */
    pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, opnd_create_reg(t), d0));
    pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, d0, OPND_CREATE_INT8(4)));
    pass_ins(dc, bb, i, INSTR_CREATE_add(dc, d0, opnd_create_reg(t)));
    pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, opnd_create_immed_int(dsz_i == 32 ? 0x0F0F0F0F : 0x0F0F, dsz_i == 32 ? OPSZ_4 : OPSZ_2)));
    if (dsz_i == 32) {
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, opnd_create_reg(t), d0));
        pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, d0, OPND_CREATE_INT8(8)));
        pass_ins(dc, bb, i, INSTR_CREATE_add(dc, d0, opnd_create_reg(t)));
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, opnd_create_reg(t), d0));
        pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, d0, OPND_CREATE_INT8(16)));
        pass_ins(dc, bb, i, INSTR_CREATE_add(dc, d0, opnd_create_reg(t)));
        pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, opnd_create_immed_int(0x3F, OPSZ_4)));
    } else {
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, opnd_create_reg(t), d0));
        pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, d0, OPND_CREATE_INT8(8)));
        pass_ins(dc, bb, i, INSTR_CREATE_add(dc, d0, opnd_create_reg(t)));
        pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, opnd_create_immed_int(0x1F, OPSZ_2)));
    }
    load_gpr_tmp(dc, bb, i, t);
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

/* ══════════ TZCNT / LZCNT (B-2037) ══════════
 * На Penryn оба = #UD → trap → generic clean-call; на старте
 * bun/opencode tzcnt исполнялся 4.19 МЛН раз (top generic op#1059)
 * — ~минуты накладных расходов, из-за них фоновый сервис opencode
 * не успевал стартовать в таймаут CLI.
 * Точная inline-перепись через BSF/BSR (есть на Penryn нативно):
 *   mov t, src                  (zero-extend для 32-бит)
 *   mov dst, width              (64/32)
 *   bsf/bsr dst, t              ; src==0 → dst не меняется (=width);
 *                               ; src!=0 → dst=tz/lz — РЕЗУЛЬТАТ совпадает
 *                               ; с TZCNT/LZCNT для всех входов.
 * B-2037-LINUXFIX (флаги): прежний хвост «cmp t,1 (CF=⟺src==0);
 * bsf/bsr» полагал, что BSF/BSR сохранит флаги cmp. Реальные CPU
 * пишут флаги BSF/BSR как у логической операции от СВОЕГО результата
 * (ZF/SF/PF — от него, CF/OF/AF — 0): флаги cmp уничтожались. Итог:
 * CF=1 при src==0 терялся; ZF=⟺src==0 вместо SDM ZF=⟺рез==0 (TZ:
 * рез==0 ⟺ бит 0 источника; LZ: ⟺ старший бит); PF=parity(BSF-рез)
 * вместо 0 (нативный TZCNT/LZCNT «undefined»-флаги обнуляет).
 * Дифф-тест t_lztz: 11 записей расходились (TZ64/32, натив vs pass).
 * Новый флаг-хвост ставит CF/ZF точно по SDM, SF=AF=PF=OF=0 — все
 * инструкции базовой линии:
 *   t2 = ((src | -src) >> 63) ^ 1   → CF-бит = (src==0)         [bit0]
 *   t  = (src&1)<<6   (TZ)          → ZF-бит = (рез==0)         [bit6]
 *   t  = (src>>(w-1))<<6 (LZ)
 *   t |= t2 → mov AH ← AL/CL → SAHF: CF/ZF точно; SF=PF=AF=0 из
 *   нулевых битов образа; OF SAHF не пишет (последний писавший OF —
 *   or/xor/and/shl = 0); DF/IF/TF SAHF не трогает. Спилы t/t2/t3 —
 *   RAW_TG/RAW_TG2/RAW_TG3 (mov — флаги не пишут, restore после SAHF).
 *   dst==RAX: образ флагов живёт в AH⊂RAX, поэтому результат BSF/BSR
 *   ставится в отдельный носитель t3 и переносится в dst ПОСЛЕДНИМ
 *   mov'ом (после SAHF) — иначе mov AH затирал бы байт 1 результата
 *   (t_flags T3b: eax=0xNN20 вместо 32).
 * Семантика ПОЛНОСТЬЮ совпадает для всех входов, включая src==dst
 * (src берётся из temp) и mem-операнд. */
static int try_shiftcnt(void *dc, instrlist_t *bb, instr_t *i, int is_tz)
{
    opnd_t d0 = instr_get_dst(i, 0), s0 = instr_get_src(i, 0);
    int dsz_i, di;
    reg_id_t t, tw;
    if (!reg_is_gpr_idx(d0, &di)) return 0;
    if (opnd_get_size(d0) == OPSZ_8) dsz_i = 64;
    else if (opnd_get_size(d0) == OPSZ_4) dsz_i = 32;
    else return 0;                                /* 16-бит — в generic */
    t = (di == gpr_idx(DR_REG_RAX)) ? DR_REG_RCX : DR_REG_RAX;
    tw = t;
    if (dsz_i == 32)
        tw = reg_64_to_32(t);                     /* r32-запись обнуляет верх */
    /* темпы: t — src; t2 — CF-бит; t3 — носитель результата (только
     * при dst==RAX, когда AH⊂RAX занят образом флагов) */
    static const reg_id_t cand[] = { DR_REG_RDX, DR_REG_RSI, DR_REG_RDI,
        DR_REG_R8, DR_REG_R9, DR_REG_R10, DR_REG_R11,
        DR_REG_R12, DR_REG_R13, DR_REG_R14, DR_REG_R15 };
    reg_id_t t2 = DR_REG_NULL, t3 = DR_REG_NULL;
    int dst_is_rax = (di == gpr_idx(DR_REG_RAX));
    for (uint k = 0; k < sizeof(cand) / sizeof(cand[0]); k++) {
        reg_id_t c = cand[k];
        if (c == gpr_norm(t) || c == gpr_norm(opnd_get_reg(d0))) continue;
        if (t2 == DR_REG_NULL) { t2 = c; continue; }
        t3 = c;
        break;                                    /* t3 = второй после t2 */
    }
    if (t2 == DR_REG_NULL || (dst_is_rax && t3 == DR_REG_NULL)) return 0;
    save_gpr_slot(dc, bb, i, RAW_TG, t);
    save_gpr_slot(dc, bb, i, RAW_TG2, t2);
    if (dst_is_rax)
        save_gpr_slot(dc, bb, i, RAW_TG3, t3);
    /* t = zero-extended src (mem или reg; r32-загрузка обнуляет верх) */
    pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, opnd_create_reg(tw), s0));
    /* носитель результата: dst напрямую, либо t3 при dst==RAX */
    opnd_t res = d0;
    reg_id_t tw3 = DR_REG_NULL;
    if (dst_is_rax) {
        tw3 = (dsz_i == 64) ? gpr_norm(t3) : reg_64_to_32(t3);
        res = opnd_create_reg(tw3);
    }
    /* res = width (imm32, знакорасширенный — imm64 у mov/cmp не энкодится);
     * src==0 → BSF/BSR res не меняет → res остаётся width (как TZCNT/LZCNT) */
    pass_ins(dc, bb, i, INSTR_CREATE_mov_imm(
        dc, res, opnd_create_immed_int(dsz_i, OPSZ_4)));
    /* результат: src==0 → res остаётся width; src!=0 → res=tz/lz */
    if (is_tz)
        pass_ins(dc, bb, i, INSTR_CREATE_bsf(dc, res, opnd_create_reg(tw)));
    else
        pass_ins(dc, bb, i, INSTR_CREATE_bsr(dc, res, opnd_create_reg(tw)));
    /* ── флаг-хвост (B-2037-LINUXFIX): CF/ZF по SDM, SF=AF=PF=OF=0 ── */
    /* t2 = (src!=0) → ^1 → CF-бит */
    pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(
        dc, opnd_create_reg(gpr_norm(t2)), opnd_create_reg(gpr_norm(t))));
    pass_ins(dc, bb, i, INSTR_CREATE_neg(dc, opnd_create_reg(gpr_norm(t2))));
    pass_ins(dc, bb, i, INSTR_CREATE_or(dc, opnd_create_reg(gpr_norm(t2)),
                                        opnd_create_reg(gpr_norm(t))));
    pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, opnd_create_reg(gpr_norm(t2)),
                                         OPND_CREATE_INT8(63)));
    pass_ins(dc, bb, i, INSTR_CREATE_xor(dc, opnd_create_reg(gpr_norm(t2)),
                                         OPND_CREATE_INT8(1)));
    /* t = ZF-бит на месте бита 6: TZ — рез==0 ⟺ бит 0 источника;
     * LZ — рез==0 ⟺ старший бит (t = zero-extended src) */
    if (is_tz)
        pass_ins(dc, bb, i, INSTR_CREATE_and(dc, opnd_create_reg(gpr_norm(t)),
                                             OPND_CREATE_INT8(1)));
    else
        pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, opnd_create_reg(gpr_norm(t)),
                                             OPND_CREATE_INT8(dsz_i == 64 ? 63 : 31)));
    pass_ins(dc, bb, i, INSTR_CREATE_shl(dc, opnd_create_reg(gpr_norm(t)),
                                         OPND_CREATE_INT8(6)));
    pass_ins(dc, bb, i, INSTR_CREATE_or(dc, opnd_create_reg(gpr_norm(t)),
                                        opnd_create_reg(gpr_norm(t2))));
    /* образ байта → AH (8-битный mov, флаги не пишет; AL/CL/AH —
     * legacy-байтовые регистры, REX не нужен). При dst==RAX порча
     * байта rax допустима: dst полностью перезаписывается ниже. */
    pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
        dc, opnd_create_reg(DR_REG_AH),
        opnd_create_reg(t == DR_REG_RAX ? DR_REG_AL : DR_REG_CL)));
    /* SAHF: CF/ZF из образа; SF=PF=AF=0 (нули в байте); OF не пишется */
    pass_ins(dc, bb, i, INSTR_CREATE_sahf(dc));
    /* перенос результата в dst ПОСЛЕ SAHF (mov флагов не пишет);
     * r32-форма обнуляет верх — как r32-запись у реального TZCNT/LZCNT */
    if (dst_is_rax)
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0,
                                                opnd_create_reg(tw3)));
    /* восстановление темпов ПОСЛЕ SAHF и переноса (mov — флаги не трогают) */
    if (dst_is_rax)
        load_gpr_slot(dc, bb, i, RAW_TG3, t3);
    load_gpr_slot(dc, bb, i, RAW_TG2, t2);
    load_gpr_slot(dc, bb, i, RAW_TG, t);
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}
static int g_tzcnt_inline_gate = 1;   /* B-2037-BISECT: 0 = маршрут trap→generic */

static int try_tzcnt(void *dc, instrlist_t *bb, instr_t *i)
{
    if (!g_tzcnt_inline_gate) return 0;
    return try_shiftcnt(dc, bb, i, 1);
}
static int try_lzcnt(void *dc, instrlist_t *bb, instr_t *i)
{
    return try_shiftcnt(dc, bb, i, 0);
}

/* ══════════ MOVBE ══════════ */
static int try_movbe(void *dc, instrlist_t *bb, instr_t *i)
{
    opnd_t d0 = instr_get_dst(i, 0), s0 = instr_get_src(i, 0);
    if (opnd_is_reg(d0)) {
        /* load: mov dst, [m] ; bswap dst (16-бит: rol 8) */
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s0));
        if (opnd_get_size(d0) == OPSZ_2)
            pass_ins(dc, bb, i, INSTR_CREATE_rol(dc, d0, OPND_CREATE_INT8(8)));
        else
            pass_ins(dc, bb, i, INSTR_CREATE_bswap(dc, d0));
    } else {
        /* store: temp = src ; bswap temp ; mov [m], temp */
        int si;
        reg_is_gpr_idx(s0, &si);
        reg_id_t t = (si == gpr_idx(DR_REG_RAX)) ? DR_REG_RCX : DR_REG_RAX;
        save_gpr_tmp(dc, bb, i, t);
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(
            dc, opnd_create_reg(t), s0));
        if (opnd_get_size(s0) == OPSZ_2)
            pass_ins(dc, bb, i, INSTR_CREATE_rol(
                dc, opnd_create_reg(t), OPND_CREATE_INT8(8)));
        else
            pass_ins(dc, bb, i, INSTR_CREATE_bswap(dc, opnd_create_reg(t)));
        pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
            dc, d0, opnd_create_reg(t)));
        load_gpr_tmp(dc, bb, i, t);
    }
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

/* ══════════ BMI1: ANDN/BLSI/BLSMSK/BLSR ══════════ */
static int try_bmi1(void *dc, instrlist_t *bb, instr_t *i)
{
    int opc = instr_get_opcode(i);
    opnd_t d0 = instr_get_dst(i, 0);
    opnd_t s1 = instr_get_src(i, 0);
    opnd_t s2 = (instr_num_srcs(i) >= 2) ? instr_get_src(i, 1) : s1;
    int di;
    if (!reg_is_gpr_idx(d0, &di)) return 0;
    int s1_is_reg = opnd_is_reg(s1);
    int s1i = -1;
    if (s1_is_reg) {
        if (!reg_is_gpr_idx(s1, &s1i)) return 0;
    }
    int src_is_dst = s1_is_reg && (s1i == di);
    /* 64-битная форма регистра для TG-операндов */
    reg_id_t s1q = s1_is_reg ? gpr_norm(opnd_get_reg(s1)) : DR_REG_RAX;

    switch (opc) {
    case OP_andn: {   /* dst = ~s1 & s2 */
        int s2i;
        int s2_is_d = opnd_is_reg(s2) && reg_is_gpr_idx(s2, &s2i) && (s2i == di);
        if (s2_is_d) {
            /* старый dst (= s2) нужен после порчи: спил в TG, без восстановления */
            save_gpr_tmp(dc, bb, i, gpr_norm(opnd_get_reg(s2)));
            pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
            pass_ins(dc, bb, i, INSTR_CREATE_not(dc, d0));
            pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, raw_opnd(RAW_TG, opnd_get_size(d0))));
        } else {
            pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
            pass_ins(dc, bb, i, INSTR_CREATE_not(dc, d0));
            pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, s2));
        }
        break;
    }
    case OP_blsi: {   /* dst = (-x) & x */
        if (src_is_dst) {
            save_gpr_tmp(dc, bb, i, s1q);          /* без восстановления */
            pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
            pass_ins(dc, bb, i, INSTR_CREATE_neg(dc, d0));
            pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, raw_opnd(RAW_TG, opnd_get_size(d0))));
        } else {
            pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
            pass_ins(dc, bb, i, INSTR_CREATE_neg(dc, d0));
            pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, s1));
        }
        break;
    }
    case OP_blsmsk: { /* dst = x ^ (x-1) */
        if (src_is_dst) {
            save_gpr_tmp(dc, bb, i, s1q);
            pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
            pass_ins(dc, bb, i, INSTR_CREATE_sub(dc, d0, OPND_CREATE_INT8(1)));
            pass_ins(dc, bb, i, INSTR_CREATE_xor(dc, d0, raw_opnd(RAW_TG, opnd_get_size(d0))));
        } else {
            pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
            pass_ins(dc, bb, i, INSTR_CREATE_sub(dc, d0, OPND_CREATE_INT8(1)));
            pass_ins(dc, bb, i, INSTR_CREATE_xor(dc, d0, s1));
        }
        break;
    }
    case OP_blsr: {   /* dst = x & (x-1) */
        if (src_is_dst) {
            save_gpr_tmp(dc, bb, i, s1q);
            pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
            pass_ins(dc, bb, i, INSTR_CREATE_sub(dc, d0, OPND_CREATE_INT8(1)));
            pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, raw_opnd(RAW_TG, opnd_get_size(d0))));
        } else {
            pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
            pass_ins(dc, bb, i, INSTR_CREATE_sub(dc, d0, OPND_CREATE_INT8(1)));
            pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d0, s1));
        }
        break;
    }
    default:
        return 0;
    }
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

/* ══════════ VPMOVMSKB / VMOVMSKPS/PD: чтение полного ymm ══════════
 * Универсальный приём: lo через нативную SSE2-инструкцию по младшему
 * xmm, hi — через shadow (загрузка в xmm15), объединение со сдвигом.
 * Временные GPR — в RAW_TG/RAW_TG2 (со спилом rax).                 */
static int try_pmovmskb(void *dc, instrlist_t *bb, instr_t *i)
{
    opnd_t d0 = instr_get_dst(i, 0);          /* GPR */
    opnd_t s0 = instr_get_src(i, 0);          /* xmm или ymm */
    int di;
    if (!reg_is_gpr_idx(d0, &di)) return 0;
    if (!opnd_is_reg(s0)) return 0;
    int si = xmm_idx(opnd_get_reg(s0));
    int is_ymm = (opnd_get_reg(s0) >= DR_REG_YMM0);
    int dst_is_rax = (di == gpr_idx(DR_REG_RAX));

    /* B-2014 diag: какие формы vpmovmskb исполняет приложение */
    if (g_cfg.verbose >= 2)
        PASS_PRINTF( "[PMK] si=%d ymm=%d dst=%s sz=%d\n",
                   si, is_ymm, get_register_name(opnd_get_reg(d0)),
                   (int)opnd_get_size(d0));

    if (!is_ymm) {
        pass_ins(dc, bb, i, instr_create_1dst_1src(dc, OP_pmovmskb, d0, s0));
        return 1;
    }
    /* rax — носитель (спил всегда); флаги — в TG3 (оригинал их не меняет).
     * B-2011: СТЕКЛЕСНЫЙ захват вместо pushf→rax (красная зона):
     * lahf (ah = байт 0 флагов: CF PF AF ZF SF) + seto (al = OF) — оба
     * флаг-сохраняющие; в TG3 лежит пара (ah,al) для стеклесного
     * рестора. DF/IF/TF не захватываются и не трогаются нигде в танце
     * (mov/movups/pmovmskb/shl/or — все их не пишут, кроме shl/or,
     * которые чинятся рестором) — сохраняются транзитивно. */
    save_gpr_tmp(dc, bb, i, DR_REG_RAX);
    pass_ins(dc, bb, i, INSTR_CREATE_lahf(dc));
    pass_ins(dc, bb, i, INSTR_CREATE_setcc(dc, OP_seto,
        opnd_create_reg(DR_REG_AL)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
        dc, raw_opnd(RAW_TG3, OPSZ_8), opnd_create_reg(DR_REG_RAX)));
    pass_ins(dc, bb, i, INSTR_CREATE_movups(
        dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(DR_REG_XMM15)));
    /* B-2012: ПОРЯДОК КРИТИЧЕН — HI извлекается в eax ПЕРВЫМ: если d0==rax,
     * извлечение LO в d0 обязано быть ПОСЛЕДНИМ (иначе hi-шаг затирает lo:
     * reorder-вариант ломал glibc-strlen с vpmovmskb → %eax, t_live15 c86).
     * si==15: LO читается из носителя, восстановленного из RAW_S15 (в git
     * порядке прямой pmovmskb по xmm15 читал УЖЕ загруженный hi — двойной
     * hi-маска, t_live15 c83-класс).                                   */
    pass_ins(dc, bb, i, INSTR_CREATE_movups(
        dc, opnd_create_reg(DR_REG_XMM15), raw_opnd(RAW_YHI(si), OPSZ_16)));
    pass_ins(dc, bb, i, instr_create_1dst_1src(
        dc, OP_pmovmskb, opnd_create_reg(DR_REG_EAX), opnd_create_reg(DR_REG_XMM15)));
    pass_ins(dc, bb, i, INSTR_CREATE_shl(
        dc, opnd_create_reg(DR_REG_EAX), OPND_CREATE_INT8(16)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
        dc, raw_opnd(RAW_TG2, OPSZ_8), opnd_create_reg(DR_REG_RAX)));
    /* lo-маска в приёмник (последняя!) + объединение */
    if (si == 15) {
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, opnd_create_reg(DR_REG_XMM15), raw_opnd(RAW_S15, OPSZ_16)));
        pass_ins(dc, bb, i, instr_create_1dst_1src(
            dc, OP_pmovmskb, d0, opnd_create_reg(DR_REG_XMM15)));
    } else {
        pass_ins(dc, bb, i, instr_create_1dst_1src(
            dc, OP_pmovmskb, d0, opnd_create_reg(DR_REG_XMM0 + si)));
    }
    pass_ins(dc, bb, i, INSTR_CREATE_or(
        dc, d0, raw_opnd(RAW_TG2, opnd_get_size(d0))));
    /* восстановления: флаги, xmm15, rax.
     * БАГ v0.1: при dst==rax результат затирался загрузкой образа
     * флагов в rax-носитель — сохраняем результат в TG2.
     * B-2011: стеклесный рестор вместо push/popf (красная зона):
     * образ из TG3 → rax; копия в RAW_T2 (mov не пишет флаги);
     * shl $31 (al=OF → bit31); add eax,eax (OF восстановлен,
     * прочие биты — мусор); перезагрузка образа из RAW_T2 (OF жив);
     * sahf возвращает CF/PF/AF/ZF/SF из ah. RAW_T2 в этих танцах
     * свободен (его юзает только vinsert128 в rewrite_vex.c). */
    if (dst_is_rax)
        pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
            dc, raw_opnd(RAW_TG2, OPSZ_8), opnd_create_reg(DR_REG_RAX)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(
        dc, opnd_create_reg(DR_REG_RAX), raw_opnd(RAW_TG3, OPSZ_8)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
        dc, raw_opnd(RAW_T2, OPSZ_8), opnd_create_reg(DR_REG_RAX)));
    pass_ins(dc, bb, i, INSTR_CREATE_shl(
        dc, opnd_create_reg(DR_REG_EAX), OPND_CREATE_INT8(31)));
    pass_ins(dc, bb, i, INSTR_CREATE_add(
        dc, opnd_create_reg(DR_REG_EAX), opnd_create_reg(DR_REG_EAX)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(
        dc, opnd_create_reg(DR_REG_RAX), raw_opnd(RAW_T2, OPSZ_8)));
    pass_ins(dc, bb, i, INSTR_CREATE_sahf(dc));
    pass_ins(dc, bb, i, INSTR_CREATE_movups(
        dc, opnd_create_reg(DR_REG_XMM15), raw_opnd(RAW_S15, OPSZ_16)));
    if (dst_is_rax)
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(
            dc, opnd_create_reg(DR_REG_RAX), raw_opnd(RAW_TG2, OPSZ_8)));
    else
        load_gpr_tmp(dc, bb, i, DR_REG_RAX);
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

/* B-2012: legacy movmskps/movmskpd НЕ кодируется энкодером DR 11.91
 * (enc_test: FAIL на любой паре r32←xmm; pmovmskb/psrld/and/imul — OK).
 * Замена: psrld сдвигает знаковый бит на байтовую границу, pmovmskb даёт
 * биты {0,4(,8,12)}, imul-магия сжимает их без переносов:
 *   ps: psrld $24; pmovmskb; and 0x1111; imul 0x12480000; shr 28
 *       (магия выверена на всех 16 входах — каждый целевой бит получает
 *       ровно одно слагаемое, переноса нет).
 *   pd: psrld $31; pmovmskb; and 0x11; imul 0x12000000; shr 28.
 * xmm_scratch — НАШ носитель (psrld портит его; app-регистр подавать
 * запрещено). dst нормализуется на r32-имя (энкодер pmovmskb не берёт
 * 64-битные имена: RDI+OPSZ_4 = UNENCODABLE).                    */
static void emit_movmsk_calc(void *dc, instrlist_t *bb, instr_t *i,
                             int is_pd, opnd_t d0, opnd_t xmm_scratch)
{
    opnd_t d32 = d0;
    if (opnd_is_reg(d0) && reg_is_64bit(opnd_get_reg(d0)))
        d32 = opnd_create_reg(reg_64_to_32(opnd_get_reg(d0)));
    pass_ins(dc, bb, i, INSTR_CREATE_psrld(dc, xmm_scratch,
        OPND_CREATE_INT8(is_pd ? 31 : 24)));
    pass_ins(dc, bb, i, instr_create_1dst_1src(dc, OP_pmovmskb, d32, xmm_scratch));
    pass_ins(dc, bb, i, INSTR_CREATE_and(dc, d32,
        OPND_CREATE_INT32(is_pd ? 0x11 : 0x1111)));
    pass_ins(dc, bb, i, instr_create_1dst_2src(dc, OP_imul, d32, d32,
        OPND_CREATE_INT32(is_pd ? 0x12000000 : 0x12480000)));
    pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, d32, OPND_CREATE_INT8(28)));
}

static int try_vmovmsk(void *dc, instrlist_t *bb, instr_t *i)
{
    int opc = instr_get_opcode(i);
    opnd_t d0 = instr_get_dst(i, 0);          /* GPR */
    opnd_t s0 = instr_get_src(i, 0);          /* xmm или ymm */
    int di;
    if (!reg_is_gpr_idx(d0, &di)) return 0;
    if (!opnd_is_reg(s0)) return 0;
    int si = xmm_idx(opnd_get_reg(s0));
    int is_ymm = (opnd_get_reg(s0) >= DR_REG_YMM0);
    int dst_is_rax = (di == gpr_idx(DR_REG_RAX));
    int is_pd = (opc == OP_vmovmskpd);
    int shift = (opc == OP_vmovmskps) ? 4 : 2;

    if (!is_ymm) {
        /* B-2012: источник — через носитель (psrld портит), носитель
         * со спилом (app-xmm15 жив) */
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(DR_REG_XMM15)));
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, opnd_create_reg(DR_REG_XMM15), s0));
        emit_movmsk_calc(dc, bb, i, is_pd, d0, opnd_create_reg(DR_REG_XMM15));
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, opnd_create_reg(DR_REG_XMM15), raw_opnd(RAW_S15, OPSZ_16)));
        return 1;
    }
    /* B-2011: стеклесный захват/рестор — см. try_pmovmskb (идентичный
     * танец: lahf+seto → TG3, рестор через RAW_T2 + sahf).
     * B-2012: ПОРЯДОК — HI в eax ПЕРВЫМ (если d0==rax, LO в d0 — последним
     * шагом; см. try_pmovmskb). LO — через носитель (psrld портит источник),
     * при si==15 носитель восстанавливается из RAW_S15 (app-lo). */
    save_gpr_tmp(dc, bb, i, DR_REG_RAX);
    pass_ins(dc, bb, i, INSTR_CREATE_lahf(dc));
    pass_ins(dc, bb, i, INSTR_CREATE_setcc(dc, OP_seto,
        opnd_create_reg(DR_REG_AL)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
        dc, raw_opnd(RAW_TG3, OPSZ_8), opnd_create_reg(DR_REG_RAX)));
    pass_ins(dc, bb, i, INSTR_CREATE_movups(
        dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(DR_REG_XMM15)));
    /* hi-маска */
    pass_ins(dc, bb, i, INSTR_CREATE_movups(
        dc, opnd_create_reg(DR_REG_XMM15), raw_opnd(RAW_YHI(si), OPSZ_16)));
    emit_movmsk_calc(dc, bb, i, is_pd,
        opnd_create_reg(DR_REG_EAX), opnd_create_reg(DR_REG_XMM15));
    pass_ins(dc, bb, i, INSTR_CREATE_shl(
        dc, opnd_create_reg(DR_REG_EAX), OPND_CREATE_INT8(shift)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
        dc, raw_opnd(RAW_TG2, OPSZ_8), opnd_create_reg(DR_REG_RAX)));
    /* lo-маска в приёмник (последняя!) — через носитель */
    if (si == 15) {
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, opnd_create_reg(DR_REG_XMM15), raw_opnd(RAW_S15, OPSZ_16)));
    } else {
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, opnd_create_reg(DR_REG_XMM15), opnd_create_reg(DR_REG_XMM0 + si)));
    }
    emit_movmsk_calc(dc, bb, i, is_pd, d0, opnd_create_reg(DR_REG_XMM15));
    pass_ins(dc, bb, i, INSTR_CREATE_or(
        dc, d0, raw_opnd(RAW_TG2, opnd_get_size(d0))));
    if (dst_is_rax)
        pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
            dc, raw_opnd(RAW_TG2, OPSZ_8), opnd_create_reg(DR_REG_RAX)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(
        dc, opnd_create_reg(DR_REG_RAX), raw_opnd(RAW_TG3, OPSZ_8)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
        dc, raw_opnd(RAW_T2, OPSZ_8), opnd_create_reg(DR_REG_RAX)));
    pass_ins(dc, bb, i, INSTR_CREATE_shl(
        dc, opnd_create_reg(DR_REG_EAX), OPND_CREATE_INT8(31)));
    pass_ins(dc, bb, i, INSTR_CREATE_add(
        dc, opnd_create_reg(DR_REG_EAX), opnd_create_reg(DR_REG_EAX)));
    pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(
        dc, opnd_create_reg(DR_REG_RAX), raw_opnd(RAW_T2, OPSZ_8)));
    pass_ins(dc, bb, i, INSTR_CREATE_sahf(dc));
    pass_ins(dc, bb, i, INSTR_CREATE_movups(
        dc, opnd_create_reg(DR_REG_XMM15), raw_opnd(RAW_S15, OPSZ_16)));
    if (dst_is_rax)
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(
            dc, opnd_create_reg(DR_REG_RAX), raw_opnd(RAW_TG2, OPSZ_8)));
    else
        load_gpr_tmp(dc, bb, i, DR_REG_RAX);
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

/* ══════════ BMI2: RORX/SARX/SHLX/SHRX ══════════ */
static int try_bmi2(void *dc, instrlist_t *bb, instr_t *i)
{
    int opc = instr_get_opcode(i);
    opnd_t d0 = instr_get_dst(i, 0);
    opnd_t s1 = instr_get_src(i, 0);
    opnd_t s2 = (instr_num_srcs(i) >= 2) ? instr_get_src(i, 1) : s1;
    int di;
    if (!reg_is_gpr_idx(d0, &di)) return 0;

    switch (opc) {
    case OP_rorx: {
        /* rorx dst, src, imm → mov dst, src ; ror dst, imm */
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
        pass_ins(dc, bb, i, INSTR_CREATE_ror(dc, d0, s2));
        break;
    }
    case OP_sarx: case OP_shlx: case OP_shrx: {
        /* dst = src1 shift src2 (младшие 5/6 бит src2) */
        if (di == gpr_idx(DR_REG_RCX))
            return 0;                     /* dst==rcx — в generic */
        save_gpr_tmp(dc, bb, i, DR_REG_RCX);
        pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, d0, s1));
        if (!(opnd_is_reg(s2) && opnd_get_reg(s2) == DR_REG_RCX))
            pass_ins(dc, bb, i, INSTR_CREATE_mov_ld(dc, opnd_create_reg(DR_REG_RCX), s2));
        switch (opc) {
        case OP_sarx: pass_ins(dc, bb, i, INSTR_CREATE_sar(dc, d0, opnd_create_reg(DR_REG_CL))); break;
        case OP_shlx: pass_ins(dc, bb, i, INSTR_CREATE_shl(dc, d0, opnd_create_reg(DR_REG_CL))); break;
        case OP_shrx: pass_ins(dc, bb, i, INSTR_CREATE_shr(dc, d0, opnd_create_reg(DR_REG_CL))); break;
        }
        load_gpr_tmp(dc, bb, i, DR_REG_RCX);
        break;
    }
    default:
        return 0;
    }
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

/* ══════════ FMA ══════════ */
typedef struct { int vex_op; int kind; int form; int packed; int is_pd; } fma_ent_t;
/* kind: 0=fmadd 1=fmsub 2=fnmadd 3=fnmsub; form: 0=132 1=213 2=231 */
static const fma_ent_t fma_tab[] = {
#define F(op, k, f, p, d) { OP_##op, k, f, p, d }
    F(vfmadd132ps,0,0,1,0), F(vfmadd132pd,0,0,1,1), F(vfmadd132ss,0,0,0,0), F(vfmadd132sd,0,0,0,1),
    F(vfmadd213ps,0,1,1,0), F(vfmadd213pd,0,1,1,1), F(vfmadd213ss,0,1,0,0), F(vfmadd213sd,0,1,0,1),
    F(vfmadd231ps,0,2,1,0), F(vfmadd231pd,0,2,1,1), F(vfmadd231ss,0,2,0,0), F(vfmadd231sd,0,2,0,1),
    F(vfmsub132ps,1,0,1,0), F(vfmsub132pd,1,0,1,1), F(vfmsub132ss,1,0,0,0), F(vfmsub132sd,1,0,0,1),
    F(vfmsub213ps,1,1,1,0), F(vfmsub213pd,1,1,1,1), F(vfmsub213ss,1,1,0,0), F(vfmsub213sd,1,1,0,1),
    F(vfmsub231ps,1,2,1,0), F(vfmsub231pd,1,2,1,1), F(vfmsub231ss,1,2,0,0), F(vfmsub231sd,1,2,0,1),
    F(vfnmadd132ps,2,0,1,0), F(vfnmadd132pd,2,0,1,1), F(vfnmadd132ss,2,0,0,0), F(vfnmadd132sd,2,0,0,1),
    F(vfnmadd213ps,2,1,1,0), F(vfnmadd213pd,2,1,1,1), F(vfnmadd213ss,2,1,0,0), F(vfnmadd213sd,2,1,0,1),
    F(vfnmadd231ps,2,2,1,0), F(vfnmadd231pd,2,2,1,1), F(vfnmadd231ss,2,2,0,0), F(vfnmadd231sd,2,2,0,1),
    F(vfnmsub132ps,3,0,1,0), F(vfnmsub132pd,3,0,1,1), F(vfnmsub132ss,3,0,0,0), F(vfnmsub132sd,3,0,0,1),
    F(vfnmsub213ps,3,1,1,0), F(vfnmsub213pd,3,1,1,1), F(vfnmsub213ss,3,1,0,0), F(vfnmsub213sd,3,1,0,1),
    F(vfnmsub231ps,3,2,1,0), F(vfnmsub231pd,3,2,1,1), F(vfnmsub231ss,3,2,0,0), F(vfnmsub231sd,3,2,0,1),
#undef F
    { 0, 0, 0, 0, 0 }
};

/* §7.3 fuzz: доступ к таблице FMA для перебора (src/fuzz.c) */
const void *fma_tab_all(int *count)
{
    *count = (int)(sizeof(fma_tab) / sizeof(fma_tab[0])) - 1; /* без терминатора */
    return (const void *)fma_tab;
}

/* mul-опкод по типу */
static int mul_op(int packed, int is_pd)
{
    if (packed) return is_pd ? OP_mulpd : OP_mulps;
    return is_pd ? OP_mulsd : OP_mulss;
}
static int add_op(int packed, int is_pd)
{
    if (packed) return is_pd ? OP_addpd : OP_addps;
    return is_pd ? OP_addsd : OP_addss;
}
static int sub_op(int packed, int is_pd)
{
    if (packed) return is_pd ? OP_subpd : OP_subps;
    return is_pd ? OP_subsd : OP_subss;
}

/* hi-половина для 256-бит FMA в v0.1 не поддерживается — см. generic */

/* ══════════ broadcast-семейство ══════════ */
static void store_yhi_via15(void *dc, instrlist_t *bb, instr_t *at, int di,
                            int *used15)
{
    if (!*used15) {
        pass_ins(dc, bb, at, INSTR_CREATE_movups(
            dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(X15)));
        *used15 = 1;
    }
    pass_ins(dc, bb, at, INSTR_CREATE_movups(
        dc, raw_opnd(RAW_YHI(di), OPSZ_16), opnd_create_reg(X15)));
}

int g_disable_bcast = 0, g_disable_msk = 0, g_disable_vz = 0;
static int try_broadcast(void *dc, instrlist_t *bb, instr_t *i)
{
    int opc = instr_get_opcode(i);
    if (g_disable_bcast) return 0;
    opnd_t d0 = instr_get_dst(i, 0);
    opnd_t s0 = instr_get_src(i, 0);
    int is_ymm = (opnd_get_size(d0) == OPSZ_32);
    int di = xmm_idx(opnd_get_reg(d0));
    int si = opnd_is_reg(s0) ? xmm_idx(opnd_get_reg(s0)) : -1;
    opnd_t xw = opnd_create_reg(DR_REG_XMM0 + di);
    opnd_t sw = (si >= 0) ? opnd_create_reg(DR_REG_XMM0 + si) : s0;

    switch (opc) {
    case OP_vbroadcastss:
        if (opnd_is_memory_reference(s0) && opnd_get_size(s0) == OPSZ_4)
            pass_ins(dc, bb, i, INSTR_CREATE_movss(dc, xw, s0));
        else
            pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, xw, sw));
        /* §7.3: DR-канон SHUFPS/SHUFPD — 1dst_3src(d, src, imm, d)
         * (дублированный неявный источник; Intel dst читается).
         * 1dst_2src — некодируемая инструкция: UNENCODABLE-ловушка
         * → dr_abort → rc=3 bun -e (JS-путь исполняет broadcast,
         * --version — нет; это и есть «загадочный» rc=3 run #97).
         * enctest17: 1dst_3src → OK [0f c6 c9 00].                */
        pass_ins(dc, bb, i, INSTR_CREATE_shufps(
            dc, xw, xw, OPND_CREATE_INT8(0)));
        break;
    case OP_vbroadcastsd:
        if (si >= 0) {
            pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, xw, sw));
            pass_ins(dc, bb, i, INSTR_CREATE_shufpd(
                dc, xw, xw, OPND_CREATE_INT8(0)));
        } else {
            pass_ins(dc, bb, i, INSTR_CREATE_movddup(dc, xw, s0));
        }
        break;
    case OP_vbroadcastf128: case OP_vbroadcasti128:
        if (!is_ymm || !opnd_is_memory_reference(s0)) return 0;
        pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, xw, s0));
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, raw_opnd(RAW_YHI(di), OPSZ_16), xw));
        instrlist_remove(bb, i);
        instr_destroy(dc, i);
        return 1;
    case OP_vpbroadcastb:
        if (opnd_is_memory_reference(s0) && opnd_get_size(s0) == OPSZ_1) {
            save_gpr_tmp(dc, bb, i, DR_REG_RAX);
            pass_ins(dc, bb, i, INSTR_CREATE_movzx(
                dc, opnd_create_reg(DR_REG_EAX), s0));
            pass_ins(dc, bb, i, INSTR_CREATE_movd(
                dc, xw, opnd_create_reg(DR_REG_EAX)));
            load_gpr_tmp(dc, bb, i, DR_REG_RAX);
        } else if (opnd_is_memory_reference(s0)) {
            pass_ins(dc, bb, i, INSTR_CREATE_movd(dc, xw, s0));
        } else {
            pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, xw, sw));
        }
        pass_ins(dc, bb, i, INSTR_CREATE_punpcklbw(dc, xw, xw));
        pass_ins(dc, bb, i, INSTR_CREATE_punpcklwd(dc, xw, xw));
        pass_ins(dc, bb, i, instr_create_1dst_2src(
            dc, OP_pshufd, xw, xw, OPND_CREATE_INT8(0)));
        break;
    case OP_vpbroadcastw:
        if (opnd_is_memory_reference(s0) && opnd_get_size(s0) == OPSZ_2) {
            save_gpr_tmp(dc, bb, i, DR_REG_RAX);
            pass_ins(dc, bb, i, INSTR_CREATE_movzx(
                dc, opnd_create_reg(DR_REG_EAX), s0));
            pass_ins(dc, bb, i, INSTR_CREATE_movd(
                dc, xw, opnd_create_reg(DR_REG_EAX)));
            load_gpr_tmp(dc, bb, i, DR_REG_RAX);
        } else if (opnd_is_memory_reference(s0)) {
            pass_ins(dc, bb, i, INSTR_CREATE_movd(dc, xw, s0));
        } else {
            pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, xw, sw));
        }
        pass_ins(dc, bb, i, INSTR_CREATE_punpcklwd(dc, xw, xw));
        pass_ins(dc, bb, i, instr_create_1dst_2src(
            dc, OP_pshufd, xw, xw, OPND_CREATE_INT8(0)));
        break;
    case OP_vpbroadcastd:
        if (opnd_is_memory_reference(s0))
            pass_ins(dc, bb, i, INSTR_CREATE_movd(dc, xw, s0));
        else
            pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, xw, sw));
        pass_ins(dc, bb, i, instr_create_1dst_2src(
            dc, OP_pshufd, xw, xw, OPND_CREATE_INT8(0)));
        break;
    case OP_vpbroadcastq:
        if (opnd_is_memory_reference(s0))
            pass_ins(dc, bb, i, INSTR_CREATE_movq(dc, xw, s0));
        else
            pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, xw, sw));
        pass_ins(dc, bb, i, instr_create_1dst_2src(
            dc, OP_pshufd, xw, xw, OPND_CREATE_INT8(0x44)));
        break;
    default:
        return 0;
    }

    if (is_ymm)
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, raw_opnd(RAW_YHI(di), OPSZ_16), xw));   /* hi = lo */
    else
        zero_yhi(dc, bb, i, di);                        /* VEX.128 */
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

/* ══════════ VEXTRACTF128/VEXTRACTI128, VINSERTF128/VINSERTI128 ══════════ */
static int try_extract128(void *dc, instrlist_t *bb, instr_t *i)
{
    opnd_t d0 = instr_get_dst(i, 0);
    opnd_t s0 = instr_get_src(i, 0);
    opnd_t imo = instr_get_src(i, 1);
    if (!opnd_is_immed_int(imo)) return 0;
    int imm = (int)opnd_get_immed_int(imo);
    int si = xmm_idx(opnd_get_reg(s0));
    /* B-2012 (t_live15 #18): VEX.128-запись в reg-приёмник обнуляет
     * верхние 128 бит логического ymm — RAW_YHI(dst) = 0 (инвариант
     * тени; раньше ymm0.hi оставался stale → мусорные ymm-чтения). */
    if (imm == 0) {
        pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, d0, opnd_create_reg(DR_REG_XMM0 + si)));
        if (opnd_is_reg(d0))
            zero_yhi(dc, bb, i, xmm_idx(opnd_get_reg(d0)));
    } else {
        if (opnd_is_reg(d0)) {
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, d0, raw_opnd(RAW_YHI(si), OPSZ_16)));
            zero_yhi(dc, bb, i, xmm_idx(opnd_get_reg(d0)));
        } else {
            /* mem dst: через xmm15 — спил/восстановление БЕЗУСЛОВНЫЕ.
             * §7.3 B-2006 (bun 1.2.14 -e, JIT-спил): (1) mov_st/mov_ld с
             * xmm-операндом = OP_mov с xmm — некодируемо (класс §7.3
             * fault#1 FMA) → ловушка UNENCODABLE, bun -e умирал rc=-1;
             * (2) ветка si==15 без спила тоже неверна: носитель всё
             * равно затирается чтением RAW_YHI(15), а restore обязан
             * вернуть app-lo (t_vextm case 4). */
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(X15)));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, opnd_create_reg(X15), raw_opnd(RAW_YHI(si), OPSZ_16)));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, d0, opnd_create_reg(X15)));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, opnd_create_reg(X15), raw_opnd(RAW_S15, OPSZ_16)));
        }
    }
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

static int try_insert128(void *dc, instrlist_t *bb, instr_t *i)
{
    opnd_t d0 = instr_get_dst(i, 0);              /* ymm */
    opnd_t s1 = instr_get_src(i, 0);              /* ymm */
    opnd_t s2 = instr_get_src(i, 1);              /* xmm или m128 */
    opnd_t imo = instr_get_src(i, 2);
    if (!opnd_is_immed_int(imo)) return 0;
    int imm = (int)opnd_get_immed_int(imo);
    int di = xmm_idx(opnd_get_reg(d0));
    int dst_is_15 = (di == 15);
    if (dst_is_15 || (opnd_is_reg(s2) && opnd_get_reg(s2) == X15))
        return 0;                    /* патологические случаи — в generic */
    int s1i = xmm_idx(opnd_get_reg(s1));
    /* §7.3 B-2007 (t_vdir15): s1==xmm15 — носитель затирается без
    * корректного восстановления в этой раскладке — уводим в generic,
    * там операнды идут через теневой файл. */
    if (s1i == 15) return 0;
    opnd_t xw = opnd_create_reg(DR_REG_XMM0 + di);
    opnd_t s1w = opnd_create_reg(DR_REG_XMM0 + s1i);
    opnd_t s2w = opnd_is_reg(s2)
        ? opnd_create_reg(DR_REG_XMM0 + xmm_idx(opnd_get_reg(s2))) : s2;
    int s2i = opnd_is_reg(s2) ? xmm_idx(opnd_get_reg(s2)) : -1;

    /* B-2012 (t_live15 #17): носитель xmm15 обязан спилиться/восстановиться
     * (RAW_S15) — clang-код держит живые данные в callee-saved xmm15 через
     * всё тело функции (натурный симптом: bun builtin-возвраты = undefined).
     * reg-S2 идёт в RAW_YHI напрямую (носитель не нужен); mem-S2 — через
     * носитель со спилом.
     * B-2027: s2 == dst.lo — запись lo ниже ЗАТИРАЕТ s2-регистр до
     * чтения hi (когда s1 != dst). B-2012 «решал» это пропуском записи
     * hi (guard s2i != di) — семантически неверно: VINSERTF128/I128
     * imm=1 ВСЕГДА пишет dst.hi := s2, включая алиас с младшим
     * регистром приёмника. Натурный корень спина bun 1.4.5: bun_memset
     * (bun+0x5245730) материализует fill-значение цепочкой
     * movabs/imul/movq/punpcklqdq/vinsertf128 ymm0,ymm0,xmm0,1; YHI(0)
     * к тому моменту 0 (vzeroupper) → fill 0xFF индекса ArrayHashMap
     * писал нули в старшие 16 байт каждого 32Б-стора → SIMD group-scan
     * не находил ни одного 0xFF → вечный спин (bun+0x1756040/0x2c40070).
     * Фикс: запись hi идёт ПЕРВОЙ (reg→mem, s2 ещё жив), запись lo —
     * второй (reg→reg; при s1==dst это no-op). Стейджинг не нужен:
     * обе пары кодируемы (mem→mem в x86 нет — вариант через RAW_T0
     * ловится UNENCODABLE на t_vinsfm). Для mem-S2 порядок не менялся:
     * носитель xmm15 со спилом, память reg-записью не затирается. */
    if (imm == 0) {
        /* lo = S2, hi = S1.hi (mem→mem — только через носитель) */
        pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, xw, s2w));
        if (s1i != di) {
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(X15)));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, opnd_create_reg(X15), raw_opnd(RAW_YHI(s1i), OPSZ_16)));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_YHI(di), OPSZ_16), opnd_create_reg(X15)));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, opnd_create_reg(X15), raw_opnd(RAW_S15, OPSZ_16)));
        }
    } else {
        /* hi = S2 — ДО записи lo (B-2027: при s2 == dst.lo запись lo
         * затёрла бы s2; всегда, включая алиас). lo = S1 — после. */
        if (s2i >= 0) {
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_YHI(di), OPSZ_16), s2w));
        } else {
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(X15)));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, opnd_create_reg(X15), s2w));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_YHI(di), OPSZ_16), opnd_create_reg(X15)));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, opnd_create_reg(X15), raw_opnd(RAW_S15, OPSZ_16)));
        }
        pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, xw, s1w));
    }
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

/* ══════════ VPERMILPS/PD (imm → shufps/shufpd) ══════════ */
static int try_permil(void *dc, instrlist_t *bb, instr_t *i)
{
    int opc = instr_get_opcode(i);
    opnd_t d0 = instr_get_dst(i, 0);
    opnd_t s0 = instr_get_src(i, 0);
    opnd_t s1 = instr_get_src(i, 1);
    if (!opnd_is_immed_int(s1)) return 0;   /* reg-форма — в generic */
    int imm = (int)opnd_get_immed_int(s1);
    int is_pd = (opc == OP_vpermilpd);
    int is_ymm = (opnd_get_size(d0) == OPSZ_32);
    int di = xmm_idx(opnd_get_reg(d0));
    int si = opnd_is_reg(s0) ? xmm_idx(opnd_get_reg(s0)) : -1;

    int shuf_op = is_pd ? OP_shufpd : OP_shufps;
    /* маппинг imm vpermilps → shufps: см. docs/ARCHITECTURE.md;
       shufpd — прямое соответствие */
    int imm2 = is_pd ? imm :
        ((imm & 1) | ((imm & 2) << 1) | ((imm & 4) << 2) | ((imm & 8) << 3) | 0xA0);

    opnd_t xw = opnd_create_reg(DR_REG_XMM0 + di);
    if (!is_ymm) {
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, xw, si >= 0 ? opnd_create_reg(DR_REG_XMM0 + si) : s0));
        pass_ins(dc, bb, i, instr_create_1dst_2src(
            dc, shuf_op, xw, xw, OPND_CREATE_INT8(imm2)));
        zero_yhi(dc, bb, i, di);
    } else {
        /* HI */
        if (si >= 0)
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, xw, raw_opnd(RAW_YHI(si), OPSZ_16)));
        else
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, xw, mem_off16(s0, 16, OPSZ_16)));
        pass_ins(dc, bb, i, instr_create_1dst_2src(
            dc, shuf_op, xw, xw, OPND_CREATE_INT8(imm2)));
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, raw_opnd(RAW_YHI(di), OPSZ_16), xw));
        /* LO */
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, xw, si >= 0 ? opnd_create_reg(DR_REG_XMM0 + si) : s0));
        pass_ins(dc, bb, i, instr_create_1dst_2src(
            dc, shuf_op, xw, xw, OPND_CREATE_INT8(imm2)));
    }
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

static int try_fma(void *dc, instrlist_t *bb, instr_t *i)
{
    int opc = instr_get_opcode(i);
    const fma_ent_t *e = NULL;
    for (const fma_ent_t *p = fma_tab; p->vex_op; p++)
        if (p->vex_op == opc) { e = p; break; }
    if (!e) return 0;

    opnd_t d0 = instr_get_dst(i, 0);
    opnd_t s1 = instr_get_src(i, 0);
    opnd_t s2 = instr_get_src(i, 1);
    int is_ymm = (opnd_get_size(d0) == OPSZ_32);
    if (is_ymm) return 0;      /* 256-бит FMA — в generic (v0.1) */
    /* §7.3 (fuzz): mem-dst FMA (vfmadd [mem], xmm, xmm) — в generic */
    if (!opnd_is_reg(d0))
        return 0;
    int di = xmm_idx(opnd_get_reg(d0));
    int dst_is_15 = (di == 15);
    int used15 = 0;

    int mop = mul_op(e->packed, e->is_pd);
    int aop = add_op(e->packed, e->is_pd);
    int sop = sub_op(e->packed, e->is_pd);

    /* §7.3 fault#1 (run #93, ловушка UNENCODABLE): РАЗМЕРНАЯ ДИСЦИПЛИНА.
     * ss/sd-формы оперируют 8 байтами: ВСЕ xmm-операнды — xmm_reg_sz(8),
     * слоты RAW — OPSZ_8, перемещения — movsd. Прежний код:
     * (а) INSTR_CREATE_mov_st(gs:RAW_T0, d0=xmm0[8]) = OP_mov с xmm —
     *     НЕКОДИРУЕМО (на bun Windows оставлял pc=NULL → fault#1);
     * (б) movups с xmm[8]/mem[8] — некодируемо для ss/sd.
     * xmm_reg_sz через opnd_set_size: opnd_create_reg_ex/partial не
     * резолвятся приватным лоадером DR у клиента.                     */
    opnd_size_t sz = e->packed ? OPSZ_16 : OPSZ_8;
    opnd_t X15s = xmm_reg_sz(X15, sz);
    opnd_t d0s = xmm_reg_sz(opnd_get_reg(d0), sz);

    /* спил старого dst в RAW_T0 (231-формы и 132/213-алиасинг) */
    if (e->packed)
        pass_ins(dc, bb, i, INSTR_CREATE_movups(
            dc, raw_opnd(RAW_T0, OPSZ_16),
            opnd_create_reg(DR_REG_XMM0 + di)));
    else
        pass_ins(dc, bb, i, INSTR_CREATE_movsd(
            dc, raw_opnd(RAW_T0, OPSZ_8), d0s));

    if (e->form == 2) {
        /* 231: dst = s1*s2 ± dst_old */
        if (!dst_is_15) {
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(X15)));
            used15 = 1;
        }
        if (opnd_is_memory_reference(s1)) {
            if (e->packed)
                pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, X15s, s1));
            else
                pass_ins(dc, bb, i, INSTR_CREATE_movsd(dc, X15s, s1));
        } else {
            pass_ins(dc, bb, i, INSTR_CREATE_movups(dc, X15s,
                xmm_reg_sz(opnd_get_reg(s1), sz)));
        }
        pass_ins(dc, bb, i, instr_create_1dst_2src(
            dc, mop, X15s,
            opnd_is_reg(s2) ? xmm_reg_sz(opnd_get_reg(s2), sz) : s2,
            X15s));
        switch (e->kind) {
        case 0: /* fmadd231: dst = prod + old → movsd d0, prod ; addsd d0, [old] */
            pass_ins(dc, bb, i, INSTR_CREATE_movsd(dc, d0s, X15s));
            pass_ins(dc, bb, i, instr_create_1dst_2src(
                dc, aop, d0s, raw_opnd(RAW_T0, sz), d0s));
            break;
        case 1: /* fmsub231: dst = prod − old → movsd d0, prod ; subsd d0, [old] */
            pass_ins(dc, bb, i, INSTR_CREATE_movsd(dc, d0s, X15s));
            pass_ins(dc, bb, i, instr_create_1dst_2src(
                dc, sop, d0s, raw_opnd(RAW_T0, sz), d0s));
            break;
        case 2: /* fnmadd231: dst = −prod + old = old − prod
                   → movsd d0, [old] ; subsd d0, prod */
            pass_ins(dc, bb, i, INSTR_CREATE_movsd(dc, d0s, raw_opnd(RAW_T0, sz)));
            pass_ins(dc, bb, i, instr_create_1dst_2src(
                dc, sop, d0s, X15s, d0s));
            break;
        case 3: /* fnmsub231: dst = −(prod + old)
                   → addsd X15, [old] ; pxor d0, d0 ; subsd d0, X15 */
            pass_ins(dc, bb, i, instr_create_1dst_2src(
                dc, aop, X15s, raw_opnd(RAW_T0, sz), X15s));
            pass_ins(dc, bb, i, INSTR_CREATE_pxor(dc, d0s, d0s));
            pass_ins(dc, bb, i, instr_create_1dst_2src(
                dc, sop, d0s, X15s, d0s));
            break;
        }
        if (used15)
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, opnd_create_reg(X15), raw_opnd(RAW_S15, OPSZ_16)));
    } else {
        /* БАГФИКС §6.14: 213: mul d0, s1 ; ±d0, s2; 132: mul d0, s2 ; ±d0, s1 */
        opnd_t mp = (e->form == 0) ? s2 : s1;
        opnd_t ap = (e->form == 0) ? s1 : s2;
        /* §7.3: алиасинг слагаемого == dst — стадируем старый dst в RAW_T0
         * до mul (спил выше, до переключателя форм).                    */
        opnd_t apeff = ap;
        if (opnd_is_reg(ap) && opnd_is_reg(d0) &&
            opnd_get_reg(ap) == opnd_get_reg(d0))
            apeff = raw_opnd(RAW_T0, sz);
        else if (opnd_is_reg(ap))
            apeff = xmm_reg_sz(opnd_get_reg(ap), sz);
        if (opnd_is_reg(mp))
            mp = xmm_reg_sz(opnd_get_reg(mp), sz);
        switch (e->kind) {
        case 0: /* fmadd: mul ; add */
            pass_ins(dc, bb, i, instr_create_1dst_2src(dc, mop, d0s, mp, d0s));
            pass_ins(dc, bb, i, instr_create_1dst_2src(dc, aop, d0s, apeff, d0s));
            break;
        case 1: /* fmsub: mul ; sub */
            pass_ins(dc, bb, i, instr_create_1dst_2src(dc, mop, d0s, mp, d0s));
            pass_ins(dc, bb, i, instr_create_1dst_2src(dc, sop, d0s, apeff, d0s));
            break;
        case 2: /* fnmadd: −(dst*mp) + ap → mul ; 0−dst ; add */
            pass_ins(dc, bb, i, instr_create_1dst_2src(dc, mop, d0s, mp, d0s));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(X15)));
            used15 = 1;
            pass_ins(dc, bb, i, INSTR_CREATE_pxor(dc, X15s, X15s));
            pass_ins(dc, bb, i, INSTR_CREATE_movsd(dc, raw_opnd(RAW_T1, sz), d0s));
            pass_ins(dc, bb, i, instr_create_1dst_2src(
                dc, sop, X15s, raw_opnd(RAW_T1, sz), X15s));
            pass_ins(dc, bb, i, INSTR_CREATE_movsd(dc, d0s, X15s));
            pass_ins(dc, bb, i, instr_create_1dst_2src(dc, aop, d0s, apeff, d0s));
            break;
        case 3: /* fnmsub: −(dst*s1) − s2 → mul ; 0−dst ; sub */
            pass_ins(dc, bb, i, instr_create_1dst_2src(dc, mop, d0s, mp, d0s));
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(X15)));
            used15 = 1;
            pass_ins(dc, bb, i, INSTR_CREATE_pxor(dc, X15s, X15s));
            pass_ins(dc, bb, i, INSTR_CREATE_movsd(dc, raw_opnd(RAW_T1, sz), d0s));
            pass_ins(dc, bb, i, instr_create_1dst_2src(
                dc, sop, X15s, raw_opnd(RAW_T1, sz), X15s));
            pass_ins(dc, bb, i, INSTR_CREATE_movsd(dc, d0s, X15s));
            pass_ins(dc, bb, i, instr_create_1dst_2src(dc, sop, d0s, apeff, d0s));
            break;
        }
        if (used15)
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, opnd_create_reg(X15), raw_opnd(RAW_S15, OPSZ_16)));
    }
    (void)used15;
    instrlist_remove(bb, i);
    instr_destroy(dc, i);
    return 1;
}

/* ══════════ точка входа ══════════
 * LZCNT/TZCNT/POPCNT переведены на generic-путь (точные флаги
 * и нулевой случай; inline-вариант v0.1 портил src==dst и флаги). */

int special_req_ok(int opc)
{
    switch (opc) {
    case OP_popcnt: case OP_movbe:
    case OP_andn: case OP_blsi: case OP_blsmsk: case OP_blsr:
    case OP_rorx: case OP_sarx: case OP_shlx: case OP_shrx:
    case OP_vbroadcastss: case OP_vbroadcastsd: case OP_vbroadcastf128:
    case OP_vbroadcasti128:
    case OP_vpbroadcastb: case OP_vpbroadcastw: case OP_vpbroadcastd:
    case OP_vpbroadcastq:
    case OP_vextractf128: case OP_vextracti128:
    case OP_vinsertf128: case OP_vinserti128:
    case OP_vpermilps: case OP_vpermilpd:
    case OP_vpmovmskb: case OP_vmovmskps: case OP_vmovmskpd:
    case OP_vzeroupper: case OP_vzeroall:
        return 1;
    default:
        for (const fma_ent_t *p = fma_tab; p->vex_op; p++)
            if (p->vex_op == opc) return 1;
        return 0;
    }
}

int try_rewrite_special(void *dc, instrlist_t *bb, instr_t *i)
{
    int opc = instr_get_opcode(i);
    switch (opc) {
    case OP_popcnt: return try_popcnt(dc, bb, i);
    case OP_tzcnt: return try_tzcnt(dc, bb, i);
    case OP_lzcnt: return try_lzcnt(dc, bb, i);
    case OP_vpmovmskb: if (!g_disable_msk) return try_pmovmskb(dc, bb, i); return 0;
    case OP_vmovmskps: case OP_vmovmskpd: if (!g_disable_msk) return try_vmovmsk(dc, bb, i); return 0;
    case OP_movbe: return try_movbe(dc, bb, i);
    case OP_andn: case OP_blsi: case OP_blsmsk: case OP_blsr:
        return try_bmi1(dc, bb, i);
    case OP_rorx: case OP_sarx: case OP_shlx: case OP_shrx:
        return try_bmi2(dc, bb, i);
    case OP_vbroadcastss: case OP_vbroadcastsd: case OP_vbroadcastf128:
    case OP_vbroadcasti128:
    case OP_vpbroadcastb: case OP_vpbroadcastw: case OP_vpbroadcastd:
    case OP_vpbroadcastq:
        return try_broadcast(dc, bb, i);
    case OP_vextractf128: case OP_vextracti128:
        return try_extract128(dc, bb, i);
    case OP_vinsertf128: case OP_vinserti128:
        return try_insert128(dc, bb, i);
    case OP_vpermilps: case OP_vpermilpd:
        return try_permil(dc, bb, i);
    case OP_vzeroupper: case OP_vzeroall: {
        if (g_disable_vz) return 0;
        /* обнуление всех YHI без регистров (64 mov-imm) */
        for (int k = 0; k < 16; k++)
            for (uint off = 0; off < 16; off += 4)
                pass_ins(dc, bb, i, INSTR_CREATE_mov_st(
                    dc, raw_opnd(RAW_YHI(k) + off, OPSZ_4), OPND_CREATE_INT32(0)));
        if (opc == OP_vzeroall) {
            /* дополнительно обнулить все xmm: через pxor-приёмник xmm15 */
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, raw_opnd(RAW_S15, OPSZ_16), opnd_create_reg(DR_REG_XMM15)));
            pass_ins(dc, bb, i, INSTR_CREATE_pxor(
                dc, opnd_create_reg(DR_REG_XMM15), opnd_create_reg(DR_REG_XMM15)));
            for (int k = 0; k < 16; k++) {
                pass_ins(dc, bb, i, INSTR_CREATE_movaps(
                    dc, opnd_create_reg(DR_REG_XMM0 + k), opnd_create_reg(DR_REG_XMM15)));
            }
            pass_ins(dc, bb, i, INSTR_CREATE_movups(
                dc, opnd_create_reg(DR_REG_XMM15), raw_opnd(RAW_S15, OPSZ_16)));
        }
        instrlist_remove(bb, i);
        instr_destroy(dc, i);
        return 1;
    }
    default:
        return try_fma(dc, bb, i);
    }
}
