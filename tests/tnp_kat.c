/* ============================================================
 * tests/tnp_kat.c — KAT ядра TNP против ЖЕЛЕЗА.
 * ------------------------------------------------------------
 * Для каждого кейса: инструкция (байты) исполняется НАТИВНО в
 * JIT-странице (шаблон: init rbx/xmm → флаги 0xED5 → INS →
 * дамп GPR/флагов/XMM0) и одновременно декодируется tnp_decode +
 * эмулируется tnp_emulate_regs. Побитное сравнение.
 *
 * Сборка: gcc -O2 -msse4.2 -mpopcnt -mlzcnt -maes -mpclmul
 *         -Isrc tests/tnp_kat.c src/tnp_core.c src/tnp_stub.c -o tnp_kat
 * ============================================================ */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <sys/mman.h>
#include "tnp_core.h"

static int PASS = 0, FAIL = 0;

/* ── JIT-исполнитель ── */
static uint8_t *jit;                /* страница */
static size_t jit_n;

static void j8(uint8_t v)  { jit[jit_n++] = v; }
static void j32(uint32_t v){ memcpy(jit + jit_n, &v, 4); jit_n += 4; }
static void j64(uint64_t v){ memcpy(jit + jit_n, &v, 8); jit_n += 8; }

typedef struct {
    uint64_t rax, rcx, rdx, rbx, flags;
    uint8_t  xmm0[16];
    uint8_t  mem[16];
} kat_out_t;

typedef struct {
    const char *name;
    const uint8_t *bytes;
    int len;
    int has_xmm;              /* загружать xmm0/xmm1 */
    uint64_t rax_init, rdx_init;
    uint64_t rbx;             /* значение rbx */
    uint8_t mem_in[16];       /* [rbx] начально (если использует) */
    int uses_mem;            /* rbx — адрес буфера */
    uint8_t xmm_in[2][16];
} kat_case_t;

/* прогнать кейс нативно (JIT) и в эмуляторе; вернуть 0 при совпадении */
static int kat_run(const kat_case_t *c, kat_out_t *nat, kat_out_t *emu)
{
    jit_n = 0;
    memset(nat, 0, sizeof(*nat));
    memset(emu, 0, sizeof(*emu));
    uint8_t *membuf = (uint8_t *)c->rbx;         /* буфер для mem-форм */

    /* ── нативно: шаблон в JIT-странице ──
     * rbx — callee-saved: обязательно сохранить/восстановить!   */
    jit_n = 0;
    j8(0x53);                                    /* push rbx         */
    j8(0x48); j8(0xBB); j64(c->rbx);             /* movabs rbx, rbx_v */
    size_t off_ld0 = 0, off_ld1 = 0;
    if (c->has_xmm) {
        off_ld0 = jit_n;
        j8(0xF3); j8(0x0F); j8(0x6F); j8(0x05); j32(0);  /* movdqu xmm0,[rip+..] */
        off_ld1 = jit_n;
        j8(0xF3); j8(0x0F); j8(0x6F); j8(0x0D); j32(0);  /* movdqu xmm1,[rip+..] */
    }
    j8(0x48); j8(0xB8); j64(c->rax_init);        /* movabs rax, rax_init */
    j8(0x48); j8(0xBA); j64(c->rdx_init);        /* movabs rdx, rdx_init */
    j8(0x31); j8(0xC9);                          /* xor ecx, ecx        */
    /* push 0xED5; popfq */
    j8(0x68); j32(0xED5);
    j8(0x9D);
    memcpy(jit + jit_n, c->bytes, (size_t)c->len); jit_n += (size_t)c->len;
    /* дамп: rax/rcx/rdx/rbx → [rip+..] (48 89 /r с rm=101) */
    size_t d_rax = jit_n; j8(0x48); j8(0x89); j8(0x05); j32(0);
    size_t d_rcx = jit_n; j8(0x48); j8(0x89); j8(0x0D); j32(0);
    size_t d_rdx = jit_n; j8(0x48); j8(0x89); j8(0x15); j32(0);
    size_t d_rbx = jit_n; j8(0x48); j8(0x89); j8(0x1D); j32(0);
    /* pushfq; pop [rip+..] */
    j8(0x9C);
    size_t d_fl = jit_n; j8(0x8F); j8(0x05); j32(0);
    size_t d_x0 = 0;
    if (c->has_xmm) {
        d_x0 = jit_n;
        j8(0xF3); j8(0x0F); j8(0x7F); j8(0x05); j32(0);
    }
    j8(0xFC);                                    /* cld: DF=0 на выходе (ABI) */
    j8(0x5B);                                    /* pop rbx          */
    j8(0xC3);
    /* данные и выходы в конце страницы */
    size_t data = (jit_n + 15) & ~(size_t)15;
    size_t outs = data + 32;
    /* бэмпатчи rip-rel */
    uint32_t rel;
    if (c->has_xmm) {
        rel = (uint32_t)((int64_t)data - (int64_t)(off_ld0 + 8));
        memcpy(jit + off_ld0 + 4, &rel, 4);
        rel = (uint32_t)((int64_t)(data + 16) - (int64_t)(off_ld1 + 8));
        memcpy(jit + off_ld1 + 4, &rel, 4);
    }
    rel = (uint32_t)((int64_t)(outs + 0) - (int64_t)(d_rax + 7));
    memcpy(jit + d_rax + 3, &rel, 4);
    rel = (uint32_t)((int64_t)(outs + 8) - (int64_t)(d_rcx + 7));
    memcpy(jit + d_rcx + 3, &rel, 4);
    rel = (uint32_t)((int64_t)(outs + 16) - (int64_t)(d_rdx + 7));
    memcpy(jit + d_rdx + 3, &rel, 4);
    rel = (uint32_t)((int64_t)(outs + 24) - (int64_t)(d_rbx + 7));
    memcpy(jit + d_rbx + 3, &rel, 4);
    rel = (uint32_t)((int64_t)(outs + 32) - (int64_t)(d_fl + 6));
    memcpy(jit + d_fl + 2, &rel, 4);
    if (c->has_xmm) {
        rel = (uint32_t)((int64_t)(outs + 40) - (int64_t)(d_x0 + 8));
        memcpy(jit + d_x0 + 4, &rel, 4);
    }
    memcpy(jit + data,      c->xmm_in[0], 16);
    memcpy(jit + data + 16, c->xmm_in[1], 16);
    if (c->uses_mem) memcpy(membuf, c->mem_in, 16);
    memset(jit + outs, 0, 64);

    ((void (*)(void))jit)();

    nat->rax = *(uint64_t *)(jit + outs + 0);
    nat->rcx = *(uint64_t *)(jit + outs + 8);
    nat->rdx = *(uint64_t *)(jit + outs + 16);
    nat->rbx = *(uint64_t *)(jit + outs + 24);
    nat->flags = *(uint64_t *)(jit + outs + 32);
    memcpy(nat->xmm0, jit + outs + 40, 16);
    if (c->uses_mem) memcpy(nat->mem, membuf, 16);

    /* ── эмулятор ── */
    tnp_insn d;
    if (!tnp_decode(c->bytes, (uint64_t)(uintptr_t)&c->bytes[0], &d)) {
        printf("  [FAIL] %s: tnp_decode не распознал\n", c->name);
        return -1;
    }
    tnp_regs r;
    memset(&r, 0, sizeof(r));
    r.gpr[3] = c->rbx;                          /* rbx */
    r.gpr[0] = c->rax_init;
    r.gpr[2] = c->rdx_init;
    r.flags = 0xED5 | 2u;                       /* как popfq */
    memcpy(r.xmm[0], c->xmm_in[0], 16);
    memcpy(r.xmm[1], c->xmm_in[1], 16);
    if (c->uses_mem) memcpy(membuf, c->mem_in, 16);
    if (!tnp_emulate_regs(&r, &d)) {
        printf("  [FAIL] %s: tnp_emulate_regs отказал\n", c->name);
        return -1;
    }
    emu->rax = r.gpr[0]; emu->rcx = r.gpr[1];
    emu->rdx = r.gpr[2]; emu->rbx = r.gpr[3];
    emu->flags = r.flags;
    memcpy(emu->xmm0, r.xmm[0], 16);
    if (c->uses_mem) memcpy(emu->mem, membuf, 16);
    return 0;
}

static void kat_check(const kat_case_t *c)
{
    kat_out_t nat, emu;
    if (kat_run(c, &nat, &emu) != 0) { FAIL++; return; }
    /* сравнение: GPR, флаги (только арифметика+DF), XMM0, память */
    uint64_t fmask = 0xDD5;                     /* CF PF AF ZF SF DF OF */
    int bad = 0;
    if (nat.rax != emu.rax) bad |= 1;
    if (nat.rcx != emu.rcx) bad |= 2;
    if (nat.rdx != emu.rdx) bad |= 4;
    if (nat.rbx != emu.rbx) bad |= 8;
    if ((nat.flags & fmask) != (emu.flags & fmask)) bad |= 16;
    if (memcmp(nat.xmm0, emu.xmm0, 16) != 0) bad |= 32;
    if (c->uses_mem && memcmp(nat.mem, emu.mem, 16) != 0) bad |= 64;
    if (bad) {
        FAIL++;
        printf("  [FAIL] %s (bits=%x)\n", c->name, bad);
        printf("    nat: rax=%016llx rcx=%016llx rdx=%016llx fl=%llx xmm0=",
               (unsigned long long)nat.rax, (unsigned long long)nat.rcx,
               (unsigned long long)nat.rdx, (unsigned long long)(nat.flags & fmask));
        for (int i = 0; i < 16; i++) printf("%02x", nat.xmm0[i]);
        printf("\n    emu: rax=%016llx rcx=%016llx rdx=%016llx fl=%llx xmm0=",
               (unsigned long long)emu.rax, (unsigned long long)emu.rcx,
               (unsigned long long)emu.rdx, (unsigned long long)(emu.flags & fmask));
        for (int i = 0; i < 16; i++) printf("%02x", emu.xmm0[i]);
        printf("\n");
    } else {
        PASS++;
    }
}

/* ── кейсы ── */
static uint8_t mem1[16];

#define B(...) ((const uint8_t[]){ __VA_ARGS__ })

int main(void)
{
    tnp_crc32c_init();
    setvbuf(stdout, NULL, _IONBF, 0);

    jit = mmap(NULL, 65536, PROT_READ | PROT_WRITE | PROT_EXEC,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (jit == MAP_FAILED) { perror("mmap"); return 2; }

    /* счётные (rbx = источник; rax = мусор-вход) */
    struct { const char *n; const uint8_t *b; int l; uint64_t src; } cnt[] = {
        {"popcnt64 rax,rbx",      B(0xF3,0x48,0x0F,0xB8,0xC3), 5, 0x00FF00FF00FF00FFull},
        {"popcnt64 rax,rbx (0)",  B(0xF3,0x48,0x0F,0xB8,0xC3), 5, 0},
        {"popcnt64 rax,rbx (ff)", B(0xF3,0x48,0x0F,0xB8,0xC3), 5, ~0ull},
        {"popcnt32 eax,ebx",      B(0xF3,0x0F,0xB8,0xC3), 4,   0xFFFFFFFFull},
        {"popcnt64 rax,[rbx]",    B(0xF3,0x48,0x0F,0xB8,0x03), 5, 0},
        {"popcnt64 r10,rbx",      B(0xF3,0x4C,0x0F,0xB8,0xD3), 5, 0x0F0F0F0F0F0F0F0Full},
        {"tzcnt64 rax,rbx",       B(0xF3,0x48,0x0F,0xBC,0xC3), 5, 0x0010000000000000ull},
        {"tzcnt64 rax,rbx (0)",   B(0xF3,0x48,0x0F,0xBC,0xC3), 5, 0},
        {"tzcnt64 rax,rbx (lsb)", B(0xF3,0x48,0x0F,0xBC,0xC3), 5, 1},
        {"tzcnt64 rax,rbx (odd)", B(0xF3,0x48,0x0F,0xBC,0xC3), 5, 0xB},
        {"tzcnt32 eax,ebx",       B(0xF3,0x0F,0xBC,0xC3), 4,   0x80000000ull},
        {"tzcnt32 eax,[rbx]",     B(0xF3,0x0F,0xBC,0x03), 4,   0},
        {"tzcnt32 eax,ebx (0)",   B(0xF3,0x0F,0xBC,0xC3), 4,   0},
        {"lzcnt64 rax,rbx",       B(0xF3,0x48,0x0F,0xBD,0xC3), 5, 0x0000000000000001ull},
        {"lzcnt64 rax,rbx (0)",   B(0xF3,0x48,0x0F,0xBD,0xC3), 5, 0},
        {"lzcnt64 rax,rbx (msb)", B(0xF3,0x48,0x0F,0xBD,0xC3), 5, 0x8000000000000000ull},
        {"lzcnt32 eax,ebx",       B(0xF3,0x0F,0xBD,0xC3), 4,   0x00010000ull},
        {"lzcnt32 eax,ebx (0)",   B(0xF3,0x0F,0xBD,0xC3), 4,   0},
        {"lzcnt32 r9d,ebx",       B(0xF3,0x44,0x0F,0xBD,0xCB), 5, 0x0000000Full},
        {"popcnt32 eax,r8d",      B(0xF3,0x44,0x0F,0xB8,0xC0), 5, 0x33333333ull},
    };
    for (unsigned i = 0; i < sizeof(cnt) / sizeof(cnt[0]); i++) {
        kat_case_t c;
        memset(&c, 0, sizeof(c));
        c.name = cnt[i].n; c.bytes = cnt[i].b; c.len = cnt[i].l;
        c.rbx = cnt[i].src;
        if (cnt[i].b[cnt[i].l - 1] == 0x03 || strstr(cnt[i].n, "[rbx]")) {
            c.uses_mem = 1;                    /* mem-форма: rbx = адрес */
            memset(mem1, 0, 16);
            memcpy(mem1, &cnt[i].src, 8);
            c.rbx = (uint64_t)(uintptr_t)mem1;
            memcpy(c.mem_in, mem1, 16);
        }
        c.rax_init = 0xDEADBEEFull;
        kat_check(&c);
    }

    /* MOVBE (rbx = адрес буфера) */
    {
        struct { const char *n; const uint8_t *b; int l; uint64_t v; } mv[] = {
            {"movbe eax,[rbx]",   B(0x0F,0x38,0xF0,0x03), 4, 0x11223344ull},
            {"movbe rax,[rbx]",   B(0x48,0x0F,0x38,0xF0,0x03), 5, 0x1122334455667788ull},
            {"movbe [rbx],eax",   B(0x0F,0x38,0xF1,0x03), 4, 0xAABBCCDDull},
            {"movbe [rbx],rax",   B(0x48,0x0F,0x38,0xF1,0x03), 5, 0x0102030405060708ull},
            {"movbe rax,[rbx+8]", B(0x48,0x0F,0x38,0xF0,0x43,0x08), 6, 0x8877665544332211ull},
        };
        for (unsigned i = 0; i < sizeof(mv) / sizeof(mv[0]); i++) {
            kat_case_t c;
            memset(&c, 0, sizeof(c));
            c.name = mv[i].n; c.bytes = mv[i].b; c.len = mv[i].l;
            memset(mem1, 0, 16);
            memcpy(mem1, &mv[i].v, 8);
            memcpy(mem1 + 8, &mv[i].v, 8);
            c.rbx = (uint64_t)(uintptr_t)mem1;
            memcpy(c.mem_in, mem1, 16);
            c.uses_mem = 1;
            c.rax_init = mv[i].v;
            kat_check(&c);
        }
    }

    /* CRC32 (rax = база; источник rbx/память) */
    {
        struct { const char *n; const uint8_t *b; int l; uint64_t src; uint32_t base; } cr[] = {
            {"crc32 eax,bl",     B(0xF2,0x0F,0x38,0xF0,0xC3), 5, 0x31, 0xFFFFFFFFu},
            {"crc32 eax,ebx",    B(0xF2,0x0F,0x38,0xF1,0xC3), 5, 0x31323334ull, 0x12345678u},
            {"crc32 rax,rbx",    B(0xF2,0x48,0x0F,0x38,0xF1,0xC3), 6, 0x0123456789ABCDEFull, 0xDEADBEEFu},
            {"crc32 eax,bx",     B(0x66,0xF2,0x0F,0x38,0xF1,0xC3), 6, 0xABCDull, 0x0u},
            {"crc32 eax,[rbx]",  B(0xF2,0x0F,0x38,0xF1,0x03), 5, 0xA5A5A5A5ull, 0x55555555u},
        };
        for (unsigned i = 0; i < sizeof(cr) / sizeof(cr[0]); i++) {
            kat_case_t c;
            memset(&c, 0, sizeof(c));
            c.name = cr[i].n; c.bytes = cr[i].b; c.len = cr[i].l;
            memset(mem1, 0, 16);
            memcpy(mem1, &cr[i].src, 8);
            /* mem-форма ([rbx], последний байт modrm != C3): rbx = адрес;
             * регистровая — значение сразу в rbx                    */
            if (cr[i].b[cr[i].l - 1] != 0xC3) {
                c.rbx = (uint64_t)(uintptr_t)mem1;
                memcpy(c.mem_in, mem1, 16);
                c.uses_mem = 1;
            } else {
                c.rbx = cr[i].src;
            }
            c.rax_init = cr[i].base;
            kat_check(&c);
        }
    }

    /* строковые SSE4.2 (xmm0/xmm1 + RAX/RDX длины для ESTR) */
    {
        uint8_t s1[16], s2[16];
        memset(s1, 0, 16); memcpy(s1, "Hello,", 6);
        memset(s2, 0, 16); memcpy(s2, "Hel", 3);
        struct { const char *n; const uint8_t *b; int l; uint64_t l1, l2; } st[] = {
            {"pcmpistri $0x0a",  B(0x66,0x0F,0x3A,0x63,0xC1,0x0A), 6, 0, 0},
            {"pcmpistri $0x3a",  B(0x66,0x0F,0x3A,0x63,0xC1,0x3A), 6, 0, 0},
            {"pcmpistri $0x00",  B(0x66,0x0F,0x3A,0x63,0xC1,0x00), 6, 0, 0},
            {"pcmpistri $0x0c",  B(0x66,0x0F,0x3A,0x63,0xC1,0x0C), 6, 0, 0},
            {"pcmpistri $0x06",  B(0x66,0x0F,0x3A,0x63,0xC1,0x06), 6, 0, 0},
            {"pcmpistri $0x12",  B(0x66,0x0F,0x3A,0x63,0xC1,0x12), 6, 0, 0},
            {"pcmpistri $0x1a",  B(0x66,0x0F,0x3A,0x63,0xC1,0x1A), 6, 0, 0},
            {"pcmpistri $0x30",  B(0x66,0x0F,0x3A,0x63,0xC1,0x30), 6, 0, 0},
            {"pcmpistri $0x3c",  B(0x66,0x0F,0x3A,0x63,0xC1,0x3C), 6, 0, 0},
            {"pcmpistri $0x02 (w)", B(0x66,0x0F,0x3A,0x63,0xC1,0x02), 6, 0, 0},
            {"pcmpistri $0x1e (w)", B(0x66,0x0F,0x3A,0x63,0xC1,0x1E), 6, 0, 0},
            {"pcmpistri $0x36 (w)", B(0x66,0x0F,0x3A,0x63,0xC1,0x36), 6, 0, 0},
            {"pcmpestri $0x0a",  B(0x66,0x0F,0x3A,0x61,0xC1,0x0A), 6, 6, 3},
            {"pcmpestri $0x3a",  B(0x66,0x0F,0x3A,0x61,0xC1,0x3A), 6, 6, 16},
            {"pcmpestri $0x1a",  B(0x66,0x0F,0x3A,0x61,0xC1,0x1A), 6, 16, 3},
            {"pcmpestri W64",    B(0x66,0x48,0x0F,0x3A,0x61,0xC1,0x0A), 7, 6, 3},
            {"pcmpistrm $0x00",  B(0x66,0x0F,0x3A,0x62,0xC1,0x00), 6, 0, 0},
            {"pcmpistrm $0x40",  B(0x66,0x0F,0x3A,0x62,0xC1,0x40), 6, 0, 0},
            {"pcmpistrm $0x12",  B(0x66,0x0F,0x3A,0x62,0xC1,0x12), 6, 0, 0},
            {"pcmpestrm $0x0a",  B(0x66,0x0F,0x3A,0x60,0xC1,0x0A), 6, 5, 4},
            {"pcmpestri mem",    B(0x66,0x0F,0x3A,0x61,0x03,0x0A), 6, 6, 3},
            {"vpcmpestri $0x0a", B(0xC4,0xE3,0x79,0x61,0xC1,0x0A), 6, 6, 3},
        };
        for (unsigned i = 0; i < sizeof(st) / sizeof(st[0]); i++) {
            kat_case_t c;
            memset(&c, 0, sizeof(c));
            c.name = st[i].n; c.bytes = st[i].b; c.len = st[i].l;
            c.has_xmm = 1;
            memcpy(c.xmm_in[0], s1, 16);
            memcpy(c.xmm_in[1], s2, 16);
            c.rax_init = st[i].l1;
            c.rdx_init = st[i].l2;
            /* mem-форма: SRC2 = [rbx] */
            if (strstr(st[i].n, "mem")) {
                memcpy(mem1, s2, 16);
                c.rbx = (uint64_t)(uintptr_t)mem1;
                memcpy(c.mem_in, mem1, 16);
                c.uses_mem = 1;
            }
            kat_check(&c);
        }
    }

    /* AES + PCLMUL */
    {
        uint8_t a[16], b[16];
        for (int i = 0; i < 16; i++) { a[i] = (uint8_t)(i * 17 + 3); b[i] = (uint8_t)(255 - i * 7); }
        struct { const char *n; const uint8_t *bt; int l; } ae[] = {
            {"aesenc xmm0,xmm1",     B(0x66,0x0F,0x38,0xDC,0xC1), 5},
            {"aesenclast xmm0,xmm1", B(0x66,0x0F,0x38,0xDD,0xC1), 5},
            {"aesdec xmm0,xmm1",     B(0x66,0x0F,0x38,0xDE,0xC1), 5},
            {"aesdeclast xmm0,xmm1", B(0x66,0x0F,0x38,0xDF,0xC1), 5},
            {"aesimc xmm0,xmm1",     B(0x66,0x0F,0x38,0xDB,0xC1), 5},
            {"aeskeygenassist $3",   B(0x66,0x0F,0x3A,0xDF,0xC1,0x03), 6},
            {"aesenc xmm0,[rbx]",    B(0x66,0x0F,0x38,0xDC,0x03), 5},
            {"pclmulqdq $0x00",      B(0x66,0x0F,0x3A,0x44,0xC1,0x00), 6},
            {"pclmulqdq $0x10",      B(0x66,0x0F,0x3A,0x44,0xC1,0x10), 6},
            {"pclmulqdq $0x11",      B(0x66,0x0F,0x3A,0x44,0xC1,0x11), 6},
        };
        for (unsigned i = 0; i < sizeof(ae) / sizeof(ae[0]); i++) {
            kat_case_t c;
            memset(&c, 0, sizeof(c));
            c.name = ae[i].n; c.bytes = ae[i].bt; c.len = ae[i].l;
            c.has_xmm = 1;
            memcpy(c.xmm_in[0], a, 16);
            memcpy(c.xmm_in[1], b, 16);
            if (strstr(ae[i].n, "[rbx]")) {
                memcpy(mem1, b, 16);
                c.rbx = (uint64_t)(uintptr_t)mem1;
                memcpy(c.mem_in, mem1, 16);
                c.uses_mem = 1;
            }
            kat_check(&c);
        }
    }

    /* ── SSE4.1/4.2 (B-2044): для витрины CPUID нужен полный эмулятор ── */
    {
        uint8_t a[16], b[16];
        for (int i = 0; i < 16; i++) {
            a[i] = (uint8_t)(0x10 * i + 3);        /* 03 13 23 33 ... */
            b[i] = (uint8_t)(0x80 + i * 5);        /* 80 85 8A ...    */
        }
        /* знаковые значения для round/blendv */
        float af[4] = { 2.5f, -3.5f, 1.6f, -0.4f };
        double ad[2] = { 7.49, -9.5 };
        memcpy(a, af, 16);
        memcpy(b, ad, 16);
        struct { const char *n; const uint8_t *bt; int l; } s4[] = {
            {"ptest xmm0,xmm1",     B(0x66,0x0F,0x38,0x17,0xC1), 5},
            {"pcmpeqq xmm0,xmm1",   B(0x66,0x0F,0x38,0x29,0xC1), 5},
            {"pcmpgtq xmm0,xmm1",   B(0x66,0x0F,0x38,0x37,0xC1), 5},
            {"pmuldq xmm0,xmm1",    B(0x66,0x0F,0x38,0x28,0xC1), 5},
            {"pmulld xmm0,xmm1",    B(0x66,0x0F,0x38,0x40,0xC1), 5},
            {"packusdw xmm0,xmm1",  B(0x66,0x0F,0x38,0x2B,0xC1), 5},
            {"phminposuw xmm0,xmm1",B(0x66,0x0F,0x38,0x41,0xC1), 5},
            {"pblendvb xmm0,xmm1",  B(0x66,0x0F,0x38,0x10,0xC1), 5},
            {"blendvps xmm0,xmm1",  B(0x66,0x0F,0x38,0x14,0xC1), 5},
            {"blendvpd xmm0,xmm1",  B(0x66,0x0F,0x38,0x15,0xC1), 5},
            {"roundps $1 xmm0,xmm1",B(0x66,0x0F,0x3A,0x08,0xC1,0x01), 6},
            {"roundpd $2 xmm0,xmm1",B(0x66,0x0F,0x3A,0x09,0xC1,0x02), 6},
            {"roundss $1 xmm0,xmm1",B(0x66,0x0F,0x3A,0x0A,0xC1,0x01), 6},
            {"roundsd $3 xmm0,xmm1",B(0x66,0x0F,0x3A,0x0B,0xC1,0x03), 6},
            {"blendps $0xA5",       B(0x66,0x0F,0x3A,0x0C,0xC1,0xA5), 6},
            {"blendpd $0x0A",       B(0x66,0x0F,0x3A,0x0D,0xC1,0x0A), 6},
            {"dpps $0x7A",          B(0x66,0x0F,0x3A,0x40,0xC1,0x7A), 6},
            {"dppd $0x7B",          B(0x66,0x0F,0x3A,0x41,0xC1,0x7B), 6},
            {"mpsadbw $0x44",       B(0x66,0x0F,0x3A,0x42,0xC1,0x44), 6},
            {"insertps $0x13",      B(0x66,0x0F,0x3A,0x21,0xC1,0x13), 6},
            {"pextrb eax,xmm0,$5",  B(0x66,0x0F,0x3A,0x14,0xC0,0x05), 6},
            {"pextrw eax,xmm0,$3",  B(0x66,0x0F,0x3A,0x15,0xC0,0x03), 6},
            {"pextrd eax,xmm0,$1",  B(0x66,0x0F,0x3A,0x16,0xC0,0x01), 6},
            {"pextrq rax,xmm0,$1",  B(0x66,0x48,0x0F,0x3A,0x16,0xC0,0x01), 7},
            {"extractps eax,$2",    B(0x66,0x0F,0x3A,0x17,0xC0,0x02), 6},
            {"pinsrb xmm0,eax,$5",  B(0x66,0x0F,0x3A,0x20,0xC0,0x05), 6},
            {"pinsrd xmm0,eax,$1",  B(0x66,0x0F,0x3A,0x22,0xC0,0x01), 6},
            {"pinsrq xmm0,rax,$1",  B(0x66,0x48,0x0F,0x3A,0x22,0xC0,0x01), 7},
            {"movntdqa xmm0,[rbx]", B(0x66,0x0F,0x38,0x2A,0x03), 5},
            {"pextrd [rbx],xmm0,$1",B(0x66,0x0F,0x3A,0x16,0x04,0x23,0x01), 7},
            {"pinsrb xmm0,[rbx],$3",B(0x66,0x0F,0x3A,0x20,0x04,0x23,0x03), 7},
        };
        for (unsigned i = 0; i < sizeof(s4) / sizeof(s4[0]); i++) {
            kat_case_t c;
            memset(&c, 0, sizeof(c));
            c.name = s4[i].n; c.bytes = s4[i].bt; c.len = s4[i].l;
            c.has_xmm = 1;
            c.rax_init = 0xA5A5A5A55A5A5A5Aull;
            c.rdx_init = 0;
            memcpy(c.xmm_in[0], a, 16);
            memcpy(c.xmm_in[1], b, 16);
            if (strstr(s4[i].n, "[rbx]")) {
                uint8_t m[16];
                for (int k = 0; k < 16; k++) m[k] = (uint8_t)(0xC0 + k * 3);
                memcpy(mem1, m, 16);
                c.rbx = (uint64_t)(uintptr_t)mem1;
                memcpy(c.mem_in, mem1, 16);
                c.uses_mem = 1;
            }
            kat_check(&c);
        }
    }

    printf("tnp_kat: PASS=%d FAIL=%d\n", PASS, FAIL);
    return FAIL ? 1 : 0;
}
