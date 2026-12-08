/* stub_validate.c — валидатор НАТИВНЫХ стабов TNP (B-2046).
 *
 * Каждая комбинация форма × dst(0..15) × src(0..15) × размер(32/64),
 * длина >= 5 (есть REX → стаб-путь):
 *   1) в RWX-страницу (свежий 16-байтовый слот на тест) кладём
 *      оригинальные байты, регистрируем сайт, латаем (tnp_patch_site)
 *      → сайт = E9 → нативный стаб → [ret];
 *   2) stub_call: все 16 GPR загружаются уникальными маркерами;
 *   3) после возврата сверяем: dst-регистр = эталон железа,
 *      флаги = эталон (ZF/CF/PF/AF/SF/OF), ВСЕ прочие регистры =
 *      маркеры (сохранность), rsp не тронут.
 *
 * B-2058: + кейсы E9-трамплинов CPUID (спуф-маски против ЖЕЛЕЗА —
 * кодировки масок листа 1/7/0x80000001, включая L81 «and edx,imm32»
 * и RAW-проход EBX), RAW-трамплина (честный cpuid, PASS_TNP_CPUID_
 * RAW_RVA) и xgetbv-трамплина (XCR0 = железу, сохранность rcx,
 * PASS_TNP_XGETBV_RVA). Валидатор НЕ зовёт tnp_stub_set_main_base —
 * значения env-списков трактуются как АБСОЛЮТНЫЕ адреса слотов.
 *
 * Сборка: gcc -O2 -no-pie -msse4.2 -mpopcnt -mlzcnt -I src \
 *         stub_validate.c stub_call.S src/tnp_core.c src/tnp_stub.c \
 *         -lm -lpthread
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <setjmp.h>
#include <unistd.h>
#include <sys/mman.h>
#include "tnp_core.h"
#include "tnp_stub.h"

#define PAGE 4096
#define SLOTREGION (1u << 20)   /* 64К слотов на все комбинации */
static uint8_t *codepage;       /* страница слотов: [insn][ret] */
static uint8_t *pool_mem;
static size_t   slot_use;

uint64_t g_flags_out __attribute__((visibility("default")));
extern void stub_call(void *entry, const uint64_t *in, uint64_t *out);

/* ── ОС-адаптер для теста ── */
static void *t_pool_alloc(tnp_os_t *os, size_t size, uintptr_t near_to)
{
    (void)os; (void)size; (void)near_to;
    return pool_mem;
}
static int t_writable(tnp_os_t *os, void *addr, size_t len, int on)
{
    (void)os; (void)addr; (void)len; (void)on;
    return 1;
}
static void t_flush(tnp_os_t *os, void *addr, size_t len) { (void)os;(void)addr;(void)len; }
static int t_verify(tnp_os_t *os, uintptr_t addr)
{
    (void)os;
    return addr >= (uintptr_t)codepage &&
           addr <  (uintptr_t)codepage + SLOTREGION;
}
static void t_lock(tnp_os_t *os)   { (void)os; }
static void t_unlock(tnp_os_t *os) { (void)os; }
static uint64_t t_now(tnp_os_t *os) { (void)os; return 0; }

/* ── эталоны на железе ── */
static uint32_t hw_tz32(uint32_t x, uint64_t *fl)
{ uint32_t r; __asm__ volatile("tzcnt %2,%0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x)); return r; }
static uint64_t hw_tz64(uint64_t x, uint64_t *fl)
{ uint64_t r; __asm__ volatile("tzcnt %2,%0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x)); return r; }
static uint32_t hw_lz32(uint32_t x, uint64_t *fl)
{ uint32_t r; __asm__ volatile("lzcnt %2,%0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x)); return r; }
static uint64_t hw_lz64(uint64_t x, uint64_t *fl)
{ uint64_t r; __asm__ volatile("lzcnt %2,%0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x)); return r; }
static uint32_t hw_pop32(uint32_t x, uint64_t *fl)
{ uint32_t r; __asm__ volatile("popcnt %2,%0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x)); return r; }
static uint64_t hw_pop64(uint64_t x, uint64_t *fl)
{ uint64_t r; __asm__ volatile("popcnt %2,%0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x)); return r; }

/* байты reg,reg-формы (REX при size64 или расширенных реграх) */
static int enc(uint8_t *buf, int form, int dst, int src, int size)
{
    int n = 0;
    int need_rex = (size == 8) || dst >= 8 || src >= 8;
    buf[n++] = 0xF3;                           /* popcnt/tzcnt/lzcnt */
    if (need_rex)
        buf[n++] = (uint8_t)(0x40 | (size == 8 ? 8 : 0) |
                             (dst >= 8 ? 4 : 0) | (src >= 8 ? 1 : 0));
    buf[n++] = 0x0F;
    buf[n++] = (form == 2) ? 0xB8 : (form == 4 ? 0xBD : 0xBC);
    buf[n++] = (uint8_t)(0xC0 | ((dst & 7) << 3) | (src & 7));
    return n;
}

/* ── B-2058: щуп OSXSAVE (легален ли xgetbv на хосте) ── */
static sigjmp_buf g_xg_jmp;
static volatile int g_xg_armed;
static void xg_sigill(int sig, siginfo_t *si, void *uc)
{
    (void)sig; (void)si; (void)uc;
    if (g_xg_armed) {
        g_xg_armed = 0;
        siglongjmp(g_xg_jmp, 1);
    }
    _exit(3);
}
static int xg_osxsave_probe(void)
{
    struct sigaction sa, so;
    memset(&sa, 0, sizeof(sa));
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sa.sa_sigaction = xg_sigill;
    sigemptyset(&sa.sa_mask);
    if (sigsetjmp(g_xg_jmp, 1) == 0) {
        sigaction(SIGILL, &sa, &so);
        g_xg_armed = 1;
        __asm__ volatile("xor %%ecx, %%ecx\n\t xgetbv"
                         : : : "rax", "rdx", "rcx");
        g_xg_armed = 0;
        sigaction(SIGILL, &so, NULL);
        return 1;
    }
    g_xg_armed = 0;
    sigaction(SIGILL, &so, NULL);
    return 0;
}

int main(void)
{
    codepage = mmap(NULL, SLOTREGION, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    pool_mem = mmap(NULL, 4u << 20, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (codepage == MAP_FAILED || pool_mem == MAP_FAILED) { perror("mmap"); return 2; }

    tnp_os_t os; memset(&os, 0, sizeof(os));
    os.pool_alloc = t_pool_alloc;
    os.code_writable = t_writable;
    os.flush_icache = t_flush;
    os.verify_start = t_verify;
    os.lock = t_lock; os.unlock = t_unlock;
    os.now_ms = t_now; os.log = NULL;
    tnp_cfg_t cfg; memset(&cfg, 0, sizeof(cfg));
    cfg.eager_all = 1; cfg.patch_thresh = 1; cfg.stub_native = 1;
    tnp_core_init(&os, &cfg);

    const uint64_t srcs[] = { 0, 1, 0x20, 0xFFFFFFFFull, 0x80000000ull,
                              0xABCDEF01ull, 0xDEADBEEFCAFEBABEull,
                              0x8000000000000000ull };
    int nfail = 0, ntest = 0, nskip = 0;
    const char *fnames[] = { "?", "?", "POPCNT", "TZCNT", "LZCNT" };

    for (int form = 2; form <= 4; form++) {
      for (int size = 4; size <= 8; size += 4) {
        for (int dst = 0; dst < 16; dst++) {
          if (dst == 4) continue;
          for (int src = 0; src < 16; src++) {
            if (src == 4) continue;
            uint8_t *slot = codepage + slot_use;
            if (slot_use + 16 > SLOTREGION) { printf("регион слотов кончился\n"); goto done; }
            slot_use += 16;
            memset(slot, 0x90, 16);
            uint8_t insn[8];
            int len = enc(insn, form, dst, src, size);
            memcpy(slot, insn, (size_t)len);
            slot[len] = 0xC3;                 /* ret после инструкции */

            tnp_insn d;
            if (!tnp_decode(slot, (uintptr_t)slot, &d)) {
                printf("[FAIL] decode: %s dst=%d src=%d size=%d\n",
                       fnames[form], dst, src, size);
                nfail++; continue;
            }
            tnp_site *s = tnp_site_register((uintptr_t)slot, &d);
            if (!s) { printf("[FAIL] register\n"); nfail++; continue; }
            if (!tnp_patch_site((uintptr_t)slot)) {
                nskip++;                      /* len<5: ud2/C-путь */
                continue;
            }
            if (s->patch_kind != TNP_PK_JMP) {
                printf("[FAIL] не JMP-латка (%d): %s dst=%d src=%d size=%d\n",
                       s->patch_kind, fnames[form], dst, src, size);
                nfail++; continue;
            }

            for (unsigned iv = 0; iv < sizeof(srcs) / sizeof(srcs[0]); iv++) {
                uint64_t sv = srcs[iv];
                if (size == 4) sv &= 0xFFFFFFFFull;
                uint64_t in[16], out[16];
                for (int i = 0; i < 16; i++) in[i] = 0x5100ull + (uint64_t)i;
                in[src] = sv;
                uint64_t fl_hw = 0, want;
                if (form == 3) want = (size == 4)
                    ? hw_tz32((uint32_t)sv, &fl_hw) : hw_tz64(sv, &fl_hw);
                else if (form == 4) want = (size == 4)
                    ? hw_lz32((uint32_t)sv, &fl_hw) : hw_lz64(sv, &fl_hw);
                else want = (size == 4)
                    ? hw_pop32((uint32_t)sv, &fl_hw) : hw_pop64(sv, &fl_hw);
                if (size == 4) want &= 0xFFFFFFFFull;

                memset(out, 0, sizeof(out));
                g_flags_out = 0;
                stub_call(slot, in, out);
                ntest++;

                uint64_t got = out[dst];
                if (got != want) {
                    printf("[FAIL] %s dst=r%d src=r%d size=%d sv=%llx: "
                           "результат %llx, ожидалось %llx\n",
                           fnames[form], dst, src, size,
                           (unsigned long long)sv,
                           (unsigned long long)got,
                           (unsigned long long)want);
                    nfail++;
                }
                uint64_t fl = g_flags_out;
                #define FBIT(v, b) (((v) >> (b)) & 1)
                if (FBIT(fl,6) != FBIT(fl_hw,6) || FBIT(fl,0) != FBIT(fl_hw,0) ||
                    FBIT(fl,2) != FBIT(fl_hw,2) || FBIT(fl,4) != FBIT(fl_hw,4) ||
                    FBIT(fl,7) != FBIT(fl_hw,7) || FBIT(fl,11) != FBIT(fl_hw,11)) {
                    printf("[FAIL] %s dst=r%d src=r%d size=%d sv=%llx: флаги "
                           "hw=%llx стаб=%llx\n",
                           fnames[form], dst, src, size,
                           (unsigned long long)sv,
                           (unsigned long long)fl_hw,
                           (unsigned long long)fl);
                    nfail++;
                }
                for (int i = 0; i < 16; i++) {
                    if (i == dst || i == 4) continue;  /* dst изменён; rsp не сохраняем */
                    if (out[i] != in[i]) {
                        printf("[FAIL] %s dst=r%d src=r%d size=%d sv=%llx: "
                               "ПОРЧА r%d: %llx вместо %llx\n",
                               fnames[form], dst, src, size,
                               (unsigned long long)sv, i,
                               (unsigned long long)out[i],
                               (unsigned long long)in[i]);
                        nfail++;
                    }
                }
                if (nfail > 40) { printf("...слишком много ошибок, стоп\n"); goto done; }
            }
          }
        }
      }
    }
done:
    /* ────────────────────────────────────────────────────────────
     * B-2058: кейсы E9-трамплинов CPUID (спуф-маски против ЖЕЛЕЗА),
     * RAW-трамплина (честный cpuid) и xgetbv-трамплина (XCR0 = железу,
     * регрессия: прежний кадр push/pop rax/rdx вокруг xgetbv УНИЧТОЖАЛ
     * XCR0). Слоты — в той же codepage; валидатор не зовёт
     * tnp_stub_set_main_base → значения env-списков трактуются как
     * АБСОЛЮТНЫЕ адреса слотов. Сопоставление out[]: 0=rax 1=rcx 2=rdx
     * 3=rbx 5=rbp 6=rsi 7=rdi 8..15=r8..r15 (см. stub_call.S).
     * ──────────────────────────────────────────────────────── */
    {
        /* слот RAW: cpuid; mov eax,ecx; nop; ret — окно 2+2+3=7 */
        uint8_t *raw_slot = codepage + slot_use;
        slot_use += 16;
        static const uint8_t raw_insn[] = { 0x0F, 0xA2, 0x89, 0xC8,
                                            0x0F, 0x1F, 0x00, 0xC3 };
        memcpy(raw_slot, raw_insn, sizeof(raw_insn));
        char envraw[64];
        snprintf(envraw, sizeof(envraw), "%llx",
                 (unsigned long long)(uintptr_t)raw_slot);
        setenv("PASS_TNP_CPUID_RAW_RVA", envraw, 1);

        tnp_insn d;
        if (!tnp_decode(raw_slot, (uintptr_t)raw_slot, &d)) {
            printf("[FAIL] E9-RAW: decode cpuid\n"); nfail++;
        } else {
            tnp_site *s = tnp_site_register((uintptr_t)raw_slot, &d);
            if (!s || !tnp_patch_site((uintptr_t)raw_slot) ||
                s->patch_kind != TNP_PK_JMP || raw_slot[0] != 0xE9) {
                printf("[FAIL] E9-RAW: сайт не залатан E9\n"); nfail++;
            } else {
                /* прогон по листам: ВСЕ выходы = честному железу */
                static const uint32_t leaves[] = { 0, 1, 7, 0x80000001u, 0x16 };
                int rawbad = 0;
                for (unsigned li = 0; li < sizeof(leaves)/sizeof(leaves[0]); li++) {
                    uint32_t leaf = leaves[li], sub = 0;
                    uint32_t ha, hb, hc, hd;
                    __asm__ volatile("cpuid"
                                     : "=a"(ha), "=b"(hb), "=c"(hc), "=d"(hd)
                                     : "a"(leaf), "c"(sub));
                    uint64_t in[16], out[16];
                    for (int i = 0; i < 16; i++) in[i] = 0x5100ull + (uint64_t)i;
                    in[0] = leaf; in[1] = sub;
                    memset(out, 0, sizeof(out));
                    stub_call(raw_slot, in, out);
                    ntest++;
                    if ((uint32_t)out[0] != hc || (uint32_t)out[1] != hc ||
                        (uint32_t)out[2] != hd || (uint32_t)out[3] != hb) {
                        printf("[FAIL] E9-RAW leaf=%08x: rax=%08x/%08x rcx=%08x/%08x "
                               "rdx=%08x/%08x rbx=%08x/%08x\n", leaf,
                               (uint32_t)out[0], hc, (uint32_t)out[1], hc,
                               (uint32_t)out[2], hd, (uint32_t)out[3], hb);
                        rawbad++;
                    }
                    for (int i = 5; i < 16; i++) {   /* rbp..r15 — маркеры */
                        if (out[i] != in[i]) {
                            printf("[FAIL] E9-RAW leaf=%08x: ПОРЧА r%d: %llx != %llx\n",
                                   leaf, i, (unsigned long long)out[i],
                                   (unsigned long long)in[i]);
                            rawbad++;
                        }
                    }
                }
                if (!rawbad) printf("[OK]   E9-RAW-трамплин: честный cpuid + релок "
                                    "mov eax,ecx (5 листов против железа)\n");
                else nfail += rawbad;
            }
        }
    }
    {
        /* слот СПУФ: тот же шаблон, НЕ в RAW-списке → маски.
         * Кейсы: L81 0x80000001 (and edx,imm32=0x0000FFFF; ECX|=LZCNT-бит;
         * EBX RAW-проход), leaf 1 (ECX=(honest&KEEP)|EMU; EDX RAW),
         * leaf 7 sub0 (нули). */
        uint8_t *sf_slot = codepage + slot_use;
        slot_use += 16;
        static const uint8_t sf_insn[] = { 0x0F, 0xA2, 0x89, 0xC8,
                                           0x0F, 0x1F, 0x00, 0xC3 };
        memcpy(sf_slot, sf_insn, sizeof(sf_insn));
        tnp_insn d;
        if (!tnp_decode(sf_slot, (uintptr_t)sf_slot, &d)) {
            printf("[FAIL] E9-спуф: decode cpuid\n"); nfail++;
        } else {
            tnp_site *s = tnp_site_register((uintptr_t)sf_slot, &d);
            if (!s || !tnp_patch_site((uintptr_t)sf_slot) ||
                s->patch_kind != TNP_PK_JMP) {
                printf("[FAIL] E9-спуф: сайт не залатан E9\n"); nfail++;
            } else {
                int sfbad = 0;
                /* ── L81: 0x80000001 — кодировка and edx,imm32 ── */
                {
                    uint32_t ha, hb, hc, hd;
                    __asm__ volatile("cpuid"
                                     : "=a"(ha), "=b"(hb), "=c"(hc), "=d"(hd)
                                     : "a"(0x80000001u), "c"(0));
                    uint64_t in[16], out[16];
                    for (int i = 0; i < 16; i++) in[i] = 0x5100ull + (uint64_t)i;
                    in[0] = 0x80000001u; in[1] = 0;
                    memset(out, 0, sizeof(out));
                    stub_call(sf_slot, in, out);
                    ntest++;
                    uint32_t want_ecx = (hc & 0xFFFFFFDFu) | 0x20u;
                    uint32_t want_edx = hd & 0x0000FFFFu;
                    if ((uint32_t)out[0] != want_ecx || (uint32_t)out[1] != want_ecx ||
                        (uint32_t)out[2] != want_edx || (uint32_t)out[3] != hb) {
                        printf("[FAIL] L81 (and edx,imm32): rax=%08x/%08x rcx=%08x/%08x "
                               "rdx=%08x/%08x rbx=%08x/%08x(RAW)\n",
                               (uint32_t)out[0], want_ecx, (uint32_t)out[1], want_ecx,
                               (uint32_t)out[2], want_edx, (uint32_t)out[3], hb);
                        sfbad++;
                    }
                }
                /* ── leaf 1: ECX = (honest & KEEP) | EMU ── */
                {
                    uint32_t ha, hb, hc, hd;
                    __asm__ volatile("cpuid"
                                     : "=a"(ha), "=b"(hb), "=c"(hc), "=d"(hd)
                                     : "a"(1), "c"(0));
                    uint64_t in[16], out[16];
                    for (int i = 0; i < 16; i++) in[i] = 0x5100ull + (uint64_t)i;
                    in[0] = 1; in[1] = 0;
                    memset(out, 0, sizeof(out));
                    stub_call(sf_slot, in, out);
                    ntest++;
                    uint32_t want_ecx = (hc & 0x0000E3FDu) |
                                        ((1u<<1)|(1u<<19)|(1u<<20)|(1u<<22)|
                                         (1u<<23)|(1u<<25));
                    if ((uint32_t)out[0] != want_ecx || (uint32_t)out[1] != want_ecx ||
                        (uint32_t)out[2] != hd || (uint32_t)out[3] != hb) {
                        printf("[FAIL] leaf1-маска: rax=%08x/%08x rcx=%08x/%08x "
                               "rdx=%08x/%08x rbx=%08x/%08x\n",
                               (uint32_t)out[0], want_ecx, (uint32_t)out[1], want_ecx,
                               (uint32_t)out[2], hd, (uint32_t)out[3], hb);
                        sfbad++;
                    }
                }
                /* ── leaf 7 sub0: нули (лист 7 есть на хосте) ── */
                {
                    uint32_t ha, hb, hc, hd, maxleaf = 0;
                    __asm__ volatile("cpuid"
                                     : "=a"(maxleaf), "=b"(hb), "=c"(hc), "=d"(hd)
                                     : "a"(0), "c"(0));
                    if (maxleaf >= 7) {
                        uint64_t in[16], out[16];
                        for (int i = 0; i < 16; i++) in[i] = 0x5100ull + (uint64_t)i;
                        in[0] = 7; in[1] = 0;
                        memset(out, 0, sizeof(out));
                        stub_call(sf_slot, in, out);
                        ntest++;
                        if ((uint32_t)out[0] != 0 || (uint32_t)out[1] != 0 ||
                            (uint32_t)out[2] != 0 || (uint32_t)out[3] != 0) {
                            printf("[FAIL] leaf7-sub0 нули: rax=%08x rcx=%08x rdx=%08x rbx=%08x\n",
                                   (uint32_t)out[0], (uint32_t)out[1],
                                   (uint32_t)out[2], (uint32_t)out[3]);
                            sfbad++;
                        }
                    }
                }
                if (!sfbad) printf("[OK]   E9-спуф-трамплин: маски leaf1/leaf7-sub0/L81 "
                                   "(and edx,imm32; EBX/EDX RAW) против железа\n");
                else nfail += sfbad;
            }
        }
    }
    {
        /* слот XGETBV: 0F 01 D0; shl rdx,0x20 (релок в трамплин); ret.
         * PASS_TNP_XGETBV_RVA = абсолютный адрес. Проверяем:
         * rax = XCR0.lo; rdx = XCR0.hi<<32 (релоцированный shl обязан
         * работать на ЖИВОМ XCR0-выходе — прежний кадр терял его);
         * rcx = 0 (восстановлен), rbp..r15 — маркеры. Без OSXSAVE
         * (qemu-Nehalem) — SKIP. */
        int xg_have = 0;
        xg_have = xg_osxsave_probe();
        if (!xg_have) {
            printf("[SKIP] xgetbv-трамплин: OSXSAVE на хосте нет "
                   "(qemu-Nehalem) — сайт не исполняется\n");
            nskip++;
        } else {
            uint8_t *xg_slot = codepage + slot_use;
            slot_use += 16;
            static const uint8_t xg_insn[] = { 0x0F, 0x01, 0xD0, 0x48, 0xC1,
                                               0xE2, 0x20, 0xC3 };
            memcpy(xg_slot, xg_insn, sizeof(xg_insn));
            char envxg[64];
            snprintf(envxg, sizeof(envxg), "%llx",
                     (unsigned long long)(uintptr_t)xg_slot);
            setenv("PASS_TNP_XGETBV_RVA", envxg, 1);
            tnp_insn d;
            if (!tnp_decode(xg_slot, (uintptr_t)xg_slot, &d)) {
                printf("[FAIL] xgetbv: decode\n"); nfail++;
            } else {
                tnp_site *s = tnp_site_register((uintptr_t)xg_slot, &d);
                if (!s) { printf("[FAIL] xgetbv: register\n"); nfail++; }
                else {
                    tnp_patch_site((uintptr_t)xg_slot);
                    if (s->patch_kind != TNP_PK_JMP || xg_slot[0] != 0xE9) {
                        printf("[FAIL] xgetbv: сайт не залатан E9 (kind=%d байт=%02x)\n",
                               s->patch_kind, xg_slot[0]);
                        nfail++;
                    } else {
                        uint32_t ref_lo = 0, ref_hi = 0;
                        __asm__ volatile("xor %%ecx, %%ecx\n\t xgetbv"
                                         : "=a"(ref_lo), "=d"(ref_hi) :: "cc");
                        uint64_t in[16], out[16];
                        for (int i = 0; i < 16; i++) in[i] = 0x5100ull + (uint64_t)i;
                        in[1] = 0;                    /* ecx = XCR#0 */
                        memset(out, 0, sizeof(out));
                        stub_call(xg_slot, in, out);
                        ntest++;
                        int xb = 0;
                        if (out[0] != ref_lo) {
                            printf("[FAIL] xgetbv: rax=%llx, XCR0.lo=%08x\n",
                                   (unsigned long long)out[0], ref_lo); xb++;
                        }
                        if (out[2] != ((uint64_t)ref_hi << 32)) {
                            printf("[FAIL] xgetbv: rdx=%llx, ожидалось XCR0.hi<<32=%llx "
                                   "(релоцированный shl на живом XCR0)\n",
                                   (unsigned long long)out[2],
                                   (unsigned long long)((uint64_t)ref_hi << 32)); xb++;
                        }
                        if (out[1] != 0) {
                            printf("[FAIL] xgetbv: rcx=%llx (трамплин обязан восстанавливать)\n",
                                   (unsigned long long)out[1]); xb++;
                        }
                        for (int i = 5; i < 16; i++) {
                            if (out[i] != in[i]) {
                                printf("[FAIL] xgetbv: ПОРЧА r%d: %llx != %llx\n",
                                       i, (unsigned long long)out[i],
                                       (unsigned long long)in[i]); xb++;
                            }
                        }
                        if (!xb) printf("[OK]   xgetbv-трамплин: XCR0 (rax=lo, rdx=hi<<32 "
                                        "через релок shl), rcx восстановлен, GPR целы\n");
                        else nfail += xb;
                    }
                }
            }
        }
    }

    printf("итог: тестов=%d (пропущено len<5/OSXSAVE: %d) FAIL=%d — %s\n",
           ntest, nskip, nfail,
           nfail ? "НАТНЫЕ СТАБЫ БАГИ" : "стабы корректны");
    return nfail != 0;
}
