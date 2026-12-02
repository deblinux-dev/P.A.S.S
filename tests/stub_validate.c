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
 * Сборка: gcc -O2 -no-pie -msse4.2 -mpopcnt -mlzcnt -I src \
 *         stub_validate.c stub_call.S src/tnp_core.c src/tnp_stub.c \
 *         -lm -lpthread
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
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
    printf("итог: тестов=%d (пропущено len<5: %d) FAIL=%d — %s\n",
           ntest, nskip, nfail,
           nfail ? "НАТНЫЕ СТАБЫ БАГИ" : "стабы корректны");
    return nfail != 0;
}
