/* ============================================================
 * tests/tnp_e2e.c — E2E режим TNP (нативно vs под ригом).
 * ------------------------------------------------------------
 * Запуск:  ./tnp_e2e native|tnp
 * Каждая функция вызывает форму несколько раз (первый вызов —
 * ловушка, затем латание, затем стаб; результат обязан совпасть),
 * печатает результат и флаги. ud2-проба приложения (как Zig/bun)
 * обязана работать и под ригом (цепочка обработчиков).
 * Вывод native и tnp прогонов обязан совпадать байт-в-байт
 * (кроме строк cpuid-spoof/cpuid-matrix/jit-cpuid, есть только
 * в режиме tnp; jit-cpuid — B-2052, см. ниже).
 *
 * Сборка: gcc -O2 -msse4.2 -mpopcnt -mlzcnt -maes -mpclmul ...
 * ============================================================ */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <signal.h>
#include <dlfcn.h>
#include <sys/ucontext.h>
#include <sys/mman.h>
#include <wmmintrin.h>
#include <nmmintrin.h>
#include <immintrin.h>

static uint64_t fl_save;
#define FL() ({ uint64_t f; __asm__ volatile("pushfq\n popq %0" : "=r"(f) :: "cc"); f; })

/* ── счётные: результат и флаги одним блоком (детерминированно) ── */
static uint64_t f_popcnt64(uint64_t x, uint64_t *fl)
{ uint64_t r; __asm__ volatile("popcnt %2, %0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x) : "cc"); return r; }
static uint32_t f_popcnt32(uint32_t x, uint64_t *fl)
{ uint32_t r; __asm__ volatile("popcnt %2, %0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x) : "cc"); return r; }
static uint32_t f_popcnt16(uint16_t x, uint64_t *fl)
{ uint16_t r; __asm__ volatile("popcnt %w2, %w0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x) : "cc"); return r; }
static uint64_t f_tzcnt64(uint64_t x, uint64_t *fl)
{ uint64_t r; __asm__ volatile("tzcnt %2, %0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x) : "cc"); return r; }
static uint32_t f_tzcnt32(uint32_t x, uint64_t *fl)
{ uint32_t r; __asm__ volatile("tzcnt %2, %0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x) : "cc"); return r; }
static uint64_t f_lzcnt64(uint64_t x, uint64_t *fl)
{ uint64_t r; __asm__ volatile("lzcnt %2, %0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x) : "cc"); return r; }
static uint32_t f_lzcnt32(uint32_t x, uint64_t *fl)
{ uint32_t r; __asm__ volatile("lzcnt %2, %0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x) : "cc"); return r; }
static uint64_t f_popcnt_r10(uint64_t x, uint64_t *fl)
{ uint64_t r; __asm__ volatile("popcnt %2, %0\n pushfq\n popq %1"
    : "=r"(r), "=m"(*fl) : "r"(x) : "cc"); return r; }

/* ── movbe ── */
static uint64_t f_movbe_ld(uint64_t *p)
{ uint64_t r; __asm__ volatile("movbe (%1), %0" : "=r"(r) : "r"(p)); return r; }
static void f_movbe_st(uint64_t *p, uint64_t v)
{ __asm__ volatile("movbe %0, (%1)" :: "r"(v), "r"(p) : "memory"); }
static uint32_t f_movbe_ld32(uint32_t *p)
{ uint32_t r; __asm__ volatile("movbe (%1), %0" : "=r"(r) : "r"(p)); return r; }

/* ── crc32 ── */
static uint32_t f_crc8(uint32_t c, uint8_t b)
{ __asm__ volatile("crc32b %1, %0" : "+r"(c) : "r"(b) : "cc"); return c; }
static uint32_t f_crc16(uint32_t c, uint16_t b)
{ __asm__ volatile("crc32w %1, %0" : "+r"(c) : "r"(b) : "cc"); return c; }
static uint32_t f_crc32(uint32_t c, uint32_t b)
{ __asm__ volatile("crc32l %1, %0" : "+r"(c) : "r"(b) : "cc"); return c; }
static uint64_t f_crc64(uint64_t c, uint64_t b)
{ __asm__ volatile("crc32q %1, %0" : "+r"(c) : "r"(b) : "cc"); return c; }
static uint32_t f_crc32m(uint32_t c, uint32_t *p)
{ __asm__ volatile("crc32l (%1), %0" : "+r"(c) : "r"(p) : "cc"); return c; }

/* ── строковые SSE4.2 ── */
static int f_istri_ea_lsb(const char *a, const char *b)   /* equal-any, LSB */
{
    __m128i x = _mm_loadu_si128((const __m128i *)a);
    __m128i y = _mm_loadu_si128((const __m128i *)b);
    return _mm_cmpestri(x, 16, y, 16, 0x0A);
}
static int f_istri_ee_msb(const char *a, const char *b)   /* equal-each, MSB */
{
    __m128i x = _mm_loadu_si128((const __m128i *)a);
    __m128i y = _mm_loadu_si128((const __m128i *)b);
    return _mm_cmpestri(x, 16, y, 16, 0x4A);
}
static unsigned f_istrm(const char *a, const char *b)     /* equal-any bitmask */
{
    __m128i x = _mm_loadu_si128((const __m128i *)a);
    __m128i y = _mm_loadu_si128((const __m128i *)b);
    __m128i r = _mm_cmpestrm(x, 16, y, 16, 0x00);
    return (unsigned)_mm_cvtsi128_si32(r);
}
static int f_istri_ordered(const char *a, const char *b)  /* substr search */
{
    __m128i x = _mm_loadu_si128((const __m128i *)a);
    __m128i y = _mm_loadu_si128((const __m128i *)b);
    return _mm_cmpistri(x, y, 0x0C);
}
static unsigned f_istrm_mask(const char *a, const char *b)
{
    __m128i x = _mm_loadu_si128((const __m128i *)a);
    __m128i y = _mm_loadu_si128((const __m128i *)b);
    __m128i r = _mm_cmpistrm(x, y, 0x12);
    return (unsigned)_mm_cvtsi128_si32(r);
}
/* asm-обёртки со снятием флагов (интринсики флаги не отдают) */
static int f_istri_fl(const char *a, const char *b, uint64_t *fl)
{
    int r;
    __asm__ volatile(
        "movdqu (%2), %%xmm0\n movdqu (%3), %%xmm1\n"
        "pcmpistri $0x0a, %%xmm1, %%xmm0\n"
        "pushfq\n popq %1\n"
        : "=c"(r), "=r"(*fl)
        : "r"(a), "r"(b)
        : "xmm0", "xmm1", "cc");
    return r;
}

/* ── AES/PCLMUL ── */
static void f_aesenc(unsigned char *io, const unsigned char *k)
{
    __m128i x = _mm_loadu_si128((const __m128i *)io);
    __m128i y = _mm_loadu_si128((const __m128i *)k);
    x = _mm_aesenc_si128(x, y);
    _mm_storeu_si128((__m128i *)io, x);
}
static void f_aesdec(unsigned char *io, const unsigned char *k)
{
    __m128i x = _mm_loadu_si128((const __m128i *)io);
    __m128i y = _mm_loadu_si128((const __m128i *)k);
    x = _mm_aesdec_si128(x, y);
    _mm_storeu_si128((__m128i *)io, x);
}
static void f_aeskeygen(unsigned char *io, unsigned char *out)
{
    __m128i x = _mm_loadu_si128((const __m128i *)io);
    x = _mm_aeskeygenassist_si128(x, 3);
    _mm_storeu_si128((__m128i *)out, x);
}
static void f_pclmul(const unsigned char *a, const unsigned char *b,
                     unsigned char *out)
{
    __m128i x = _mm_loadu_si128((const __m128i *)a);
    __m128i y = _mm_loadu_si128((const __m128i *)b);
    x = _mm_clmulepi64_si128(x, y, 0x10);
    _mm_storeu_si128((__m128i *)out, x);
}

/* ── ud2-проба приложения (как Zig/bun): свой SIGILL-обработчик ── */
static volatile int ud2_hits = 0;
static void ud2_handler(int sig, siginfo_t *si, void *uc)
{
    (void)sig; (void)si;
    ucontext_t *u = (ucontext_t *)uc;
    u->uc_mcontext.gregs[REG_RIP] += 2;   /* скипнуть ud2 */
    ud2_hits++;
}
static void probe_ud2(void)
{
    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = ud2_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGILL, &sa, &old);
    __asm__ volatile("ud2");
    sigaction(SIGILL, &old, NULL);
    printf("ud2-probe hits=%d\n", ud2_hits);
}

/* ── B-2052: CPUID в JIT-памяти (mmap+exec) — механическая проверка
 * гипотезы B-2051 «честный CPUID вне образа → смешанный
 * feature-профиль».
 *
 * ВАЖНО: массив НЕ const — иначе gcc инлайнит байты иммедиантами
 * movabs в .text, и пара 0F A2 внутри иммедиата становится
 * ложным сайтом eager-скана ОБРАЗА (класс B-2044: verify-walk
 * может выйти точно на байт иммедиата) → ud2 в исходнике копии.
 * Неконстантный массив живёт в .data (не exec-сегмент) — скан
 * образа его не видит; JIT-регион патчится ТОЛЬКО через SCAN_JIT.
 * volatile обязателен: gcc -O2 инлайнит в .text иммедиаты даже
 * НЕконстантных статик-массивов с известным инициализатором.     */
static volatile uint8_t jit_code[] = {
    0x53,                           /* push %rbx                     */
    0xB8, 0x01, 0x00, 0x00, 0x00,   /* mov  $1, %eax   (leaf 1)      */
    0x31, 0xC9,                     /* xor  %ecx, %ecx (subleaf 0)   */
    0x0F, 0xA2,                     /* cpuid                         */
    0x89, 0xC8,                     /* mov  %ecx, %eax               */
    0x5B,                           /* pop  %rbx                     */
    0xC3                            /* ret                           */
};
typedef uint32_t (*jitfn_t)(void);
static uint8_t *jit_buf2;           /* RWX-буфер для jit2 (см. main) */

/* jit1 — ПРАВИЛЬНЫЙ JIT-паттерн: mmap RW → запись кода →
 *   mprotect(RW→RX) → вызов ДО первых CPUID-ловушек образа.
 *   Под SCAN_JIT патчится mprotect-интерпозицией ДО первого
 *   исполнения (аналог IAT-хука VirtualProtect Windows-shell).
 * jit2 — RWX-коммит: буфер создаётся ПУСТЫМ заранее (mmap-скан
 *   вхолостую — как VirtualAlloc EXECUTE_READWRITE), код
 *   дописывается сразу, вызов ПОСЛЕ ловушек образа.
 *   B-2055: с E9-трамплином (B-2053) CPUID-ловушек на дефолтном
 *   пути НЕТ вовсе → триггер «trap-rescan» мёртв; RWX-регионы
 *   с записью после коммита латает ТИК HANGWATCH (200мс риг /
 *   1с Windows). Поэтому перед вызовом — пауза ≥ тик: тест
 *   проверяет, что тик-скан залатал регион до исполнения.    */

#include <unistd.h>

typedef void (*helperfn_t)(uint32_t, uint32_t, uint32_t *);

static void jit_section(helperfn_t helper)
{
    uint8_t *b1 = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t c1 = 0xFFFFFFFFu;
    if (b1 != MAP_FAILED) {
        for (unsigned i = 0; i < sizeof(jit_code); i++)
            b1[i] = jit_code[i];                 /* volatile-источник */
        mprotect(b1, 4096, PROT_READ | PROT_EXEC);   /* RW→RX */
        c1 = ((jitfn_t)b1)();
    }
    /* jit2: RWX-коммит ПУСТЫМ, код пишем сразу (ловушек ещё не было
     * — патчить его сможет только trap-rescan при первых ловушках) */
    jit_buf2 = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (jit_buf2 != MAP_FAILED)
        for (unsigned i = 0; i < sizeof(jit_code); i++)
            jit_buf2[i] = jit_code[i];
    int ok1 = -1;
    if (helper != NULL) {
        uint32_t out[4];
        helper(1, 0, out);
        ok1 = (c1 == out[2]);        /* эталон = СПУФ (leaf 1 ECX)    */
    }
    printf("jit-cpuid1: c=%08x ok=%d\n", c1, ok1);
}

static void jit_section2(helperfn_t helper)
{
    /* B-2055: пауза ≥ тик HANGWATCH — на E9-путь ловушек нет, регион
     * латает тик-скан; без паузыjit2 исполнялся бы ДО латания */
    usleep(400 * 1000);
    uint32_t c2 = 0xFFFFFFFFu;
    if (jit_buf2 != MAP_FAILED)
        c2 = ((jitfn_t)jit_buf2)();
    int ok2 = -1;
    if (helper != NULL) {
        uint32_t out[4];
        helper(1, 0, out);
        ok2 = (c2 == out[2]);
    }
    printf("jit-cpuid2: c=%08x ok=%d\n", c2, ok2);
}

static void hx(const unsigned char *p, int n, char *out)
{
    for (int i = 0; i < n; i++) sprintf(out + i * 2, "%02x", p[i]);
    out[n * 2] = 0;
}

static void segv_handler(int sig, siginfo_t *si, void *uc)
{
    ucontext_t *u = (ucontext_t *)uc;
    fprintf(stderr, "SIGSEGV addr=%p rip=%llx\n", si->si_addr,
            (unsigned long long)u->uc_mcontext.gregs[REG_RIP]);
    _exit(9);
}

int main(int argc, char **argv)
{
    int tnp_mode = (argc > 1 && strcmp(argv[1], "tnp") == 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = segv_handler;
        sa.sa_flags = SA_SIGINFO;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGSEGV, &sa, NULL);
        sigaction(SIGBUS, &sa, NULL);
    }

    const uint64_t ins[] = { 0, 1, 7, 0xFFFFFFFFull, 0x8000000000000001ull,
                             0x00FF00FF00FF00FFull, 0xDEADBEEFCAFEBABEull };
    for (unsigned i = 0; i < sizeof(ins) / sizeof(ins[0]); i++) {
        uint64_t v = ins[i];
        /* первый вызов — ловушка, повторные — стаб (под ригом) */
        uint64_t f1, f2, f3, f4, f5, f6, f7, f8;
        uint64_t r1 = f_popcnt64(v, &f1);
        uint64_t r2 = f_popcnt64(v, &f2);
        uint64_t r3 = f_popcnt64(v, &f3);
        uint64_t a1 = f_popcnt32((uint32_t)v, &f4);
        uint64_t a2 = f_popcnt16((uint16_t)v, &f5);
        uint64_t a3 = f_popcnt_r10(v, &f6);
        uint64_t a4 = f_tzcnt64(v, &f7);
        uint64_t a5 = f_tzcnt32((uint32_t)v, &f8);
        uint64_t a6 = f_lzcnt64(v, &f1);
        uint64_t a7 = f_lzcnt32((uint32_t)v, &f2);
        printf("popcnt64(%016llx)=%llu/%llu/%llu fl=%llx\n",
               (unsigned long long)v, (unsigned long long)r1,
               (unsigned long long)r2, (unsigned long long)r3,
               (unsigned long long)(f3 & 0xDD5));
        printf("popcnt32(%08x)=%llu fl=%llx\n", (uint32_t)v,
               (unsigned long long)a1, (unsigned long long)(f4 & 0xDD5));
        printf("popcnt16(%04x)=%llu fl=%llx\n", (uint16_t)v,
               (unsigned long long)a2, (unsigned long long)(f5 & 0xDD5));
        printf("popcnt_r10(%016llx)=%llu fl=%llx\n", (unsigned long long)v,
               (unsigned long long)a3, (unsigned long long)(f6 & 0xDD5));
        printf("tzcnt64(%016llx)=%llu fl=%llx\n", (unsigned long long)v,
               (unsigned long long)a4, (unsigned long long)(f7 & 0xDD5));
        printf("tzcnt32(%08x)=%llu fl=%llx\n", (uint32_t)v,
               (unsigned long long)a5, (unsigned long long)(f8 & 0xDD5));
        printf("lzcnt64(%016llx)=%llu fl=%llx\n", (unsigned long long)v,
               (unsigned long long)a6, (unsigned long long)(f1 & 0xDD5));
        printf("lzcnt32(%08x)=%llu fl=%llx\n", (uint32_t)v,
               (unsigned long long)a7, (unsigned long long)(f2 & 0xDD5));
    }

    /* movbe */
    uint64_t m = 0x0123456789ABCDEFull;
    uint32_t m32 = 0xCAFEBABEu;
    for (int i = 0; i < 3; i++) {
        printf("movbe_ld(%016llx)=%016llx\n", (unsigned long long)m,
               (unsigned long long)f_movbe_ld(&m));
        uint64_t store = 0xF00DCAFEull + i;
        uint64_t buf = 0;
        f_movbe_st(&buf, store);
        printf("movbe_st(%016llx)=%016llx\n", (unsigned long long)store,
               (unsigned long long)buf);
        printf("movbe_ld32(%08x)=%08x\n", m32, f_movbe_ld32(&m32));
    }

    /* crc32 */
    uint32_t c = 0xFFFFFFFFu;
    const uint8_t bytes[] = { 0x31, 0x32, 0x33, 0x34, 0x61, 0x62, 0x00 };
    for (unsigned i = 0; i < sizeof(bytes); i++) {
        c = f_crc8(c, bytes[i]);
        printf("crc8=%08x\n", c);
        c = f_crc16(c, (uint16_t)(bytes[i] | 0x200));
        printf("crc16=%08x\n", c);
        c = f_crc32(c, (uint32_t)(bytes[i] * 0x01010101u));
        printf("crc32=%08x\n", c);
    }
    uint64_t c64 = f_crc64(0x1234567890ABCDEFul, 0xFEDCBA0987654321ull);
    printf("crc64=%016llx\n", (unsigned long long)c64);
    uint32_t memval = 0xDEADBEEFu;
    printf("crc32m=%08x\n", f_crc32m(0x11223344u, &memval));

    /* строковые */
    const char *sa = "Hello,";
    const char *sb = "Hel";
    const char *sc = "zzz";
    for (int i = 0; i < 3; i++) {
        printf("istri_ea(%s,%s)=%d\n", sa, sb, f_istri_ea_lsb(sa, sb));
        printf("istri_ee(%s,%s)=%d\n", sa, sb, f_istri_ee_msb(sa, sb));
        printf("istrm(%s,%s)=%08x\n", sa, sb, f_istrm(sa, sb));
        printf("istri_ord(%s,%s)=%d\n", sb, sa, f_istri_ordered(sb, sa));
        printf("istrm_mask(%s,%s)=%08x\n", sa, sc, f_istrm_mask(sa, sc));
        uint64_t fl;
        int r = f_istri_fl(sa, sb, &fl);
        printf("istri_fl=%d fl=%llx\n", r, (unsigned long long)(fl & 0xDD5));
    }

    /* AES/PCLMUL */
    unsigned char abuf[16], kbuf[16], obuf[16];
    for (int i = 0; i < 16; i++) { abuf[i] = (unsigned char)(i * 13 + 5); kbuf[i] = (unsigned char)(255 - i * 3); }
    char t1[40], t2[40];
    for (int i = 0; i < 3; i++) {
        f_aesenc(abuf, kbuf); hx(abuf, 16, t1);
        printf("aesenc=%s\n", t1);
        f_aesdec(abuf, kbuf); hx(abuf, 16, t1);
        printf("aesdec=%s\n", t1);
    }
    f_aeskeygen(kbuf, obuf); hx(obuf, 16, t1);
    printf("aeskeygen=%s\n", t1);
    f_pclmul(abuf, kbuf, obuf); hx(obuf, 16, t1);
    printf("pclmul=%s\n", t1);

    /* ud2-проба приложения */
    probe_ud2();

    /* ── B-2052: JIT-cpuid — ДО первых ловушек образа. Эталон
     * (tnp_cpuid_trap_helper = СПУФ) есть только под ригом:
     *   ok=-1 native; ok=0 под ригом без SCAN_JIT (честный JIT —
     *   асимметрия с образом); ok=1 с SCAN_JIT (паритет).       */
    helperfn_t helper = (helperfn_t)dlsym(RTLD_DEFAULT,
                                          "tnp_cpuid_trap_helper");
    jit_section(helper);

    /* CPUID-спуф (только режим tnp) */
    if (tnp_mode) {
        uint32_t a, b, c, d;
        __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"(1), "c"(0));
        int sse42 = (c >> 20) & 1, avx = (c >> 28) & 1, pcnt = (c >> 23) & 1;
        __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"(0x80000001u), "c"(0));
        int lzcnt = (c >> 5) & 1;
        printf("cpuid-spoof: sse42=%d avx=%d popcnt=%d lzcnt=%d\n",
               sse42, avx, pcnt, lzcnt);
    }

    /* ── B-2055: трамплин с ветвлениями в окне (jcc rel8 → rel32
     * рекод) + флаги ДО cpuid должны дожить до jcc ПОСЛЕ него
     * (pushfq/popfq трамплина; cpuid флаги сохраняет по SDM).
     * Счётчики taken/fall детерминированы → байт-в-байт diff
     * native vs TNP (run_tnp.sh) ловит потерю ветвления.         */
    {
        uint32_t taken = 0, fall = 0;
        for (int et = 1; et >= 0; et--) {
            uint32_t t = 0, f = 0;
            __asm__ volatile(
                "cmp $0, %[et]\n\t"        /* флаги ДО cpuid: ZF=(et==0) */
                "cpuid\n\t"                /* SITE — окно включит je+jmp  */
                "je 1f\n\t"                /* jcc rel8 → рекод rel32      */
                "incl %[f]\n\t"
                "jmp 2f\n"
                "1:\n\t"
                "incl %[t]\n"
                "2:"
                : [t] "+r"(t), [f] "+r"(f)
                : [et] "r"(et), "a"(1u), "c"(0u)
                : "rbx", "rdx", "cc", "memory");
            taken += t; fall += f;
        }
        printf("jcc-cpuid: taken=%u fall=%u\n", taken, fall);
    }

    /* ── B-2051: CPUID-трамплин — матрица листов/саблистов ──
     * В режиме tnp каждая строка — реальный CPUID сайта (ud2 →
     * redirect на трамплин); ожидаемые значения берём из
     * tnp_cpuid_trap_helper через dlsym (libtnp под прелоадом).
     * ok=1 на КАЖДОЙ строке = трамплин байт-в-байт = эталону спуфа.
     * В native-режиме блока нет (dlsym не найдёт).               */
    {
        void (*helper)(uint32_t, uint32_t, uint32_t *) =
            (void (*)(uint32_t, uint32_t, uint32_t *))
            dlsym(RTLD_DEFAULT, "tnp_cpuid_trap_helper");
        if (helper != NULL) {
            static const struct { uint32_t leaf, sub; } mtx[] = {
                { 0x00000000u, 0 }, { 0x00000001u, 0 },
                { 0x00000002u, 0 }, { 0x00000003u, 0 },
                { 0x00000004u, 0 }, { 0x00000004u, 1 },
                { 0x00000007u, 0 }, { 0x00000007u, 1 },
                { 0x0000000Du, 0 }, { 0x0000000Du, 1 },
                { 0x80000000u, 0 }, { 0x80000001u, 0 },
                { 0x80000002u, 0 }, { 0xDEADBEEFu, 0x12345678u },
            };
            int bad = 0;
            for (size_t i = 0; i < sizeof(mtx) / sizeof(mtx[0]); i++) {
                uint32_t a, b, c, d, out[4];
                __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                                 : "a"(mtx[i].leaf), "c"(mtx[i].sub));
                helper(mtx[i].leaf, mtx[i].sub, out);
                int ok = (a == out[0] && b == out[1] &&
                          c == out[2] && d == out[3]);
                if (!ok) bad++;
                printf("cpuid-matrix: leaf=%08x sub=%08x "
                       "a=%08x b=%08x c=%08x d=%08x ok=%d\n",
                       mtx[i].leaf, mtx[i].sub,
                       a, b, c, d, ok);
            }
            printf("cpuid-matrix: всего=%zu несовпало=%d\n",
                   sizeof(mtx) / sizeof(mtx[0]), bad);
        }
    }

    /* ── B-2052: jit2 — вызов ПОСЛЕ ловушек образа (первая CPUID-
     * ловушка выше уже сделала trap-rescan): под SCAN_JIT буфер
     * к этому моменту запатчен БЕЗ mprotect-перехода.           */
    jit_section2(helper);
    printf("E2E-DONE\n");
    return 0;
}
