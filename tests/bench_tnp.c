/* ============================================================
 * tests/bench_tnp.c — сравнение скоростей: native / SDE -pnr /
 * P.A.S.S.-TNP / P.A.S.S.-DR на Penryn-профилях.
 * ------------------------------------------------------------
 * Суб-тесты (реалистичные паттерны из реального кода):
 *   popcnt64m — popcount 64МБ-массива (mem-форма, 5+ байт)
 *   popcnt32r — reg-reg 32-бит (4 байта! путь ловушки у TNP)
 *   tzcnt     — обход битов в хеш-таблице (открытая адресация)
 *   crc32q    — CRC-32C 64МБ блоками по 8 байт
 *   crc32b    — CRC-32C побайтно 8МБ
 *   movbe     — byte-swap load/store 16МБ
 *   strlen42  — strlen через pcmpestri (паттерн glibc/JSC)
 *   strstr42  — поиск подстроки через pcmpistri ordered
 *   aesenc    — AES-128 раунды 16МБ
 *   mix       — 90% ALU + 5% popcnt + 5% crc32 («JIT-приложение»)
 * Каждый тест печатает нс/операция + контрольную сумму (обязана
 * совпасть во всех режимах — проверка корректности на лету).
 *
 * Сборка: gcc -O2 -msse4.2 -mpopcnt -mlzcnt -maes -mpclmul
 * ============================================================ */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

/* ── данные ── */
static uint64_t lcg_state = 0x9E3779B97F4A7C15ull;
static uint64_t lcg(void)
{
    lcg_state = lcg_state * 6364136223846793005ull + 1442695040888963407ull;
    return lcg_state;
}

#define POPSZ   (8 * 1024 * 1024)      /* 8M uint64 = 64 МБ */
#define CRC8SZ  (8 * 1024 * 1024)      /* 8 МБ байт */
#define STRSZ   (16 * 1024 * 1024)     /* 16 МБ строк */
#define MOVSZ   (2 * 1024 * 1024)      /* 2M uint64 */
#define AESSZ   (1024 * 1024)          /* 1M блоков по 16Б */

static uint64_t *popbuf;
static uint8_t  *crcbuf;
static char     *strbuf;
static uint64_t *movbuf;
static unsigned char *aesbuf;

static void data_init(void)
{
    popbuf = malloc(POPSZ * 8);
    crcbuf = malloc(CRC8SZ);
    strbuf = malloc(STRSZ + 16);
    movbuf = malloc(MOVSZ * 8);
    aesbuf = malloc(AESSZ * 16);
    for (int i = 0; i < POPSZ; i++) popbuf[i] = lcg();
    for (int i = 0; i < CRC8SZ; i++) crcbuf[i] = (uint8_t)(lcg() >> 32);
    /* строки по 31 символу + NUL */
    for (int i = 0; i < STRSZ; i++)
        strbuf[i] = (char)('a' + ((lcg() >> 40) % 26));
    for (int i = 31; i < STRSZ; i += 32) strbuf[i] = 0;
    for (int i = 0; i < MOVSZ; i++) movbuf[i] = lcg();
    for (int i = 0; i < AESSZ * 16; i++) aesbuf[i] = (uint8_t)(lcg() >> 24);
}

/* ── суб-тесты ── */
typedef struct { const char *name; double nsop; uint64_t sum; double ms; } bres_t;

#define REPORT(name, nops, sumvar) do { \
    double t1 = now_ms(); \
    uint64_t s = bench_inner(); \
    double t2 = now_ms(); \
    r.name_ = 0; (void)r; \
    printf("%-10s %10.1f нс/оп  %6.0f мс  сумма=%016llx\n", \
           name, (t2 - t1) * 1e6 / (nops), (t2 - t1), \
           (unsigned long long)s); \
    fflush(stdout); \
} while (0)

/* popcnt64 mem: mem-форма, латается стабом */
static uint64_t b_popcnt64m(void)
{
    uint64_t s = 0;
    for (int i = 0; i < POPSZ; i++) {
        uint64_t v;
        __asm__ volatile("popcnt (%1), %0" : "=r"(v) : "r"(&popbuf[i]));
        s += v;
    }
    return s;
}

/* popcnt32 reg-reg: 4 байта — путь ловушки int3 у TNP */
static uint64_t b_popcnt32r(void)
{
    uint64_t s = 0;
    uint32_t a = 0x12345678u, b = 0x9ABCDEF0u;
    for (int i = 0; i < 16 * 1024 * 1024; i++) {
        uint32_t r1, r2;
        __asm__ volatile("popcnt %2, %0\n popcnt %3, %1"
                         : "=r"(r1), "=r"(r2) : "r"(a), "r"(b));
        s += r1 + r2;
        a = a * 1103515245u + r1;
        b = b * 12345u + r2;
    }
    return s;
}

/* tzcnt: поиск занятых слотов (открытая адресация) */
static uint64_t b_tzcnt(void)
{
    uint64_t s = 0;
    uint64_t mask = 0;
    for (int i = 0; i < 16 * 1024 * 1024; i++) {
        uint64_t v = lcg();
        mask |= v;
        while (v) {
            uint64_t t;
            __asm__ volatile("tzcnt %1, %0" : "=r"(t) : "r"(v));
            s += t;
            v &= v - 1;
        }
    }
    return s + mask;
}

/* crc32 8-байтовыми шагами */
static uint64_t b_crc32q(void)
{
    uint64_t c = 0;
    for (int i = 0; i < CRC8SZ / 8; i++) {
        __asm__ volatile("crc32q (%1), %0"
                         : "+r"(c) : "r"(&crcbuf[i * 8]));
    }
    return c;
}

/* crc32 побайтно */
static uint64_t b_crc32b(void)
{
    uint32_t c = 0xFFFFFFFFu;
    for (int i = 0; i < CRC8SZ; i++) {
        __asm__ volatile("crc32b (%1), %0"
                         : "+r"(c) : "r"(&crcbuf[i]));
    }
    return c;
}

/* movbe: byte-swap копирование */
static uint64_t b_movbe(void)
{
    uint64_t s = 0;
    for (int i = 0; i < MOVSZ; i++) {
        uint64_t v;
        __asm__ volatile("movbe (%1), %0" : "=r"(v) : "r"(&movbuf[i]));
        s += v;
        __asm__ volatile("movbe %0, (%1)" :: "r"(v), "r"(&movbuf[i]) : "memory");
    }
    return s;
}

/* strlen через pcmpestri (паттерн glibc/JSC SSE4.2) */
#include <nmmintrin.h>
static size_t s42len(const char *p)
{
    __m128i z = _mm_setzero_si128();
    for (size_t o = 0; o < 4096; o += 16) {
        __m128i x = _mm_loadu_si128((const __m128i *)(p + o));
        int idx = _mm_cmpistri(x, z, 0x08 /*equal-each, LSB*/);
        if (idx < 16) return o + (size_t)idx;
    }
    return 4096;
}
static uint64_t b_strlen42(void)
{
    uint64_t s = 0;
    for (int i = 0; i < STRSZ; i += 4096) {
        const char *p = strbuf + i;
        for (int j = 0; j < 4096; j += 32)
            s += s42len(p + j);
    }
    return s;
}

/* strstr-паттерн: equal-ordered поиск «needle» */
static int s42find(const char *hay, const char *ndl)
{
    __m128i n = _mm_loadu_si128((const __m128i *)ndl);
    for (int o = 0; o < 256; o += 16) {
        __m128i x = _mm_loadu_si128((const __m128i *)(hay + o));
        if (_mm_cmpistri(n, x, 0x0C /*equal-ordered, LSB*/) < 16)
            return o;
    }
    return -1;
}
static uint64_t b_strstr42(void)
{
    uint64_t s = 0;
    char needle[16];
    memset(needle, 0, 16);
    memcpy(needle, "abc", 3);
    for (int i = 0; i < STRSZ; i += 4096) {
        const char *p = strbuf + i;
        for (int j = 0; j < 4096 - 256; j += 32) {
            /* вставляем иглу каждые 1024 байта — иногда находим */
            int r = s42find(p + j, needle);
            s += (uint64_t)(r + 1);
        }
    }
    return s;
}

/* AES раунды */
#include <wmmintrin.h>
static uint64_t b_aesenc(void)
{
    unsigned char key[16];
    for (int i = 0; i < 16; i++) key[i] = (unsigned char)(i * 7 + 1);
    __m128i k = _mm_loadu_si128((const __m128i *)key);
    uint64_t s = 0;
    for (int i = 0; i < AESSZ; i++) {
        __m128i x = _mm_loadu_si128((const __m128i *)(aesbuf + i * 16));
        x = _mm_aesenc_si128(x, k);
        x = _mm_aesenc_si128(x, k);
        _mm_storeu_si128((__m128i *)(aesbuf + i * 16), x);
        s += (uint64_t)_mm_cvtsi128_si64(x);
    }
    return s;
}

/* mix: «JIT-приложение» — в основном нативный код */
static uint64_t b_mix(void)
{
    uint64_t s = 0, h = 1469598103934665603ull;
    for (int i = 0; i < 32 * 1024 * 1024; i++) {
        h ^= lcg();
        h *= 1099511628211ull;               /* нативный ALU */
        if ((i & 31) == 31) {                 /* ~3% эмулируемых */
            uint64_t t;
            __asm__ volatile("popcnt %1, %0" : "=r"(t) : "r"(h));
            s += t;
        }
        if ((i & 63) == 63) {
            uint64_t c = 0;
            __asm__ volatile("crc32q %1, %0" : "+r"(c) : "r"(h));
            s ^= c;
        }
    }
    return s + h;
}

int main(int argc, char **argv)
{
    int only = (argc > 1) ? atoi(argv[1]) : -1;
    setvbuf(stdout, NULL, _IONBF, 0);
    data_init();
    printf("bench_tnp: старт (pop=%dМБ crc=%dМБ str=%dМБ)\n",
           POPSZ * 8 / 1000000, CRC8SZ / 1000000, STRSZ / 1000000);
    struct { const char *name; uint64_t (*fn)(void); } tb[] = {
        {"popcnt64m", b_popcnt64m},
        {"popcnt32r", b_popcnt32r},
        {"tzcnt",     b_tzcnt},
        {"crc32q",    b_crc32q},
        {"crc32b",    b_crc32b},
        {"movbe",     b_movbe},
        {"strlen42",  b_strlen42},
        {"strstr42",  b_strstr42},
        {"aesenc",    b_aesenc},
        {"mix",       b_mix},
    };
    for (unsigned i = 0; i < sizeof(tb) / sizeof(tb[0]); i++) {
        if (only >= 0 && (int)i != only) continue;
        double t1 = now_ms();
        uint64_t s = tb[i].fn();
        double t2 = now_ms();
        printf("%-10s %8.1f мс  сумма=%016llx\n",
               tb[i].name, t2 - t1, (unsigned long long)s);
    }
    printf("bench_tnp: конец\n");
    return 0;
}
