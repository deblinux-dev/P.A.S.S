/* ============================================================
 * tests/cpuid_trace_probe.c — проверка PASS_TNP_CPUID_TRACE
 * (B-2055): E9-трамплин пишет leaf/sub в кольцевой буфер,
 * HANGWATCH-тик выгружает [CPUIDX] в лог. Пробник крутит один
 * CPUID-сайт ~1.2с (тик рига 200мс / Windows 1с) — в логе
 * обязаны появиться [CPUIDX] с leaf=00000007 (порядок = порядок
 * вызовов). Порядок обхода листов фиксирован: 7, 0x80000001, 1.
 * Сборка: gcc -O2 -msse4.2 -mpopcnt ...
 * ============================================================ */
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

typedef struct { uint32_t leaf, sub; } tseq_t;

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    static const tseq_t seq[] = {
        { 7, 0 }, { 0x80000001u, 0 }, { 1, 0 },
    };
    double t0 = now_s();
    /* первая итерация — фиксация сайта (E9-патч на скане); дальше
     * трамплин пишет кольцо; ~1.2с — 5-6 тиков HANGWATCH рига      */
    for (unsigned n = 0; now_s() - t0 < 1.2; n++) {
        const tseq_t *r = &seq[n % 3];
        uint32_t a, b, c, d;
        __asm__ volatile("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"(r->leaf), "c"(r->sub));
        (void)a; (void)b; (void)c; (void)d;
        usleep(2000);                /* ~600 вызовов/с, один и тот же сайт */
    }
    printf("trace-probe done\n");
    return 0;
}
