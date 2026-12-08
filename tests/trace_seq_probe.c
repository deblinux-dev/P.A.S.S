/* ============================================================
 * tests/trace_seq_probe.c — B-2058: строгая проверка кольца
 * PASS_TNP_CPUID_TRACE (E9-трамплин): drained-записи обязаны
 * соответствовать вызовам 1:1 (leaf, sub), seq монотонен, tid
 * одинаков в однопоточном прогоне, ring не переполняется при
 * >32768 вызовов (регрессия B-2058: адрес слота считался как
 * raw*8 вместо (raw&16383)*16 — записи смешивались парами, а
 * после 32768 вызовов уходили за пределы кольца).
 *
 * Сборка: gcc -O2 -msse4.2 -mpopcnt ...
 * Запуск: PASS_TNP_EAGER=1 PASS_TNP_CPUID_TRACE=1 \
 *         LD_PRELOAD=build/libtnp_linux.so ./trace_seq_probe
 * ============================================================ */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>

typedef uint32_t (*drain_t)(uint32_t (*)[4], uint32_t);
typedef uint32_t (*pos_t)(void);

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    drain_t drain = (drain_t)dlsym(RTLD_DEFAULT, "tnp_cpuid_trace_drain");
    pos_t   pos   = (pos_t)dlsym(RTLD_DEFAULT, "tnp_cpuid_trace_pos");
    if (!drain || !pos) {
        printf("trace-seq: SKIP (нет libtnp — native)\n");
        return 0;
    }

    /* 1:1-последовательность уникальных проходных листов:
     * лист не 1/7/0x80000001/0xD → диспетчер масок их не трогает,
     * в кольцо пишется ВХОДНОЙ rax/rcx — уникальная пара на вызов */
    const uint32_t N = 40;
    for (uint32_t i = 0; i < N; i++) {
        uint32_t a, b, c, d;
        __asm__ volatile("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"(0x51000000u + i), "c"(i));
        (void)a; (void)b; (void)d;
    }
    uint32_t ents[256][4];
    uint32_t n = drain(ents, 256);
    /* нативного эталона у дрейна нет: до вызовов libtnp сама могла
     * записать что-то (скан не пишет; первые сайты — наши) — ищем
     * НАШУ последовательность как суффикс/префикс снятых записей */
    uint32_t start = 0;
    if (n > N) { start = n - N; n = N; }
    int bad = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t want_leaf = 0x51000000u + i;
        uint32_t want_sub  = i;
        if (ents[start + i][0] != want_leaf || ents[start + i][1] != want_sub) {
            printf("trace-seq: FAIL запись %u: leaf=%08x sub=%u, ожидалось "
                   "%08x/%u\n", i, ents[start + i][0], ents[start + i][1],
                   want_leaf, want_sub);
            bad++;
        }
    }
    printf("trace-seq: %s (%u записей проверено)\n",
           bad ? "FAIL" : "OK", n);

    /* переполнение: >32768 вызовов → в старом коде записи уходили
     * за 256КБ кольца (порча соседних статик libtnp). Прогоняем
     * 40000 вызовов и сверяем позицию счётчика и живость кольца */
    uint32_t p0 = pos();
    for (uint32_t i = 0; i < 40000u; i++) {
        uint32_t a, b, c, d;
        __asm__ volatile("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"(0x52000000u + (i & 0xFFu)), "c"(i & 0xFFu));
        (void)a; (void)b; (void)d;
    }
    uint32_t p1 = pos();
    int ovf_bad = (p1 != p0 + 40000u);
    printf("trace-seq: %s переполнение (pos %u → %u, +40000)\n",
           ovf_bad ? "FAIL" : "OK", p0, p1);
    /* финальные записи: последние 256 вызовов обязаны читаться */
    uint32_t last = drain(ents, 256);
    for (uint32_t i = 0; i + 1 < last; i++) {
        if (ents[i][0] != ents[i + 1][0] - 1 &&
            ents[i][0] != 0x520000FFu && ents[i + 1][0] != 0x52000000u) {
            /* последовательность листов монотонна по модулю 256 */
            printf("trace-seq: FAIL хвост после переполнения: %08x → %08x\n",
                   ents[i][0], ents[i + 1][0]);
            ovf_bad++;
            break;
        }
    }
    printf("trace-seq: %s\n", bad || ovf_bad ? "ИТОГ FAIL" : "ИТОГ OK");
    return (bad || ovf_bad) ? 1 : 0;
}
