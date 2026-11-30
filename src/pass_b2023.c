/* ============================================================
 * P.A.S.S. — B-2023 (v0.3.3-diag): pass_b2023.c
 * ------------------------------------------------------------
 * PAGEMAP-FIX: замена статической page-map карты mimalloc bun
 * 1.4.5 (mimalloc 3.5.3) на динамическую, плюс зонды цепочки
 * init для доказательства места обрыва.
 *
 * КОРНЕВАЯ ПРИЧИНА OOM (разбор логов Прогонов A/B B-2022 от
 * 2026-11-25 + дизасм bun.exe, SizeOfImage 0x6FEF000):
 *
 *  1. Глобал карты: RVA 0x69B76C0 -> СТАТИЧЕСКАЯ карта в .data
 *     по RVA 0x69B7860: count=1, capacity=0x38 (56 байт — только
 *     заголовок; pre-seeded субмапы в [0/2/3/5] недостижимы, т.к.
 *     count=1 отсекает всё, кроме top_idx 0).
 *  2. ВАЖНО (уточнение по логам CI B-2023): mi_init выполняется на
 *     ФАЗЕ ЛОАДЕРА, ДО инициализации DR-клиента (диагностика в
 *     баннере: procinit-lock/flag/pmstate уже ==1 в момент
 *     dr_client_main; старый указатель карты != статическому).
 *     Поэтому strace не видел osalloc 0x90000 (сисколлы лоадера
 *     раньше установки strace-хуков), а зонды init-цепочки (PROBE3)
 *     после старта клиента не срабатывают никогда — оставлены как
 *     страховка на повторный init.
 *     Что было СЛОМАНО: созданная mi_init карта под P.A.S.S.
 *     недостаточна (на машине юзера регистрация top_idx~3190
 *     отказывала: grow вставал на пред-проверке capacity, коммит
 *     карты не вызывался; submap-enter не звался).
 *  3. _mi_page_map_register (0xB7A0): top_idx = page_start >> 29
 *     (512 МиБ на запись верхнего уровня). top_idx >= count ->
 *     map_grow (0x120DFD0) -> ПРЕД-ПРОВЕРКА (capacity-0x38)/8 =
 *     0 < top_idx -> отказ ДО попытки коммита -> return false.
 *     => ЛЮБАЯ страница с VA >= 512 МиБ не регистрируется.
 *  4. Итог: segget -> NULL -> pagemake -> NULL -> pageget/classpg ->
 *     NULL -> grow -> NULL -> report "unable to allocate memory"
 *     -> Zig panic fastfail ("memory allocation of N bytes failed").
 *     Все NT-сисколлы при этом успешны — отказ чисто внутренний.
 *
 * ФИКС: VirtualAlloc 2 МиБ + 64 КиБ, макет 1:1 по дизасму init
 * (0x2500, committed-ветка; lookup 0xC473/0xDFB7 — та же раскладка):
 *   +0x00 count = (cap-0x38)/8+1;   +0x08 capacity = cap;
 *   +0x10..0x28 memid (нули — читает только map_grow, выключен);
 *   +0x28 SRWLOCK (нули = валидный инициализированный);
 *   +0x30 submaps[0] = map+cap (встроенная субмапа #0 в хвосте
 *        аллокации — так делает init: [map+0x30]=map+size);
 *   +0x38.. submaps[i] = NULL (дорастают on-demand: 0xB970 ->
 *        mi_os_prim_alloc 0x2EC0 -> cmpxchg [map+0x30+idx*8]).
 * Записи pagereg [map+0x30+idx*8] при idx<count остаются внутри
 * аллокации: count=(0x210000-0x38)/8+1=270330; max offset
 * 0x30+270329*8=0x20FFC8 < 0x210000. Покрытие VA до ~132 ТиБ
 * (top_idx до 270329 * 512 МиБ) — весь юзерспейс Windows.
 * Замена УКАЗАТЕЛЯ безопасна: 1518 ссылок в коде — все через
 * глобал 0x69B76C0; на сам адрес статической карты ссылок 0.
 * Если mimalloc позже сам создаст карту (init вдруг succeeded) —
 * он перезапишет наш указатель своей (тоже корректно); при отказе
 * init state=1 «отравляется», но наш указатель не трогается.
 *
 * ЗОНДЫ ЦЕПОЧКИ INIT (8 точек; pre-only, те же SizeOfImage/ts):
 *   0x01320 procinit      вход _mi_process_init (не сработал = init не было)
 *   0x01695 pm-gate       проверка FLAG [0x6AC8370]==1
 *   0x016A6 pm-call       достигнут call 0x2500
 *   0x002500 pminit       вход в init page-map
 *   0x002577 pminit-claim cmpxchg state 0->TEB (победа в гонке)
 *   0x002607 pminit-lose  cmpxchg ПРОИГРАН -> тихий выход БЕЗ карты
 *   0x00268D pminit-alloc достигнута аллокация карты (далее osalloc)
 *   0x0028D3 pminit-done  завершение (state->1 либо fail-путь)
 *
 * Опции клиента: -nopagemapfix отключает фикс (бисекция); по
 * умолчанию ВКЛ для проверенного bun 1.4.5 std.
 *
 * ПРАВИЛА АДРЕСНОЙ АРИФМЕТИКИ (как в pass_b2022.c): база модуля —
 * uintptr_t; unsigned long (32 бита на Win64) допустим только для
 * RVA. Нарушение = усечение базы и AV внутри клиента.
 * ============================================================ */
#include "dr_api.h"
#include "pass.h"

#ifdef WINDOWS
#include <windows.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>

/* ── профили поддерживаемых образов bun (pagemap-фикс) ──
 * Статическая карта ищется сигнатурой [1, 0x38, 0, 0, 0x10100000002, 0]
 * в .data; указатель MAP_GLOBAL — единственное qword со значением
 * ImageBase+RVA_MAP_STATIC в образе (обе находки уникальны, сверено
 * на bun_new.exe: MAP_GLOBAL 0x69B76C0 -> MAP_STATIC 0x69B7860).
 * Диагностика procinit/flag/pmstate специфична для профиля 1.4.5. */
typedef struct {
    unsigned long long size_of_image;
    unsigned long long timestamp;
    unsigned long long rva_map_global;
    unsigned long long rva_map_static;
    /* B-2036: ячейки page-map init (0 = неизвестны — фикс не
     * применяется). Порядок захвата: cmpxchg 0->owner в INIT_LOCK,
     * держатель держит SRWLOCK; НОРМАЛЬНОЕ завершение = STATE->1
     * (+ flag->1). Под PASS fail-путь не завершает state и не
     * освобождает SRWLOCK → новый поток ждёт вечно. */
    unsigned long long rva_init_lock;
    unsigned long long rva_init_srw;
    unsigned long long rva_init_state;
    unsigned long long rva_init_flag;
    const char*        label;
} b23_profile;

static const b23_profile b23_profiles[] = {
  /* bun 1.4.5 std (bun_new.exe / bun_baseline.exe) */
  { 0x06FEF000ull, 0x6AFEA993ull, 0x069B76C0ull, 0x069B7860ull,
    0x06AC8168ull, 0x06AC8170ull, 0x06AC8300ull, 0x06AC8370ull,
    "bun 1.4.5 std" },
  /* bun 1.4.4 (opencode.exe и bun.exe standalone; ячейки сняты с
   * живого зависшего процесса: state=claim+0x198, flag=claim+0x208,
   * lock/srw рядом; state=0x10039c000 (obj), srw=0x104bff823
   * (wait-block, bit0)) */
  { 0x10B7F000ull, 0x6AD9CC4Full, 0x069A06C0ull, 0x069A0860ull,
    0x06AB15E8ull, 0x06AB15F0ull, 0x06AB1780ull, 0x06AB17F0ull,
    "bun 1.4.4 (opencode)" },
};

#define B23_PROFILES (sizeof(b23_profiles) / sizeof(b23_profiles[0]))

/* геометрия динамической карты */
#define PM_CAP           0x210000ull                       /* 2 МиБ   */
#define PM_ALLOC         (PM_CAP + 0x10000ull)             /* +субмапа0 */
#define PM_COUNT         ((PM_CAP - 0x38) / 8 + 1)         /* 270330  */

/* ── вывод в консоль (самодостаточно, как в pass_b2022.c) ──
 * B-2038: в продакшене (без --debug/-strace/-verbose) клиент молчит. */
static int b23_out_enabled(void)
{
    extern int g_debug; extern int g_strace; extern pass_config_t g_cfg;
    return g_debug || g_strace || g_cfg.verbose > 0;
}
static void b23_out(const char* s)
{
    DWORD written = 0;
    if (!b23_out_enabled()) return;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s,
              (DWORD)lstrlenA(s), &written, NULL);
}

static void b23_log_ll(const char* prefix, unsigned long long v,
                       const char* suffix)
{
    char buf[192];
    int n = _snprintf(buf, sizeof(buf) - 1, "%s%016llx%s",
                      prefix, v, suffix);
    buf[n >= 0 ? n : 0] = 0;
    b23_out(buf);
}

/* ── верификация образа bun по профилям; idx_out = индекс профиля ── */
static int b23_verify_bun(uintptr_t base, int* idx_out)
{
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
    const IMAGE_NT_HEADERS* nt;
    unsigned i;
    if (dos == NULL || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (const IMAGE_NT_HEADERS*)(base + (uintptr_t)dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    for (i = 0; i < B23_PROFILES; i++) {
        if (nt->OptionalHeader.SizeOfImage ==
                b23_profiles[i].size_of_image &&
            nt->FileHeader.TimeDateStamp ==
                b23_profiles[i].timestamp) {
            *idx_out = (int)i;
            return 1;
        }
    }
    return 0;
}

/* ── B-2034: АВТОДЕТЕКТ pagemap-профиля (любая сборка bun с тем же
 * лейаутом mimalloc 3.5.x — поддержка максимального количества версий
 * без перепинновки каждого билда).
 *
 * Алгоритм (сверен на bun 1.4.5/1.4.4 — в обоих находит ровно те же
 * RVA, что и ручной пинн):
 *   1. В .data ищем сигнатуру статической карты:
 *      [count=1, capacity=0x38, 0, 0, memid=0x010100000002, 0]
 *      (memid-qword — сильный дифференциатор ложных срабатываний).
 *   2. По всему образу ищем qword == ImageBase + rva_static.
 *      Уникальность ОБЯЗАТЕЛЬНА (в bun 1.4.5/1.4.4 ровно один указатель).
 *   3. Требования к образу: 64-бит, SizeOfImage >= 16 МиБ и наличие
 *      секции .data (отсекаем не-bun приложения).
 *
 * Возвращает 1 и заполняет *g_out/*s_out; 0 = автодетект не сработал.
 */
static int b23_autodetect(uintptr_t base,
                          unsigned long long* g_out,
                          unsigned long long* s_out)
{
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
    const IMAGE_NT_HEADERS* nt;
    const IMAGE_SECTION_HEADER* sec;
    unsigned i, nsec;
    unsigned long long static_va = 0, static_rva = 0, target_va, p;
    unsigned char* data_start;
    size_t data_size, off;
    const unsigned long long SIG[6] = {
        1ull, 0x38ull, 0ull, 0ull, 0x010100000002ull, 0ull
    };

    if (dos == NULL || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (const IMAGE_NT_HEADERS*)(base + (uintptr_t)dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;
    if (nt->OptionalHeader.SizeOfImage < 0x1000000ull) return 0; /* <16 МиБ */

    nsec = nt->FileHeader.NumberOfSections;
    sec = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nsec; i++) {
        const char* nm = (const char*)sec[i].Name;
        if (nm[0] == '.' && nm[1] == 'd' && nm[2] == 'a' && nm[3] == 't' &&
            nm[4] == 'a' && nm[5] == '\0') {
            data_start = (unsigned char*)base + sec[i].VirtualAddress;
            data_size  = sec[i].Misc.VirtualSize;
            break;
        }
    }
    if (i == nsec || data_size < 64) return 0;
    if (data_size > 0x4000000ull) data_size = 0x4000000ull; /* до 64 МиБ */

    /* 1) сигнатура статической карты (8-выравненный поиск) */
    for (off = 0; off + 48 <= data_size; off += 8) {
        unsigned long long* q = (unsigned long long*)(data_start + off);
        if (q[0] == SIG[0] && q[1] == SIG[1] && q[2] == SIG[2] &&
            q[3] == SIG[3] && q[4] == SIG[4] && q[5] == SIG[5]) {
            if (static_rva != 0) return 0;   /* неуникально — отказ */
            static_rva = sec[i].VirtualAddress + off;
        }
    }
    if (static_rva == 0) return 0;
    static_va = base + static_rva;

    /* 2) единственный указатель на статическую карту по всему образу */
    target_va = static_va;
    {
        unsigned long long* q = (unsigned long long*)base;
        size_t total = (size_t)nt->OptionalHeader.SizeOfImage;
        int hits = 0;
        unsigned long long hit_g = 0;
        for (p = 0; p + 8 <= total; p += 8) {
            if (q[p / 8] == target_va) {
                hits++;
                hit_g = (unsigned long long)((unsigned char*)q + p - (unsigned char*)base);
                if (hits > 1) return 0;      /* неуникально — отказ */
            }
        }
        if (hits != 1) return 0;
        *g_out = hit_g;
    }
    *s_out = static_rva;
    return 1;
}

/* ------------------------------------------------------------
 * PAGEMAP-FIX: установка динамической карты.
 * Вызывается из dr_client_main ПОСЛЕ parse_options, до старта
 * приложения (клиент инициализируется на инъекции).
 */
static uintptr_t g_b23_base = 0;          /* база образа (если фикс применён) */
static unsigned long long g_b23_rva_global = 0;
/* B-2036: ячейки init активного профиля (0 = автодетект/неизвестно) */
static unsigned long long g_b23_c_lock, g_b23_c_srw, g_b23_c_state, g_b23_c_flag;

void pass_b2023_threadfix(unsigned long long teb)
{
    /* B-2036 (профильный): page-map init захвачен (STATE = указатель
     * владельца/объекта, не 0/1), но fail-путь под PASS не завершает
     * его (STATE->1) и не освобождает SRWLOCK → каждый НОВЫЙ поток
     * блокируется навечно в ожидании инициализации (дедлок Worker/
     * opencode). Вызывается на thread-init нового потока; захват
     * может случиться и позже — тогда подхватывает pass_b2023_waitfix
     * в pre-syscall NtWaitForAlertByThreadId. */
    volatile unsigned long long* lock_cell;
    volatile unsigned long long* srw_cell;
    volatile unsigned long long* state_cell;
    unsigned long long lv, sv, rw;
    (void)teb;
    if (g_b23_base == 0 || g_b23_c_state == 0)
        return;
    lock_cell = (volatile unsigned long long*)(g_b23_base + g_b23_c_lock);
    srw_cell  = (volatile unsigned long long*)(g_b23_base + g_b23_c_srw);
    state_cell= (volatile unsigned long long*)(g_b23_base + g_b23_c_state);
    lv = *lock_cell;
    sv = *state_cell;
    if ((sv == 0 || sv == 1) && (lv == 0 || lv == 1))
        return;   /* init не захвачен или уже завершён — трогать нельзя */
    *lock_cell = 1;
    *state_cell = 1;
    rw = *srw_cell;
    if (rw & 1ull)
        *srw_cell = 0;   /* брошенный SRWLock освобождаем */
    b23_out("[P.A.S.S.][PAGEMAP] B-2036: захваченный и брошенный page-map "
            "init завершён принудительно (state=1, SRWLock освобождён) — "
            "ожидание нового потока снято\r\n");
}

int pass_b2023_waitfix(unsigned long long wait_addr)
{
    /* B-2036: поток УЖЕ собрался ждать (NtWaitForAlertByThreadId) на
     * ячейке незавершённого init. Форсим завершение и говорим
     * вызывающему (strace.c sc_pre) отменить syscall с результатом 0
     * (STATUS_SUCCESS = «разбужен алертом») — ждущий пересмотрит
     * условие и пойдёт дальше. Возвращает 1 = syscall отменён. */
    if (g_b23_base == 0 || g_b23_c_state == 0 || wait_addr == 0)
        return 0;
    if (wait_addr != g_b23_base + g_b23_c_srw &&
        wait_addr != g_b23_base + g_b23_c_lock &&
        wait_addr != g_b23_base + g_b23_c_state &&
        wait_addr != g_b23_base + g_b23_c_flag)
        return 0;
    {
        volatile unsigned long long* state_cell =
            (volatile unsigned long long*)(g_b23_base + g_b23_c_state);
        volatile unsigned long long* lock_cell =
            (volatile unsigned long long*)(g_b23_base + g_b23_c_lock);
        unsigned long long sv = *state_cell;
        unsigned long long lv = *lock_cell;
        if ((sv == 0 || sv == 1) && (lv == 0 || lv == 1))
            return 0;   /* завершён легитимно — пусть ждёт как хочет */
        *lock_cell = 1;
        *state_cell = 1;
        {
            volatile unsigned long long* srw_cell =
                (volatile unsigned long long*)(g_b23_base + g_b23_c_srw);
            unsigned long long rw = *srw_cell;
            if (rw & 1ull)
                *srw_cell = 0;
        }
        b23_out("[P.A.S.S.][PAGEMAP] B-2036: ожидание на брошенном "
                "page-map init перехвачено — init завершён, syscall "
                "отменён (STATUS_SUCCESS)\r\n");
        return 1;
    }
}

void pass_b2023_pagemap_install(void)
{
    uintptr_t base = (uintptr_t)GetModuleHandleA(NULL);
    unsigned long long old_map, old_cnt = 0, old_cap = 0, st1, st2, st3;
    unsigned long long stat_cnt, stat_cap, migrate_n, k;
    unsigned char* map;
    unsigned long long* q;
    char quiet = 0;

    int prof = -1;
    const b23_profile* pr;
    unsigned long long rva_global, rva_static;
    char label_auto = 0;
    if (base == 0) { b23_out("[P.A.S.S.][PAGEMAP] главный модуль не найден\r\n"); return; }
    if (!b23_verify_bun(base, &prof)) {
        /* B-2034: пинн не подошёл — автодетект по сигнатуре карты
         * (любая сборка bun с лейаутом mimalloc 3.5.x) */
        unsigned long long g = 0, s = 0;
        if (!b23_autodetect(base, &g, &s)) {
            b23_out("[P.A.S.S.][PAGEMAP] образ не bun с известным лейаутом "
                    "mimalloc (профили + автодетект не сработали) — фикс не применён\r\n");
            return;
        }
        rva_global = g;
        rva_static = s;
        label_auto = 1;
        pr = NULL;
        /* B-2036: автодетект-образам (та же сигнатура карты mimalloc
         * 3.5.x = тот же лейаут секции) даём ячейки init профиля
         * bun 1.4.4; защита от ложного срабатывания — гвард
         * «claimed-not-completed» в threadfix/waitfix (форс только
         * когда state/lock != 0/1, т.е. реально захвачено). */
        g_b23_c_lock  = b23_profiles[1].rva_init_lock;
        g_b23_c_srw   = b23_profiles[1].rva_init_srw;
        g_b23_c_state = b23_profiles[1].rva_init_state;
        g_b23_c_flag  = b23_profiles[1].rva_init_flag;
    } else {
        pr = &b23_profiles[prof];
        rva_global = pr->rva_map_global;
        rva_static = pr->rva_map_static;
    }

    old_map  = *(volatile unsigned long long*)(base + rva_global);
    st1 = st2 = st3 = 0;
    if (pr != NULL && pr->rva_init_state != 0) {
        /* диагностика init доступна для профилей с известными ячейками */
        st1 = *(volatile unsigned long long*)(base + pr->rva_init_lock);
        st2 = *(volatile unsigned long long*)(base + pr->rva_init_flag);
        st3 = *(volatile unsigned long long*)(base + pr->rva_init_state);
        g_b23_c_lock  = pr->rva_init_lock;
        g_b23_c_srw   = pr->rva_init_srw;
        g_b23_c_state = pr->rva_init_state;
        g_b23_c_flag  = pr->rva_init_flag;
    }
    stat_cnt = *(volatile unsigned long long*)(base + rva_static + 0x00);
    stat_cap = *(volatile unsigned long long*)(base + rva_static + 0x08);
    if (old_map != 0) {
        old_cnt = *(volatile unsigned long long*)(old_map + 0x00);
        old_cap = *(volatile unsigned long long*)(old_map + 0x08);
    }

    /* карта уже достаточна? (покрывает хотя бы 2 ТиБ: 4096 top-записей)
     * — не трогаем: замена ИЛИ миграция могли бы осиротить страницы,
     * зарегистрированные лоадером до нас.                              */
    if (old_map != 0 && old_cnt >= 4096) {
        quiet = 1;
        b23_out("[P.A.S.S.][PAGEMAP] B-2023: карта уже достаточна — замена не нужна\r\n");
        b23_log_ll("  текущая карта: map=", old_map, "");
        b23_log_ll(" count=", old_cnt, "");
        b23_log_ll(" cap=", old_cap, "\r\n");
        b23_log_ll("  диагностика init: procinit-lock=", st1, "");
        b23_log_ll(" flag=", st2, "");
        b23_log_ll(" pmstate=", st3, "\r\n");
        return;
    }

    map = (unsigned char*)VirtualAlloc(NULL, (SIZE_T)PM_ALLOC,
                                       MEM_RESERVE | MEM_COMMIT,
                                       PAGE_READWRITE);
    if (map == NULL) {
        b23_out("[P.A.S.S.][PAGEMAP] VirtualAlloc отказал — фикс не применён\r\n");
        return;
    }
    /* VirtualAlloc вернул уже занулённую память: memid/SRWLOCK/
     * субмапы остаются нулями — валидное начальное состояние. */
    q = (unsigned long long*)map;
    q[0x00 / 8] = PM_COUNT;              /* count                          */
    q[0x08 / 8] = PM_CAP;                /* capacity                       */
    q[0x30 / 8] = (unsigned long long)(uintptr_t)(map + (size_t)PM_CAP);
                                         /* submaps[0] = встроенная субмапа */
    /* МИГРАЦИЯ: переносим указатели субмап из старой карты (страницы,
     * зарегистрированные до нас — например лоадером — остаются
     * достижимыми). Указатели остаются валидными (память тех карт
     * никто не освобождал).                                            */
    migrate_n = 0;
    if (old_map != 0 && old_cnt > 0) {
        migrate_n = (old_cnt < PM_COUNT) ? old_cnt : PM_COUNT;
        for (k = 0; k < migrate_n; k++) {
            unsigned long long e = *(volatile unsigned long long*)
                (old_map + 0x30 + k * 8);
            if (e != 0)
                *(volatile unsigned long long*)(map + 0x30 + k * 8) = e;
        }
    }
    *(volatile unsigned long long*)(base + rva_global) =
        (unsigned long long)(uintptr_t)map;
    g_b23_base = base;
    g_b23_rva_global = rva_global;

    b23_out("[P.A.S.S.][PAGEMAP] B-2023: динамическая page-map карта установлена (замена недостаточной)\r\n");
    if (label_auto) {
        char buf[96];
        int n = _snprintf(buf, sizeof(buf) - 1,
                          "  профиль: автодетект (MAP_GLOBAL RVA=0x%llx, "
                          "MAP_STATIC RVA=0x%llx)\r\n", rva_global, rva_static);
        buf[n >= 0 ? n : 0] = 0;
        b23_out(buf);
    } else {
        b23_out("  профиль: "); b23_out(pr->label); b23_out("\r\n");
    }
    b23_log_ll("  старая карта: map=", old_map, "");
    b23_log_ll(" count=", old_cnt, "");
    b23_log_ll(" cap=", old_cap, "\r\n");
    b23_log_ll("  статическая в .data: count=", stat_cnt, "");
    b23_log_ll(" cap=", stat_cap, " (0x38 = только заголовок, рост невозможен)\r\n");
    b23_log_ll("  новая: map=", (unsigned long long)(uintptr_t)map, "");
    b23_log_ll(" count=", PM_COUNT, "");
    b23_log_ll(" cap=", PM_CAP, " (VA до ~132 ТиБ, субмапы on-demand)\r\n");
    b23_log_ll("  мигрировано субмап: ", migrate_n, "\r\n");

    /* B-2036: PRE-SEED субмап. Дедлок Worker-потоков bun 1.4.x под PASS:
     * все потоки блокированы в NtWaitForAlertByThreadId, один — по адресу,
     * совпадающему со смещением SRWLock карты (+0x28). Главная гипотеза —
     * конкурентный map_grow/субмапа on-demand (0xB970 → mi_os_prim_alloc →
     * cmpxchg [map+0x30+idx*8]) из нового потока: путь недостижим нативно
     * (карта mimalloc не растёт в норме) и потому не выстрадан.
     * Фикс-эксперимент: заранее аллоцировать N субмап, чтобы on-demand
     * путь не вызывался вовсе. Субмапа = 64 КиБ занулённой памяти
     * (идентично встроенной субмапе #0 = хвост нашей аллокации).
     * 1024 субмап покрывают 1024 top-региона × 512 МиБ = 512 ГиБ VA. */
    {
        const unsigned long long B23_PRESEED = 1024;
        unsigned long long seeded = 0;
        unsigned long long start = migrate_n;
        unsigned long long end = start + B23_PRESEED;
        if (end > PM_COUNT) end = PM_COUNT;
        for (k = (int)start; k < (int)end; k++) {
            unsigned long long e = *(volatile unsigned long long*)
                (map + 0x30 + (unsigned long long)k * 8);
            if (e != 0)
                continue;   /* мигрированный/уже занятый слот не трогаем */
            {
                unsigned char* sub = (unsigned char*)VirtualAlloc(
                    NULL, (SIZE_T)0x10000,
                    MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if (sub == NULL)
                    break;  /* дальше пусть растёт on-demand */
                *(volatile unsigned long long*)(map + 0x30 +
                    (unsigned long long)k * 8) =
                    (unsigned long long)(uintptr_t)sub;
                seeded++;
            }
        }
        b23_log_ll("  pre-seed субмап: ", seeded,
                   " (on-demand рост отключён для предвыделенных)\r\n");
    }

    /* B-2036: ПРИНУДИТЕЛЬНОЕ ЗАВЕРШЕНИЕ init-state при установке
     * карты (профильные ячейки). Улика 1.4.5: pmstate=TEB (не 1!),
     * flag=1 уже при старте клиента — init захвачен на фазе лоадера,
     * fail-путь под PASS не завершил state и не освободил SRWLock.
     * Для 1.4.4 захват происходит позже (ячейки 0 при установке) —
     * там сработает pass_b2023_threadfix из thread-init нового потока.
     * Наша карта полностью функциональна, поэтому init объявляем
     * завершённым: state=1, lock=1, SRWLock освобождаем записью 0
     * (ожидающих ещё нет — однопоточная фаза). */
    if (g_b23_c_state != 0) {
        volatile unsigned long long* lock_cell =
            (volatile unsigned long long*)(base + g_b23_c_lock);
        volatile unsigned long long* state_cell =
            (volatile unsigned long long*)(base + g_b23_c_state);
        volatile unsigned long long* srw_cell =
            (volatile unsigned long long*)(base + g_b23_c_srw);
        unsigned long long lv = *lock_cell;
        unsigned long long sv = *state_cell;
        unsigned long long rw = *srw_cell;
        if ((lv != 0 && lv != 1) || (sv != 0 && sv != 1)) {
            *lock_cell = 1;
            *state_cell = 1;
            if (rw & 1ull) {
                *srw_cell = 0;   /* claimer не освободил — сбрасываем */
                b23_out("[P.A.S.S.][PAGEMAP] B-2036: init захвачен и не "
                        "завершён; state=1, SRWLock освобождён (был 0x");
                {
                    char buf[32];
                    int n = _snprintf(buf, sizeof(buf) - 1, "%llx)\r\n", rw);
                    buf[n >= 0 ? n : 0] = 0;
                    b23_out(buf);
                }
            } else {
                b23_out("[P.A.S.S.][PAGEMAP] B-2036: init-state был захвачен "
                        "и не завершён — принудительно завершён (state=1)\r\n");
            }
        }
    }
    b23_log_ll("  диагностика init: procinit-lock=", st1, "");
    b23_log_ll(" flag=", st2, "");
    b23_log_ll(" pmstate=", st3, "  (pmstate=1 при статической карте = init отказал и отравил state)\r\n");
}

/* ------------------------------------------------------------
 * Зонды цепочки init (pre-only; порядок = индексы колбэков probe.c).
 * НЮАНС: mi_init идёт на фазе лоадера ДО client init, поэтому в
 * нормальном прогоне эти зонды молчат (страховка на повторный init).
 */
typedef struct {
    unsigned long rva;
    const char*   tag;
} b23_probe_entry;

static const b23_probe_entry b23_probes[] = {
  { 0x001320, "procinit"     },  /* вход _mi_process_init                  */
  { 0x001695, "pm-gate"      },  /* FLAG==1?                                */
  { 0x0016A6, "pm-call"      },  /* достигнут call 0x2500                   */
  { 0x002500, "pminit"       },  /* вход в init page-map                    */
  { 0x002577, "pminit-claim" },  /* cmpxchg state 0->TEB                    */
  { 0x002607, "pminit-lose"  },  /* cmpxchg ПРОИГРАН — тихий выход БЕЗ карты */
  { 0x00268D, "pminit-alloc" },  /* достигнута аллокация карты              */
  { 0x0028D3, "pminit-done"  },  /* завершение (state->1 / fail-путь)        */
};

int pass_b2023_probe_count(void) {
    return (int)(sizeof(b23_probes) / sizeof(b23_probes[0]));
}
const char* pass_b2023_probe_tag(int i) {
    return b23_probes[i].tag;
}
unsigned long pass_b2023_probe_rva(int i) {
    return b23_probes[i].rva;
}

#else /* !WINDOWS: цели нет — совместимость Linux-сборки CI */

void pass_b2023_pagemap_install(void) { }
int  pass_b2023_probe_count(void) { return 0; }
const char* pass_b2023_probe_tag(int i) { (void)i; return "?"; }
unsigned long pass_b2023_probe_rva(int i) { (void)i; return 0; }
void pass_b2023_threadfix(unsigned long long teb) { (void)teb; }
int  pass_b2023_waitfix(unsigned long long addr) { (void)addr; return 0; }

#endif /* WINDOWS */
