# TNP-REPORT — Windows-испытания trap-and-patch (B-2042, 2026-12-01)

Испытания на целевой машине (Penryn-класс CPU, честный CPUID leaf1 ECX=0C08E3FD,
SSE4.2/POPCCNT/AES отсутствуют). Сборка: MSVC 19.29 + Ninja, pass_tnp.dll в корне
рядом с pass.exe, запуск `pass.exe -mode tnp -- app.exe`.

## Что сработало

1. **Ядро TNP живое**: минимальный пробник (CPUID-проверка + popcnt) под
   `pass.exe -mode tnp` проходит: CPUID-спуф возвращает
   ECX=02D8E3FF (SSE4.1/4.2+POPCNT+AES+PCLMUL+MOVBI выставлены, AVX погашен),
   popcnt эмулируется через #UD → VEH → стаб, exit 0.
2. **cmd.exe** (`-mode tnp -- cmd.exe /c echo X`) — работает, exit 0.
3. **DR-режим на той же машине**: bun 1.4.5 std `--version` — 15.4 с, exit 0.

## Найденные и исправленные баги (коммит B-2042)

1. **MSVC-сборка**: `near` — зарезервированное слово (переименован в `near_to`
   в tnp_core.h/tnp_stub.c/pass_tnp.c/tnp_linux.c); сломанный строковый литерал
   в pass_launcher.c (справка -mode).
2. **Скан патчил собственный DLL** → `__cpuidex` эмулятора ловил собственный
   ud2 → бесконечная рекурсия VEH → stack overflow (0xC00000FD). Фикс: модуль
   pass_tnp.dll исключён из скана (tnp_self).
3. **os_code_writable защищала только 1 страницу**: ud2 на границе страницы
   писал во вторую страницу без VirtualProtect → C0000005 (bun на сайте
   bun+...51FFF). Фикс: многопланировочная защита по [addr, addr+len).
4. **Ложно-позитивные CPUID-сайты** (байты 0F A2 внутри disp32/imm32 чужих
   инструкций: `E8 0FA2xxxx` call, `48 8D 05 xx0FA2xx` lea): ud2-патч ломал
   ветвления — cmd.exe падал с прыжком в кучу (0xC0000005, RIP=heap), bun
   «вис» без единого исключения. Фикс: verify_start в pass_tnp.c —
   бинарный поиск по .pdata (RUNTIME_FUNCTION) + собственный length-декодер
   x86-64 (insn_len64) от начала функции до кандидата; сайт патчится только
   если walk точно попал. Декодер полный (ModRM/SIB/disp/imm, FPU-байтовые
   формы — reg-часть ModRM).
5. **Баг бинарного поиска**: `rf--` вместо `rf += lo - 1` — walk шёл от
   мусорного «начала функции» и подтверждал всё подряд.
6. **0F 1F (multi-byte NOP)** трактовался как без-ModRM → дрейф walk →
   реальные сайты отбраковывались (CPUID-спуф флатил: то спуф, то нет).
   0F 1E (endbr) — +1 байт (FA/FB/...).
7. **IAT-хук CreateProcessW/A валит процесс** (краш внутри kernelbase,
   CreateProcessInternalW-цепь, чтение [0xB], rcx=3, ra=0): воспроизводится
   на cmd.exe, когда тот спавнит внешний процесс (Git-овский echo.exe из
   PATH!). Переведён в opt-in: PASS_TNP_CHILD=1 (по умолчанию выключен).

## Ключи диагностики (env)

PASS_TNP_LOG=файл (журнал с таймстампами: скан ~2.4-2.7 с на bun.exe,
13781-14129 сайтов), PASS_TNP_NOSCAN / PASS_TNP_NOCPUID / PASS_TNP_NOTZCNT —
бисекция, PASS_TNP_SCAN_ALL=1 — старый скан всех модулей, PASS_TNP_CHILD=1 —
включить IAT-хуки, PASS_TNP_NOCHILD/EAGER/TRESH/NONATIVE — прежние.

## bun 1.4.5 std под TNP — НЕ работает пока

* Без CPUID-спуфа (PASS_TNP_NOCPUID=1): bun штатно отказывается
  «missing SSE4.2» за ~12 с — TZCNT-патчинг (13.8K сайтов) безопасен.
* С CPUID-спуфом: все 5 ловушек (vendor/leaf1/leaf7/leaf 80000001?) на
  bun+0x51DADF8.. и bun+0x5370 спуфятся корректно, затем bun **блокируется**:
  CPU 0% (за 10 с delta 0), 3 потока, WS ~95 МБ — deadlock в нативном
  ожидании, БЕЗ единого исключения (ни popcnt, ни tzcnt не исполняются).
  Это не спин и не FP-коррупция (FP-сайты теперь отбраковываются; на честном
  CPUID bun живёт до своей проверки).
* Под DR-режимом тот же bun: 15.4 с, exit 0 — значит блокировку создаёт
  взаимодействие TNP-спуфа с чем-то на старте bun (гипотезы: bun ждёт
  подсистему/поток, чей код содержит спуфнутые пути; проверка leaf7/ECX-маски
  у Zig-детектора не совпадает с ожиданиями bun; sleep/condvar-путь).

## opencode под TNP

Не пробовал осмысленно: bun-ребёнок всё равно не работает, а IAT-инжект
в детей выключен (краш, см. п.7). Отложить до починки bun.

## РАЗРЕШЕНИЕ (B-2044, 2026-12-01): корень найден и починен

### Корень — не deadlock в приложении, а порча кода ложно-позитивными ud2-патчами

Воспроизведено в песочнице (Linux-риг той же tnp_core): opencode v2.4.3 падал
SIGSEGV на `mov %rdx,0x20(%rdi)` с rdi=0x20. Причина: в bun-коде стоит пара

```
4e 8d 2c f3    lea    r13,[rbx+r14*8]      ← SIB-байт = F3
49 0f bd d6    bsr    rdx,r14
```

Сканер видел байты `F3 49 0F BD` — побайтно неотличимо от `lzcnt rdx,r14` —
и бил ud2 прямо в SIB/следующую инструкцию, ломая ОБЕ. Статический патч
без проверки границ инструкций принципиально ловит этот класс: **два
разных потока краха (SEGV на rdi=0x2 и на rdi=0x20) — одна причина**.

На Windows то же самое усугублялось политикой walk-fail→trust в
verify_start: length-декодер не знал VEX/EVEX → десинхронизация на любом
AVX-куске кода (simdutf и пр.) → walk-fail трактовался как «доверяем» →
FP-сайты патчились → bun получал битые инструкции → уходил в native-wait
(тот самый «deadlock: CPU 0%, 3 потока»). DR-режим динамический и этим
классом не болеет.

### Исправления (src/tnp_core.c — общее ядро; эффект и на Windows)

1. **tnp_insn_len (единый length-декодер, перенесён в ядро)**: + VEX
   (C4/C5, карты 0F/0F38/0F3A с imm8-формами), + EVEX (62) — walk больше
   не десинхронизируется на AVX-коде.
2. **walk-fail → ОТКАЗ сайту** (было trust) в verify_start обеих
   оболочек: непроверенный сайт не патчится. Пропуск сайта безопаснее:
   genuine-tzcnt без патча на Penryn даёт BSF-семантику (локальный дефект
   при src==0) вместо порчи чужой инструкции.
3. **Linux-риг**: os_code_writable теперь многопланировочная (как
   Windows-фикс B-2042 — ud2 у границы страницы писал в следующую без
   mprotect → SIGSEGV на bun), + verify_start через .eh_frame_hdr /
   внешний список границ (PASS_TNP_VERIFY_FILE: адреса инструкций из
   objdump — для бинарников без unwind-информации, как bun/opencode).
4. **CPUID-спуф выровнен с emu_cpuid (доказанный DR-режим)**: leaf1
   ECX = честные биты Penryn-уровня (0xE3FD) ∪ эмулируемые → на Penryn
   ровно 0x02D8E3FF (как наблюдалось); leaf 7.0 → EBX/ECX/EDX = 0
   (Penryn листа 7 не имеет — раньше сквозь маску мог протечь мусор
   хоста: AVX-512 и пр.); leaf 0xD → 0 (XSAVE скрыт; раньше протекал
   сырой лист при спрятанном XSAVE); EDX 0x80000001: AVX512-биты
   гашены. FMA(12)/F16C(29) больше не светятся на новом хосте.
5. **Эмулятор дополнен всем SSE4.1/4.2** (30 форм: ptest, pcmpeqq,
   pcmpgtq, pmuldq, pmulld, packusdw, phminposuw, movntdqa,
   pblendvb/blendvps/blendvpd (маска XMM0), roundps/pd/ss/sd,
   blendps/pd, dpps/dppd, mpsadbw, insertps, pextrb/w/d/q, extractps,
   pinsrb/d/q): витрина CPUID заявляет SSE4.1/4.2 — на Penryn эти формы
   #UD естественны → ловушка → эмуляция; без этого opencode падал на
   первой же pcmpeqq. **KAT расширен до 93 кейсов — все побитно против
   железа** (заодно KAT поймал две ошибки первого порта: перепутанные
   опкоды pextrb/pextrd и источник лейнов у roundps/pd — исправлены).
6. **Windows-shell**: HANGWATCH (п. «Что делать дальше» п.1) — поток-
   сторож: тишина ловушек дольше PASS_TNP_HANGSEC (15 с) → для каждого
   потока SuspendThread/GetThreadContext → pc + скан стека →
   `[HANGW] tid=.. pc=mod+RVA stack: mod+.. mod+..` в PASS_TNP_LOG;
   один дамп на эпизод тишины; PASS_TNP_NOHANGWATCH=1 — выкл. Модульная
   таблица предвычислена на init — VEH больше не зовёт
   CreateToolhelp32Snapshot (loader/heap-lock в контексте исключения).

### Доказательства (Linux-риг, qemu-x86_64 -cpu Penryn = модель целевой машины)

| Тест | Результат |
|---|---|
| tnp_kat (93 кейса, из них 31 новых SSE4.1/4.2) | PASS=93 FAIL=0, побитно |
| tnp_e2e + bench (суммы/байты native vs риг) | 7/7 OK |
| bun 1.4.5 --version под Penryn-моделью | **exit 0**, ловушек: CPUID+TZCNT+естественные #UD — все эмулированы |
| opencode v2.4.3 (bun 1.4.4) под Penryn-моделью | **exit 0**, ловушек ~12k: TZCNT 9943, POPCNT 1257, CPUID 455, прочие #UD 215 |
| lea+bsr FP-сайт (0x1ef5545) | отбракован verify (0 патчей) |
| HANGWATCH вживую (hangtest: сон в потоке) | дамп стеков: `libc.so.6+.. ← pthread_join ← hangtest+0x120e` |

Ожидание для Windows: bun больше не должен «висеть» (FP-порча ушла);
если всё же зависнет — PASS_TNP_LOG теперь даёт [HANGW]-стеки всех
потоков без отладчика (то, чего не хватало в B-2042).

## Windows-испытания B-2044 на реальной машине (после pull 2465010..b0412d3, 2026-12-02)

Сборка локально из B-2044 (MSVC+Ninja), pass.exe+pass_tnp.dll в корне.
Релиз v0.2.9 НЕ содержит pass_tnp.dll (фикс упаковки b0412d3 пошёл после
тега) — пакетировать надо с B-2044+.

| Приложение | Результат |
|---|---|
| tnp_probe (CPUID+popcnt) | **OK**, exit 0, ECX=02D8E3FF, 7 сайтов, все ловушки ок |
| cmd.exe /c echo | **OK**, exit 0 (sites=0 — FP-класс в образе cmd отбракован) |
| **bun 1.2.14 --version** | **OK, exit 0 за 27 с** — ПЕРВЫЙ рабочий JIT-бинарь под TNP |
| bun 1.4.4 --version | флат: то AV C0000005 (43 с), то вис — 8 ловушек OK, потом тишина |
| bun 1.4.5 std --version | висит: 5 ловушек CPUID OK → тишина |
| opencode OpenCode.exe --version | exit 0x80000003 (18 с): 4 CPUID OK + 2 TZCNT эмулированы → необработанный int3 |

### Новая фактура для bun 1.4.4/1.4.5 (HANGWATCH сработал)

Главный поток висит в **ZwWaitForAlertByThreadId** (SRWLOCK/CONDVAR):
`ntdll+0xA0764 ← bun+38c6 ← bun+67c6 ← bun+5298c48 ← ntdll+2c28c ←
bun+5298b6e ← bun+1cc5162 ← bun+4ff0 ← bun+51e16c5 ← bun+51dad34 ←
bun+51dab6d ← KERNEL32+17034`. Воркеры: ZwWaitForWorkViaWorkerFactory
(обычный idle). Значит: bun ждёт condvar, который никто не поднимает —
прямо после CPU-детекта (frame bun+51dad34 = район сайтов CPUID).
Это НЕ FP-порча (FP отбракованы; на честном CPUID bun живёт до своей
проверки и выходит сам) и не спин (CPU 0%). Гипотезы: bun 1.4.x ждёт
сигнала от потока/подсистемы, которая под TNP не стартует; или спуфнутая
комбинация leaf7/leafD вводит bun в путь с ожиданием.

### opencode: необработанный int3 на ЗАПАТЧЕННОМ сайте

Хронология: 4 CPUID-спуфа OK → TZCNT-ловушка OpenCode+b4843e → эмуляция OK
(rcx_in=3) → TZCNT-ловушка b483e4 → эмуляция OK → **дважды 80000003 на
pc=b4843e БЕЗ продолжения VEH** (нет depth/entered/ok логов → наш VEH
вышел рано: pc=Rip-1 не совпал с сайтом или *(pc)!=0xCC). Сайт был
запатчен int3 (len<5, E9 не влезает). Две версии: (а) Rip у BREAKPOINT
не pc+1 в этом контексте (повторное исполнение после CONTINUE_EXECUTION?
вход через CD 03?); (б) Zig-panic int3 перезаписал/соседствует. Нужен лог
Rip при 80000003 в VEH-ANY (сейчас логируется только ExceptionAddress).

### Прочее

* HANGWATCH сам генерирует шум: чтение стека цели бьётся о границу стека —
  pass_tnp.dll+0x9100 R на addr=rsp&~0xFFF (ловится __try, но мусорит
  VEH-ANY). Обернуть чтения стека и не логировать AV из HANGWATCH.
* bun 1.4.4: 43.8 с до AV — нетипично медленно, возможноswap на машине
  (свободно ~0.5 ГБ из 6 ГБ, браузер/офис едят память).

## Что делать дальше (второй ИИ)

0. (B-2044: ВЫПОЛНЕНО — корень FP-класса lea+bsr найден, см. «РАЗРЕШЕНИЕ»;
   HANGWATCH встроен. Результат на реальной Windows: bun 1.2.14 работает,
   bun 1.4.x — condvar-детлок после CPUID-детекта, opencode — int3 на
   запатченном сайте, см. «Windows-испытания B-2044» выше.)
1. **int3-сайт (opencode)**: логировать Rip и байты [pc..pc+4] при
   EXCEPTION_BREAKPOINT в VEH-ANY; проверить семантику Rip для int3 без
   отладчика и повторный вход. Возможно: не патчить int3-ом сайты вообще
   в многопоточных приложениях (только E9, иначе оставлять ud2-ловушку —
   2 байта всегда влезают в len>=2).
2. **bun 1.4.x condvar-детлок**: главный поток в
   ZwWaitForAlertByThreadId сразу после CPU-детекта (стек в
   «Windows-испытания B-2044»). Сравнить с bun 1.2.14 (работает!) —
   чем 1.4.x отличается в старте (std.Progress? thread pool? TLS?).
   Проверить спуф leaf7 (EBX/ECX/EDX=0) и leaf 0x80000001 (LZCNT бит)
   — не создаёт ли «есть SSE4.2, нет LZCNT» противоречивый профиль для
   Zig-детектора. Быстрый тест: спуфить leaf 0x80000001 ECX бит5 (LZCNT)
   в 1 и посмотреть.
3. IAT-хук (п.3 старый) — прежний.
4. TZCNT-сайты (п.4 старый) — прежний. bun 1.2.14 прошёл за 27 с на
   2-ядерной машине при 0.5 ГБ свободной RAM — для сравнения DR-режим
   на нём не замерялся в этой сессии.

## РАЗРЕШЕНИЕ-2 (B-2046…B-2048, 2026-12-02): int3 снят, КОРЕНЬ краха
## opencode найден (emit_mov_imm REX), детлок bun сужен, релиз v0.2.10

Выполнено по инструкции «Что делать дальше» п.1–4 (упорядочено по влиянию).

### п.1 — int3-патч снят (B-2046)

- `tnp_maybe_patch`: int3-латка ВЫКЛЮЧЕНА по умолчанию — len<5 (E9 не
  влезает) сайт остаётся на ud2-ловушке (eager) или естественном #UD
  (динамический). Стоимость ловушки идентична (~мкс), класс отказов
  «0x80000003 на запатченном сайте» снят целиком. Opt-in: `PASS_TNP_INT3=1`.
- `tnp_bp_site(rip)` — единый разбор #BP для обеих оболочек: кандидат
  Rip-1 (байт CC ИЛИ patch_kind==JMP — гонка переходного CC протокола
  E9-латки) и кандидат Rip (байт CC по Rip и Rip-1 != CC — экзотика
  доставки; чужой int3 прямо перед нашим сайтом НЕ глотается).
- VEH при EXCEPTION_BREAKPOINT пишет BP-FACT: точный Rip,
  ExceptionAddress, delta, байты [Rip-3..Rip+9] __try-безопасно.
- Регрессия: KAT 93/93; e2e 7/7 (+ opt-in int3-путь побайтно = native);
  юнит tnp_bp_site 6/6; **bun 1.4.5 --version под qemu-Penryn — exit 0**
  (39070 сайтов, 26 ловушек, все эмулированы).

### п.2 — КОРЕНЬ краха opencode: emit_mov_imm REX.R→REX.B (B-2047)

Репрод Linux-риг (opencode v2.4.3, qemu -cpu Penryn): SIGSEGV на
`mov %rdx,0x20(%rdi)` c rdi=0x20 — та же сигнатура, что на Windows.
Функция вошла с валидным rdi (cmpb 0x29(%rdi) на входе прошёл), между
входом и крашем ни одна инструкция rdi не пишет; единственное событие —
`tzcnt %r11d,%r15d` (f3 45 0f bc fb) через ud2-ловушку → E9 → нативный
стаб (в цикле — повторные исполнения уже через стаб, молча).

**БАГ**: `emit_mov_imm` (C7 /0 «mov r/m, imm32») ставил REX.R, а у C7 /0
приёмник — RM-поле ModRM (расширяется REX.B; reg-поле = /0, REX.R
игнорируется). Для dst=r8..r15 cold-путь стаба TZCNT/LZCNT (src==0 →
dst=ширина) писал imm в ЧУЖОЙ регистр rm&7: dst=r15 (modrm C7) →
`mov EDI, 0x20` — отсюда rdi=0x20; dst=r8 → порча RAX. dst оставался
нетронутым. Класс не ловился: KAT покрывает C-эмулятор, e2e-asm — только
низкие регистры (len=4 без REX → без стаба), REX-формы (len=5) стабами
не покрывались вовсе.

**ФИКС**: REX.B. Новый тест `tests/stub_validate.c` (+ ассемблерный жгут
`tests/stub_call.S`, вызов с маркерами во всех 16 GPR, ABI-корректный):
полная матрица форма{POPCNT,TZCNT,LZCNT} × dst × src × размер{32,64} ×
8 векторов — результат против железа, все 6 флагов, сохранность
остальных 15 GPR. **9624 теста FAIL=0** (до фикса — падение на TZCNT
dst=r8: rax=0x20). Включён в tests/run_tnp.sh (постоянный).

**ДОКАЗАТЕЛЬСТВО**: opencode v2.4.3 --version, qemu-Penryn + риг:
БЫЛО exit 139 (panic Bun, SIGSEGV rdi=0x20) → **СТАЛО exit 0,
«opencode v2.4.3»** (39289 сайтов, 11258 ловушек — все эмулированы,
9м48с TCG). Windows использует тот же tnp_stub.c — SIGSEGV-класс
opencode снят и на целевой машине.

### п.2 — детлок bun 1.4.x: диагноз сужен + переключатели спуфа (B-2048)

Дизасм bun-windows-x64 1.4.5 по кадрам HANGWATCH (ImageBase 0x140000000):

```
ntdll!ZwWaitForAlertByThreadId          (ожидание)
 ← kernel32!AcquireSRWLockExclusive     (IAT 0x1469172c8)
 ← bun+0x38c6   (возврат из call *IAT)
 ← bun+0x67c6   (обёртка 0x1400037e0)
 ← bun+0x5298c48(call 0x14181d980 — TLS-sizeclass-диспетчер аллокации:
                  cmp $0x10,%rdx; %gs-слот; cmp $0x400)
 ← bun+0x5298b6e(mul-overflow размера, call 0x145298ba0)
 ← bun+0x1cc5162(call 0x145298b00)
 ← bun+0x4ff0   (call 0x141cc4f70 — Zig-инициализация)
 ← bun+0x51dad34(call 0x140004f00 — стартовая последовательность)
 ← bun+0x51dab6d(Zig start.s)
```

ИТОГ: **стартовая АЛЛОКАЦИЯ bun 1.4.x висит на глобальном SRW-локе кучи
(AcquireSRWLockExclusive) сразу после CPUID-детекта** — это не condvar-
ожидание подсистемы. Кандидаты: (i) рекурсивный acquire самим главным
потоком (SRW не рекурсивен → мгновенный самодедлок) на пути, выбранном
спуф-профилем; (ii) лок держит поток, застрявший в TNP-обработке (по
дампу воркеры idle — теперь с RAX в дампе видно syscall каждого);
(iii) порча памяти (стабы закрыты B-2047, SSE4.x C-эмуляция — KAT 93
побитно; маловероятно). Windows-vs-Linux-риг расхождение не обязано
быть противоречием: bun-windows-x64 и bun-linux-x64 — РАЗНЫЕ бинари.

Переключатели спуфа для прогонов на целевой машине (см. коммит B-2048):

- `PASS_TNP_LZCNT_LEAF=0` — LZCNT в leaf 0x80000001 бит5 СБРОШЕН
  (гипотеза (а): «есть SSE4.2, нет LZCNT»; дефолт — установлен, как DR)
- `PASS_TNP_LEAF7=raw` — leaf 7.0 не занулять (контроль хоста)
- `PASS_TNP_LEAFD=raw` — leaf 0xD не занулять
- `PASS_TNP_INT3=1` — вернуть int3-латки (диагностика BP-пути)
- существующие: PASS_TNP_NOCPUID / NOTZCNT / NOSCAN / SCAN_ALL /
  CHILD / EAGER / THRESH / NONATIVE / HANGSEC / NOHANGWATCH / DUMP

### п.3 — HANGWATCH без шума (B-2048)

Постраничное чтение (VirtualQuery, только COMMITTED, кеш страницы;
отказ → СКИП страницы, не break); AV из HANGWATCH — поток-маркер
tnp_hw_busy → короткая [HANGW]-строка вместо VEH-ANY-дампа и
CONTINUE_SEARCH (локальный __except); в дампе потока — RAX (номер
активного syscall в момент wait — сверка с таблицей Zw* по RVA).

### п.4 — релиз v0.2.10

CI: после упаковки PASS-win-x64.zip — распаковка КАК ЮЗЕР и ЖЁСТКАЯ
проверка наличия/непустоты pass.exe + pass_client.dll + pass_tnp.dll
(в v0.2.9 DLL отсутствовал — фикс упаковки шёл после тега; мягкий
smoke этого не ловил). TNP-smoke cmd.exe — из распакованного пакета.

### Итоговая таблица (Linux-риг, qemu-x86_64 -cpu Penryn)

| Тест | Результат |
|---|---|
| tnp_kat | PASS=93 FAIL=0 (побитно) |
| stub_validate (новый, B-2047) | 9624 теста FAIL=0 (результат+флаги+сохранность 16 GPR) |
| tnp_e2e + bench + ud2-проба + спуф | 8/8 OK |
| bun 1.4.5 --version | **exit 0** (26 ловушек; 9м36с TCG) |
| opencode v2.4.3 --version | **exit 0** (11258 ловушек; 9м48с TCG) — было exit 139 |
| opt-in PASS_TNP_INT3=1 e2e | побайтно = native |
| юнит tnp_bp_site | 6/6 |

### Что проверять на реальной машине (user, по одной строке)

1. `pass.exe -mode tnp -- opencode.exe --version` — ожидание exit 0
   (стаб-фикс + int3-снятие); при 0x80000003 прислать BP-FACT из лога.
2. `pass.exe -mode tnp -- bun.exe --version` (1.4.5/1.4.4) — если висит:
   `set PASS_TNP_LOG=tnp.log` и повторить; в логе теперь [HANGW] с RAX.
3. Детлок bun 1.4.x остался? Прогнать по очереди:
   `set PASS_TNP_LZCNT_LEAF=0` (+ повтор); `set PASS_TNP_LEAF7=raw`;
   `set PASS_TNP_LEAFD=raw`; комбинации — каждый прогон с LOG.
4. `pass.exe -mode tnp -- bun1214.exe --version` — регрессия (работал).
5. DR-режим на тех же бинарях — эталон (не должен меняться).
