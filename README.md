<!-- Логотип: замените docs/assets/logo.svg на свой логотип (png тоже подойдёт — поправьте путь ниже) -->
<p align="center">
  <img src="docs/assets/logo.svg" width="180" alt="P.A.S.S — логотип (заглушка, замените на свой)">
</p>

<h1 align="center">P.A.S.S</h1>
<h3 align="center">Performance Adaptive SIMD Substitution</h3>

<p align="center">
  <a href="https://github.com/deblinux-dev/P.A.S.S/actions/workflows/ci.yml"><img src="https://github.com/deblinux-dev/P.A.S.S/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/deblinux-dev/P.A.S.S/releases"><img src="https://img.shields.io/badge/release-v0.1.0--beta.1-blue" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey" alt="Platform">
  <img src="https://img.shields.io/badge/runs%20on-Core%202%20Duo-orange" alt="Runs on Core 2 Duo">
  <img src="https://img.shields.io/badge/emulates-SSE4.2%20%7C%20AVX%20%7C%20AVX2%20%7C%20FMA%20%7C%20BMI-9cf" alt="Emulated ISA">
</p>

---

## Что это и зачем

P.A.S.S — это инструмент, который позволяет **запускать на старых процессорах программы,
требующие современных инструкций**. Если ваше железо — например, Core 2 Duo (Penryn) —
не умеет SSE4.2, AVX2, FMA или BMI, многие современные приложения просто отказываются
стартовать или падают. С P.A.S.S они запускаются.

Никакой магии «покупаем новый ПК»: P.A.S.S подменяет процессор на лету. Программа
искренне верит, что работает на современном CPU, и запрашивает новые инструкции —
а P.A.S.S тихо выполняет их за неё на старом железе.

**Ключевой принцип — «эмулируем только то, чего нет».** Всё, что процессор умеет
аппаратно, идёт на него напрямую без какого-либо вмешательства и с нативной скоростью.
Эмулируются лишь отсутствующие инструкции, поэтому просадка производительности
существенно меньше, чем у полных эмуляторов: типичный код приложения (целые числа,
обычная логика, ввод-вывод) работает на полной скорости процессора.

**Кому может пригодиться:**

- владельцам старых, но вполне рабочих машин, которым нужна современная программа
  (Blender, эмуляторы, свежие CLI-утилиты);
- тем, кто поддерживает парк старых компьютеров — офисы, оффлайн-машины, учебные классы;
- энтузиастам ретро-железа, которым интересно «выжать максимум» из старого CPU;
- разработчикам, которым нужно проверить программу на «медленном» наборе инструкций.

## Как это работает (коротко)

1. **Динамическая инструментация.** P.A.S.S на базе DynamoRIO перехватывает каждый
   базовый блок программы перед исполнением и переписывает его на лету.
2. **Механическая замена.** Большинство новых векторных инструкций — это старые
   инструкции с новой кодировкой: `VEX.128` переводится в legacy-SSE один-в-один,
   `VEX.256` (AVX2/256-бит) — на пару 128-битных операций с «теневым» хранением
   верхних половин регистров.
3. **Эмуляция отсутствующих.** Инструкций, которых на старом CPU нет вовсе
   (POPCNT, LZCNT/TZCNT, MOVBE, BMI1/2, FMA, AES-NI, PCLMUL, строковые SSE4.2 и др.),
   заменяются эквивалентными последовательностями или быстрыми эмуляторами.
4. **Спуфинг CPUID.** Программы проверяют возможности CPU перед запуском — P.A.S.S
   убеждает их, что инструкции есть, и честно предоставляет их эмуляцию.
   В том числе через `IsProcessorFeaturePresent` на Windows.

Подробности: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · покрытие инструкций:
[docs/COVERAGE.md](docs/COVERAGE.md).

## Что протестировано

Текущая версия: **v0.1.0-beta.1** — первая публичная бета. Всё, что ниже,
проверено на реальной машине Core 2 Duo E8400 (Penryn, без SSE4.2/AVX).

| Программа | Требование CPU | Статус | Скриншот |
|---|---|---|---|
| **Blender 5.2.5** (GUI + рендер) | SSE4.2 | ✅ работает | ![Blender 5.2](docs/screenshots/blender-5.2.svg) |
| **Cinema 4D R25** | SSE4.2 | ✅ работает | ![Cinema 4D R25](docs/screenshots/cinema4d-r25.svg) |
| **Godot 4.5** (игровой движок) | SSE4.1 | ✅ работает | ![Godot 4.5](docs/screenshots/godot-4.5.svg) |
| **OpenCode CLI** (AI-ассистент, движок Bun) | SSE4.2 | ✅ работает | ![OpenCode](docs/screenshots/opencode.svg) |
| **Bun** 1.4.5 / 1.4.4 / 1.2.14 (JavaScript-рантайм, включая Web Workers) | SSE4.2 | ✅ работает | ![Bun](docs/screenshots/_placeholder.svg) |
| **PCSX2** 2.8 (эмулятор PlayStation 2) | AVX2 (жёсткая проверка) | ✅ проходит проверку CPU | ![PCSX2](docs/screenshots/pcsx2.svg) |
| **rav1e** (кодировщик AV1, сборка SSE4) | SSE4.x | ✅ кодирует | ![rav1e](docs/screenshots/_placeholder.svg) |
| **zstd** (сжатие данных) | SSE2 | ✅ работает | ![zstd](docs/screenshots/_placeholder.svg) |
| Blender 4.x | SSE4.2 | ❌ план (см. TODO) | — |

> **Примечание о скорости:** под эмуляцией приложение работает медленнее нативного —
> насколько именно, зависит от того, какую долю кода составляют эмулируемые инструкции.
> Тяжёлые графические приложения могут заметно дольше стартовать — это ожидаемо.

## Установка и запуск

### Windows (проще всего)

1. Скачайте `PASS-win-x64.zip` из [релиза](https://github.com/deblinux-dev/P.A.S.S/releases)
   и распакуйте.
2. Запускайте программы так:

```bat
pass.exe -target penryn -- "C:\path\to\program.exe" аргументы
```

`pass.exe` сам найдёт, а при отсутствии — скачает и установит DynamoRIO.

> Для OpenCode в комплекте есть готовый лаунчер `opencode-pass.cmd` — он сам поднимает
> фоновый сервис и запускает CLI.

### Linux

```bash
./pass -target core2 -- ./my_program аргументы
# или напрямую через DynamoRIO:
drrun -c libpass_client.so -target core2 -- ./my_program аргументы
```

### Флаги

| Флаг | По умолчанию | Что делает |
|---|---|---|
| `-target <имя>` | `core2` | Профиль целевого CPU: `core2`, `penryn` (SSE4.1 нативно), `nehalem`, `westmere`, `sandybridge`, `haswell`, `native` |
| `--debug` | выкл | Полный диагностический вывод клиента. **По умолчанию P.A.S.S молчит** — пользователь видит только вывод запущенной программы |
| `-strace` | выкл | Трассировка системных вызовов (диагностика, нужен вместе с `--debug`) |
| `-verbose 0..4` | 0 | Подробность отладочного вывода (в паре с `--debug`) |
| `-expose_avx 1` | 0 | Объявить в CPUID также AVX/AVX2/FMA/BMI (опционально; по умолчанию эмулируется только SSE4.2/POPCNT/AES/MOVBE/LZCNT) |
| `-emu_mask <hex>` | — | Вручную задать набор «эмулируемых» фич в CPUID (тонкая настройка) |
| `-nospoof` | выкл | Отключить подмену CPUID (показать настоящий CPU) |

Остальные флаги — диагностические (бисекция путей эмуляции), полный список —
в `src/pass.c`, `parse_options`.

## Сообщение об ошибках

Нашли баг — программа не стартует, падает или ведёт себя странно? Откройте
[Issue](https://github.com/deblinux-dev/P.A.S.S/issues) и приложите **полный вывод
с флагом `--debug`**:

```bat
pass.exe --debug -target penryn -- program.exe
```

В debug-режиме P.A.S.S печатает всё необходимое для диагностики: какая инструкция
эмулировалась, где произошёл сбой, статистику трансляции. Без этого вывода
разобраться в проблеме обычно невозможно.

## Сборка из исходников

**Linux** (gcc/clang, cmake):

```bash
# 1. DynamoRIO 11.91
curl -LO https://github.com/DynamoRIO/dynamorio/releases/download/cronbuild-11.91.20763/DynamoRIO-Linux-11.91.20763.tar.gz
tar xzf DynamoRIO-Linux-11.91.20763.tar.gz

# 2. P.A.S.S
cd P.A.S.S && mkdir -p build && cd build
cmake .. -DDynamoRIO_DIR=/path/to/DynamoRIO-Linux-11.91.20763/cmake
make -j
# → build/libpass_client.so + ./pass (обёртка)
```

**Windows** (MSVC 2019+ BuildTools, cmake + Ninja):

```bat
cmake -S . -B build -G Ninja -DDynamoRIO_DIR=C:\path\to\DynamoRIO-Windows\cmake
cmake --build build --config Release
# → build\pass_client.dll
# лаунчер:
cl /O2 /Fe:pass.exe tools\pass_launcher.c
```

Требования: cmake 3.7+ (**не 4.x** — bundled-конфиг DynamoRIO с ним несовместим),
DynamoRIO 11.91. 64-бит.

**Автоматически:** CI собирает Linux и Windows на каждый коммит; тег `v*`
создаёт GitHub Release с готовыми архивами `PASS-win-x64.zip` и `PASS-linux-x64.zip`.

## Дорожная карта (TODO)

- **Blender 4.x на Windows.** Ранняя инъекция DynamoRIO не срабатывает на бинарях
  Blender 4.2+ (на Linux работает — материал для upstream-issue готов:
  [docs/DR-BLENDER-ISSUE.md](docs/DR-BLENDER-ISSUE.md)). План — локальная пересборка
  DynamoRIO с патчем пути ранней инъекции с обязательным полным регрессом
  (замена DR-билда «в лоб» запрещена: официальный 11.92 конфликтует с Bun).
- **Точный FMA.** Сейчас FMA эмулируется с двойным округлением (mul → add);
  план — слитное округление.
- **Гейting inline TZCNT/LZCNT** — устранить редкий краш DR в сильно многопоточном
  serve-пути (гейт сейчас выключен, эмуляция идёт через безопасный путь).
- **Стабильность:** редкий краш при выходе bun 1.2.14 + Worker; флаповый старт GUI
  Blender 5.2.
- **AVX-512 / EVEX / SHA-NI / GFNI** — не эмулируются, в дальних планах.
- **Производительность** — кэширование трансляций, снижение оверхеда clean call.
- **JIT-код** (JavaScriptCore и т.п.) — trap-and-patch для динамически
  генерируемого кода.

## Спасибо

Выпуск этого инструмента стал возможен в том числе благодаря помощи ИИ:
нейросети активно участвовали в тестировании, поиске и отладке трудноуловимых
багов — без этого первая рабочая версия появилась бы в разы позже. «Элитные»
модели вроде Claude, OpenAI или Meta* (запрещённая в РФ, признана экстремистской)
не использовались; в том числе применялись отечественные нейросети, такие как
GigaChat, и открытые модели.

## Лицензия

MIT. DynamoRIO — BSD.
