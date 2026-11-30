# test_binaries — тестовые бинарники для эмулятора P.A.S.S

Целевая машина: Penryn Core 2 Duo E8400 (SSE4.1 есть; SSE4.2/POPCNT/AVX/AVX2 нет
нативно). Всё здесь либо требует SSE4.2/AVX (нативно не запускается), либо
активно использует SIMD-пути.

Запуск: `pass.exe -target penryn -- <путь>` из корня P.A.S.S.

## Bun (JS-движок/рантайм; mimalloc + SIMD, тяжёлые JIT-пути)

| Файл | Версия | Статус под PASS |
|---|---|---|
| `bun-1.4.5-std.exe` | bun 1.4.5 std (SizeOfImage 0x6FEF000, ts 0x6AFEA993) | **полностью рабочий** (pagemap-профиль 1.4.5, worker'ы OK) |
| `bun-1.4.5-std-baseline.exe` | тот же образ (эталон для probe-зондов) | рабочий |
| `bun-1.4.4.exe` | bun 1.4.4 standalone | **полностью рабочий** (автодетект карты) |
| `bun-1.2.14.exe` | bun 1.2.14 | рабочий (без pagemap-фикса) |

Дым-тест каждой версии:
```
pass.exe -target penryn -- test_binaries\bun-1.4.5-std.exe -e "console.log('HELLO-OK')"
```
Рабочий workload: `run test_binaries\test.js` (map/join, Unicode TextEncoder).

## Внешние утилиты (требуют SSE4.2/AVX)

| Путь | Что | Требование | Статус под PASS |
|---|---|---|---|
| `rav1e-sse4\rav1e-cli.exe` | AV1-энкодер (rav1e 0.8.1, сборка sse4) | SSE4.x | **3 кадра AV1 закодированы**, exit 0 |
| `rav1e-avx2\` | rav1e.dll (AVX2-сборка, библиотека) | AVX2 | DLL — нужен харнесс, не тестировался |
| `zstd\zstd-v1.6.0-win64\zstd.exe` | Zstandard CLI 1.6.0 | SIMD-пути сжатия | **8 МБ сжато**, exit 0 |
| `pcsx2\pcsx2-qt.exe` | PCSX2 2.8.2 (PS2-эмулятор) | **AVX2 жёстко** | CPU-проверка пройдена, мастер настройки открылся; GUI медленный под DR (закрыт вручную) |
| `..\Blender Versions\blender-5.2.5` | Blender 5.2.5 (требует SSE4.2) | SSE4.2 | полностью рабочий (см. BUN-SPIN-REPORT.md) |

## Тестовые данные
- `test_data.bin` — 8 МБ случайных данных (для zstd)
- `test_input.y4m` — 160×90 4:2:0, 10 кадров (для rav1e)
- `test.js` — JS-workload для bun

## Исходники загрузок
`downloads\` — оригинальные архивы (rav1e 0.8.1, zstd 1.6.0, PCSX2 2.8.2, 7zr.exe).

Бинарники в git НЕ коммитятся (сотни МБ); коммитятся только README и скрипты.
