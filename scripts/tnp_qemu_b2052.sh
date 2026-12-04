#!/usr/bin/env bash
# ============================================================
# B-2052: qemu-Penryn — механическая проверка гипотезы B-2051
# «CPUID в JIT/heap-памяти не перехватывается» и механизма
# PASS_TNP_SCAN_JIT (e2e ЦЕЛИКОМ под TCG).
#
# Прогоны (все под qemu-x86_64 -cpu Penryn, TNP-риг):
#   [1] tnp ловушки (thresh=999999) — jit-cpuid обязан быть ЧЕСТНЫМ
#       (ok=0: честный Penryn не имеет SSE4.2, спуф имеет) при
#       спуфнутом ОБРАЗЕ (cpuid-spoof sse42=1, матрица 14/14) —
#       асимметрия профиля, как у bun на реальной машине;
#   [2] tnp стабы (thresh=1)        — то же;
#   [3] tnp + SCAN_JIT=1 (+PASS_TNP_SCAN_JIT_MAX=16МБ: кодовый буфер
#       TCG — анонимный RWX qemu-процесса — НЕ сканировать) —
#       jit-cpuid1 (путь mprotect-хука) и jit-cpuid2 (путь
#       trap-rescan) обязаны стать СПУФНЫМИ (ok=1) — паритет
#       с образом; остальной вывод не меняется.
# Функциональный вывод TNP-прогонов = host-native (байт-в-байт после
# фильтра cpuid/jit-cpuid/статистики-строк).
#
# Запуск:  bash scripts/tnp_qemu_b2052.sh
# Env:     QEMU=qemu-x86_64 (путь к бинарнику qemu-x86_64, по
#          умолчанию ищется в PATH); сначала cmake --build build
#          --target tnp_linux (нужен build/libtnp_linux.so).
# Выход:   0 = все проверки прошли.
# ============================================================
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
QEMU="${QEMU:-qemu-x86_64}"
command -v "$QEMU" >/dev/null 2>&1 || { echo "tnp_qemu_b2052: qemu-x86_64 не найден (QEMU=...)" >&2; exit 2; }
LIB="$ROOT/build/libtnp_linux.so"
[ -f "$LIB" ] || { echo "tnp_qemu_b2052: нет $LIB — соберите tnp_linux" >&2; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
PASS=0; FAIL=0
ok()  { echo "  [OK]   $1"; PASS=$((PASS+1)); }
bad() { echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }

FL="-msse4.2 -mpopcnt -mlzcnt -maes -mpclmul"
gcc -O2 $FL -o tnp_e2e "$ROOT/tests/tnp_e2e.c" || { echo "сборка e2e не удалась"; exit 2; }

qrun() { # $1=out $2=log, остальные — env-строки KEY=VAL (через qemu -E)
    local out="$1" log="$2"; shift 2
    local E=() kv
    for kv in "$@"; do E+=(-E "$kv"); done
    rm -f "$out" "$log"
    timeout 240 "$QEMU" -cpu Penryn "${E[@]}" \
        -E LD_PRELOAD="$LIB" -E PASS_TNP_LOG="$log" -E PASS_TNP_STAT=1 \
        ./tnp_e2e tnp > "$out" 2>&1
    echo $? ; }

echo "── [0] host-native (эталон функционального вывода)"
./tnp_e2e native > h_native.txt 2>&1
grep -q "^E2E-DONE" h_native.txt && ok "host-native: полное прохождение" || bad "host-native"

echo "── [1] qemu-Penryn TNP: путь ловушек (без SCAN_JIT) — асимметрия"
rc=$(qrun q_trap.txt q_trap.log PASS_TNP_EAGER=1 PASS_TNP_THRESH=999999)
if [ "$rc" = 0 ] && grep -q "^E2E-DONE" q_trap.txt; then
    ok "путь ловушек: rc=0, E2E-DONE"
else
    bad "путь ловушек: rc=$rc"
fi
grep -q "^cpuid-spoof: sse42=1 avx=0 popcnt=1 lzcnt=1" q_trap.txt \
    && ok "образ спуфнут (cpuid-spoof sse42=1)" || bad "образ не спуфнут"
grep -q "^cpuid-matrix: всего=14 несовпало=0" q_trap.txt \
    && ok "матрица трамплина 14/14" || bad "матрица трамплина"
if grep -qE "^jit-cpuid1: c=[0-9a-f]{8} ok=0" q_trap.txt && \
   grep -qE "^jit-cpuid2: c=[0-9a-f]{8} ok=0" q_trap.txt; then
    ok "ГИПОТЕЗА: JIT-cpuid ЧЕСТНЫЙ (ok=0) при спуфнутом образе — асимметрия"
    grep '^jit-cpuid' q_trap.txt
else
    bad "JIT-cpuid обязан быть честным (ok=0) без SCAN_JIT"
    grep '^jit-cpuid' q_trap.txt
fi

echo "── [2] qemu-Penryn TNP: путь стабов (без SCAN_JIT)"
rc=$(qrun q_stub.txt q_stub.log PASS_TNP_EAGER=1 PASS_TNP_THRESH=1)
[ "$rc" = 0 ] && grep -q "^E2E-DONE" q_stub.txt \
    && ok "путь стабов: rc=0, E2E-DONE" || bad "путь стабов: rc=$rc"
grep -qE "^jit-cpuid1: c=[0-9a-f]{8} ok=0" q_stub.txt \
    && grep -qE "^jit-cpuid2: c=[0-9a-f]{8} ok=0" q_stub.txt \
    && ok "путь стабов: JIT-cpuid честный (ok=0)" || bad "путь стабов: JIT-cpuid"

echo "── [3] qemu-Penryn TNP+SCAN_JIT — паритет профиля"
rc=$(qrun q_jit.txt q_jit.log PASS_TNP_EAGER=1 PASS_TNP_THRESH=1 \
     PASS_TNP_SCAN_JIT=1 PASS_TNP_SCAN_JIT_MAX=16777216)
if [ "$rc" = 0 ] && grep -q "^E2E-DONE" q_jit.txt; then
    ok "SCAN_JIT: rc=0, E2E-DONE"
else
    bad "SCAN_JIT: rc=$rc"; tail -5 q_jit.txt
fi
if grep -q "^jit-cpuid1: .* ok=1" q_jit.txt && grep -q "^jit-cpuid2: .* ok=1" q_jit.txt; then
    ok "SCAN_JIT: JIT-cpuid = СПУФ в обоих путях (mprotect-хук + trap-rescan)"
    grep '^jit-cpuid' q_jit.txt
else
    bad "SCAN_JIT: JIT-cpuid не спуфится"
    grep '^jit-cpuid' q_jit.txt
fi
grep -q "JIT-скан(mprotect)" q_jit.log && grep -q "JIT-скан(trap)" q_jit.log \
    && ok "SCAN_JIT: оба триггера в логе" || bad "SCAN_JIT: триггеры в логе"
grep -q "skip \[" q_jit.log \
    && ok "SCAN_JIT_MAX: кодовый буфер TCG отсечён (skip в логе)" \
    || echo "  [note]  skip-строки нет: буфер TCG в этом qemu не виден как exec (W^X) — не сканируется и так"

echo "── функциональный вывод TNP-прогонов = host-native (байт-в-байт)"
# строки статистики у рига идут в stderr → в файл; cpuid/jit-cpuid —
# только в TNP-режиме (а jit-cpuid честный в native) — фильтруем всё
FILT='cpuid-spoof|cpuid-matrix|jit-cpuid|^TNP: сайты='
for f in q_trap q_stub q_jit; do
    if grep -vE "$FILT" "$f.txt" | cmp -s - <(grep -vE "$FILT" h_native.txt); then
        ok "$f: побайтно = host-native (после фильтра cpuid/jit/статистики)"
    else
        bad "$f: диф с host-native"
        diff <(grep -vE "$FILT" h_native.txt) <(grep -vE "$FILT" "$f.txt") | head -6
    fi
done

echo "итого: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
