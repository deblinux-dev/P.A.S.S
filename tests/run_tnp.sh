#!/usr/bin/env bash
# ============================================================
# P.A.S.S. — tests/run_tnp.sh
# Тесты режима trap-and-patch (TNP): KAT ядра против железа,
# E2E (native vs риг: путь ловушек и путь стабов), спуф CPUID,
# smoke бенчмарка (контрольные суммы обязаны совпасть).
#
#   bash tests/run_tnp.sh   (требует build/libtnp_linux.so)
# Выход: 0 = все тесты прошли.
# ============================================================
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
LIB="$ROOT/build/libtnp_linux.so"
FL="-msse4.2 -mpopcnt -mlzcnt -maes -mpclmul"
# ядро собираем с базовым уровнем ISA (как продакшн-цель Penryn)
COREFLAGS="-O2 -msse2 -mno-sse3 -mno-ssse3 -mno-sse4.1 -mno-sse4.2 -mno-popcnt -mno-avx -mno-avx2 -mno-fma -mno-bmi -mno-bmi2 -mno-lzcnt -mno-movbe -mno-aes -mno-pclmul"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
PASS=0; FAIL=0
ok()  { echo "  [OK]   $1"; PASS=$((PASS+1)); }
bad() { echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }

if [ ! -f "$LIB" ]; then
    echo "run_tnp: нет $LIB — соберите: cmake --build build --target tnp_linux" >&2
    exit 2
fi

echo "── tnp_kat: эмулятор TNP-ядра против железа (побитно)"
gcc -O2 $FL -I"$ROOT/src" -c "$HERE/tnp_kat.c" -o kat_main.o &&
gcc $COREFLAGS -I"$ROOT/src" -c "$ROOT/src/tnp_core.c" -o tnp_core.o &&
gcc $COREFLAGS -I"$ROOT/src" -c "$ROOT/src/tnp_stub.c" -o tnp_stub.o &&
gcc kat_main.o tnp_core.o tnp_stub.o -o tnp_kat -lm &&
./tnp_kat > kat.out 2>&1
if grep -q "PASS=.* FAIL=0" kat.out 2>/dev/null; then
    ok "tnp_kat ($(grep -o 'PASS=[0-9]*' kat.out))"
else
    bad "tnp_kat"; cat kat.out 2>/dev/null | head -20
fi

echo "── stub_validate: нативные стабы — полная матрица регистров (B-2046)"
# регрессия emit_mov_imm REX.B: tzcnt/lzcnt/popcnt с dst=r8..r15 писали
# результат в rax/rdi/.. (rm&7) вместо dst — opencode SIGSEGV rdi=0x20
gcc -O2 -no-pie $FL -I"$ROOT/src" -c "$HERE/stub_validate.c" -o sv_main.o &&
gcc $COREFLAGS -I"$ROOT/src" -c "$ROOT/src/tnp_core.c" -o sv_core.o &&
gcc $COREFLAGS -I"$ROOT/src" -c "$ROOT/src/tnp_stub.c" -o sv_stub.o &&
gcc -no-pie sv_main.o "$HERE/stub_call.S" sv_core.o sv_stub.o -o stub_validate -lm -lpthread &&
./stub_validate > sv.out 2>&1
if grep -q "FAIL=0 — стабы корректны" sv.out 2>/dev/null; then
    ok "stub_validate ($(grep -o 'тестов=[0-9]*' sv.out), побитно + флаги + сохранность 16 GPR)"
else
    bad "stub_validate"; head -20 sv.out
fi

echo "── tnp_e2e: native vs TNP-риг"
gcc -O2 $FL -o tnp_e2e "$HERE/tnp_e2e.c" || { bad "сборка tnp_e2e"; exit 2; }
./tnp_e2e native > e_native.txt 2>&1
PASS_TNP_EAGER=1 PASS_TNP_THRESH=999999 LD_PRELOAD="$LIB" ./tnp_e2e tnp > e_trap.txt 2>&1
PASS_TNP_EAGER=1 PASS_TNP_THRESH=1     LD_PRELOAD="$LIB" ./tnp_e2e tnp > e_stub.txt 2>&1
# B-2051: строки cpuid-spoof/cpuid-matrix есть только в режиме tnp
grep -vE 'cpuid-spoof|cpuid-matrix' e_trap.txt | cmp -s - e_native.txt \
    && ok "e2e: путь ловушек побайтно = native" || bad "e2e: путь ловушек"
grep -vE 'cpuid-spoof|cpuid-matrix' e_stub.txt | cmp -s - e_native.txt \
    && ok "e2e: путь стабов побайтно = native"  || bad "e2e: путь стабов"
grep -q "^cpuid-spoof: sse42=1 avx=0 popcnt=1 lzcnt=1" e_stub.txt \
    && ok "cpuid-спуф (SSE4.2+/LZCNT вкл, AVX выкл)" || bad "cpuid-спуф"
# B-2051: CPUID-трамплин — все листы/саблисты = эталону tnp_cpuid_spoof
grep -q "^cpuid-matrix: всего=14 несовпало=0" e_trap.txt \
    && grep -q "^cpuid-matrix: всего=14 несовпало=0" e_stub.txt \
    && ok "cpuid-трамплин: матрица 14 листов = эталону спуфа (обе ловушки)" \
    || bad "cpuid-трамплин (матрица листов)"
grep -q "ok=0" <(grep '^cpuid-matrix:' e_trap.txt e_stub.txt) \
    && bad "cpuid-трамплин: есть несовпавшие листы" \
    || ok "cpuid-трамплин: ни одного несовпадения по регистрам"
grep -q "^ud2-probe hits=1" e_stub.txt \
    && ok "ud2-проба приложения (цепочка обработчиков)" || bad "ud2-проба"
grep -q "^E2E-DONE" e_stub.txt && grep -q "^E2E-DONE" e_trap.txt \
    && ok "полное прохождение обоих режимов" || bad "E2E-DONE"

echo "── bench_tnp smoke: контрольные суммы native vs TNP"
gcc -O2 $FL -o bench_tnp "$HERE/bench_tnp.c" || { bad "сборка bench_tnp"; exit 2; }
./bench_tnp > b_native.txt 2>&1
PASS_TNP_EAGER=1 PASS_TNP_THRESH=1 LD_PRELOAD="$LIB" ./bench_tnp > b_tnp.txt 2>&1
sums_n="$(grep -o 'сумма=[0-9a-f]*' b_native.txt | sort)"
sums_t="$(grep -o 'сумма=[0-9a-f]*' b_tnp.txt | sort)"
if [ "$sums_n" = "$sums_t" ] && [ -n "$sums_n" ]; then
    ok "контрольные суммы всех суб-тестов совпали"
else
    bad "контрольные суммы различаются"
    diff <(echo "$sums_n") <(echo "$sums_t")
fi

echo "итого: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
