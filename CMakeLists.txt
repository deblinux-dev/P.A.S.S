# P.A.S.S. — Performance Adaptive SIMD Substitution
# Клиент DynamoRIO. Сборка:
#   mkdir build && cd build
#   cmake .. -DDynamoRIO_DIR=/path/to/DynamoRIO/cmake && make -j
cmake_minimum_required(VERSION 3.7)
project(PASS C)

set(CMAKE_C_STANDARD 11)

if(NOT DEFINED DynamoRIO_DIR AND DEFINED ENV{DYNAMORIO_DIR})
    set(DynamoRIO_DIR $ENV{DYNAMORIO_DIR})
endif()
# Обход бага bundled DrMemoryFrameworkConfig.cmake в C-проектах
# (пустой CMAKE_CXX_SIZEOF_DATA_PTR ломает if): отключаем поиск DRMF.
set(DrMemoryFramework_DIR "/nonexistent")
find_package(DynamoRIO REQUIRED)

add_library(pass_client SHARED
    src/pass.c
    src/features.c
    src/cpuid_hook.c
    src/emu.c
    src/rewrite.c
    src/rewrite_vex.c
    src/rewrite_special.c
    src/restore_state.c
    src/trap.c
    src/segv_dump.c
    src/strace.c
    src/probe.c
    src/pass_b2020.c
    src/pass_b2022.c
    src/pass_b2023.c
    src/pass_b2024.c
    src/pass_b2026.c
    src/pass_b2032.c
    src/sampler.c
    src/fuzz.c
    )

configure_DynamoRIO_client(pass_client)
use_DynamoRIO_extension(pass_client drmgr)
use_DynamoRIO_extension(pass_client drwrap)

# B-2039 diag: пустой клиент (drmgr+drwrap) — замер цены машинерии
add_library(miniclient SHARED tests/data/miniclient.c)
configure_DynamoRIO_client(miniclient)
use_DynamoRIO_extension(miniclient drmgr)
use_DynamoRIO_extension(miniclient drwrap)

# B-2039 diag: только drmgr (без drwrap) — кто даёт оверхед
add_library(miniclient_dm SHARED tests/data/miniclient_dm.c)
configure_DynamoRIO_client(miniclient_dm)
use_DynamoRIO_extension(miniclient_dm drmgr)

# B-2039 diag: пустой клиент без расширений — пол DR
add_library(miniclient_raw SHARED tests/data/miniclient_raw.c)
configure_DynamoRIO_client(miniclient_raw)

# B-2040: TNP-рантайм (trap-and-patch, БЕЗ DynamoRIO) — второй режим.
# Ядро tnp_core/tnp_stub — портативное; ОС-оболочки:
#   Windows: pass_tnp.dll (VEH+инжект)  — только Windows
#   Linux:   libtnp_linux.so (LD_PRELOAD-риг) — только Linux
if(WIN32)
add_library(pass_tnp SHARED src/pass_tnp.c src/tnp_core.c src/tnp_stub.c)
target_include_directories(pass_tnp PRIVATE src)
target_link_libraries(pass_tnp PRIVATE kernel32 user32)
if(MSVC)
    target_compile_options(pass_tnp PRIVATE /O2 /GS-)
endif()
endif()

if(UNIX AND NOT APPLE)
add_library(tnp_linux SHARED tools/tnp_linux.c src/tnp_core.c src/tnp_stub.c)
target_include_directories(tnp_linux PRIVATE src)
target_link_libraries(tnp_linux PRIVATE pthread dl m)
target_compile_options(tnp_linux PRIVATE -O2 -g -Wall -Wextra
    -Wno-unused-parameter)
# Базовый уровень ISA ядра — как у pass_client: ядро обязано
# исполняться на целевом CPU без SSE4.2/POPCNT/AES (раунд #114)
target_compile_options(tnp_linux PRIVATE
    -msse2 -mno-sse3 -mno-ssse3 -mno-sse4.1 -mno-sse4.2
    -mno-popcnt -mno-avx -mno-avx2 -mno-fma -mno-bmi -mno-bmi2
    -mno-lzcnt -mno-movbe -mno-aes -mno-pclmul)
endif()

target_include_directories(pass_client PRIVATE src)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    # Базовый уровень x86-64 (SSE2): сам клиент обязан исполняться
    # на «старом» CPU без AVX/SSE4. Эмулятор (emu.c) — вовсе без SIMD.
    # -mno-popcnt — в дополнение к -mno-sse4.2 (раунд #114: класс
    # «intrinsic → аппаратная инструкция → #UD внутри клиента»;
    # контроль — CI-гвард scripts/scan_baseline.py на наших объектах).
    target_compile_options(pass_client PRIVATE
        -O2 -g -Wall -Wextra -Wno-unused-parameter
        -msse2 -mno-sse3 -mno-ssse3 -mno-sse4.1 -mno-sse4.2
        -mno-popcnt
        -mno-avx -mno-avx2 -mno-fma -mno-bmi -mno-bmi2 -mno-lzcnt
        -mno-movbe -mno-aes -mno-pclmul)
    set_source_files_properties(src/cpuid_hook.c PROPERTIES
        COMPILE_OPTIONS "-mno-sse;-mno-sse2;-mno-mmx")
    # plain-сигнатура — согласована с DynamoRIOConfig.cmake
    target_link_libraries(pass_client m)
endif()

if(MSVC)
    # MSVC x64 по умолчанию — базовый x86-64 (SSE2): отключать /arch
    # нечего. НО intrinsic-и компилятор НЕ блокирует: __popcnt64 даёт
    # инструкцию POPCNT (SSE4.2) → #UD на целевом CPU — натурный
    # репрод B-2003 (internal crash на bun_bl.exe, раунд #114).
    # Правило: в клиенте запрещены аппаратные intrinsic-и выше базового
    # уровня; контроль — CI-гвард scripts/scan_baseline.py (dumpbin /
    # DISASM наших .obj до линковки).
    message(STATUS "PASS: MSVC — SSE2-базовая линия enforced by code discipline + CI guard")
endif()
