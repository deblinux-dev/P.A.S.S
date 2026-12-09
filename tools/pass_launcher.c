/* ============================================================
 * P.A.S.S. — pass.exe (Windows-лаунчер) v0.2.1
 * ------------------------------------------------------------
 * Простой запуск программ под P.A.S.S.:
 *
 *     pass.exe [ключи] -- program.exe [аргументы...]
 *
 *   -target <имя>     профиль CPU: core2 (по умолчанию),
 *                     penryn (SSE4.1 нативно — для Wolfdale/Penryn CPU),
 *                     nehalem, westmere, sandybridge, haswell, native
 *   -verbose <N>      диагностика 0..4
 *   -root <каталог>   каталог DynamoRIO (по умолчанию — автопоиск)
 *   -no-download      не скачивать DynamoRIO автоматически
 *   прочие -ключи     передаются клиенту P.A.S.S. как есть
 *
 * Лаунчер ищет ПОЛНУЮ установку DynamoRIO (bin64\drrun.exe +
 * lib64\release\dynamorio.dll — «огрызок» из одного drrun.exe не
 * принимается: без lib64 DR не может инжектиться) в:
 *   1) каталоге pass.exe (и в подпапках dynamorio\,
 *      DynamoRIO-Windows-11.91.20763\, DynamoRIO-*\);
 *   2) %DYNAMORIO_HOME%;
 *   3) %LOCALAPPDATA%\PASS\dynamorio (сюда же авто-скачивание).
 * Найденный корень передаётся drrun ЯВНО через -root: сам drrun,
 * запущенный вне bin64\, вычисляет корень на два уровня вверх и
 * получает «incomplete installation» (баг пользователя v0.2.0).
 *
 * Сборка (MSVC):  cl /O2 /Fe:pass.exe pass_launcher.c
 * Сборка (MinGW): gcc -O2 -o pass.exe pass_launcher.c
 * ============================================================ */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

#define DR_VERSION "11.91.20763"
#define DR_URL "https://github.com/DynamoRIO/dynamorio/releases/download/" \
               "cronbuild-" DR_VERSION "/DynamoRIO-Windows-" DR_VERSION ".zip"

static void print_utf8(const char *s)
{
    DWORD written;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s),
              &written, NULL);
}

static void fail(const char *msg)
{
    print_utf8("pass.exe: ошибка: ");
    print_utf8(msg);
    print_utf8("\n");
    exit(2);
}

/* каталог, где лежит pass.exe */
static void exe_dir(char *out, size_t cap)
{
    char full[MAX_PATH];
    char *slash;
    GetModuleFileNameA(NULL, full, MAX_PATH);
    slash = strrchr(full, '\\');
    if (slash != NULL)
        *slash = 0;
    strncpy(out, full, cap - 1);
    out[cap - 1] = 0;
}

static bool file_exists(const char *path)
{
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static void join2(char *out, size_t cap, const char *a, const char *b)
{
    _snprintf(out, cap - 1, "%s\\%s", a, b);
    out[cap - 1] = 0;
}

/* корень DynamoRIO валиден: есть bin64\drrun.exe (или drrun.exe в
 * самом корне — раскладка «распаковали содержимое»), lib64 и клиент
 * dynamorio.dll. Возвращает путь к drrun.exe. */
static bool dr_ok(const char *root, char *out, size_t cap)
{
    char p[MAX_PATH * 2];
    join2(p, sizeof(p), root, "bin64\\drrun.exe");
    if (!file_exists(p)) {
        join2(p, sizeof(p), root, "drrun.exe");
        if (!file_exists(p))
            return false;
    }
    join2(p, sizeof(p), root, "lib64\\release\\dynamorio.dll");
    if (!file_exists(p))
        return false;
    join2(p, sizeof(p), root, "bin64\\drrun.exe");
    if (file_exists(p)) {
        strncpy(out, p, cap - 1);
        out[cap - 1] = 0;
        return true;
    }
    join2(p, sizeof(p), root, "drrun.exe");
    strncpy(out, p, cap - 1);
    out[cap - 1] = 0;
    return true;
}

static bool try_root(const char *root, char *drrun, size_t cap)
{
    char p[MAX_PATH];
    if (root == NULL || root[0] == 0)
        return false;
    if (dr_ok(root, drrun, cap))
        return true;
    (void)p;
    return false;
}

/* поиск полной установки; found_root — корень для drrun -root */
static bool find_drrun(char *drrun, size_t dcap, char *root, size_t rcap)
{
    char dir[MAX_PATH], cand[MAX_PATH * 2], pattern[MAX_PATH * 2];
    exe_dir(dir, sizeof(dir));

    /* 1) сам каталог pass.exe */
    if (try_root(dir, drrun, dcap)) {
        strncpy(root, dir, rcap - 1); root[rcap - 1] = 0;
        return true;
    }
    /* 2) рядом: dynamorio\ и DynamoRIO-Windows-<версия>\ */
    join2(cand, sizeof(cand), dir, "dynamorio");
    if (try_root(cand, drrun, dcap)) {
        strncpy(root, cand, rcap - 1); root[rcap - 1] = 0;
        return true;
    }
    join2(cand, sizeof(cand), dir, "DynamoRIO-Windows-" DR_VERSION);
    if (try_root(cand, drrun, dcap)) {
        strncpy(root, cand, rcap - 1); root[rcap - 1] = 0;
        return true;
    }
    /* 3) любые DynamoRIO-* рядом (распакованный релиз любой версии) */
    {
        HANDLE h;
        WIN32_FIND_DATAA fd;
        join2(pattern, sizeof(pattern), dir, "DynamoRIO-*");
        h = FindFirstFileA(pattern, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    join2(cand, sizeof(cand), dir, fd.cFileName);
                    if (try_root(cand, drrun, dcap)) {
                        strncpy(root, cand, rcap - 1); root[rcap - 1] = 0;
                        FindClose(h);
                        return true;
                    }
                }
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        }
    }
    /* 4) DYNAMORIO_HOME */
    {
        const char *home = getenv("DYNAMORIO_HOME");
        if (home != NULL && try_root(home, drrun, dcap)) {
            strncpy(root, home, rcap - 1); root[rcap - 1] = 0;
            return true;
        }
    }
    /* 5) %LOCALAPPDATA%\PASS\dynamorio (цель авто-скачивания) */
    {
        const char *lad = getenv("LOCALAPPDATA");
        if (lad != NULL) {
            join2(cand, sizeof(cand), lad, "PASS\\dynamorio");
            if (try_root(cand, drrun, dcap)) {
                strncpy(root, cand, rcap - 1); root[rcap - 1] = 0;
                return true;
            }
        }
    }
    return false;
}

/* авто-скачивание полной установки в %LOCALAPPDATA%\PASS\dynamorio */
static bool download_dr(char *drrun, size_t dcap, char *root, size_t rcap)
{
    const char *lad = getenv("LOCALAPPDATA");
    char cmd[8192], cand[MAX_PATH * 2];
    int rc;
    if (lad == NULL)
        return false;
    print_utf8("pass.exe: DynamoRIO не найден — скачиваю релиз " DR_VERSION
               " (~450 МБ, один раз)...\n");
    _snprintf(cmd, sizeof(cmd) - 1,
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \""
        "$ErrorActionPreference='Stop';"
        "[Net.ServicePointManager]::SecurityProtocol="
        "[Net.SecurityProtocolType]::Tls12;"
        "$d='%s\\PASS';"
        "New-Item -ItemType Directory -Force -Path $d | Out-Null;"
        "$z=Join-Path $d 'dr.zip'; $u=Join-Path $d 'unz';"
        "Invoke-WebRequest -Uri '%s' -OutFile $z;"
        "New-Item -ItemType Directory -Force -Path $u | Out-Null;"
        "if (Get-Command tar -ErrorAction SilentlyContinue)"
        " { tar -xf $z -C $u }"
        " else { Expand-Archive -Force -Path $z -DestinationPath $u };"
        "$src=(Get-ChildItem $u -Directory | Select-Object -First 1).FullName;"
        "Move-Item -Force $src (Join-Path $d 'dynamorio');"
        "Remove-Item -Force $z; Remove-Item -Force -Recurse $u\"",
        lad, DR_URL);
    cmd[sizeof(cmd) - 1] = 0;
    rc = system(cmd);
    if (rc != 0)
        fail("не удалось скачать/распаковать DynamoRIO (нужен интернет).\n"
             "  Ручная установка: распакуйте DynamoRIO-Windows-" DR_VERSION
             ".zip рядом с pass.exe\n"
             "  (папка DynamoRIO-Windows-" DR_VERSION " целиком — вместе с"
             " lib64\\) и повторите запуск.");
    join2(cand, sizeof(cand), lad, "PASS\\dynamorio");
    if (try_root(cand, drrun, dcap)) {
        strncpy(root, cand, rcap - 1); root[rcap - 1] = 0;
        return true;
    }
    return false;
}

/* B-2040: инжект pass_tnp.dll в suspended-процесс (режим TNP) */
static BOOL pass_tnp_inject(HANDLE hproc, const char *dllpath)
{
    SIZE_T len = strlen(dllpath) + 1;
    LPVOID rem = VirtualAllocEx(hproc, NULL, len, MEM_COMMIT, PAGE_READWRITE);
    if (rem == NULL) return FALSE;
    if (!WriteProcessMemory(hproc, rem, dllpath, len, NULL)) {
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return FALSE;
    }
    LPTHREAD_START_ROUTINE load = (LPTHREAD_START_ROUTINE)GetProcAddress(
        GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    HANDLE th = CreateRemoteThread(hproc, NULL, 0, load, rem, 0, NULL);
    if (th == NULL) {
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return FALSE;
    }
    WaitForSingleObject(th, 10000);
    CloseHandle(th);
    VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
    return TRUE;
}

/* ── B-2059: инжект БЕЗ CreateRemoteThread ──────────────────────────
 * CreateRemoteThread(LoadLibraryA) при CREATE_SUSPENDED крадёт
 * process-init: LdrpInitializeProcess + TLS-callback bun
 * (_mi_auto_process_init = mimalloc once) исполняются на remote-потоке
 * инжектора, настоящий main становится «вторым потоком» → lazy
 * mi_thread_init → AcquireSRW на собственный once-SRW → самодедлок
 * (B-2050…B-2058, P1/P2 не помогли).
 *
 * Новый механизм: main-поток САМ грузит DLL. Ставим Rip главного
 * потока на entry-stub (LoadLibraryA → jmp на entry); process-init
 * (LdrpInitializeProcess + TLS-callbacks) исполняется на первом
 * потоке как нативно ДО нашего стаба; скан — тоже на main-потоке;
 * bun-код стартует уже с запатченным CPUID. Код приложения не
 * модифицируется вовсе (никаких rel32-проблем).                     */
static BOOL pass_tnp_inject_mainthread(HANDLE hproc, HANDLE hthread,
                                       const char *dllpath)
{
    typedef LONG (WINAPI *pNQIP)(HANDLE, ULONG, void *, ULONG, ULONG *);
    pNQIP NtQIP = (pNQIP)GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                        "NtQueryInformationProcess");
    if (NtQIP == NULL) return FALSE;
    /* PROCESS_BASIC_INFORMATION: ExitStatus(8) PebBaseAddress(8) ... */
    unsigned char pbi[48];
    ULONG rlen = 0;
    if (NtQIP(hproc, 0 /*ProcessBasicInformation*/, pbi, sizeof(pbi),
              &rlen) != 0) return FALSE;
    ULONG_PTR peb, base = 0;
    memcpy(&peb, pbi + 8, sizeof(peb));
    if (peb == 0) return FALSE;
    ULONG_PTR imgbase = 0;
    if (!ReadProcessMemory(hproc, (LPCVOID)(peb + 0x10), &imgbase,
                           sizeof(imgbase), NULL) || imgbase == 0)
        return FALSE;
    base = imgbase;
    /* entry RVA: base+0x3C → e_lfanew; +0x28 = AddressOfEntryPoint   */
    unsigned char pe[8];
    if (!ReadProcessMemory(hproc, (LPCVOID)(base + 0x3C), pe, 4, NULL))
        return FALSE;
    LONG e_lfanew;
    memcpy(&e_lfanew, pe, 4);
    DWORD entry_rva = 0;
    if (!ReadProcessMemory(hproc, (LPCVOID)(base + e_lfanew + 0x28),
                           &entry_rva, 4, NULL)) return FALSE;
    ULONG_PTR entry = base + entry_rva;
    FARPROC lla = GetProcAddress(GetModuleHandleA("kernel32.dll"),
                                 "LoadLibraryA");
    if (lla == NULL) return FALSE;

    SIZE_T plen = strlen(dllpath) + 1;
    LPVOID rem = VirtualAllocEx(hproc, NULL, plen, MEM_COMMIT,
                                PAGE_READWRITE);
    if (rem == NULL) return FALSE;
    if (!WriteProcessMemory(hproc, rem, dllpath, plen, NULL)) {
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return FALSE;
    }
    /* стаб: sub rsp,0x28; movabs rcx,path; movabs rax,LLA; call rax;
       add rsp,0x28; movabs rax,entry; jmp rax                          */
    unsigned char st[64];
    size_t n = 0;
    st[n++]=0x48; st[n++]=0x83; st[n++]=0xEC; st[n++]=0x28;   /* sub rsp  */
    st[n++]=0x48; st[n++]=0xB9;                               /* movabs rcx */
    memcpy(st+n, &rem, 8); n += 8;
    st[n++]=0x48; st[n++]=0xB8;                               /* movabs rax */
    uintptr_t la = (uintptr_t)lla;
    memcpy(st+n, &la, 8); n += 8;
    st[n++]=0xFF; st[n++]=0xD0;                               /* call rax   */
    st[n++]=0x48; st[n++]=0x83; st[n++]=0xC4; st[n++]=0x28;   /* add rsp    */
    st[n++]=0x48; st[n++]=0xB8;                               /* movabs rax */
    uintptr_t en = (uintptr_t)entry;
    memcpy(st+n, &en, 8); n += 8;
    st[n++]=0xFF; st[n++]=0xE0;                               /* jmp rax    */

    LPVOID stub = VirtualAllocEx(hproc, NULL, 4096, MEM_COMMIT,
                                 PAGE_EXECUTE_READWRITE);
    if (stub == NULL) { VirtualFreeEx(hproc, rem, 0, MEM_RELEASE); return FALSE; }
    if (!WriteProcessMemory(hproc, stub, st, n, NULL)) {
        VirtualFreeEx(hproc, stub, 0, MEM_RELEASE);
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return FALSE;
    }
    FlushInstructionCache(hproc, stub, n);

    /* Rip главного потока → стаб (контекст: точка старта потока)      */
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(hthread, &ctx)) {
        VirtualFreeEx(hproc, stub, 0, MEM_RELEASE);
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return FALSE;
    }
    ctx.Rip = (DWORD64)(uintptr_t)stub;
    if (!SetThreadContext(hthread, &ctx)) {
        VirtualFreeEx(hproc, stub, 0, MEM_RELEASE);
        VirtualFreeEx(hproc, rem, 0, MEM_RELEASE);
        return FALSE;
    }
    return TRUE;   /* resume — снаружи (main) */
}
int main(int argc, char **argv)
{
    char drrun[MAX_PATH * 2], client[MAX_PATH * 2], dir[MAX_PATH];
    char cmdline[32768], root[MAX_PATH * 2];
    char user_root[MAX_PATH * 2] = "";
    const char *target = "core2";
    const char *mode = "dr";    /* B-2040: dr | tnp */
    bool allow_download = true;
    int app_argc0 = argc;              /* индекс первого аргумента приложения */
    size_t len;
    int i;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 1;

    SetConsoleOutputCP(65001);   /* UTF-8 для русских сообщений */

    exe_dir(dir, sizeof(dir));
    _snprintf(client, sizeof(client) - 1, "%s\\pass_client.dll", dir);
    client[sizeof(client) - 1] = 0;

    /* разбор ключей лаунчера */
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) { app_argc0 = i + 1; break; }
        if (strcmp(argv[i], "-target") == 0 && i + 1 < argc) {
            target = argv[++i];
        } else if (strcmp(argv[i], "-mode") == 0 && i + 1 < argc) {
            /* B-2040: режим работы: dr (по умолчанию) | tnp */
            mode = argv[++i];
        } else if (strcmp(argv[i], "-root") == 0 && i + 1 < argc) {
            strncpy(user_root, argv[++i], sizeof(user_root) - 1);
            user_root[sizeof(user_root) - 1] = 0;
        } else if (strcmp(argv[i], "-no-download") == 0) {
            allow_download = false;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-help") == 0) {
            print_utf8(
                "P.A.S.S. — запуск программ с эмуляцией новых инструкций\n"
                "на старых CPU (по умолчанию профиль Core 2).\n\n"
                "  pass.exe [ключи] -- program.exe [args...]\n\n"
                "Ключи:\n"
                "  -target <имя>   core2 | penryn | nehalem | westmere | sandybridge | haswell | native\n"
                "                  (для CPU с нативным SSE4.1 — Penryn/Wolfdale —\n"
                "                   используйте -target penryn: SSE4.1 проходит без\n"
                "                   эмуляции, Godot 4.5 и другие SSE4.1-приложения\n"
                "                   запускаются быстро; core2 = Merom-класс)\n"
                "  -root <каталог> каталог DynamoRIO (автопоиск по умолчанию)\n"
                "  -verbose <N>    диагностика 0..4\n"
                "  --debug         полный диагностический вывод клиента\n"
                "                  (по умолчанию PASS молчит: только вывод\n"
                "                   самого приложения)\n"
                "  -mode <режим>   dr (по умолчанию, полная эмуляция через DynamoRIO)\n"
                "                  | tnp — trap-and-patch: код исполняется нативно,\n"
                "                  нетиповые инструкции ловятся и латаются на месте;\n"
                "                  для JIT-тяжёлых приложений (OpenCode, Bun) —\n"
                "                  в разы быстрее DR-режима (экспериментально)\n"
                "  -no-download    не скачивать DynamoRIO автоматически\n"
                "  -h              эта справка\n\n"
                "Остальные -ключи передаются клиенту P.A.S.S. без изменений.\n");
            return 0;
        }
        /* прочие ключи уходят клиенту (подставляются ниже) */
    }
    (void)target;   /* используется в цикле ниже как клиентская опция */
    if (app_argc0 >= argc)
        fail("не указана программа: pass.exe [ключи] -- program.exe [args]");

    /* ── B-2040: режим TNP (trap-and-patch, без DynamoRIO) ── */
    if (strcmp(mode, "tnp") == 0) {
        char tnpdll[MAX_PATH];
        _snprintf(tnpdll, sizeof(tnpdll) - 1, "%s\\pass_tnp.dll", dir);
        tnpdll[sizeof(tnpdll) - 1] = 0;
        if (!file_exists(tnpdll))
            fail("pass_tnp.dll не найден рядом с pass.exe (режим -mode tnp)");

        size_t cl = 0;
        for (i = app_argc0; i < argc; i++)
            cl += (size_t)_snprintf(NULL, 0, "\"%s\" ", argv[i]);
        char *appcmd = (char *)HeapAlloc(GetProcessHeap(), 0, cl + 2);
        if (appcmd == NULL) fail("нет памяти");
        appcmd[0] = 0;
        for (i = app_argc0; i < argc; i++) {
            int wr = _snprintf(appcmd + strlen(appcmd),
                               cl + 1 - strlen(appcmd),
                               "\"%s\" ", argv[i]);
            (void)wr;
        }
        /* приложение создаётся suspended, TNP инжектится, потом resume */
        STARTUPINFOA si2; PROCESS_INFORMATION pi2;
        memset(&si2, 0, sizeof(si2)); si2.cb = sizeof(si2);
        memset(&pi2, 0, sizeof(pi2));
        if (!CreateProcessA(NULL, appcmd, NULL, NULL, TRUE,
                            CREATE_SUSPENDED, NULL, NULL, &si2, &pi2)) {
            char dbg[256];
            _snprintf(dbg, sizeof(dbg) - 1,
                      "не удалось запустить приложение (TNP), GLE=%lu, cmd=[%s]\n",
                      GetLastError(), appcmd);
            dbg[sizeof(dbg) - 1] = 0;
            fail(dbg);
        }
        /* B-2059: инжект по умолчанию — БЕЗ CreateRemoteThread (main-поток
         * сам грузит DLL через entry-stub; process-init/TLS-callbacks
         * остаются на первом потоке — mimalloc once не крадётся).
         * PASS_TNP_INJECT_REMOTE=1 — старый remote-thread путь.          */
        {
            char im[8];
            int remote = (GetEnvironmentVariableA("PASS_TNP_INJECT_REMOTE",
                                                  im, sizeof(im)) > 0);
            if (remote) {
                if (!pass_tnp_inject(pi2.hProcess, tnpdll))
                    fail("инжект pass_tnp.dll не удался (remote)");
            } else {
                if (!pass_tnp_inject_mainthread(pi2.hProcess, pi2.hThread,
                                                tnpdll))
                    fail("инжект pass_tnp.dll не удался (mainthread)");
            }
        }
        ResumeThread(pi2.hThread);
        CloseHandle(pi2.hThread);
        WaitForSingleObject(pi2.hProcess, INFINITE);
        if (!GetExitCodeProcess(pi2.hProcess, &code)) code = 1;
        CloseHandle(pi2.hProcess);
        HeapFree(GetProcessHeap(), 0, appcmd);
        return (int)code;
    }
    if (strcmp(mode, "dr") != 0)
        fail("неизвестный -mode: используйте dr (по умолчанию) или tnp");

    if (!file_exists(client))
        fail("pass_client.dll не найден рядом с pass.exe");

    if (user_root[0] != 0) {
        /* явный -root: валидировать и использовать */
        if (!try_root(user_root, drrun, sizeof(drrun)))
            fail("в -root нет полной установки DynamoRIO: нужен\n"
                 "  <root>\\bin64\\drrun.exe и <root>\\lib64\\release\\dynamorio.dll\n"
                 "  (распакуйте релиз DynamoRIO ЦЕЛИКОМ).");
        strncpy(root, user_root, sizeof(root) - 1);
        root[sizeof(root) - 1] = 0;
    } else if (!find_drrun(drrun, sizeof(drrun), root, sizeof(root))) {
        if (!allow_download)
            fail("DynamoRIO не найден (и -no-download задан): положите\n"
                 "  распакованный релиз DynamoRIO рядом с pass.exe или задайте"
                 " -root / DYNAMORIO_HOME.");
        if (!download_dr(drrun, sizeof(drrun), root, sizeof(root)))
            fail("DynamoRIO не найден и скачать не удалось: положите\n"
                 "  распакованный релиз DynamoRIO рядом с pass.exe"
                 " (папка целиком) или задайте -root.");
    }

    /* командная строка: drrun -root <корень> -c "pass_client.dll"
     * [опции клиента] -- app args...
     * -root передаётся ЯВНО: drrun вне bin64\ иначе вычисляет корень
     * на два уровня вверх (incomplete installation, v0.2.0).       */
    len = (size_t)_snprintf(cmdline, sizeof(cmdline) - 1,
        "\"%s\" -root \"%s\" -c \"%s\" ", drrun, root, client);
    cmdline[sizeof(cmdline) - 1] = 0;

    /* клиентские опции: всё до --, включая -target/-verbose */
    for (i = 1; i < app_argc0 - 1; i++) {
        if (strcmp(argv[i], "--") == 0)
            break;
        len += (size_t)_snprintf(cmdline + len, sizeof(cmdline) - len - 1,
                                 "\"%s\" ", argv[i]);
        if (len >= sizeof(cmdline) - 2) break;
    }
    len += (size_t)_snprintf(cmdline + len, sizeof(cmdline) - len - 1, "-- ");
    for (i = app_argc0; i < argc; i++) {
        len += (size_t)_snprintf(cmdline + len, sizeof(cmdline) - len - 1,
                                 "\"%s\" ", argv[i]);
        if (len >= sizeof(cmdline) - 2) break;
    }

    if (getenv("PASS_LAUNCHER_DEBUG") != NULL) {
        print_utf8(cmdline);
        print_utf8("\n");
    }

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL,
                        &si, &pi))
        fail("не удалось запустить drrun (см. PASS_LAUNCHER_DEBUG=1 для командной строки)");
    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    if (!GetExitCodeProcess(pi.hProcess, &code))
        code = 1;
    CloseHandle(pi.hProcess);
    /* B-2016: STATUS_ILLEGAL_INSTRUCTION (0xC000001D) у приложения на CPU
     * без SSE4.2/AVX — почти всегда значит «эмулятор не был активен в
     * момент #UD»: баннер [P.A.S.S.] в выводе не появлялся, клиент не
     * загрузился (натурный кейс: дамп bun_baseline.exe показал #UD на
     * popcnt при dynamorio.dll в процессе, но pass_client.dll
     * отсутствующем). Подсказка вместо тихой смерти. */
    if (code == 0xC000001Du) {
        print_utf8(
            "pass.exe: приложение упало с STATUS_ILLEGAL_INSTRUCTION "
            "(0xC000001D).\n"
            "  Если в выводе выше НЕ было баннера '[P.A.S.S.] client base' — "
            "эмулятор не подключился (клиент не загрузился), и инструкция "
            "ушла в CPU без эмуляции.\n"
            "  Что проверить: полную установку DynamoRIO (lib64\\release\\"
            "dynamorio.dll рядом с bin64\\drrun.exe) и повторный запуск; "
            "повторяющийся случай — пришлите лог целиком.\n");
    }
    return (int)code;
}
