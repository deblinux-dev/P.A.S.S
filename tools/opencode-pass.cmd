@echo off
REM ============================================================
REM opencode-pass.cmd — запуск OpenCode под P.A.S.S (Penryn)
REM
REM OpenCode = bun 1.4.4, работает под PASS (B-2036+B-2037).
REM Фоновый сервис под PASS стартует ~60-90 c; таймаут CLI ~117 c,
REM поэтому холодный спавн из CLI не успевает. Лаунчер поднимает
REM сервис ЗАРАНЕЕ (detached, opencode-service.cmd) и ждёт порт,
REM затем запускает CLI.
REM
REM Использование: opencode-pass.cmd [аргументы opencode]
REM Пример:        opencode-pass.cmd
REM                opencode-pass.cmd --version
REM ============================================================
setlocal
cd /d C:\Users\user\Documents\Code\P.A.S.S

REM ── сервис уже слушает? ──
netstat -ano | findstr :28894 | findstr LISTENING >nul 2>&1
if not errorlevel 1 goto :ready

echo [opencode-pass] фоновый сервис не запущен — поднимаю (detached, ~60-90 c)...
start "opencode-service" /min cmd /c "C:\Users\user\Documents\Code\P.A.S.S\opencode-service.cmd"

REM ── ждём порт до 180 c (ping-задержка — timeout не работает при
REM    перенаправленном вводе) ──
for /L %%i in (1,1,36) do (
    ping -n 6 127.0.0.1 >nul
    netstat -ano | findstr :28894 | findstr LISTENING >nul 2>&1
    if not errorlevel 1 (
        echo [opencode-pass] сервис готов на 127.0.0.1:28894
        goto :ready
    )
)
echo [opencode-pass] сервис не поднялся за 180 c
exit /b 1

:ready
REM ── CLI под PASS ──
set OPENCODE_FAST_BOOT=1
set OPENCODE_DISABLE_MODELS_FETCH=1
set OPENCODE_DISABLE_AUTOUPDATE=1
set OPENCODE_DISABLE_FFF=1
set OPENCODE_DISABLE_FILEWATCHER=1
set OPENCODE_FILEWATCHER_DISABLE=1
set OPENCODE_DISABLE_CHANNEL_DB=1
cmd /c pass.exe -target penryn -- "C:\Users\user\AppData\Roaming\npm\node_modules\@opencode\cli-windows-x64\bin\opencode.exe" %*
exit /b %errorlevel%
