@echo off
REM ============================================================
REM opencode-service.cmd — фоновый сервис OpenCode под P.A.S.S
REM
REM Сервис bun 1.4.4 нестабилен при старте под DR (внутренний краш
REM DR-хелпера с rbp=0 при быстром создании потоков, ~50%) — поэтому
REM до 5 попыток, пока порт 28894 не начнёт LISTENING.
REM Успешный сервис живёт и слушает 127.0.0.1:28894; CLI подключается.
REM ============================================================
setlocal
cd /d C:\Users\user\Documents\Code\P.A.S.S
set OC=C:\Users\user\AppData\Roaming\npm\node_modules\@opencode\cli-windows-x64\bin\opencode.exe
set OPENCODE_FAST_BOOT=1
set OPENCODE_DISABLE_MODELS_FETCH=1
set OPENCODE_DISABLE_AUTOUPDATE=1
set OPENCODE_DISABLE_FFF=1
set OPENCODE_DISABLE_FILEWATCHER=1
set OPENCODE_FILEWATCHER_DISABLE=1
set OPENCODE_DISABLE_CHANNEL_DB=1

for /L %%t in (1,1,5) do (
    netstat -ano | findstr :28894 | findstr LISTENING >nul 2>&1
    if not errorlevel 1 exit /b 0
    echo [opencode-service] попытка %%t из 5...
    pass.exe -target penryn -- "%OC%" serve --service
    REM сервис мог выжить и слушать даже после ошибки CLI-обёртки
    netstat -ano | findstr :28894 | findstr LISTENING >nul 2>&1
    if not errorlevel 1 exit /b 0
    REM прибрать остатки перед повтором
    taskkill /IM opencode.exe /T /F >nul 2>&1
    ping -n 4 127.0.0.1 >nul
)
exit /b 1
