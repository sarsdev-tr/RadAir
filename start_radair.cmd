@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "RADAIR_BIN="
if exist "%SCRIPT_DIR%target\release\radair.exe" set "RADAIR_BIN=%SCRIPT_DIR%target\release\radair.exe"
if not defined RADAIR_BIN if exist "%SCRIPT_DIR%target\debug\radair.exe" set "RADAIR_BIN=%SCRIPT_DIR%target\debug\radair.exe"
if not defined RADAIR_BIN if exist "%SCRIPT_DIR%RadAir.exe" set "RADAIR_BIN=%SCRIPT_DIR%RadAir.exe"
if not defined RADAIR_BIN if exist "%SCRIPT_DIR%radair.exe" set "RADAIR_BIN=%SCRIPT_DIR%radair.exe"
if not defined RADAIR_BIN (
    echo RadAir binary not found. Build it first with: cargo build --release -p radair --bin radair
    pause
    exit /b 1
)
if "%~1"=="" (
    start "" "%RADAIR_BIN%"
    exit /b 0
)
"%RADAIR_BIN%" %*
exit /b %ERRORLEVEL%
