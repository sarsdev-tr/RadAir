@echo off
setlocal
cd /d "%~dp0"
if exist "target\release\radair.exe" (
    start "RadAir" "target\release\radair.exe" %*
    exit /b 0
)
if exist "target\debug\radair.exe" (
    start "RadAir" "target\debug\radair.exe" %*
    exit /b 0
)
if exist "RadAir.exe" (
    start "RadAir" "RadAir.exe" %*
    exit /b 0
)
if exist "radair.exe" (
    start "RadAir" "radair.exe" %*
    exit /b 0
)
echo RadAir binary not found. Build it first with: cargo build --release -p wifi-studio --bin radair
pause
exit /b 1
