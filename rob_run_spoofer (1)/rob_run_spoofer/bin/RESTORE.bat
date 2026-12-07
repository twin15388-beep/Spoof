@echo off
setlocal
fltmc >nul 2>&1
if errorlevel 1 (
    echo requesting administrator...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
title ROB RUN restore

if not exist "spoofer.exe" (
    echo spoofer.exe is missing next to this .bat
    pause
    exit /b 1
)

echo ============================================================
echo   rolling back the journal
echo ============================================================
spoofer.exe restore

echo.
echo   reboot to apply the computer name back
echo ============================================================
pause
