@echo off
setlocal
fltmc >nul 2>&1
if errorlevel 1 (
    echo requesting administrator...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
title ROB RUN report

if not exist "spoofer.exe" (
    echo spoofer.exe is missing next to this .bat
    pause
    exit /b 1
)

echo ============================================================
echo   collecting report
echo   this takes 20-60 seconds, systeminfo is slow
echo ============================================================
spoofer.exe collect

echo.
echo ============================================================
echo   send the report-*.zip that appeared next to this .bat
echo ============================================================
pause
