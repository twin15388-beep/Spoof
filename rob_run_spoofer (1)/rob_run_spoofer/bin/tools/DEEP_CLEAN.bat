@echo off
setlocal
fltmc >nul 2>&1
if errorlevel 1 (
    echo requesting administrator...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0.."
if not exist "spoofer.exe" (
    echo spoofer.exe is missing in the bin folder
    pause
    exit /b 1
)

echo ============================================================
echo   deep cleanup: Amcache, SRUM, USB storage history
echo   this is beyond the usual temp/prefetch advice
echo ============================================================
spoofer.exe clean --deep
echo.
echo   USB drives will look like new devices on the next plug-in
echo ============================================================
pause
