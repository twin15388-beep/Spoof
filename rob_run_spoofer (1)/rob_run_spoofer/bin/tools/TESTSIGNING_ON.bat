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
echo   enabling test signing  (needed for the unsigned driver)
echo   Secure Boot must be OFF, otherwise this does not boot
echo ============================================================
spoofer.exe testsigning on
echo.
echo   reboot now, then run tools\DRIVER_INSTALL.bat
pause
