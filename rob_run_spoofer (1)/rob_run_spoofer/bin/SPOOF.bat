@echo off
setlocal
fltmc >nul 2>&1
if errorlevel 1 (
    echo requesting administrator...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
title ROB RUN spoofer

if not exist "spoofer.exe" (
    echo spoofer.exe is missing next to this .bat
    pause
    exit /b 1
)

echo ============================================================
echo   1/6  stopping anti-cheat services
echo ============================================================
spoofer.exe stop-ac

echo.
echo ============================================================
echo   2/6  applying identifiers
echo ============================================================
spoofer.exe apply

echo.
echo ============================================================
echo   3/6  computer name
echo ============================================================
spoofer.exe rename

echo.
echo ============================================================
echo   4/6  local cleanup  (browser cookies are NOT touched)
echo ============================================================
spoofer.exe clean

echo.
echo ============================================================
echo   5/6  network reset
echo ============================================================
spoofer.exe netreset

echo.
echo ============================================================
echo   6/6  SMBIOS into the driver
echo ============================================================
if exist "hwid_filter.sys" (
    spoofer.exe driver push
) else (
    echo hwid_filter.sys not found - SMBIOS will stay original
)

echo.
echo ============================================================
echo   DONE
echo   Reboot the PC, then run REPORT.bat and send the zip.
echo   For the driver to load: TESTSIGNING_ON.bat, reboot,
echo   then tools\DRIVER_INSTALL.bat
echo ============================================================
pause
