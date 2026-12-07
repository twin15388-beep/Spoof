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
echo   looking for leftovers of the game
echo ============================================================
spoofer.exe gameclean

echo.
choice /c YN /n /m "Delete everything listed above? [Y/N] "
if errorlevel 2 (
    echo cancelled
    pause
    exit /b 0
)

spoofer.exe gameclean --yes
echo.
echo   now verify the game files in Steam or the Kefir launcher
echo ============================================================
pause
