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
echo   driver status
echo ============================================================
spoofer.exe driver status
echo.
echo   code 2  = service not created or not started
echo   code 577 = signature rejected, test signing is off
pause
