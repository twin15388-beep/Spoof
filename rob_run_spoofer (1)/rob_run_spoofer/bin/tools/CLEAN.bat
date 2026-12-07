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
echo   cleanup
echo     temp, Local\Temp, Windows\Temp, Prefetch, WU cache
echo     Recent and jump lists
echo     thumbnails, INetCache
echo     crash dumps, WER, event logs, AC logs
echo   browser cookies are NOT touched
echo ============================================================
spoofer.exe clean
echo.
echo   files marked "busy" are held by running processes.
echo   nothing can delete those - reboot and run this again.
echo ============================================================
pause
