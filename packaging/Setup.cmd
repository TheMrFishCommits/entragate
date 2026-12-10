@echo off
setlocal
title EntraGate - Easy User Setup
echo =====================================================================
echo   EntraGate - Per-User Windows Setup (No Admin Required)
echo =====================================================================
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-user.ps1"
set EXITCODE=%ERRORLEVEL%
echo.
if %EXITCODE% neq 0 (
    echo Setup encountered an error (exit code %EXITCODE%). See messages above.
)
pause
exit /b %EXITCODE%
