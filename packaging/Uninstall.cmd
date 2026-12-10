@echo off
setlocal
title EntraGate - Uninstall
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall-user.ps1"
echo.
pause
