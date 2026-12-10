@echo off
setlocal
title EntraGate - Status
set "BIN=%LOCALAPPDATA%\entragate\bin\entragate.exe"
if not exist "%BIN%" set "BIN=%~dp0entragate.exe"
if not exist "%BIN%" (
    echo entragate.exe not found. Please run Setup.cmd first.
    pause
    exit /b 1
)
"%BIN%" status
echo.
echo Environment variables for your harnesses:
"%BIN%" env --shell powershell
echo.
pause
