@echo off
setlocal
title EntraGate - Microsoft Sign-In
set "BIN=%LOCALAPPDATA%\entragate\bin\entragate.exe"
if not exist "%BIN%" set "BIN=%~dp0entragate.exe"
if not exist "%BIN%" (
    echo entragate.exe not found. Please run Setup.cmd first.
    pause
    exit /b 1
)
"%BIN%" login --force
echo.
pause
