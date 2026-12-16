@echo off
setlocal
title EntraGate - Uninstall
rem Uninstall removes %LOCALAPPDATA%\entragate, which is where this script usually runs from.
rem A folder that is a running program's current directory cannot be removed, so leave it
rem first. Everything after that is on ONE line on purpose: cmd reads a script line by line,
rem and by the time PowerShell returns this file no longer exists. For the same reason the
rem line ends with "exit" and not "exit /b" (which looks for the end of this file); a
rem command prompt this script was typed into therefore closes when it is done.
set "EG_SCRIPT_DIR=%~dp0"
cd /d "%SystemRoot%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%EG_SCRIPT_DIR%uninstall-user.ps1" && (echo. & pause & exit 0) || (echo. & pause & exit 1)
