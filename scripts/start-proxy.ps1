<#
.SYNOPSIS
    Starts entragate in the background for the current Windows user (no admin needed)
    and exports the user's proxy URL into the current PowerShell session.
#>
param(
    [string]$ConfigPath = "",
    [switch]$LoginFirst
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPython  = Join-Path $RepoRoot ".venv\Scripts\python.exe"

$PythonExe = if (Test-Path $VenvPython) { $VenvPython } else { "python" }
$ConfigArgs = if ($ConfigPath) { @("--config", $ConfigPath) } else { @() }

if ($LoginFirst) {
    & $PythonExe -m entragate login @ConfigArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Microsoft login failed."
    }
}

Write-Host "Starting per-user entragate in background..." -ForegroundColor Cyan
# "start" launches the windowless proxy, waits until it answers, and is a no-op if it is already running.
& $PythonExe -m entragate start @ConfigArgs
if ($LASTEXITCODE -ne 0) {
    throw "entragate did not start. See %LOCALAPPDATA%\entragate\proxy.log."
}
& $PythonExe -m entragate status @ConfigArgs
