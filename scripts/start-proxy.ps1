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
$VenvPythonW = Join-Path $RepoRoot ".venv\Scripts\pythonw.exe"
$VenvPython  = Join-Path $RepoRoot ".venv\Scripts\python.exe"

$PythonExe = if (Test-Path $VenvPython) { $VenvPython } else { "python" }
$PythonWExe = if (Test-Path $VenvPythonW) { $VenvPythonW } else { $PythonExe }

$CommonArgs = @("-m", "entragate")
if ($ConfigPath) {
    $CommonArgs += @("--config", $ConfigPath)
}

if ($LoginFirst) {
    & $PythonExe @($CommonArgs + @("login"))
    if ($LASTEXITCODE -ne 0) {
        throw "Microsoft login failed."
    }
}

$ServeArgs = @("-m", "entragate", "serve")
if ($ConfigPath) {
    $ServeArgs += @("--config", $ConfigPath)
}

Write-Host "Starting per-user entragate in background..." -ForegroundColor Cyan
Start-Process -FilePath $PythonWExe -ArgumentList $ServeArgs -WindowStyle Hidden

Start-Sleep -Seconds 2
& $PythonExe @("-m", "entragate", "status") + $(if ($ConfigPath) { @("--config", $ConfigPath) } else { @() })
