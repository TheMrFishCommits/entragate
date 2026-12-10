<#
.SYNOPSIS
    Dot-source this script in any PowerShell window to load the current user's
    entragate environment variables (e.g. `. .\scripts\use-proxy.ps1`).
#>
param(
    [string]$ConfigPath = ""
)

$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$PythonExe = if (Test-Path $VenvPython) { $VenvPython } else { "python" }

$CmdArgs = @("-m", "entragate", "env", "--shell", "powershell")
if ($ConfigPath) {
    $CmdArgs += @("--config", $ConfigPath)
}

$Lines = & $PythonExe @CmdArgs
if ($LASTEXITCODE -ne 0) {
    throw "Failed to resolve entragate environment variables."
}

$Lines -join "`n" | Invoke-Expression
Write-Host "Loaded per-user proxy environment:" -ForegroundColor Green
$Lines | ForEach-Object { Write-Host "  $_" }
