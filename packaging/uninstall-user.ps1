<#
.SYNOPSIS
    Stops the current user's entragate, removes autostart, clears DPAPI tokens, and deletes user files.
#>
$ErrorActionPreference = "Continue"

$InstallRoot = Join-Path $env:LOCALAPPDATA "entragate"
$CliExe = Join-Path $InstallRoot "bin\entragate.exe"
$RuntimeFile = Join-Path $InstallRoot "runtime.json"

Write-Host "Stopping entragate for current user..." -ForegroundColor Cyan
if (Test-Path $RuntimeFile) {
    try {
        $rt = Get-Content $RuntimeFile -Raw | ConvertFrom-Json
        if ($rt.pid) {
            Stop-Process -Id ([int]$rt.pid) -Force -ErrorAction SilentlyContinue
        }
    } catch { }
}

if (Test-Path $CliExe) {
    & $CliExe uninstall-autostart
    & $CliExe logout
}

# Remove ENTRAGATE_URL from HKCU\Environment
[Environment]::SetEnvironmentVariable("ENTRAGATE_URL", $null, "User")

Start-Sleep -Milliseconds 500
if (Test-Path $InstallRoot) {
    Remove-Item -Path $InstallRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "Uninstalled entragate for $env:USERNAME." -ForegroundColor Green
