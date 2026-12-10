<#
.SYNOPSIS
    Zero-admin, one-click per-user installer for entragate on Windows / Terminal Server.
#>
param(
    [switch]$SkipLogin,
    [switch]$SkipAutostart
)

$ErrorActionPreference = "Stop"

$PackageDir = $PSScriptRoot
$InstallRoot = Join-Path $env:LOCALAPPDATA "entragate"
$BinDir = Join-Path $InstallRoot "bin"
$CliExe = Join-Path $BinDir "entragate.exe"
$BgExe  = Join-Path $BinDir "entragate-bg.exe"

Write-Host "[1/5] Installing per-user files into $InstallRoot ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

# Stop any previously running instance owned by this user before replacing binaries
$RuntimeFile = Join-Path $InstallRoot "runtime.json"
if (Test-Path $RuntimeFile) {
    try {
        $rt = Get-Content $RuntimeFile -Raw | ConvertFrom-Json
        if ($rt.pid) {
            Stop-Process -Id ([int]$rt.pid) -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 400
        }
    } catch { }
}

foreach ($f in @("entragate.exe", "entragate-bg.exe", "Status.cmd", "Sign-In.cmd", "Uninstall.cmd", "uninstall-user.ps1")) {
    $src = Join-Path $PackageDir $f
    if (Test-Path $src) {
        Copy-Item $src -Destination $BinDir -Force
    }
}

if (-not (Test-Path $CliExe)) {
    throw "Could not find entragate.exe in $PackageDir. Extract the full ZIP before running Setup.cmd."
}

# Copy bundled config.toml if user doesn't already have one AND no machine-wide ProgramData config exists
$UserConfig = Join-Path $InstallRoot "config.toml"
$MachineConfig = Join-Path $env:PROGRAMDATA "entragate\config.toml"
$BundledConfig = Join-Path $PackageDir "config.toml"
$ExampleConfig = Join-Path $PackageDir "config.example.toml"

if (-not (Test-Path $UserConfig) -and -not (Test-Path $MachineConfig)) {
    if (Test-Path $BundledConfig) {
        Copy-Item $BundledConfig -Destination $UserConfig -Force
        Write-Host "      Copied pre-configured config.toml to $UserConfig" -ForegroundColor Green
    } elseif (Test-Path $ExampleConfig) {
        Copy-Item $ExampleConfig -Destination $UserConfig -Force
        Write-Host ""
        Write-Host "ACTION NEEDED: Edit $UserConfig with your Entra ID tenant_id, client_id, scopes, and Azure AI Gateway URL, then re-run Setup.cmd." -ForegroundColor Yellow
        Start-Process notepad.exe $UserConfig
        exit 0
    }
}

# Add per-user bin folder to HKCU PATH if missing (no admin needed)
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath -or ($UserPath.Split(";") -notcontains $BinDir)) {
    $NewPath = if ($UserPath) { "$UserPath;$BinDir" } else { $BinDir }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "      Added $BinDir to your user PATH." -ForegroundColor Green
}

Write-Host "[2/5] Checking Microsoft Entra ID sign-in ..." -ForegroundColor Cyan
if (-not $SkipLogin) {
    & $CliExe login
    if ($LASTEXITCODE -ne 0) {
        throw "Microsoft sign-in did not complete. Fix config.toml or try again."
    }
}

Write-Host "[3/5] Enabling automatic startup at Windows logon (HKCU, no admin) ..." -ForegroundColor Cyan
if (-not $SkipAutostart) {
    & $CliExe install-autostart
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install per-user logon autostart."
    }
}

Write-Host "[4/5] Starting your private background EntraGate ..." -ForegroundColor Cyan
$StartExe = if (Test-Path $BgExe) { $BgExe } else { $CliExe }
Start-Process -FilePath $StartExe -ArgumentList @("serve") -WindowStyle Hidden
Start-Sleep -Seconds 2

Write-Host "[5/5] Verifying health and environment variables ..." -ForegroundColor Cyan
& $CliExe status
Write-Host ""
Write-Host "Done! Open a NEW terminal or AI harness (or run Status.cmd anytime)." -ForegroundColor Green
Write-Host "Your harnesses can now use `$env:ENTRAGATE_URL with your normal Azure AI Gateway API key." -ForegroundColor Green
