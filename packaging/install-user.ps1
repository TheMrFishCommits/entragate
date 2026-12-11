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

function Stop-EntraGateProcess {
    param([string]$BinDir)
    # Stop only processes whose executable lives in this user's own install folder.
    # (A PID read from runtime.json can be stale and may since have been reused by an
    # unrelated program, so it is never trusted as the thing to kill.)
    $prefix = $BinDir.TrimEnd('\') + '\'
    Get-Process -Name "entragate", "entragate-bg" -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) } |
        ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
}

Write-Host "[1/5] Installing per-user files into $InstallRoot ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

# Stop any previously running instance owned by this user before replacing binaries
Stop-EntraGateProcess -BinDir $BinDir
Start-Sleep -Milliseconds 400
# A proxy that was stopped this way cannot clean up after itself; its runtime.json is stale.
Remove-Item -Path (Join-Path $InstallRoot "runtime.json") -Force -ErrorAction SilentlyContinue

foreach ($f in @("entragate.exe", "entragate-bg.exe", "Status.cmd", "Sign-In.cmd", "Uninstall.cmd", "uninstall-user.ps1")) {
    $src = Join-Path $PackageDir $f
    if (Test-Path $src) {
        Copy-Item $src -Destination $BinDir -Force
    }
}

if (-not (Test-Path $CliExe)) {
    throw "Could not find entragate.exe in $PackageDir. Extract the full ZIP before running Setup.cmd."
}

# Copy the bundled config.toml unless entragate already resolves one. "config-path" applies the
# same rules as the proxy: a machine-wide C:\ProgramData\entragate\config.toml only counts when
# it is administrator-controlled (owner and NTFS ACL), so a file planted there by another
# standard user is ignored instead of silently replacing the bundled config.
$UserConfig = Join-Path $InstallRoot "config.toml"
$BundledConfig = Join-Path $PackageDir "config.toml"
$ExampleConfig = Join-Path $PackageDir "config.example.toml"

# Exit codes: 0 = resolved (path on stdout), 3 = no config found, anything else = crash.
# (A native exe's non-zero exit does not throw under $ErrorActionPreference = "Stop".)
$ResolvedConfig = & $CliExe config-path
$ConfigPathExit = $LASTEXITCODE
if ($ConfigPathExit -eq 0 -and $ResolvedConfig) {
    Write-Host "      Using existing config: $ResolvedConfig" -ForegroundColor Green
} elseif ($ConfigPathExit -eq 0 -or $ConfigPathExit -eq 3) {
    if (Test-Path $UserConfig) {
        # Never overwrite a config the user already has.
        Write-Host "      Keeping your existing config at $UserConfig." -ForegroundColor Yellow
        Write-Host "      Note: entragate could not resolve a config (check the ENTRAGATE_CONFIG environment variable)." -ForegroundColor Yellow
    } elseif (Test-Path $BundledConfig) {
        Copy-Item $BundledConfig -Destination $UserConfig
        Write-Host "      Copied pre-configured config.toml to $UserConfig" -ForegroundColor Green
    } elseif (Test-Path $ExampleConfig) {
        Copy-Item $ExampleConfig -Destination $UserConfig
        Write-Host ""
        Write-Host "ACTION NEEDED: Edit $UserConfig with your Entra ID tenant_id, client_id, scopes, and Azure AI Gateway URL, then re-run Setup.cmd." -ForegroundColor Yellow
        Start-Process notepad.exe $UserConfig
        exit 0
    }
} else {
    throw "entragate.exe config-path failed with exit code $ConfigPathExit. Run '$CliExe config-path' to see the error, fix it, then run Setup.cmd again."
}

function Add-UserPathEntry {
    param(
        [Parameter(Mandatory = $true)][string]$Entry,
        [string]$SubKey = 'Environment'
    )
    # Edits the raw HKCU Path value so %VAR% references stay unexpanded and the value kind
    # (REG_EXPAND_SZ / REG_SZ) is preserved. Returns $true if the entry was added.
    # Comparison-only normalisation: trim, strip one pair of surrounding double quotes, expand
    # %VAR% references, trim trailing backslashes. Never used for what gets written back.
    $norm = {
        param($s)
        $t = $s.Trim()
        if ($t.Length -ge 2 -and $t.StartsWith('"') -and $t.EndsWith('"')) { $t = $t.Substring(1, $t.Length - 2).Trim() }
        [Environment]::ExpandEnvironmentVariables($t).Trim().TrimEnd('\')
    }
    $want = & $norm $Entry
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($SubKey, $true)
    if (-not $key) { throw "Could not open HKCU\$SubKey for writing." }
    try {
        $raw = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        if ($null -ne $key.GetValue('Path', $null)) { $kind = $key.GetValueKind('Path') }
        foreach ($e in $raw.Split(';')) {
            if (-not $e.Trim()) { continue }
            if ((& $norm $e) -ieq $want) {
                return $false
            }
        }
        if ($raw.Trim()) {
            $new = $raw.TrimEnd(';') + ';' + $Entry
        } else {
            $new = $Entry
        }
        $key.SetValue('Path', $new, $kind)
    } finally {
        $key.Close()
    }
    # A raw registry write does not notify running programs. Deleting a (non-existent) user
    # variable makes .NET broadcast WM_SETTINGCHANGE so new terminals pick up the change.
    [Environment]::SetEnvironmentVariable('ENTRAGATE_PATH_REFRESH', $null, 'User')
    return $true
}

# Add per-user bin folder to HKCU PATH if missing (no admin needed)
if (Add-UserPathEntry -Entry $BinDir) {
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
# "start" launches the windowless proxy and waits until it answers (the single-file
# executable can take several seconds the first time).
& $CliExe start
$Started = ($LASTEXITCODE -eq 0)

Write-Host "[5/5] Verifying health and environment variables ..." -ForegroundColor Cyan
& $CliExe status
if (-not $Started) {
    Write-Host ""
    Write-Host "WARNING: EntraGate did not start. See $InstallRoot\proxy.log, fix the problem, then run Setup.cmd again." -ForegroundColor Yellow
    exit 1
}
Write-Host ""
Write-Host "Done! Open a NEW terminal or AI harness (or run Status.cmd anytime)." -ForegroundColor Green
Write-Host "Your harnesses can now use `$env:ENTRAGATE_URL with your normal Azure AI Gateway API key." -ForegroundColor Green
Write-Host "That URL contains a private secret that is unique to you. Do not share it or paste it into tickets." -ForegroundColor Yellow
