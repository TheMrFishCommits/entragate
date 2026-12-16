<#
.SYNOPSIS
    Stops the current user's entragate, removes autostart, clears DPAPI tokens, and deletes user files.
#>
$ErrorActionPreference = "Continue"

$InstallRoot = Join-Path $env:LOCALAPPDATA "entragate"
$BinDir = Join-Path $InstallRoot "bin"
$CliExe = Join-Path $BinDir "entragate.exe"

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

Write-Host "Stopping entragate for current user..." -ForegroundColor Cyan
if (Test-Path $CliExe) {
    & $CliExe stop   # clean shutdown; older versions do not know this command
}
Stop-EntraGateProcess -BinDir $BinDir

if (Test-Path $CliExe) {
    & $CliExe uninstall-autostart
    & $CliExe logout
    & $CliExe clear-env   # removes only the variables EntraGate itself published
}

function Remove-UserPathEntry {
    param(
        [Parameter(Mandatory = $true)][string]$Entry,
        [string]$SubKey = 'Environment'
    )
    # Edits the raw HKCU Path value so other entries stay exactly as they were (%VAR%
    # references unexpanded, order unchanged, value kind preserved). Writes nothing when our
    # entry is not present. Returns $true if an entry was removed.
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
    if (-not $key) { return $false }
    try {
        if ($null -eq $key.GetValue('Path', $null)) { return $false }
        $raw = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind = $key.GetValueKind('Path')
        $kept = New-Object System.Collections.Generic.List[string]
        $removed = $false
        foreach ($e in $raw.Split(';')) {
            if ($e.Trim() -and ((& $norm $e) -ieq $want)) {
                $removed = $true
            } else {
                $kept.Add($e)
            }
        }
        if (-not $removed) { return $false }
        $key.SetValue('Path', ($kept -join ';'), $kind)
    } finally {
        $key.Close()
    }
    # A raw registry write does not notify running programs. Deleting a (non-existent) user
    # variable makes .NET broadcast WM_SETTINGCHANGE so new terminals pick up the change.
    [Environment]::SetEnvironmentVariable('ENTRAGATE_PATH_REFRESH', $null, 'User')
    return $true
}

# Remove the per-user bin folder from the user PATH again
[void](Remove-UserPathEntry -Entry $BinDir)

# Remove ENTRAGATE_URL from HKCU\Environment
[Environment]::SetEnvironmentVariable("ENTRAGATE_URL", $null, "User")

Start-Sleep -Milliseconds 500
# PowerShell refuses to remove a folder that contains its current location, and Windows cannot
# remove a folder that is a process's current directory. This script is usually started from
# inside $InstallRoot (Uninstall.cmd lives in the bin folder), so step out of it first.
$Elsewhere = [System.IO.Path]::GetTempPath()
Set-Location -LiteralPath $Elsewhere
[Environment]::CurrentDirectory = $Elsewhere
if (Test-Path $InstallRoot) {
    Remove-Item -Path $InstallRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if (Test-Path $InstallRoot) {
    Write-Host "WARNING: $InstallRoot could not be removed completely because something is still using it." -ForegroundColor Yellow
    Write-Host "Close any terminal or Explorer window that is open in that folder, then delete it." -ForegroundColor Yellow
    Write-Host "Everything else (proxy, autostart, sign-in, environment variables, PATH entry) was removed for $env:USERNAME." -ForegroundColor Yellow
    exit 1
}
Write-Host "Uninstalled entragate for $env:USERNAME." -ForegroundColor Green
