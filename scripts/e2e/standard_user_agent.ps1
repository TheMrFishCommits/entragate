<#
.SYNOPSIS
    Runs as the throwaway STANDARD user of the CI job package-standard-user-e2e (started by
    scripts/e2e/standard_user_e2e.py through a scheduled task). Not for use anywhere else.

.DESCRIPTION
    -Action install   : records this user's state, runs install-user.ps1 -SkipLogin from the
                        unpacked package exactly as Setup.cmd starts it, records the state
                        again (HKCU Path/Run/environment, files under %LOCALAPPDATA%, status,
                        a health request to its own proxy), then waits until the driver has
                        finished its checks (release file) so that the driver can look at the
                        running proxy while this logon session still exists.
    -Action probe     : records the state only (status and a health request to its own
                        proxy). Used while the account is signed in interactively, to look at
                        the proxy that its logon autostart started.
    -Action uninstall : records the state, starts the proxy if it is not running (so that
                        Uninstall has a running proxy to stop), runs the installed
                        uninstall-user.ps1 the way Uninstall.cmd does (from %SystemRoot%), and
                        records the state again.
    -Action session   : (with -Tag) records the state as <Tag>.json, the session this process
                        runs in, and, if the driver left them in -Out, a health request to
                        ANOTHER user's proxy (cross-target.json: its port and URL secret) and
                        a request forwarded through this user's own proxy (forward.json: path
                        and API key). Used by multi_session_e2e.py, started by a scheduled
                        task that runs in the user's interactive session.
    -Action login     : (with -Tag) runs the installed `entragate login` (device code against
                        the job's stand-in identity provider) and records its output.

    -Tag also names the done file (<Action>-<Tag>.done) so that the driver can run an action
    more than once.

    Output goes to files in -Out only. The published URL (with this user's private URL
    secret) is written to the state files for the driver, which never prints it.
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet('install', 'probe', 'uninstall', 'session', 'login')][string]$Action,
    [Parameter(Mandatory = $true)][string]$Out,
    [Parameter(Mandatory = $true)][string]$Package,
    [int]$ReleaseWaitSeconds = 900,
    [ValidatePattern('^[A-Za-z0-9-]*$')][string]$Tag = ''
)

$ErrorActionPreference = 'Stop'
$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$CmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe'
$InstallRoot = Join-Path $env:LOCALAPPDATA 'entragate'
$Bin = Join-Path $InstallRoot 'bin'
$Cli = Join-Path $Bin 'entragate.exe'
$DoneName = if ($Tag) { "$Action-$Tag" } else { $Action }

function Get-RawValue {
    param([string]$SubKey, [string]$Name)
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($SubKey)
    if (-not $key) { return [ordered]@{ value = $null; kind = $null } }
    try {
        $value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $value) { return [ordered]@{ value = $null; kind = $null } }
        return [ordered]@{ value = [string]$value; kind = [string]$key.GetValueKind($Name) }
    } finally {
        $key.Close()
    }
}

function Invoke-Redirected {
    # Runs a command line through cmd.exe with its output in files and standard input closed.
    # Files, not pipes: the proxy that Setup starts must not keep this script waiting.
    param([string]$CommandLine, [string]$WorkDir, [string]$StdoutName, [string]$StderrName)
    $stdout = Join-Path $Out $StdoutName
    $redirect = if ($StderrName) { "2> `"$(Join-Path $Out $StderrName)`"" } else { '2>&1' }
    $arguments = "/d /s /c `"$CommandLine > `"$stdout`" $redirect < NUL`""
    $process = Start-Process -FilePath $CmdExe -ArgumentList $arguments -WorkingDirectory $WorkDir -WindowStyle Hidden -PassThru
    $null = $process.Handle  # keeps the exit code available after the process ends
    $process.WaitForExit()
    return $process.ExitCode
}

function Invoke-Get {
    # One GET without any proxy. Returns the status and body, or the kind of failure.
    param([string]$Url, [hashtable]$Headers = @{})
    $request = [System.Net.HttpWebRequest]::Create($Url)
    $request.Proxy = $null
    $request.Timeout = 20000
    foreach ($name in $Headers.Keys) { $request.Headers.Add($name, $Headers[$name]) }
    try {
        $response = $request.GetResponse()
    } catch [System.Net.WebException] {
        $response = $_.Exception.Response
        if (-not $response) { return [ordered]@{ status = $null; body = $null; failure = [string]$_.Exception.Status } }
    }
    try {
        $reader = New-Object System.IO.StreamReader($response.GetResponseStream())
        return [ordered]@{ status = [int]$response.StatusCode; body = $reader.ReadToEnd(); failure = $null }
    } finally {
        $response.Close()
    }
}

function Get-OwnHealth {
    $url = (Get-RawValue 'Environment' 'ENTRAGATE_URL').value
    if (-not $url) { return [ordered]@{ status = $null; body = $null } }
    return (Invoke-Get "$url/_proxy/health")
}

function Get-StatusJson {
    param([string]$Name)
    if (-not (Test-Path -LiteralPath $Cli)) { return $null }
    $code = Invoke-Redirected "`"$Cli`" status --json" $env:SystemRoot "$Name.stdout.txt" "$Name.stderr.txt"
    # ReadAllText, not Get-Content: Windows PowerShell attaches provider properties to what
    # Get-Content returns, and ConvertTo-Json would then write an object instead of the text.
    $text = $null
    $file = Join-Path $Out "$Name.stdout.txt"
    if (Test-Path -LiteralPath $file) { $text = [System.IO.File]::ReadAllText($file) }
    return [ordered]@{ exit_code = $code; text = $text }
}

function Save-State {
    param([string]$Name)
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $files = @()
    if (Test-Path -LiteralPath $Bin) {
        $files = @(Get-ChildItem -LiteralPath $Bin -File | ForEach-Object {
            [ordered]@{ name = $_.Name; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
        })
    }
    $items = @()
    if (Test-Path -LiteralPath $InstallRoot) {
        $items = @(Get-ChildItem -LiteralPath $InstallRoot -Recurse -Force | ForEach-Object { $_.FullName.Substring($InstallRoot.Length + 1) })
    }
    $configHash = $null
    $config = Join-Path $InstallRoot 'config.toml'
    if (Test-Path -LiteralPath $config) {
        $configHash = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $state = [ordered]@{
        name = $Name
        user = $identity.Name
        sid = $identity.User.Value
        in_administrator_role = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        group_sids = @($identity.Groups | ForEach-Object { $_.Value })
        localappdata = $env:LOCALAPPDATA
        userprofile = $env:USERPROFILE
        install_root_exists = (Test-Path -LiteralPath $InstallRoot)
        install_root_items = $items
        bin_files = $files
        config_sha256 = $configHash
        path = (Get-RawValue 'Environment' 'Path')
        entragate_url = (Get-RawValue 'Environment' 'ENTRAGATE_URL')
        path_refresh = (Get-RawValue 'Environment' 'ENTRAGATE_PATH_REFRESH')
        run = (Get-RawValue 'Software\Microsoft\Windows\CurrentVersion\Run' 'EntraGate')
        run_key_exists = (Test-Path -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run')
        status = (Get-StatusJson "status-$Name")
        health = (Get-OwnHealth)
    }
    ConvertTo-Json -InputObject $state -Depth 6 | Set-Content -LiteralPath (Join-Path $Out "$Name.json") -Encoding UTF8
}

try {
    if ($Action -eq 'install') {
        Save-State 'before-install'
        $code = Invoke-Redirected "`"$PowerShellExe`" -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Package 'install-user.ps1')`" -SkipLogin" $Package 'install.log' $null
        Set-Content -LiteralPath (Join-Path $Out 'install.exit') -Value $code -Encoding ASCII
        Save-State 'after-install'
        Set-Content -LiteralPath (Join-Path $Out 'install.done') -Value 'done' -Encoding ASCII
        # Keep this logon session until the driver has looked at the running proxy.
        $release = Join-Path $Out 'install.release'
        $deadline = (Get-Date).AddSeconds($ReleaseWaitSeconds)
        while (-not (Test-Path -LiteralPath $release) -and (Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 1
        }
    } elseif ($Action -eq 'probe') {
        Save-State 'after-logon'
        Set-Content -LiteralPath (Join-Path $Out 'probe.done') -Value 'done' -Encoding ASCII
    } elseif ($Action -eq 'session') {
        if (-not $Tag) { throw '-Tag is required with -Action session' }
        $me = [System.Diagnostics.Process]::GetCurrentProcess()
        $session = [ordered]@{
            pid = $me.Id
            session_id = $me.SessionId
            sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            ca_bundle = $env:REQUESTS_CA_BUNDLE
            cross = $null
            forward = $null
        }
        $cross = Join-Path $Out 'cross-target.json'
        if (Test-Path -LiteralPath $cross) {
            $target = [System.IO.File]::ReadAllText($cross) | ConvertFrom-Json
            $session.cross = Invoke-Get "http://127.0.0.1:$($target.port)/$($target.secret)/_proxy/health"
        }
        $forward = Join-Path $Out 'forward.json'
        $url = (Get-RawValue 'Environment' 'ENTRAGATE_URL').value
        if ((Test-Path -LiteralPath $forward) -and $url) {
            $request = [System.IO.File]::ReadAllText($forward) | ConvertFrom-Json
            $session.forward = Invoke-Get "$url$($request.path)" @{ 'x-api-key' = [string]$request.api_key }
        }
        ConvertTo-Json -InputObject $session -Depth 4 | Set-Content -LiteralPath (Join-Path $Out "$Tag.session.json") -Encoding UTF8
        Save-State $Tag
        Set-Content -LiteralPath (Join-Path $Out "$DoneName.done") -Value 'done' -Encoding ASCII
    } elseif ($Action -eq 'login') {
        if (-not $Tag) { throw '-Tag is required with -Action login' }
        $code = Invoke-Redirected "`"$Cli`" login" $env:SystemRoot "$DoneName.log" $null
        Set-Content -LiteralPath (Join-Path $Out "$DoneName.exit") -Value $code -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $Out "$DoneName.done") -Value 'done' -Encoding ASCII
    } else {
        $before = Get-StatusJson 'status-before-uninstall'
        $running = $false
        if ($before -and $before.text) { $running = ((ConvertFrom-Json $before.text).running -eq $true) }
        Set-Content -LiteralPath (Join-Path $Out 'proxy-running-at-uninstall-start.txt') -Value $running -Encoding ASCII
        if (-not $running -and (Test-Path -LiteralPath $Cli)) {
            $null = Invoke-Redirected "`"$Cli`" start" $env:SystemRoot 'start-before-uninstall.log' $null
        }
        Save-State 'before-uninstall'
        $code = Invoke-Redirected "`"$PowerShellExe`" -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Bin 'uninstall-user.ps1')`"" $env:SystemRoot 'uninstall.log' $null
        Set-Content -LiteralPath (Join-Path $Out 'uninstall.exit') -Value $code -Encoding ASCII
        Save-State 'after-uninstall'
        Set-Content -LiteralPath (Join-Path $Out 'uninstall.done') -Value 'done' -Encoding ASCII
    }
} catch {
    Set-Content -LiteralPath (Join-Path $Out "$DoneName.error.txt") -Value ($_ | Out-String) -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $Out "$DoneName.done") -Value 'error' -Encoding ASCII
    exit 1
}
exit 0
