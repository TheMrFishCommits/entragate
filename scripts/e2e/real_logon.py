"""A real interactive logon on a disposable CI runner: Remote Desktop from the runner to itself.

FOR DISPOSABLE CI MACHINES ONLY. Used by ``standard_user_e2e.py``. It allows Remote Desktop
connections on the machine, adds an account to Remote Desktop Users, allows saved
credentials to be used for ``TERMSRV/*`` and stores the account's password in the runner
account's Credential Manager, then starts the built-in client (``mstsc.exe``) against
``127.0.0.2``. The client refuses ``localhost`` and ``127.0.0.1`` (its own machine), but the
Remote Desktop listener accepts the whole loopback range, so ``127.0.0.2`` gives a genuine
Remote Desktop logon: Winlogon, userinit and Explorer run for the account, and Explorer
starts the account's ``HKCU\\...\\Run`` entries.

The password is passed to the Credential Manager through the API (never on a command line)
and is never printed.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

RDP_HOST = "127.0.0.2"
RDP_TARGET = f"TERMSRV/{RDP_HOST}"
REMOTE_DESKTOP_USERS_SID = "S-1-5-32-555"
MSTSC = str(Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "mstsc.exe")

WTS_STATES = {
    0: "Active",
    1: "Connected",
    2: "ConnectQuery",
    3: "Shadow",
    4: "Disconnected",
    5: "Idle",
    6: "Listen",
    7: "Reset",
    8: "Down",
    9: "Init",
}


@dataclass(frozen=True)
class Session:
    session_id: int
    station: str
    user: str
    state: str


# ----------------------------------------------------------------------------- sessions


def wts_sessions() -> list[Session]:
    """Every session on this machine (WTSEnumerateSessions), with its user name."""

    class WtsSessionInfo(ctypes.Structure):
        _fields_ = (("SessionId", wintypes.DWORD), ("pWinStationName", wintypes.LPWSTR), ("State", ctypes.c_int))

    wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
    wtsapi32.WTSEnumerateSessionsW.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.POINTER(WtsSessionInfo)),
        ctypes.POINTER(wintypes.DWORD),
    )
    wtsapi32.WTSEnumerateSessionsW.restype = wintypes.BOOL
    wtsapi32.WTSQuerySessionInformationW.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    )
    wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL
    wtsapi32.WTSFreeMemory.argtypes = (ctypes.c_void_p,)
    wtsapi32.WTSFreeMemory.restype = None

    info = ctypes.POINTER(WtsSessionInfo)()
    count = wintypes.DWORD()
    if not wtsapi32.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(info), ctypes.byref(count)):
        raise ctypes.WinError(ctypes.get_last_error())
    sessions: list[Session] = []
    try:
        for i in range(count.value):
            entry = info[i]
            buffer = ctypes.c_void_p()
            size = wintypes.DWORD()
            user = ""
            if wtsapi32.WTSQuerySessionInformationW(None, entry.SessionId, 5, ctypes.byref(buffer), ctypes.byref(size)):
                try:
                    user = ctypes.wstring_at(buffer.value) if buffer.value else ""
                finally:
                    wtsapi32.WTSFreeMemory(buffer)
            sessions.append(
                Session(
                    int(entry.SessionId),
                    entry.pWinStationName or "",
                    user,
                    WTS_STATES.get(int(entry.State), str(entry.State)),
                )
            )
    finally:
        wtsapi32.WTSFreeMemory(ctypes.cast(info, ctypes.c_void_p))
    return sessions


def sessions_of(user: str) -> list[Session]:
    return [s for s in wts_sessions() if s.user.lower() == user.lower()]


def own_session_id() -> int:
    session = wintypes.DWORD()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):
        raise ctypes.WinError()
    return int(session.value)


# ----------------------------------------------------------------------------- credentials


class _Credential(ctypes.Structure):
    _fields_ = (
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    )


CRED_TYPE_GENERIC = 1
CRED_TYPE_DOMAIN_PASSWORD = 2
CRED_PERSIST_LOCAL_MACHINE = 2


def store_credential(target: str, user: str, password: str, cred_type: int) -> None:
    """CredWriteW: what ``cmdkey`` does, without the password on a command line."""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.CredWriteW.argtypes = (ctypes.POINTER(_Credential), wintypes.DWORD)
    advapi32.CredWriteW.restype = wintypes.BOOL
    blob = password.encode("utf-16-le")
    buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
    credential = _Credential()
    credential.Type = cred_type
    credential.TargetName = target
    credential.CredentialBlobSize = len(blob)
    credential.CredentialBlob = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
    credential.Persist = CRED_PERSIST_LOCAL_MACHINE
    credential.UserName = user
    if not advapi32.CredWriteW(ctypes.byref(credential), 0):
        raise ctypes.WinError(ctypes.get_last_error())


def delete_credentials(target: str) -> None:
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.CredDeleteW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD)
    advapi32.CredDeleteW.restype = wintypes.BOOL
    for cred_type in (CRED_TYPE_GENERIC, CRED_TYPE_DOMAIN_PASSWORD):
        advapi32.CredDeleteW(target, cred_type, 0)


# ----------------------------------------------------------------------------- the client


def write_default_rdp(user: str, *, credssp: bool, host: str = RDP_HOST) -> Path:
    """The runner account's Default.rdp, which mstsc reads when started with /v: only.

    A connection file opened by name makes mstsc ask whether to trust its publisher; the
    default file does not.
    """
    documents = Path(os.environ["USERPROFILE"]) / "Documents"
    documents.mkdir(parents=True, exist_ok=True)
    path = documents / "Default.rdp"
    lines = [
        f"full address:s:{host}",
        f"username:s:{user}",
        "screen mode id:i:1",
        "desktopwidth:i:1280",
        "desktopheight:i:800",
        "session bpp:i:16",
        f"enablecredsspsupport:i:{1 if credssp else 0}",
        "authentication level:i:0",
        "prompt for credentials:i:0",
        "promptcredentialonce:i:0",
        "negotiate security layer:i:1",
        "autoreconnection enabled:i:0",
        "redirectclipboard:i:0",
        "redirectprinters:i:0",
        "redirectsmartcards:i:0",
        "redirectcomports:i:0",
        "drivestoredirect:s:",
        "audiomode:i:2",
        "administrative session:i:0",
    ]
    path.write_text("\r\n".join(lines) + "\r\n", encoding="utf-16")
    return path


def start_client(host: str = RDP_HOST) -> subprocess.Popen[bytes]:
    return subprocess.Popen(  # noqa: S603 - fixed argv, no shell
        [MSTSC, f"/v:{host}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


def disconnect_session(session_id: int) -> None:
    """WTSDisconnectSession: what ``tsdiscon`` does. The session and its programs keep running."""
    wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
    wtsapi32.WTSDisconnectSession.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL)
    wtsapi32.WTSDisconnectSession.restype = wintypes.BOOL
    if not wtsapi32.WTSDisconnectSession(None, session_id, True):
        raise ctypes.WinError(ctypes.get_last_error())


def window_texts(pid: int) -> list[str]:
    """Titles and control texts of the visible top-level windows of a process (its dialogs)."""
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = (enum_proc, wintypes.LPARAM)
    user32.EnumChildWindows.argtypes = (wintypes.HWND, enum_proc, wintypes.LPARAM)
    user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    user32.IsWindowVisible.argtypes = (wintypes.HWND,)
    user32.SendMessageTimeoutW.argtypes = (
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.POINTER(ctypes.c_size_t),
    )
    user32.SendMessageTimeoutW.restype = ctypes.c_size_t
    wm_gettext, wm_gettextlength, smto_abortifhung = 0x000D, 0x000E, 0x0002

    def text_of(hwnd: int) -> str:
        length = ctypes.c_size_t()
        if not user32.SendMessageTimeoutW(hwnd, wm_gettextlength, 0, 0, smto_abortifhung, 1000, ctypes.byref(length)):
            return ""
        size = min(int(length.value), 4000) + 1
        buffer = ctypes.create_unicode_buffer(size)
        copied = ctypes.c_size_t()
        user32.SendMessageTimeoutW(
            hwnd, wm_gettext, size, ctypes.addressof(buffer), smto_abortifhung, 1000, ctypes.byref(copied)
        )
        return " ".join(buffer.value.split())

    texts: list[str] = []

    def on_child(hwnd: int, _lparam: int) -> bool:
        text = text_of(hwnd)
        if text:
            texts.append("    " + text[:300])
        return True

    def on_top(hwnd: int, _lparam: int) -> bool:
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            texts.append(f"  window: {text_of(hwnd)!r}")
            user32.EnumChildWindows(hwnd, enum_proc(on_child), 0)
        return True

    user32.EnumWindows(enum_proc(on_top), 0)
    return texts


SCREENSHOT_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    "Add-Type -AssemblyName System.Windows.Forms, System.Drawing; "
    "$b = [System.Windows.Forms.SystemInformation]::VirtualScreen; "
    "$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height; "
    "$g = [System.Drawing.Graphics]::FromImage($bmp); "
    "$g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size); "
    "$bmp.Save($env:EG_SHOT, [System.Drawing.Imaging.ImageFormat]::Png); "
    "'screen ' + $b.Width + 'x' + $b.Height"
)

ENABLE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$tcp = "$ts\WinStations\RDP-Tcp"
"before: fDenyTSConnections=$((Get-ItemProperty $ts).fDenyTSConnections) UserAuthentication=$((Get-ItemProperty $tcp).UserAuthentication) SecurityLayer=$((Get-ItemProperty $tcp).SecurityLayer)"
$svc = Get-Service TermService
"before: TermService $($svc.Status), start type $($svc.StartType)"
Set-ItemProperty -Path $ts -Name fDenyTSConnections -Value 0 -Type DWord
if ($env:EG_NLA -eq '0') { Set-ItemProperty -Path $tcp -Name UserAuthentication -Value 0 -Type DWord }
if ($svc.StartType -eq 'Disabled') { Set-Service TermService -StartupType Manual }
if ($svc.Status -ne 'Running') { Start-Service TermService }
try { Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' } catch { "firewall rule not enabled: $($_.Exception.Message)" }
try { Add-LocalGroupMember -SID $env:EG_RDU_SID -Member $env:EG_STD_NAME } catch [Microsoft.PowerShell.Commands.MemberExistsException] { }
# Saved credentials may be used for TERMSRV/* also when the server is authenticated with NTLM
# only (an IP address has no Kerberos name).
$cd = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation'
New-Item -Path $cd -Force | Out-Null
foreach ($name in 'AllowSavedCredentials', 'AllowSavedCredentialsWhenNTLM') {
    Set-ItemProperty -Path $cd -Name $name -Value 1 -Type DWord
    New-Item -Path "$cd\$name" -Force | Out-Null
    Set-ItemProperty -Path "$cd\$name" -Name '1' -Value 'TERMSRV/*' -Type String
}
Set-ItemProperty -Path $cd -Name ConcatenateDefaults_AllowSaved -Value 1 -Type DWord
Set-ItemProperty -Path $cd -Name ConcatenateDefaults_AllowSavedNTLM -Value 1 -Type DWord
# The runner account's client: no warning about the listener's self-signed certificate.
$client = 'HKCU:\Software\Microsoft\Terminal Server Client'
New-Item -Path $client -Force | Out-Null
Set-ItemProperty -Path $client -Name AuthenticationLevelOverride -Value 0 -Type DWord
$deadline = (Get-Date).AddSeconds(30)
while (-not (Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
$listen = @(Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" })
"after: fDenyTSConnections=$((Get-ItemProperty $ts).fDenyTSConnections) UserAuthentication=$((Get-ItemProperty $tcp).UserAuthentication) TermService $((Get-Service TermService).Status)"
"listening on 3389: $($listen -join ', ')"
"Remote Desktop Users: $(@(Get-LocalGroupMember -SID $env:EG_RDU_SID | ForEach-Object { $_.Name }) -join ', ')"
"""

DIAGNOSTICS_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
"qwinsta:"
qwinsta 2>&1 | ForEach-Object { "  $_" }
$since = (Get-Date).AddMinutes(-[int]$env:EG_MINUTES)
foreach ($log in 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
                 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
                 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational') {
    "events in ${log}:"
    try {
        Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -MaxEvents 15 -ErrorAction Stop |
            Sort-Object TimeCreated | ForEach-Object {
                "  $($_.TimeCreated.ToString('HH:mm:ss')) $($_.Id) $((($_.Message -split "`n")[0..2] -join ' ').Trim())"
            }
    } catch { "  (none: $($_.Exception.Message))" }
}
"Security log, logon failures (4625) and Remote Desktop logons (4624 type 10):"
try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625; StartTime = $since } -MaxEvents 200 -ErrorAction Stop |
        Where-Object { $_.Id -eq 4625 -or $_.Properties[8].Value -eq 10 } | Select-Object -First 10 | ForEach-Object {
            $lines = ($_.Message -split "`n") | Where-Object { $_ -match 'Failure Reason|Status:|Sub Status|Logon Type|Account Name' } | ForEach-Object { $_.Trim() }
            "  $($_.TimeCreated.ToString('HH:mm:ss')) $($_.Id) $($lines -join '; ')"
        }
} catch { "  (none: $($_.Exception.Message))" }
"""

def connect_session(session_id: int, target_session_id: int, password: str) -> None:
    """WTSConnectSessionW: what ``tscon <id> /dest:<target>`` does; the password through the API.

    The target session (here the console, where the caller runs) is disconnected and the
    session ``session_id`` is shown there instead. A caller that is not SYSTEM needs the
    password of the account that owns ``session_id``.
    """
    wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
    wtsapi32.WTSConnectSessionW.argtypes = (wintypes.ULONG, wintypes.ULONG, wintypes.LPWSTR, wintypes.BOOL)
    wtsapi32.WTSConnectSessionW.restype = wintypes.BOOL
    buffer = ctypes.create_unicode_buffer(password)
    try:
        if not wtsapi32.WTSConnectSessionW(session_id, target_session_id, buffer, True):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        ctypes.memset(buffer, 0, ctypes.sizeof(buffer))


def console_session_id() -> int:
    return int(ctypes.windll.kernel32.WTSGetActiveConsoleSessionId())


# Audit "Process Creation" (by subcategory GUID, so the name's language does not matter):
# event 4688 in the Security log then names every new process and the process that made it.
AUDIT_PROCESS_CREATION_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
auditpol.exe /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable
if ($LASTEXITCODE -ne 0) { throw "auditpol exited with $LASTEXITCODE" }
auditpol.exe /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' | Select-Object -Last 1
"""

# Process creation events (4688) since $env:EG_SINCE (ISO 8601, UTC) for executables whose
# path starts with $env:EG_PREFIX, as JSON: time, new process id and name, creator process
# id and name, and the creator's SID.
PROCESS_CREATION_EVENTS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$since = [DateTime]::Parse($env:EG_SINCE, $null, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
$prefix = $env:EG_PREFIX.ToLowerInvariant()
$found = @()
try {
    $found = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since } -ErrorAction Stop | ForEach-Object {
        $d = @{}
        foreach ($item in ([xml]$_.ToXml()).Event.EventData.Data) { $d[$item.Name] = [string]$item.'#text' }
        if ($d['NewProcessName'] -and $d['NewProcessName'].ToLowerInvariant().StartsWith($prefix)) {
            [pscustomobject]@{
                time = $_.TimeCreated.ToUniversalTime().ToString('o')
                pid = [Convert]::ToInt64($d['NewProcessId'], 16)
                name = $d['NewProcessName']
                parent_pid = [Convert]::ToInt64($d['ProcessId'], 16)
                parent_name = $d['ParentProcessName']
                subject_sid = $d['SubjectUserSid']
            }
        }
    })
} catch [System.Exception] {
    if ($_.Exception.Message -notmatch 'No events were found') { throw }
}
if ($found.Count) { ConvertTo-Json -InputObject $found -Compress } else { '[]' }
"""

# The settings that decide how many Remote Desktop sessions the machine accepts.
SESSION_LIMITS_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
"OS: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version)"
foreach ($key in 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server',
                 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp',
                 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services',
                 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon') {
    if (-not (Test-Path $key)) { "${key}: (absent)"; continue }
    $p = Get-ItemProperty $key
    $names = 'fSingleSessionPerUser','MaxInstanceCount','fDenyTSConnections','TSServerDrainMode','AllowMultipleTSSessions','TSAppCompat','LicensingMode','MaxConnectionTime','MaxDisconnectionTime','MaxIdleTime','fResetBroken','TSUserEnabled'
    $vals = foreach ($n in $names) { if ($null -ne $p.$n) { "$n=$($p.$n)" } }
    "${key}: $($vals -join ' ')"
}
try {
    $ts = Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TerminalServiceSetting -ErrorAction Stop
    "TerminalServiceSetting: LicensingType=$($ts.LicensingType) AllowTSConnections=$($ts.AllowTSConnections) TerminalServerMode=$($ts.TerminalServerMode) SingleSession=$($ts.SingleSession)"
} catch { "TerminalServiceSetting: $($_.Exception.Message)" }
"Remote Desktop Session Host role installed: $((Get-WindowsFeature RDS-RD-Server -ErrorAction SilentlyContinue).Installed)"
"""

# The full text of recent session-manager events (arbitration, disconnect reasons).
SESSION_EVENTS_SCRIPT = r"""
$since = (Get-Date).AddMinutes(-[int]$env:EG_MINUTES)
foreach ($log in 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
                 'Microsoft-Windows-TerminalServices-LocalSessionManager/Admin',
                 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin') {
    "events in ${log}:"
    try {
        Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -MaxEvents 40 -ErrorAction Stop |
            Where-Object { $_.Id -ne 59 } | Sort-Object TimeCreated | ForEach-Object {
                "  $($_.TimeCreated.ToString('HH:mm:ss')) $($_.Id) $((($_.Message -split "`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ' / ')"
            }
    } catch { "  (none: $($_.Exception.Message))" }
}
"""
