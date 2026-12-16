"""End-to-end test of a built EntraGate package under a STANDARD (non-administrator) account.

FOR DISPOSABLE CI MACHINES ONLY. This script creates a local user account, grants it the
"Log on as a batch job" right, registers scheduled tasks that run as that account, and runs
the package's installer and uninstaller as that account. It refuses to run unless it is
inside GitHub Actions and ENTRAGATE_E2E_DISPOSABLE_MACHINE=1 is set.

How the standard user runs things: a scheduled task registered with the account's password
("run whether the user is logged on or not", run level Limited). Task Scheduler logs the
account on as a batch logon, loads its profile (so HKCU is its own hive, %LOCALAPPDATA% is
under its own profile and DPAPI works) and runs ``standard_user_agent.ps1``, which starts
``install-user.ps1 -SkipLogin`` exactly as Setup.cmd starts it, and later the installed
``uninstall-user.ps1`` exactly as Uninstall.cmd starts it. The agent records what it sees
(its HKCU values, its files, ``entragate status --json``, a health request to its own
proxy) in JSON files; this script checks those and, from the runner's administrator
account, what another account sees: which account the proxy runs as, and that the proxy
refuses the administrator's requests at the peer-SID gate even with the correct URL secret.

The account's password is random, kept in memory and in the environment of the PowerShell
processes that create the account and register the tasks, and never printed. The URL
secret is never printed either; see ``package_setup_e2e.py``.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import json
import os
import secrets
import shutil
import string
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

import real_logon
from package_setup_e2e import (
    ENV_KEY,
    INSTALLED_FILES,
    RUN_KEY,
    RUN_VALUE,
    URL_RE,
    Report,
    Upstream,
    error_type,
    http_request,
    normalise_path_entry,
    path_entries,
    port_listening,
    reg_read,
    run,
    secret_free,
    wait_until,
)

ADMINISTRATORS_SID = "S-1-5-32-544"
USERS_SID = "S-1-5-32-545"
POWERSHELL = str(Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe")


def random_password() -> str:
    alphabet = string.ascii_letters + string.digits
    body = "".join(secrets.choice(alphabet) for _ in range(28))
    return f"Eg!{body}9a"  # upper, lower, digit and symbol: meets the default complexity rule


def powershell(script: str, extra_env: dict[str, str] | None = None, timeout: float = 300) -> tuple[int | None, str]:
    env = dict(os.environ, **(extra_env or {}))
    return run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script], env=env, timeout=timeout)


def runner_is_admin() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def grant_batch_logon_right(sid: str, right: str = "SeBatchLogonRight") -> None:
    """LsaAddAccountRights(SeBatchLogonRight): lets Task Scheduler log the account on as a batch job.

    Also used with SeRemoteInteractiveLogonRight for the Remote Desktop logon.
    """

    class LsaUnicodeString(ctypes.Structure):
        _fields_ = (("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", wintypes.LPWSTR))

    class LsaObjectAttributes(ctypes.Structure):
        _fields_ = (
            ("Length", wintypes.ULONG),
            ("RootDirectory", wintypes.HANDLE),
            ("ObjectName", ctypes.c_void_p),
            ("Attributes", wintypes.ULONG),
            ("SecurityDescriptor", ctypes.c_void_p),
            ("SecurityQualityOfService", ctypes.c_void_p),
        )

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.LsaOpenPolicy.argtypes = (
        ctypes.c_void_p,
        ctypes.POINTER(LsaObjectAttributes),
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    )
    advapi32.LsaOpenPolicy.restype = wintypes.ULONG
    advapi32.LsaAddAccountRights.argtypes = (
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(LsaUnicodeString),
        wintypes.ULONG,
    )
    advapi32.LsaAddAccountRights.restype = wintypes.ULONG
    advapi32.LsaClose.argtypes = (wintypes.HANDLE,)
    advapi32.LsaNtStatusToWinError.argtypes = (wintypes.ULONG,)
    advapi32.LsaNtStatusToWinError.restype = wintypes.ULONG
    advapi32.ConvertStringSidToSidW.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p))
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
    kernel32.LocalFree.restype = ctypes.c_void_p

    policy_create_account, policy_lookup_names = 0x10, 0x800
    attributes = LsaObjectAttributes()
    attributes.Length = ctypes.sizeof(LsaObjectAttributes)
    handle = wintypes.HANDLE()
    status = advapi32.LsaOpenPolicy(
        None, ctypes.byref(attributes), policy_create_account | policy_lookup_names, ctypes.byref(handle)
    )
    if status:
        raise OSError(advapi32.LsaNtStatusToWinError(status), "LsaOpenPolicy failed")
    psid = ctypes.c_void_p()
    try:
        if not advapi32.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
            raise ctypes.WinError(ctypes.get_last_error())
        name = LsaUnicodeString(len(right) * 2, (len(right) + 1) * 2, right)
        status = advapi32.LsaAddAccountRights(handle, psid, ctypes.byref(name), 1)
        if status:
            raise OSError(advapi32.LsaNtStatusToWinError(status), "LsaAddAccountRights failed")
    finally:
        if psid:
            kernel32.LocalFree(psid)
        advapi32.LsaClose(handle)


def processes_with_owner(folder: Path) -> list[dict[str, object]]:
    """entragate*.exe processes whose executable is under ``folder``, with owner SID and session."""
    script = (
        "$p = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'entragate*' } | ForEach-Object { "
        "$o = Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid; "
        "[pscustomobject]@{ ProcessId = $_.ProcessId; ParentProcessId = $_.ParentProcessId; Name = $_.Name; "
        "ExecutablePath = $_.ExecutablePath; OwnerSid = $o.Sid; SessionId = $_.SessionId; "
        "CommandLine = $_.CommandLine } }); "
        "if ($p.Count) { ConvertTo-Json -InputObject $p -Compress } else { '[]' }"
    )
    code, out = powershell(script, timeout=120)
    if code != 0:
        raise RuntimeError(f"process listing failed with exit code {code}: {out[:300]}")
    loaded = json.loads(out.strip() or "[]")
    procs = loaded if isinstance(loaded, list) else [loaded]
    prefix = str(folder).rstrip("\\").lower() + "\\"
    return [p for p in procs if str(p.get("ExecutablePath") or "").lower().startswith(prefix)]


def process_info(pid: int) -> dict[str, Any]:
    """Name, session and owner SID of one process ({} if it no longer exists)."""
    code, out = powershell(
        f"$p = Get-CimInstance Win32_Process -Filter 'ProcessId = {int(pid)}'; "
        "if ($p) { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid; "
        "ConvertTo-Json -Compress -InputObject ([pscustomobject]@{ Name = $p.Name; SessionId = $p.SessionId; "
        "OwnerSid = $o.Sid }) } else { '{}' }",
        timeout=60,
    )
    return parse_json(out.strip()) if code == 0 else {}


def split_command_line(command_line: str) -> list[str]:
    """CommandLineToArgvW: how a Windows program sees its command line."""
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.CommandLineToArgvW.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int))
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
    count = ctypes.c_int()
    argv = shell32.CommandLineToArgvW(command_line.strip(), ctypes.byref(count))
    if not argv:
        return []
    try:
        return [argv[i] for i in range(count.value)]
    finally:
        kernel32.LocalFree(ctypes.cast(argv, ctypes.c_void_p))


def own_sid() -> str:
    code, out = powershell("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value", timeout=60)
    if code != 0:
        raise RuntimeError("could not read the runner account's SID")
    return out.strip()


class StandardUserScenario:
    def __init__(self, args: argparse.Namespace) -> None:
        self.repo = Path(__file__).resolve().parents[2]
        self.zip_path = Path(args.zip).resolve()
        self.artifacts = Path(args.artifacts).resolve()
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.report = Report(self.artifacts / "standard-user-transcript.txt")
        self.version = self._source_version()
        self.name = "egstd" + secrets.token_hex(3)
        self.password = random_password()
        self.report.add_secret(self.password, "<password>")
        self.computer = os.environ["COMPUTERNAME"]
        self.task = "EntraGateE2EStandardUser-" + secrets.token_hex(3)
        # A folder outside the runner's profile that the standard user may read (package,
        # agent) and write (out). Created with an explicit access list below.
        self.root = Path(os.environ.get("SYSTEMDRIVE", "C:") + "\\") / ("eg-e2e-" + secrets.token_hex(3))
        self.package = self.root / "package"
        self.out = self.root / "out"
        self.agent = self.root / "standard_user_agent.ps1"
        self.upstream = Upstream()
        self.sid: str | None = None
        self.admin_sid = own_sid()
        self.profile: Path | None = None
        self.bin_dir: Path | None = None
        self.real_logon = "not attempted"
        self._clients: list[subprocess.Popen[bytes]] = []
        self.path_before: dict[str, Any] = {}
        self.url: tuple[int, str] | None = None

    def _source_version(self) -> str:
        text = (self.repo / "src" / "entragate" / "__init__.py").read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.startswith("__version__"):
                return line.split('"')[1]
        raise RuntimeError("could not read __version__")

    # -- helpers ---------------------------------------------------------------

    def state(self, name: str) -> dict[str, Any]:
        path = self.out / f"{name}.json"
        try:
            loaded = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            self.report.log(f"    could not read {path.name}: {type(exc).__name__}")
            return {}
        url = (loaded.get("entragate_url") or {}).get("value")
        match = URL_RE.match(str(url or ""))
        if match:
            self.report.add_secret(match.group(2))
        return loaded if isinstance(loaded, dict) else {}

    def log_file(self, name: str) -> str:
        with contextlib.suppress(OSError):
            text = (self.out / name).read_text(encoding="utf-8", errors="replace")
            self.report.log(f"--- {name}")
            for line in text.splitlines():
                self.report.log("    | " + line)
            return text
        self.report.log(f"--- {name}: missing")
        return ""

    def run_as_user(self, action: str, done_seconds: float = 600) -> bool:
        """Register (or replace) the task with this action and start it. Waits for <action>.done."""
        args = (
            f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{self.agent}" '
            f'-Action {action} -Out "{self.out}" -Package "{self.package}"'
        )
        script = (
            "$ErrorActionPreference = 'Stop'; "
            "$a = New-ScheduledTaskAction -Execute $env:EG_TASK_EXE -Argument $env:EG_TASK_ARGS "
            "-WorkingDirectory $env:EG_TASK_DIR; "
            "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) "
            "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew; "
            "Register-ScheduledTask -TaskName $env:EG_TASK_NAME -Action $a -Settings $s "
            "-User $env:EG_TASK_USER -Password $env:EG_TASK_PASSWORD -RunLevel Limited -Force | Out-Null; "
            "Start-ScheduledTask -TaskName $env:EG_TASK_NAME"
        )
        code, out = powershell(
            script,
            {
                "EG_TASK_EXE": POWERSHELL,
                "EG_TASK_ARGS": args,
                "EG_TASK_DIR": str(self.root),
                "EG_TASK_NAME": self.task,
                "EG_TASK_USER": f"{self.computer}\\{self.name}",
                "EG_TASK_PASSWORD": self.password,
            },
        )
        self.report.log(f"--- register and start the scheduled task ({action}): exit code {code}")
        for line in out.splitlines():
            self.report.log("    | " + line)
        if code != 0:
            return False
        done = self.out / f"{action}.done"
        started = time.monotonic()
        # The state can lag behind Start-ScheduledTask for a moment: only an ended task that
        # has had time to start counts as "ended without a result".
        finished = wait_until(
            lambda: done.exists() or (time.monotonic() - started > 30 and not self.task_running()),
            done_seconds,
            2,
        )
        if not done.exists():
            self.report.log(f"    the task ended or timed out without {done.name}: {self.task_info()}")
        return finished and done.exists()

    def task_running(self) -> bool:
        code, out = powershell(f"(Get-ScheduledTask -TaskName '{self.task}').State", timeout=60)
        return code == 0 and out.strip() in ("Running", "Queued")

    def task_info(self) -> str:
        code, out = powershell(
            f"$i = Get-ScheduledTaskInfo -TaskName '{self.task}'; "
            "'state=' + (Get-ScheduledTask -TaskName $i.TaskName).State + ' last_result=0x' + "
            "('{0:X8}' -f $i.LastTaskResult)",
            timeout=60,
        )
        return out.strip() if code == 0 else f"(task info unavailable, exit code {code})"

    # -- phases ----------------------------------------------------------------

    def phase_account(self) -> None:
        r = self.report
        r.section("1. A throwaway standard user")
        r.check(runner_is_admin(), "the runner account is an administrator (needed only to create the account)")
        code, out = powershell(
            "$ErrorActionPreference = 'Stop'; "
            "$pw = ConvertTo-SecureString $env:EG_STD_PASSWORD -AsPlainText -Force; "
            "$u = New-LocalUser -Name $env:EG_STD_NAME -Password $pw -AccountNeverExpires -PasswordNeverExpires "
            "-Description 'EntraGate CI throwaway standard user'; "
            f"try {{ Add-LocalGroupMember -SID '{USERS_SID}' -Member $u }} "
            "catch [Microsoft.PowerShell.Commands.MemberExistsException] { }; "
            "$u.SID.Value",
            {"EG_STD_PASSWORD": self.password, "EG_STD_NAME": self.name},
        )
        sid = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if not r.check(code == 0 and sid.startswith("S-1-5-21-"), f"local account {self.name} created (exit code {code})"):
            r.log("    " + out[:500])
            raise RuntimeError("the standard user could not be created")
        self.sid = sid
        code, out = powershell(
            f"@(Get-LocalGroupMember -SID '{ADMINISTRATORS_SID}' | ForEach-Object {{ $_.SID.Value }}) -join ','",
            timeout=60,
        )
        r.check(code == 0 and sid not in out, "the account is not a member of Administrators")
        grant_batch_logon_right(sid)
        r.log("    granted 'Log on as a batch job' to the account (how the job runs it; Setup does not need it)")

        self.root.mkdir()
        self.out.mkdir()
        # Administrators and SYSTEM: full control; the standard user: read and run everything,
        # write only in out. Inheritance from C:\ is removed so nothing else applies.
        acl = [
            ["icacls", str(self.root), "/inheritance:r", "/grant:r",
             f"*{ADMINISTRATORS_SID}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", f"*{sid}:(OI)(CI)RX"],
            ["icacls", str(self.out), "/grant", f"*{sid}:(OI)(CI)M"],
        ]
        for cmd in acl:
            code, out = run(cmd, timeout=60)
            r.check(code == 0, f"access list set: {' '.join(cmd[2:])}")

    def phase_package(self) -> None:
        r = self.report
        r.section("2. Package for the standard user")
        code, _out = run(
            [POWERSHELL, "-NoProfile", "-Command",
             f"Expand-Archive -LiteralPath '{self.zip_path}' -DestinationPath '{self.package}'"],
            timeout=300,
        )
        r.check(code == 0, "the zip unpacks into the shared folder")
        (self.package / "config.toml").write_text(
            "[azure_ad]\n"
            'tenant_id = "00000000-0000-0000-0000-000000000000"\n'
            'client_id = "11111111-1111-1111-1111-111111111111"\n'
            'scopes = ["api://22222222-2222-2222-2222-222222222222/.default"]\n'
            "auto_interactive_login = false\n\n"
            "[gateway]\n"
            f'upstream_base_url = "http://127.0.0.1:{self.upstream.port}"\n'
            "trust_env_proxy = false\n",
            encoding="utf-8",
        )
        shutil.copyfile(Path(__file__).with_name("standard_user_agent.ps1"), self.agent)
        r.check(self.agent.is_file(), "the agent script is in place")

    def phase_install(self) -> None:
        r = self.report
        r.section("3. Setup as the standard user (install-user.ps1 -SkipLogin, in a scheduled task)")
        admin_before = {name: reg_read(ENV_KEY, name)[0] for name in ("ENTRAGATE_URL", "Path")}
        admin_run_before = reg_read(RUN_KEY, RUN_VALUE)[0]
        started = self.run_as_user("install")
        r.check(started, "the scheduled task ran the installer as the standard user and recorded the result")
        self.log_file("install.log")
        if (self.out / "install.error.txt").exists():
            self.log_file("install.error.txt")
        before, after = self.state("before-install"), self.state("after-install")
        if not after:
            raise RuntimeError("no state was recorded after Setup")
        self.path_before = before.get("path") or {}

        r.log("  Who ran Setup")
        r.check(after.get("sid") == self.sid, "Setup ran as the throwaway account (SID matches)")
        r.check(after.get("in_administrator_role") is False, "that account is not in the Administrator role")
        groups = [str(g) for g in after.get("group_sids") or []]
        r.check(ADMINISTRATORS_SID not in groups, "its token does not carry the Administrators group at all")
        r.check(USERS_SID in groups, "its token carries the Users group")
        profile = Path(str(after.get("userprofile") or ""))
        self.profile = profile
        r.check(
            profile.name.lower().startswith(self.name.lower())
            and str(after.get("localappdata") or "").lower().startswith(str(profile).lower() + "\\"),
            "its own profile is loaded: %LOCALAPPDATA% is under its own profile folder",
        )

        r.log("  Setup")
        code_text = (self.out / "install.exit").read_text(encoding="ascii").strip() if (self.out / "install.exit").exists() else ""
        log = (self.out / "install.log").read_text(encoding="utf-8", errors="replace") if (self.out / "install.log").exists() else ""
        r.check(code_text == "0", f"Setup exits with code 0 (got {code_text or 'nothing'})")
        r.check("Done!" in log, "Setup ends with Done!")
        r.check("Copied pre-configured config.toml" in log, "Setup copied the bundled config.toml")
        r.check(secret_free(log, r), "the Setup output does not contain the URL secret")

        r.log("  Files in the user's own %LOCALAPPDATA%")
        want = {
            f: hashlib.sha256((self.package / f).read_bytes()).hexdigest() for f in INSTALLED_FILES
        }
        got = {str(f["name"]): str(f["sha256"]) for f in after.get("bin_files") or []}
        r.check(all(got.get(f) == h for f, h in want.items()), "the installed files are byte-identical to the package's")
        r.check(
            after.get("config_sha256") == hashlib.sha256((self.package / "config.toml").read_bytes()).hexdigest(),
            "the bundled config was copied to the user's %LOCALAPPDATA%\\entragate\\config.toml",
        )
        bin_dir = Path(str(after.get("localappdata"))) / "entragate" / "bin"
        self.bin_dir = bin_dir

        r.log("  The user's HKCU")
        path_after = after.get("path") or {}
        entries_before = path_entries(self.path_before.get("value"))
        entries_after = path_entries(path_after.get("value"))
        r.log(f"    user Path before Setup: {kind_and_count(self.path_before)}; after: {kind_and_count(path_after)}")
        r.check(
            sum(1 for e in entries_after if normalise_path_entry(e) == normalise_path_entry(str(bin_dir))) == 1,
            "the user's Path contains its bin folder exactly once",
        )
        r.check(entries_after == [*entries_before, str(bin_dir)], "the bin folder was appended; other entries unchanged")
        expected_kind = self.path_before.get("kind") or "ExpandString"
        r.check(path_after.get("kind") == expected_kind, f"the Path value kind is {expected_kind}")
        run_value = after.get("run") or {}
        r.check(
            run_value.get("value") == subprocess.list2cmdline([str(bin_dir / "entragate-bg.exe"), "serve"])
            and run_value.get("kind") == "String",
            "HKCU\\...\\Run\\EntraGate of the user starts its own entragate-bg.exe",
        )
        r.check((before.get("run") or {}).get("value") is None, "there was no autostart entry before Setup")
        r.log(
            "    the account's HKCU Run key "
            + ("existed" if before.get("run_key_exists") else "did not exist")
            + " before Setup"
        )
        url = (after.get("entragate_url") or {})
        match = URL_RE.match(str(url.get("value") or ""))
        r.check(bool(match) and url.get("kind") == "String", "ENTRAGATE_URL is published as a REG_SZ in the user's HKCU")
        if match:
            self.url = (int(match.group(1)), match.group(2))
            r.check(41000 <= self.url[0] <= 49151, f"the port {self.url[0]} is inside 41000-49151")
        r.check((after.get("path_refresh") or {}).get("value") is None, "no helper variable is left behind")

        r.log("  What the user sees")
        status = parse_status(after)
        r.check(status.get("running") is True, "the user's `entragate status --json` reports the proxy as running")
        r.check(status.get("version") == self.version, f"status reports version {self.version}")
        r.check(status.get("user_sid") == self.sid, "status reports the user's own SID")
        r.check(status.get("authenticated") is False, "status reports that nobody is signed in")
        health = after.get("health") or {}
        body = parse_json(health.get("body"))
        r.check(
            health.get("status") == 200 and body.get("status") == "ok" and body.get("user_sid") == self.sid,
            "the user's own health request through its URL is answered 200 by a proxy that names its SID",
        )

        r.log("  What the runner's administrator account sees")
        procs = processes_with_owner(bin_dir)
        r.log(f"    processes: {[(p['Name'], p['ProcessId'], p['ParentProcessId'], p['OwnerSid'] == self.sid) for p in procs]}")
        pids = {int(str(p["ProcessId"])) for p in procs}
        roots = [p for p in procs if int(str(p["ParentProcessId"])) not in pids]
        r.check(len(roots) == 1 and 1 <= len(procs) <= 2, f"exactly one proxy runs from the user's bin folder ({len(procs)} processes)")
        r.check(procs and all(p.get("OwnerSid") == self.sid for p in procs), "the proxy runs under the standard user's SID")
        r.check(all(p.get("OwnerSid") != self.admin_sid for p in procs), "not under the runner's administrator SID")
        r.check(status.get("pid") in pids, "the PID in the user's status is one of those processes")
        if self.url:
            port, secret = self.url
            code_h, body_h = http_request(port, "GET", f"/{secret}/_proxy/health")
            r.check(
                code_h == 403 and error_type(body_h) == "peer_sid_mismatch",
                f"the administrator's request WITH the user's URL secret is refused at the peer-SID gate "
                f"(got {code_h} {error_type(body_h)})",
            )
            code_h, body_h = http_request(port, "GET", f"/_entragate/proof?nonce={secrets.token_urlsafe(24)}")
            r.check(
                code_h == 403 and error_type(body_h) == "peer_sid_mismatch",
                f"the administrator cannot even ask the proxy for its instance proof (got {code_h} {error_type(body_h)})",
            )
            blocked = self._blocked_reasons(Path(str(after.get("localappdata"))) / "entragate")
            r.log(f"    the proxy logged {len(blocked)} BLOCKED line(s); the first: {blocked[0] if blocked else '-'}")
            r.check(bool(blocked), "the user's proxy.log records the refused connections")
        r.check(self.upstream.hits == 0, "nothing reached the stand-in upstream")
        r.check(
            {name: reg_read(ENV_KEY, name)[0] for name in ("ENTRAGATE_URL", "Path")} == admin_before
            and reg_read(RUN_KEY, RUN_VALUE)[0] == admin_run_before,
            "the runner account's own HKCU Path, ENTRAGATE_URL and Run entry are unchanged",
        )
        r.check(
            not (Path(os.environ["LOCALAPPDATA"]) / "entragate").exists(),
            "nothing was installed into the runner account's %LOCALAPPDATA%",
        )

        # Let the task end, then see whether the proxy outlives the logon session of the task.
        (self.out / "install.release").write_text("go", encoding="ascii")
        ended = wait_until(lambda: not self.task_running(), 120, 2)
        r.check(ended, "the installing task ended once released")
        survived = bool(processes_with_owner(bin_dir))
        r.log(
            "    note: after the task's logon session ended the proxy "
            + ("is still running" if survived else "is no longer running")
            + " (a real user's proxy lives in their interactive session instead)"
        )

    # -- the real logon ----------------------------------------------------------

    def phase_real_logon(self) -> None:
        """Sign the account in for real (Remote Desktop to this runner) and watch its Run entry.

        Before the logon the proxy that Setup started is stopped, so a proxy that runs
        afterwards can only have come from the logon. Hosted runners allow Remote Desktop
        connections (``fDenyTSConnections`` is already 0 there); if no session can be opened,
        the phase fails and logs the client's dialogs, the Remote Desktop and logon events
        and a screenshot.
        """
        r = self.report
        r.section("3b. A real interactive logon (Remote Desktop from the runner to itself) starts the proxy")
        if self.sid is None or self.bin_dir is None or self.url is None:
            r.check(False, "Setup as the standard user succeeded (the logon needs its Run entry)")
            return
        bin_dir = self.bin_dir
        r.log(f"    the driver runs in session {real_logon.own_session_id()}")

        procs = processes_with_owner(bin_dir)
        if procs:
            pids = ",".join(str(int(str(p["ProcessId"]))) for p in procs)
            powershell(f"Stop-Process -Id {pids} -Force -ErrorAction SilentlyContinue", timeout=60)
        r.check(
            wait_until(lambda: not processes_with_owner(bin_dir), 30, 2),
            "no proxy of the account runs before the logon (the one Setup started was stopped)",
        )
        r.check(not real_logon.sessions_of(self.name), "the account has no session yet")

        session: real_logon.Session | None = None
        problems: list[str] = []
        attempts = (
            ("Network Level Authentication on, saved credentials", True),
            ("Network Level Authentication off", False),
        )
        for number, (label, nla) in enumerate(attempts, start=1):
            session, problem = self._try_remote_desktop(number, label, nla=nla)
            if session is not None:
                break
            problems.append(f"attempt {number} ({label}): {problem}")
        if session is None:
            self.real_logon = "not achieved"
            r.check(False, "a Remote Desktop session for the account could be opened on this runner")
            for problem in problems:
                r.log("    " + problem)
            self._stop_clients()
            return
        self.real_logon = "achieved"
        r.check(True, f"a new {session.state} session {session.session_id} ({session.station}) exists for the account")
        self._check_logon_proxy(session)
        self._log_off(session)

    def _try_remote_desktop(self, number: int, label: str, *, nla: bool) -> tuple[real_logon.Session | None, str]:
        r = self.report
        r.log(f"  Attempt {number}: mstsc /v:{real_logon.RDP_HOST}, {label}")
        assert self.sid is not None  # noqa: S101 - for the type checker
        code, out = powershell(
            real_logon.ENABLE_SCRIPT,
            {"EG_STD_NAME": self.name, "EG_RDU_SID": real_logon.REMOTE_DESKTOP_USERS_SID, "EG_NLA": "1" if nla else "0"},
            timeout=180,
        )
        for line in out.splitlines():
            r.log("    | " + line)
        if code != 0:
            return None, f"enabling Remote Desktop failed with exit code {code}: {' '.join(out.split())[-300:]}"
        try:
            grant_batch_logon_right(self.sid, "SeRemoteInteractiveLogonRight")
            user = f"{self.computer}\\{self.name}"
            real_logon.delete_credentials(real_logon.RDP_TARGET)
            real_logon.store_credential(real_logon.RDP_TARGET, user, self.password, real_logon.CRED_TYPE_GENERIC)
            real_logon.write_default_rdp(user, credssp=nla)
        except OSError as exc:
            return None, f"preparing the client failed: {type(exc).__name__}: {exc}"
        r.log("    the account may log on through Remote Desktop; its password is in the runner account's Credential Manager")
        client = real_logon.start_client()
        self._clients.append(client)
        found: list[real_logon.Session] = []

        def active() -> bool:
            found[:] = [s for s in real_logon.sessions_of(self.name) if s.state == "Active"]
            return bool(found) or client.poll() is not None

        wait_until(active, 120, 3)
        if found:
            return found[0], ""
        exit_code = client.poll()
        texts = real_logon.window_texts(client.pid) if exit_code is None else []
        self._screenshot(f"real-logon-attempt-{number}.png")
        for line in texts:
            r.log("    " + line)
        self._diagnostics(5)
        sessions = [f"{s.session_id}/{s.station}/{s.user or '-'}/{s.state}" for s in real_logon.wts_sessions()]
        dialog = " | ".join(t.strip() for t in texts if t.strip()) or "no dialog text"
        self._stop_clients()
        state = "still running" if exit_code is None else f"exited with code {exit_code}"
        return None, f"no Active session for the account after 120 s; mstsc {state}; its windows: {dialog}; sessions: {sessions}"

    def _check_logon_proxy(self, session: real_logon.Session) -> None:
        r = self.report
        assert self.bin_dir is not None and self.url is not None  # noqa: S101 - for the type checker
        bin_dir = self.bin_dir
        procs: list[dict[str, object]] = []

        def proxy_up() -> bool:
            procs[:] = processes_with_owner(bin_dir)
            return bool(procs)

        r.check(wait_until(proxy_up, 240, 3), "after the logon a proxy of the account starts (waited up to 240 s)")
        self._screenshot("real-logon-session.png")
        r.log(
            "    processes: "
            + str([(p["Name"], p["ProcessId"], p["ParentProcessId"], p["SessionId"], p["OwnerSid"] == self.sid) for p in procs])
        )
        if not procs:
            self._diagnostics(10)
            return
        pids = {int(str(p["ProcessId"])) for p in procs}
        roots = [p for p in procs if int(str(p["ParentProcessId"])) not in pids]
        r.check(len(roots) == 1 and 1 <= len(procs) <= 2, f"exactly one proxy ({len(procs)} processes)")
        r.check(
            all(int(str(p["SessionId"])) == session.session_id for p in procs),
            f"it runs in the new session {session.session_id}",
        )
        r.check(all(p.get("OwnerSid") == self.sid for p in procs), "it runs under the account's SID")
        r.check(
            all(str(p["Name"]).lower() == "entragate-bg.exe" for p in procs),
            "it is the windowless entragate-bg.exe from the account's bin folder",
        )
        root = roots[0] if roots else procs[0]
        command_line = str(root.get("CommandLine") or "")
        r.log(f"    its command line: {command_line}")
        argv = split_command_line(command_line)
        r.check(
            len(argv) == 2
            and argv[0].lower() == str(bin_dir / "entragate-bg.exe").lower()
            and argv[1] == "serve",
            "its command line is the account's HKCU Run entry (the installed entragate-bg.exe, 'serve')",
        )
        parent = process_info(int(str(root["ParentProcessId"])))
        r.log(f"    its parent: {parent.get('Name')} in session {parent.get('SessionId')}")
        r.check(
            str(parent.get("Name") or "").lower() == "explorer.exe"
            and parent.get("SessionId") == session.session_id
            and parent.get("OwnerSid") == self.sid,
            "it was started by the account's Explorer in that session (which runs the Run entries), not by the test",
        )
        port, secret = self.url
        code_h, body_h = http_request(port, "GET", f"/{secret}/_proxy/health")
        r.check(
            code_h == 403 and error_type(body_h) == "peer_sid_mismatch",
            f"it listens on the account's port and refuses the administrator (got {code_h} {error_type(body_h)})",
        )
        r.check(self.run_as_user("probe", 300), "the account looked at its proxy (scheduled task)")
        state = self.state("after-logon")
        status = parse_status(state)
        r.check(status.get("running") is True and status.get("pid") in pids, "the account's status reports that proxy as running")
        health = state.get("health") or {}
        body = parse_json(health.get("body"))
        r.check(
            health.get("status") == 200 and body.get("status") == "ok" and body.get("user_sid") == self.sid,
            "the account's health request through its URL is answered 200 by that proxy",
        )
        match = URL_RE.match(str((state.get("entragate_url") or {}).get("value") or ""))
        r.check(
            match is not None and int(match.group(1)) == port and match.group(2) == secret,
            "the published URL is the one Setup published (same port and URL secret)",
        )

    def _log_off(self, session: real_logon.Session) -> None:
        r = self.report
        code, out = run(["logoff.exe", str(session.session_id)], timeout=120)
        r.check(code == 0, f"logoff {session.session_id} exits with code 0 (got {code}) {' '.join(out.split())[:200]}")
        r.check(
            wait_until(lambda: not real_logon.sessions_of(self.name), 120, 2),
            "the account's session is gone after the logoff",
        )
        assert self.bin_dir is not None  # noqa: S101 - for the type checker
        bin_dir = self.bin_dir
        r.check(
            wait_until(lambda: not processes_with_owner(bin_dir), 60, 2),
            "the proxy ended with the session",
        )
        self._stop_clients()

    def _stop_clients(self) -> None:
        for client in self._clients:
            if client.poll() is None:
                client.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    client.wait(30)
        self._clients.clear()

    def _screenshot(self, name: str) -> None:
        code, out = powershell(real_logon.SCREENSHOT_SCRIPT, {"EG_SHOT": str(self.artifacts / name)}, timeout=60)
        self.report.log(f"    screenshot {name}: " + ("saved, " + out.strip() if code == 0 else "failed: " + " ".join(out.split())[-200:]))

    def _diagnostics(self, minutes: int) -> None:
        code, out = powershell(real_logon.DIAGNOSTICS_SCRIPT, {"EG_MINUTES": str(minutes)}, timeout=180)
        self.report.log(f"    diagnostics (exit code {code}):")
        for line in out.splitlines():
            self.report.log("    | " + line[:400])

    def _blocked_reasons(self, install_root: Path) -> list[str]:
        lines: list[str] = []
        for log in sorted(install_root.glob("proxy.log*")):
            with contextlib.suppress(OSError):
                text = log.read_text(encoding="utf-8", errors="replace")
                lines += [self.report.redact(line.strip())[:300] for line in text.splitlines() if "BLOCKED" in line]
        return lines

    def phase_uninstall(self) -> None:
        r = self.report
        r.section("4. Uninstall as the standard user (installed uninstall-user.ps1, in a scheduled task)")
        started = self.run_as_user("uninstall")
        r.check(started, "the scheduled task ran Uninstall as the standard user and recorded the result")
        running = (self.out / "proxy-running-at-uninstall-start.txt")
        r.log(
            "    the proxy was "
            + ("running" if running.exists() and running.read_text(encoding="ascii").strip() == "True" else "not running (started again first)")
            + " when the uninstall task began"
        )
        if (self.out / "start-before-uninstall.log").exists():
            self.log_file("start-before-uninstall.log")
        before = self.state("before-uninstall")
        r.check(parse_status(before).get("running") is True, "a proxy of the user was running when Uninstall started")
        out = self.log_file("uninstall.log")
        if (self.out / "uninstall.error.txt").exists():
            self.log_file("uninstall.error.txt")
        code_text = (self.out / "uninstall.exit").read_text(encoding="ascii").strip() if (self.out / "uninstall.exit").exists() else ""
        r.check(code_text == "0", f"Uninstall exits with code 0 (got {code_text or 'nothing'})")
        r.check(f"Uninstalled entragate for {self.name}" in out, "Uninstall reports that it finished for that user")
        r.check(secret_free(out, r), "the Uninstall output does not contain the URL secret")
        after = self.state("after-uninstall")
        r.check(after.get("sid") == self.sid, "Uninstall ran as the throwaway account")
        r.check(after.get("install_root_exists") is False, "the user's %LOCALAPPDATA%\\entragate is gone (as the user sees it)")
        path_after = after.get("path") or {}
        r.check(
            path_entries(path_after.get("value")) == path_entries(self.path_before.get("value"))
            and path_after.get("kind") == (self.path_before.get("kind") or path_after.get("kind")),
            "the user's Path is back to what it was before Setup, with the same value kind",
        )
        for name in ("run", "entragate_url", "path_refresh"):
            r.check((after.get(name) or {}).get("value") is None, f"the user's {name.replace('_', ' ')} value is gone")
        if self.profile is not None:
            root = Path(str(before.get("localappdata") or "")) / "entragate"
            r.check(wait_until(lambda: not processes_with_owner(root / "bin"), 30, 2), "no EntraGate process of the user is left")
            r.check(not root.exists(), "the folder is gone (as the administrator sees it)")
        if self.url:
            r.check(not port_listening(self.url[0]), "nothing listens on the user's port")
        r.check(self.upstream.hits == 0, "nothing reached the stand-in upstream")

    def cleanup(self) -> None:
        r = self.report
        r.section("Cleanup (task, account, profile, shared folder)")
        self._stop_clients()
        with contextlib.suppress(OSError):
            real_logon.delete_credentials(real_logon.RDP_TARGET)
        for session in real_logon.sessions_of(self.name):
            run(["logoff.exe", str(session.session_id)], timeout=120)
        steps = [
            ("scheduled task", f"Unregister-ScheduledTask -TaskName '{self.task}' -Confirm:$false"),
            ("account", f"Remove-LocalUser -Name '{self.name}'"),
        ]
        if self.sid:
            steps.append(
                (
                    "profile",
                    f"Get-CimInstance Win32_UserProfile | Where-Object {{ $_.SID -eq '{self.sid}' }} | Remove-CimInstance",
                )
            )
        for what, command in steps:
            code, out = powershell(f"$ErrorActionPreference = 'Stop'; {command}", timeout=300)
            detail = "" if code == 0 else ": " + " ".join(out.split())[:200]
            r.log(f"    remove the {what}: {'done' if code == 0 else 'failed (best effort; the runner is discarded)'}{detail}")
        # The out folder holds the user's URL secret in the state files: remove it.
        shutil.rmtree(self.root, ignore_errors=True)

    def main(self) -> int:
        r = self.report
        r.log(f"EntraGate standard-user end-to-end test, source version {self.version}")
        try:
            for phase in (
                self.phase_account,
                self.phase_package,
                self.phase_install,
                self.phase_real_logon,
                self.phase_uninstall,
            ):
                try:
                    phase()
                except Exception as exc:
                    r.check(False, f"{phase.__name__} stopped with {type(exc).__name__}: {exc}")
                    if phase in (self.phase_account, self.phase_package):
                        break
        finally:
            outputs = sorted(self.out.glob("*.log")) + sorted(self.out.glob("*.txt")) if self.out.exists() else []
            for path in outputs:
                with contextlib.suppress(OSError):
                    (self.artifacts / f"standard-user-{path.name}").write_text(
                        r.redact(path.read_text(encoding="utf-8", errors="replace")), encoding="utf-8"
                    )
            if self.profile is not None:
                for log in sorted((self.profile / "AppData" / "Local" / "entragate").glob("proxy.log*")):
                    with contextlib.suppress(OSError):
                        (self.artifacts / f"standard-user-{log.name}.txt").write_text(
                            r.redact(log.read_text(encoding="utf-8", errors="replace")), encoding="utf-8"
                        )
            self.cleanup()
            self.upstream.close()
            r.section("Result")
            r.log(f"{r.passed} checks passed, {len(r.failures)} failed")
            r.log(f"real interactive logon: {self.real_logon}")
            for failure in r.failures:
                r.log(f"  FAILED: {failure}")
            secrets_seen = r.secrets
            r.close()
            leaked = [
                f.name
                for f in self.artifacts.iterdir()
                if f.is_file() and any(s in f.read_text(encoding="utf-8", errors="replace") for s in secrets_seen)
            ]
            for name in leaked:  # cannot happen; never upload such a file
                (self.artifacts / name).unlink()
                print(f"FAILED: artifact {name} contained a secret and was deleted", flush=True)
        return 1 if r.failures or leaked else 0


def kind_and_count(value: object) -> str:
    value = value if isinstance(value, dict) else {}
    return f"kind {value.get('kind') or 'absent'}, {len(path_entries(value.get('value')))} entries"


def parse_json(text: object) -> dict[str, Any]:
    try:
        loaded = json.loads(str(text or ""))
    except ValueError:
        return {}
    return loaded if isinstance(loaded, dict) else {}


def parse_status(state: dict[str, Any]) -> dict[str, Any]:
    status = state.get("status") or {}
    return parse_json(status.get("text") if isinstance(status, dict) else None)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--zip", required=True, help="Path to the built entragate-windows-x64.zip")
    parser.add_argument("--artifacts", required=True, help="Folder for the redacted transcript and logs")
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("ENTRAGATE_E2E_DISPOSABLE_MACHINE") != "1":
        print(
            "Refusing to run: this test creates a local user account and installs EntraGate for "
            "it. It runs only inside GitHub Actions with ENTRAGATE_E2E_DISPOSABLE_MACHINE=1.",
            file=sys.stderr,
        )
        return 2
    return StandardUserScenario(args).main()


if __name__ == "__main__":
    sys.exit(main())
