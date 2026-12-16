"""End-to-end test: two standard users logged on interactively at the same time, then one of
them disconnects and reconnects.

FOR DISPOSABLE CI MACHINES ONLY. This script creates two local user accounts, grants them
"Log on as a batch job" and "Allow log on through Remote Desktop Services", allows saved
credentials for ``TERMSRV/*``, switches on auditing of process creation, sets a machine-wide
``REQUESTS_CA_BUNDLE``, runs the package's installer as each account and signs both in
through Remote Desktop from the runner to itself. It refuses to run unless it is inside
GitHub Actions and ENTRAGATE_E2E_DISPOSABLE_MACHINE=1 is set.

How it works:

1. Two throwaway accounts (members of Users only) each run ``install-user.ps1 -SkipLogin``
   in a scheduled task with their own profile, as in ``standard_user_e2e.py``. The package's
   ``config.toml`` points at a stand-in identity provider (device code) and a recording
   stand-in upstream on loopback (``stand_ins.py``). The proxies Setup started are stopped.
2. Both accounts log on at the same time: ``mstsc /v:127.0.0.2`` as the first account and
   ``mstsc /v:127.0.0.3`` as the second (one saved credential per target). Windows Server
   allows two Remote Desktop sessions without Remote Desktop Services licensing.
3. From the administrator account the driver checks each account's proxy: one per account,
   in its own session, under its own SID, started by that account's Explorer (its parent,
   and the process creation events of the Security log).
4. In each session a scheduled task that runs only in the account's interactive session
   ("run only when the user is logged on") starts ``standard_user_agent.ps1 -Action
   session``: it records its own session, the account's status and health through its own
   URL, and a health request to the OTHER account's port with that account's correct URL
   secret, which must be refused with ``403 peer_sid_mismatch``.
5. Each account signs in with ``entragate login`` in its session (device code against the
   stand-in), then sends one request through its own proxy; the stand-in upstream checks
   that each request carries only that account's token and API key.
6. The first account's session is disconnected (WTSDisconnectSession, as ``tsdiscon``): its
   proxy keeps running and still answers that account from a process in the disconnected
   session. ``mstsc`` then reconnects: the same session becomes Active again, the proxy is
   the same process (not started again: no new process creation event, no new start in
   ``proxy.log``) and still answers.
7. Both sessions are logged off; sessions and proxies are gone.

Passwords are random, kept in memory, passed to PowerShell through the environment and to
the Credential Manager through the API, and never printed. URL secrets, API keys and the
stand-in tokens are never printed either; they are compared in memory and redacted from
every transcript and log copied to the artifacts.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import real_logon
from package_setup_e2e import (
    URL_RE,
    Report,
    error_type,
    http_request,
    run,
    sha256_text,
    wait_until,
)
from stand_ins import DEVICE_CODE_GRANT, JobCA, RecordingUpstream, StandInIdP
from standard_user_e2e import (
    ADMINISTRATORS_SID,
    POWERSHELL,
    USERS_SID,
    grant_batch_logon_right,
    parse_json,
    parse_status,
    powershell,
    process_info,
    processes_with_owner,
    random_password,
    runner_is_admin,
    split_command_line,
)

PORT_MIN, PORT_MAX = 41000, 49151
LISTENING_LINE = "EntraGate listening on"
SECOND_COPY_LINE = "not starting a second copy"


@dataclass
class User:
    label: str
    name: str
    password: str
    host: str
    task: str
    out: Path
    sid: str | None = None
    bin_dir: Path | None = None
    install_root: Path | None = None
    url: tuple[int, str] | None = None
    session: real_logon.Session | None = None
    proxy_pids: set[int] = field(default_factory=set)
    proxy_root: int | None = None
    explorer_pid: int | None = None
    api_key: str = ""
    tokens: list[str] = field(default_factory=list)
    clients: list[subprocess.Popen[bytes]] = field(default_factory=list)


def preferred_port(sid: str) -> int:
    """The SID-derived first-choice port (``win_env.compute_preferred_port``), for the log."""
    digest = hashlib.sha256(sid.upper().encode("utf-8")).digest()
    return PORT_MIN + int.from_bytes(digest[:4], "big") % (PORT_MAX - PORT_MIN + 1)


def utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat()


class MultiSessionScenario:
    def __init__(self, args: argparse.Namespace) -> None:
        self.repo = Path(__file__).resolve().parents[2]
        self.zip_path = Path(args.zip).resolve()
        self.artifacts = Path(args.artifacts).resolve()
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.report = Report(self.artifacts / "multi-session-transcript.txt")
        self.computer = os.environ["COMPUTERNAME"]
        self.root = Path(os.environ.get("SYSTEMDRIVE", "C:") + "\\") / ("eg-ms-" + secrets.token_hex(3))
        self.package = self.root / "package"
        self.agent = self.root / "standard_user_agent.ps1"
        self.ca_bundle = self.root / "job-ca.pem"
        self.users: list[User] = []
        for label, host in (("A", "127.0.0.2"), ("B", "127.0.0.3")):
            name = f"egms{label.lower()}" + secrets.token_hex(3)
            user = User(
                label=label,
                name=name,
                password=random_password(),
                host=host,
                task=f"EntraGateE2EMultiSession-{label}-" + secrets.token_hex(3),
                out=self.root / f"out-{label}",
            )
            self.report.add_secret(user.password, "<password>")
            self.users.append(user)
        # The certificate authority's files, including the stand-in's private key, stay in the
        # runner account's own temporary folder; the accounts get only the CA certificate.
        self.ca_dir = Path(tempfile.mkdtemp(prefix="eg-ms-ca-"))
        self.ca = JobCA(self.ca_dir)
        self.idp = StandInIdP(self.ca, on_secret=lambda value: self.report.add_secret(value, "<stand-in-token>"))
        self.upstream = RecordingUpstream(events=1)
        self.audit_since = utc_now()
        self.machine_ca_set = False
        self.listening_before = 0
        self.a_on_console = False
        self.concurrent = False
        self.roaming: User | None = None  # the account that is disconnected and reconnected

    # -- helpers ---------------------------------------------------------------

    def state(self, user: User, name: str) -> dict[str, Any]:
        path = user.out / f"{name}.json"
        try:
            loaded = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            self.report.log(f"    could not read {user.label}/{path.name}: {type(exc).__name__}")
            return {}
        if not isinstance(loaded, dict):
            return {}
        match = URL_RE.match(str((loaded.get("entragate_url") or {}).get("value") or ""))
        if match:
            self.report.add_secret(match.group(2))
        return loaded

    def log_file(self, user: User, name: str) -> str:
        with contextlib.suppress(OSError):
            text = (user.out / name).read_text(encoding="utf-8", errors="replace")
            self.report.log(f"--- {user.label}/{name}")
            for line in text.splitlines():
                self.report.log("    | " + line)
            return text
        self.report.log(f"--- {user.label}/{name}: missing")
        return ""

    def run_task(self, user: User, action: str, *, tag: str = "", interactive: bool = False, seconds: float = 300) -> bool:
        """Register (or replace) the account's task with this action, start it, wait for its done file.

        ``interactive``: "run only when the user is logged on"; Task Scheduler starts it in the
        account's interactive session with the token of that logon (no password needed).
        Otherwise a batch logon with the account's password, in session 0.
        """
        args = (
            f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{self.agent}" '
            f'-Action {action} -Out "{user.out}" -Package "{self.package}"'
            + (f" -Tag {tag}" if tag else "")
        )
        task = user.task + ("-session" if interactive else "")
        if interactive:
            register = (
                "$p = New-ScheduledTaskPrincipal -UserId $env:EG_TASK_USER -LogonType Interactive -RunLevel Limited; "
                "Register-ScheduledTask -TaskName $env:EG_TASK_NAME -Action $a -Settings $s -Principal $p -Force | Out-Null; "
            )
        else:
            register = (
                "Register-ScheduledTask -TaskName $env:EG_TASK_NAME -Action $a -Settings $s "
                "-User $env:EG_TASK_USER -Password $env:EG_TASK_PASSWORD -RunLevel Limited -Force | Out-Null; "
            )
        script = (
            "$ErrorActionPreference = 'Stop'; "
            "$a = New-ScheduledTaskAction -Execute $env:EG_TASK_EXE -Argument $env:EG_TASK_ARGS "
            "-WorkingDirectory $env:EG_TASK_DIR; "
            "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) "
            "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew; "
            + register
            + "Start-ScheduledTask -TaskName $env:EG_TASK_NAME"
        )
        env = {
            "EG_TASK_EXE": POWERSHELL,
            "EG_TASK_ARGS": args,
            "EG_TASK_DIR": str(self.root),
            "EG_TASK_NAME": task,
            "EG_TASK_USER": f"{self.computer}\\{user.name}",
        }
        if not interactive:
            env["EG_TASK_PASSWORD"] = user.password
        code, out = powershell(script, env)
        kind = "in the account's session" if interactive else "batch logon"
        self.report.log(f"--- {user.label}: scheduled task ({action}{' ' + tag if tag else ''}, {kind}): exit code {code}")
        for line in out.splitlines():
            self.report.log("    | " + line)
        if code != 0:
            return False
        done = user.out / (f"{action}-{tag}.done" if tag else f"{action}.done")
        started = time.monotonic()
        wait_until(lambda: done.exists() or (time.monotonic() - started > 30 and not self.task_running(task)), seconds, 2)
        if not done.exists():
            self.report.log(f"    the task ended or timed out without {done.name}: {self.task_info(task)}")
            return False
        error = user.out / (f"{action}-{tag}.error.txt" if tag else f"{action}.error.txt")
        if error.exists():
            self.log_file(user, error.name)
        return done.read_text(encoding="ascii", errors="replace").strip() == "done"

    def task_running(self, task: str) -> bool:
        code, out = powershell(f"(Get-ScheduledTask -TaskName '{task}').State", timeout=60)
        return code == 0 and out.strip() in ("Running", "Queued")

    def task_info(self, task: str) -> str:
        code, out = powershell(
            f"$i = Get-ScheduledTaskInfo -TaskName '{task}'; "
            "'state=' + (Get-ScheduledTask -TaskName $i.TaskName).State + ' last_result=0x' + "
            "('{0:X8}' -f $i.LastTaskResult)",
            timeout=60,
        )
        return out.strip() if code == 0 else f"(task info unavailable, exit code {code})"

    def proxies(self, user: User) -> list[dict[str, object]]:
        assert user.bin_dir is not None  # noqa: S101 - for the type checker
        return processes_with_owner(user.bin_dir)

    def creations(self, user: User, since: str) -> list[dict[str, Any]]:
        """Process creation events (4688) since ``since`` for executables in the account's bin folder."""
        assert user.bin_dir is not None  # noqa: S101 - for the type checker
        code, out = powershell(
            real_logon.PROCESS_CREATION_EVENTS_SCRIPT,
            {"EG_SINCE": since, "EG_PREFIX": str(user.bin_dir).rstrip("\\") + "\\"},
            timeout=180,
        )
        if code != 0:
            self.report.log(f"    reading the process creation events failed ({code}): {' '.join(out.split())[-300:]}")
            return []
        loaded = json.loads(out.strip() or "[]")
        return loaded if isinstance(loaded, list) else [loaded]

    def proxy_log(self, user: User) -> list[str]:
        assert user.install_root is not None  # noqa: S101 - for the type checker
        lines: list[str] = []
        for log in sorted(user.install_root.glob("proxy.log*")):
            with contextlib.suppress(OSError):
                lines += log.read_text(encoding="utf-8", errors="replace").splitlines()
        return lines

    def signed_on(self) -> list[User]:
        return [u for u in self.users if u.session is not None]

    def other(self, user: User) -> User:
        return self.users[1] if user is self.users[0] else self.users[0]

    def _screenshot(self, name: str) -> None:
        code, out = powershell(real_logon.SCREENSHOT_SCRIPT, {"EG_SHOT": str(self.artifacts / name)}, timeout=60)
        self.report.log(f"    screenshot {name}: " + ("saved, " + out.strip() if code == 0 else "failed: " + " ".join(out.split())[-200:]))

    def _diagnostics(self, minutes: int) -> None:
        code, out = powershell(real_logon.DIAGNOSTICS_SCRIPT, {"EG_MINUTES": str(minutes)}, timeout=180)
        self.report.log(f"    diagnostics (exit code {code}):")
        for line in out.splitlines():
            self.report.log("    | " + line[:400])

    def _sessions_line(self) -> str:
        return ", ".join(f"{s.session_id}/{s.station or '-'}/{s.user or '-'}/{s.state}" for s in real_logon.wts_sessions())

    def _stop_clients(self, user: User) -> None:
        for client in user.clients:
            if client.poll() is None:
                client.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    client.wait(30)
        user.clients.clear()

    # -- phases ----------------------------------------------------------------

    def phase_accounts(self) -> None:
        r = self.report
        r.section("1. Two throwaway standard users")
        r.check(runner_is_admin(), "the runner account is an administrator (needed only to create the accounts)")
        for user in self.users:
            code, out = powershell(
                "$ErrorActionPreference = 'Stop'; "
                "$pw = ConvertTo-SecureString $env:EG_STD_PASSWORD -AsPlainText -Force; "
                "$u = New-LocalUser -Name $env:EG_STD_NAME -Password $pw -AccountNeverExpires -PasswordNeverExpires "
                "-Description 'EntraGate CI throwaway standard user'; "
                f"try {{ Add-LocalGroupMember -SID '{USERS_SID}' -Member $u }} "
                "catch [Microsoft.PowerShell.Commands.MemberExistsException] { }; "
                "$u.SID.Value",
                {"EG_STD_PASSWORD": user.password, "EG_STD_NAME": user.name},
            )
            sid = out.strip().splitlines()[-1].strip() if out.strip() else ""
            if not r.check(code == 0 and sid.startswith("S-1-5-21-"), f"{user.label}: local account {user.name} created"):
                r.log("    " + out[:500])
                raise RuntimeError("a standard user could not be created")
            user.sid = sid
            grant_batch_logon_right(sid)
        code, out = powershell(
            f"@(Get-LocalGroupMember -SID '{ADMINISTRATORS_SID}' | ForEach-Object {{ $_.SID.Value }}) -join ','",
            timeout=60,
        )
        r.check(
            code == 0 and all(str(u.sid) not in out for u in self.users), "neither account is a member of Administrators"
        )
        a, b = self.users
        self.root.mkdir()
        acl = [
            ["icacls", str(self.root), "/inheritance:r", "/grant:r", f"*{ADMINISTRATORS_SID}:(OI)(CI)F",
             "*S-1-5-18:(OI)(CI)F", f"*{a.sid}:(OI)(CI)RX", f"*{b.sid}:(OI)(CI)RX"],
        ]
        for user in self.users:
            user.out.mkdir()
            # Each account may write its own out folder only, and cannot read the other's (it
            # holds that account's URL secret).
            acl.append(
                ["icacls", str(user.out), "/inheritance:r", "/grant:r", f"*{ADMINISTRATORS_SID}:(OI)(CI)F",
                 "*S-1-5-18:(OI)(CI)F", f"*{user.sid}:(OI)(CI)M"]
            )
        for cmd in acl:
            code, _out = run(cmd, timeout=60)
            r.check(code == 0, f"access list set on {Path(cmd[1]).name}")

    def phase_package(self) -> None:
        r = self.report
        r.section("2. The package, with a config for the stand-in identity provider and upstream")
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
            f'authority = "{self.idp.authority}"\n'
            'auth_mode = "device_code"\n'
            "auto_interactive_login = false\n\n"
            "[gateway]\n"
            f'upstream_base_url = "{self.upstream.base}"\n'
            "trust_env_proxy = false\n",
            encoding="utf-8",
        )
        shutil.copyfile(Path(__file__).with_name("standard_user_agent.ps1"), self.agent)
        shutil.copyfile(self.ca.ca_file, self.ca_bundle)
        r.log(f"    stand-in identity provider: {self.idp.authority}; recording upstream: port {self.upstream.port}")
        r.check(self.agent.is_file() and self.ca_bundle.is_file(), "the agent script and the CA certificate are in place")

    def phase_install(self) -> None:
        r = self.report
        r.section("3. Setup as each account (install-user.ps1 -SkipLogin, batch logon)")
        for user in self.users:
            ran = self.run_task(user, "install", seconds=600)
            r.check(ran, f"{user.label}: the installer ran as the account and recorded the result")
            self.log_file(user, "install.log")
            after = self.state(user, "after-install")
            code_text = (user.out / "install.exit").read_text(encoding="ascii").strip() if (user.out / "install.exit").exists() else ""
            r.check(code_text == "0", f"{user.label}: Setup exits with code 0 (got {code_text or 'nothing'})")
            r.check(after.get("sid") == user.sid and after.get("in_administrator_role") is False,
                    f"{user.label}: Setup ran as the account, which is not in the Administrator role")
            local = Path(str(after.get("localappdata") or ""))
            user.install_root = local / "entragate"
            user.bin_dir = user.install_root / "bin"
            run_value = (after.get("run") or {}).get("value")
            r.check(
                run_value == subprocess.list2cmdline([str(user.bin_dir / "entragate-bg.exe"), "serve"]),
                f"{user.label}: the account's HKCU Run entry starts its own entragate-bg.exe",
            )
            match = URL_RE.match(str((after.get("entragate_url") or {}).get("value") or ""))
            if r.check(match is not None, f"{user.label}: ENTRAGATE_URL is published in the account's HKCU"):
                assert match is not None  # noqa: S101 - for the type checker
                user.url = (int(match.group(1)), match.group(2))
            r.check(parse_status(after).get("running") is True, f"{user.label}: the account's status reports its proxy as running")
            (user.out / "install.release").write_text("go", encoding="ascii")
            r.check(wait_until(lambda user=user: not self.task_running(user.task), 120, 2), f"{user.label}: the installing task ended")
        a, b = self.users
        if a.url and b.url and a.sid and b.sid:
            r.log(
                f"    SID-derived first-choice ports: A {preferred_port(a.sid)}, B {preferred_port(b.sid)}; "
                f"published: A {a.url[0]}, B {b.url[0]}"
            )
            r.check(a.url[0] != b.url[0], "the two accounts publish different ports")
            r.check(
                sha256_text(a.url[1]) != sha256_text(b.url[1]), "the two accounts have different URL secrets (compared by SHA-256)"
            )
        if not all(u.url and u.bin_dir for u in self.users):
            raise RuntimeError("Setup did not succeed for both accounts")
        for user in self.users:
            procs = self.proxies(user)
            if procs:
                pids = ",".join(str(int(str(p["ProcessId"]))) for p in procs)
                powershell(f"Stop-Process -Id {pids} -Force -ErrorAction SilentlyContinue", timeout=60)
            r.check(
                wait_until(lambda user=user: not self.proxies(user), 30, 2),
                f"{user.label}: no proxy of the account runs before its logon (the one Setup started was stopped)",
            )

    def phase_logons(self) -> None:
        r = self.report
        r.section("4. Both accounts log on through Remote Desktop at the same time")
        code, out = powershell(real_logon.AUDIT_PROCESS_CREATION_SCRIPT, timeout=120)
        r.check(code == 0, f"process creation auditing switched on: {' '.join(out.split())[-120:]}")
        self.audit_since = utc_now()
        code, out = powershell(
            "[Environment]::SetEnvironmentVariable('REQUESTS_CA_BUNDLE', $env:EG_CA, 'Machine')",
            {"EG_CA": str(self.ca_bundle)},
            timeout=120,
        )
        self.machine_ca_set = code == 0
        r.check(code == 0, "REQUESTS_CA_BUNDLE (the job's CA certificate) set machine-wide for the new logons")
        for user in self.users:
            assert user.sid is not None  # noqa: S101 - for the type checker
            code, out = powershell(
                real_logon.ENABLE_SCRIPT,
                {"EG_STD_NAME": user.name, "EG_RDU_SID": real_logon.REMOTE_DESKTOP_USERS_SID, "EG_NLA": "1"},
                timeout=180,
            )
            for line in out.splitlines():
                r.log("    | " + line)
            r.check(code == 0, f"{user.label}: Remote Desktop allowed for the account (exit code {code})")
            grant_batch_logon_right(user.sid, "SeRemoteInteractiveLogonRight")
            target = f"TERMSRV/{user.host}"
            real_logon.delete_credentials(target)
            real_logon.store_credential(target, f"{self.computer}\\{user.name}", user.password, real_logon.CRED_TYPE_GENERIC)
        r.log("    each account's password is in the runner account's Credential Manager under its own TERMSRV target")
        r.log(f"    the driver runs in session {real_logon.own_session_id()}; sessions before: {self._sessions_line()}")
        _code, out = powershell(real_logon.SESSION_LIMITS_SCRIPT, timeout=180)
        for line in out.splitlines():
            r.log("    | " + line)
        a, b = self.users
        a.session = self._connect(a)
        if a.session is None:
            raise RuntimeError(f"no session for {a.label}")
        r.check(True, f"{a.label}: Active session {a.session.session_id} ({a.session.station}) for {a.name} via mstsc /v:{a.host}")
        r.log(f"  {b.label}, attempt 1: a second Remote Desktop session while the runner's console session is signed in")
        b.session = self._connect(b, final=False)
        if b.session is None:
            # Seen on hosted runners (Windows Server 2025, no Remote Desktop Session Host role):
            # B is shown "Select a user to disconnect so that you can sign in. There are too many
            # users signed in", offering only A; the prompt times out after 30 s and the
            # connection ends. The runner's own console session (runneradmin, signed in
            # automatically) takes the other place. Disconnecting it does not help: the console
            # signs runneradmin in again at once and reconnects that session (seen in an
            # earlier run). So A's session is moved to the console instead (tscon, run as
            # SYSTEM, as an administrator would): the console is then A's, runneradmin's
            # session is disconnected (its programs, this driver among them, keep running),
            # and B can connect.
            self._stop_clients(b)
            wait_until(lambda: not real_logon.sessions_of(b.name), 60, 2)
            r.log(f"    no session for {b.label}; sessions: {self._sessions_line()}")
            r.log(f"  {b.label}, attempt 2: after moving {a.label}'s session {a.session.session_id} to the console")
            if self._move_to_console(a):
                self.a_on_console = True
                b.session = self._connect(b, final=False, diagnose=True)
        if b.session is None:
            self.concurrent = False
            self.roaming = a if not self.a_on_console else None
            r.log(
                f"    NOT POSSIBLE on this runner: a second interactive session for {b.label} could not be opened "
                f"while {a.label} is signed in (sessions: {self._sessions_line()}). The checks that need both "
                "users at once are skipped; the disconnect and reconnect checks run with "
                + (a.label if self.roaming else "nobody (A is on the console)")
                + "."
            )
            if not self.roaming:
                raise RuntimeError("no Remote Desktop session is left for the disconnect and reconnect checks")
            return
        self.concurrent = True
        self.roaming = b if self.a_on_console else a
        r.check(True, f"{b.label}: Active session {b.session.session_id} ({b.session.station}) for {b.name} via mstsc /v:{b.host}")
        sessions = {s.user.lower(): s for s in real_logon.wts_sessions() if s.user}
        both = [sessions.get(u.name.lower()) for u in self.users]
        r.log(f"    sessions now: {self._sessions_line()}")
        r.check(
            all(s is not None and s.state == "Active" for s in both)
            and a.session is not None and b.session is not None
            and a.session.session_id != b.session.session_id,
            "two Active sessions at the same time, one per account, with different session ids",
        )
        self._screenshot("multi-session-both-logged-on.png")

    def _move_to_console(self, user: User) -> bool:
        """Show the account's session on the console (as ``tscon <id> /dest:console``).

        First WTSConnectSession from this driver, which runs in the console session, with
        the account's password passed through the API; if that is refused, ``tscon`` as
        SYSTEM (which needs no password) in a scheduled task, with its output in a file.
        """
        r = self.report
        assert user.session is not None  # noqa: S101 - for the type checker
        console = real_logon.console_session_id()
        r.log(f"    console session: {console}; the driver's session: {real_logon.own_session_id()}")
        try:
            real_logon.connect_session(user.session.session_id, console, user.password)
            r.log(f"    WTSConnectSession({user.session.session_id} -> console session {console}) succeeded")
        except OSError as exc:
            r.log(f"    WTSConnectSession({user.session.session_id} -> console session {console}) failed: {exc}")
            task = "EntraGateE2ETscon-" + secrets.token_hex(3)
            result = self.root / "tscon-output.txt"
            code, out = powershell(
                "$ErrorActionPreference = 'Stop'; "
                "$a = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\\cmd.exe') "
                "-Argument ('/d /c \"\"' + (Join-Path $env:SystemRoot 'System32\\tscon.exe') + '\" ' + $env:EG_ID + "
                "' /dest:console /v > \"' + $env:EG_OUT + '\" 2>&1\"'); "
                "$p = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -LogonType ServiceAccount -RunLevel Highest; "
                "Register-ScheduledTask -TaskName $env:EG_TASK -Action $a -Principal $p -Force | Out-Null; "
                "Start-ScheduledTask -TaskName $env:EG_TASK; "
                "$deadline = (Get-Date).AddSeconds(60); "
                "do { Start-Sleep -Seconds 2; $t = Get-ScheduledTask -TaskName $env:EG_TASK } "
                "while ($t.State -eq 'Running' -and (Get-Date) -lt $deadline); "
                "$i = Get-ScheduledTaskInfo -TaskName $env:EG_TASK; "
                "'tscon as SYSTEM: state=' + $t.State + ' last_result=0x' + ('{0:X8}' -f $i.LastTaskResult); "
                "Unregister-ScheduledTask -TaskName $env:EG_TASK -Confirm:$false",
                {"EG_ID": str(user.session.session_id), "EG_TASK": task, "EG_OUT": str(result)},
                timeout=180,
            )
            r.log(f"    {' '.join(out.split())[-300:]} (exit code {code})")
            with contextlib.suppress(OSError):
                r.log("    tscon said: " + " ".join(result.read_text(encoding="mbcs", errors="replace").split())[:300])
        moved: list[real_logon.Session] = []

        def on_console() -> bool:
            moved[:] = real_logon.sessions_of(user.name)
            return len(moved) == 1 and moved[0].state == "Active" and moved[0].station.lower() == "console"

        ok = wait_until(on_console, 30, 2)
        self._stop_clients(user)
        r.log(f"    sessions now: {self._sessions_line()}")
        r.log(
            f"    {user.label}'s session {user.session.session_id} "
            + ("is now the console session (Active)" if ok else f"was not moved to the console ({moved})")
        )
        if ok:
            user.session = moved[0]
        return ok

    def _connect(self, user: User, *, final: bool = True, diagnose: bool = False) -> real_logon.Session | None:
        """Start mstsc for the account and wait for its Active session.

        ``final``: a failure is a failed check, with diagnostics; otherwise it is only logged.
        """
        r = self.report
        real_logon.write_default_rdp(f"{self.computer}\\{user.name}", credssp=True, host=user.host)
        client = real_logon.start_client(user.host)
        user.clients.append(client)
        found: list[real_logon.Session] = []

        def active() -> bool:
            found[:] = [s for s in real_logon.sessions_of(user.name) if s.state == "Active"]
            return bool(found) or client.poll() is not None

        if not wait_until(active, 20, 2) and client.poll() is None:
            # Not Active yet: record what the client shows (a prompt of the server appears in it).
            r.log(f"    {user.label}: not Active after 20 s; sessions: {self._sessions_line()}")
            for line in real_logon.window_texts(client.pid):
                r.log("    " + line)
            self._screenshot(f"multi-session-{user.label}-connecting.png")
        wait_until(active, 100, 3)
        if found:
            return found[0]
        texts = real_logon.window_texts(client.pid) if client.poll() is None else []
        for line in texts:
            r.log("    " + line)
        r.log(f"    mstsc {'is still running' if client.poll() is None else f'exited with code {client.poll()}'}")
        if not (final or diagnose):
            return None
        self._screenshot(f"multi-session-{user.label}-no-session.png")
        self._diagnostics(5)
        _code, out = powershell(real_logon.SESSION_EVENTS_SCRIPT, {"EG_MINUTES": "5"}, timeout=180)
        for line in out.splitlines():
            r.log("    | " + line[:600])
        if final:
            r.check(False, f"{user.label}: an Active session after mstsc /v:{user.host} (sessions: {self._sessions_line()})")
        return None

    def phase_proxies(self) -> None:
        r = self.report
        r.section("5. One proxy per account, each in its own session, started by its own Run entry")
        for user in self.signed_on():
            assert user.session is not None and user.bin_dir is not None  # noqa: S101 - for the type checker
            procs: list[dict[str, object]] = []

            def up(user: User = user, procs: list[dict[str, object]] = procs) -> bool:
                procs[:] = self.proxies(user)
                return bool(procs)

            r.check(wait_until(up, 240, 3), f"{user.label}: a proxy of the account starts after its logon")
            r.log(
                f"    {user.label} processes: "
                + str([(p["Name"], p["ProcessId"], p["ParentProcessId"], p["SessionId"], p["OwnerSid"] == user.sid) for p in procs])
            )
            if not procs:
                continue
            pids = {int(str(p["ProcessId"])) for p in procs}
            roots = [p for p in procs if int(str(p["ParentProcessId"])) not in pids]
            r.check(len(roots) == 1 and 1 <= len(procs) <= 2, f"{user.label}: exactly one proxy ({len(procs)} processes)")
            r.check(
                all(int(str(p["SessionId"])) == user.session.session_id for p in procs),
                f"{user.label}: it runs in the account's own session {user.session.session_id}",
            )
            r.check(all(p.get("OwnerSid") == user.sid for p in procs), f"{user.label}: it runs under the account's own SID")
            root = roots[0] if roots else procs[0]
            argv = split_command_line(str(root.get("CommandLine") or ""))
            r.check(
                len(argv) == 2 and argv[0].lower() == str(user.bin_dir / "entragate-bg.exe").lower() and argv[1] == "serve",
                f"{user.label}: its command line is the account's Run entry",
            )
            parent_pid = int(str(root["ParentProcessId"]))
            parent = process_info(parent_pid)
            r.check(
                str(parent.get("Name") or "").lower() == "explorer.exe"
                and parent.get("SessionId") == user.session.session_id
                and parent.get("OwnerSid") == user.sid,
                f"{user.label}: its parent is the account's explorer.exe in that session (got {parent.get('Name')} "
                f"in session {parent.get('SessionId')})",
            )
            user.proxy_pids = pids
            user.proxy_root = int(str(root["ProcessId"]))
            user.explorer_pid = parent_pid
            events = self.creations(user, self.audit_since)
            r.log(f"    {user.label} process creation events: {[(e.get('pid'), Path(str(e.get('parent_name'))).name, e.get('parent_pid')) for e in events]}")
            from_explorer = [e for e in events if str(e.get("parent_name") or "").lower().endswith("\\explorer.exe")]
            r.check(
                len(from_explorer) == 1
                and from_explorer[0].get("pid") == user.proxy_root
                and from_explorer[0].get("parent_pid") == parent_pid
                and from_explorer[0].get("subject_sid") == user.sid,
                f"{user.label}: the Security log shows that Explorer of the account created that proxy, once",
            )
        a, b = self.users
        if self.concurrent:
            r.check(
                not (a.proxy_pids & b.proxy_pids) and bool(a.proxy_pids) and bool(b.proxy_pids),
                "the two proxies are different processes",
            )

    def phase_in_session(self) -> None:
        r = self.report
        r.section("6. From a process in each session: own proxy 200, the other account's proxy 403 peer_sid_mismatch")
        if not self.concurrent:
            r.log("    skipped: the two accounts could not be signed in at the same time on this runner")
            return
        for user in self.users:
            other = self.other(user)
            assert other.url is not None  # noqa: S101 - for the type checker
            # The other account's port with its CORRECT URL secret: only the peer-SID gate can refuse it.
            (user.out / "cross-target.json").write_text(
                json.dumps({"port": other.url[0], "secret": other.url[1]}), encoding="utf-8"
            )
        lines_before = {u.label: len(self.proxy_log(u)) for u in self.users}
        for user in self.users:
            r.check(self.run_task(user, "session", tag="together", interactive=True), f"{user.label}: the probe ran in the account's session")
        for user in self.users:
            self._check_probe(user, "together", cross=True)
        for user in self.users:
            other = self.other(user)
            blocked = [ln for ln in self.proxy_log(other)[lines_before[other.label]:] if "BLOCKED" in ln]
            r.log(f"    {other.label}'s proxy.log, refused connections since the probe: {len(blocked)}; the first: "
                  + (r.redact(blocked[0])[:300] if blocked else "-"))
            r.check(bool(blocked), f"{other.label}'s proxy.log records that it refused {user.label}'s request")
            (user.out / "cross-target.json").unlink(missing_ok=True)

    def _check_probe(self, user: User, tag: str, *, cross: bool = False) -> dict[str, Any]:
        r = self.report
        assert user.session is not None and user.url is not None  # noqa: S101 - for the type checker
        info = self.state(user, f"{tag}.session")
        state = self.state(user, tag)
        r.log(f"    {user.label} ({tag}): probe PID {info.get('pid')}, REQUESTS_CA_BUNDLE in its environment: {info.get('ca_bundle')}")
        r.check(
            info.get("session_id") == user.session.session_id and info.get("sid") == user.sid,
            f"{user.label} ({tag}): the probe ran in session {info.get('session_id')} as the account "
            f"(the account's session is {user.session.session_id})",
        )
        status = parse_status(state)
        r.check(
            status.get("running") is True and status.get("pid") in user.proxy_pids,
            f"{user.label} ({tag}): the account's status reports its proxy (same process) as running",
        )
        health = state.get("health") or {}
        body = parse_json(health.get("body"))
        r.check(
            health.get("status") == 200 and body.get("status") == "ok" and body.get("user_sid") == user.sid,
            f"{user.label} ({tag}): its own health request through its URL is answered 200 by its own proxy",
        )
        match = URL_RE.match(str((state.get("entragate_url") or {}).get("value") or ""))
        r.check(
            match is not None and int(match.group(1)) == user.url[0] and match.group(2) == user.url[1],
            f"{user.label} ({tag}): its published URL is still the one Setup published",
        )
        if cross:
            other = self.other(user)
            got = info.get("cross") or {}
            kind = error_type(parse_json(got.get("body")))
            r.check(
                got.get("status") == 403 and kind == "peer_sid_mismatch",
                f"{user.label} -> {other.label}: {other.label}'s proxy refuses a request from {user.label}'s session "
                f"WITH {other.label}'s URL secret (got {got.get('status')} {kind})",
            )
        return info

    def phase_sign_in(self) -> None:
        r = self.report
        r.section("7. Both accounts sign in (device code, stand-in); each forwarded request carries only its own token")
        if not self.concurrent:
            r.log("    skipped: the two accounts could not be signed in at the same time on this runner")
            return
        for user in self.users:
            self.idp.username = f"{user.name}@stand-in.test"
            issued, device_grants = len(self.idp.access_tokens), self.idp.count(DEVICE_CODE_GRANT)
            ran = self.run_task(user, "login", tag="signin", interactive=True)
            out = self.log_file(user, "login-signin.log")
            code_text = (user.out / "login-signin.exit").read_text(encoding="ascii").strip() if (user.out / "login-signin.exit").exists() else ""
            r.check(
                ran and code_text == "0" and f"Signed in as: {user.name}@stand-in.test" in out,
                f"{user.label}: `entragate login` in the account's session signs in (exit code {code_text or 'nothing'})",
            )
            user.tokens = list(self.idp.access_tokens[issued:])
            r.check(
                self.idp.count(DEVICE_CODE_GRANT) == device_grants + 1 and len(user.tokens) == 1,
                f"{user.label}: one device-code grant, one access token issued for the account",
            )
        a, b = self.users
        for user in self.users:
            user.api_key = f"key-{user.label.lower()}-" + secrets.token_hex(12)
            r.add_secret(user.api_key, f"<api-key-{user.label}>")
            (user.out / "forward.json").write_text(
                json.dumps({"path": f"/e2e/{user.label}/v1/models", "api_key": user.api_key}), encoding="utf-8"
            )
        for user in self.users:
            r.check(self.run_task(user, "session", tag="forward", interactive=True), f"{user.label}: the request ran in the account's session")
        for user in self.users:
            other = self.other(user)
            info = self._check_probe(user, "forward")
            forward = info.get("forward") or {}
            r.check(forward.get("status") == 200, f"{user.label}: its request through its own proxy is answered 200 (got {forward.get('status')})")
            records = [rec for rec in self.upstream.records if str(rec["path"]).startswith(f"/e2e/{user.label}/")]
            r.check(len(records) == 1, f"{user.label}: exactly one request of the account reached the upstream ({len(records)})")
            headers = records[-1]["headers"] if records else {}
            auth = str(headers.get("authorization") or "")
            r.check(
                bool(user.tokens) and auth == "Bearer " + user.tokens[-1],
                f"{user.label}: the upstream received the account's own access token",
            )
            r.check(
                bool(other.tokens) and all(t not in auth for t in other.tokens),
                f"{user.label}: and not {other.label}'s",
            )
            r.check(
                headers.get("api-key") == user.api_key and other.api_key not in json.dumps(headers),
                f"{user.label}: with its own API key only",
            )
            status = parse_status(self.state(user, "forward"))
            r.check(
                status.get("authenticated") is True and status.get("account") == f"{user.name}@stand-in.test",
                f"{user.label}: its status reports its own account as signed in",
            )
            (user.out / "forward.json").unlink(missing_ok=True)
        tokens_everywhere = [t for u in (a, b) for t in u.tokens]
        r.check(
            not any(t in line for u in (a, b) for line in self.proxy_log(u) for t in tokens_everywhere),
            "neither proxy.log contains a token",
        )

    def phase_disconnect(self) -> None:
        r = self.report
        a = self.roaming
        b = self.other(a) if a is not None and self.concurrent else None
        if a is None:
            r.log("    skipped: no account has a Remote Desktop session to disconnect")
            return
        assert a.session is not None and a.url is not None  # noqa: S101 - for the type checker
        r.section(f"8. {a.label}'s session {a.session.session_id} is disconnected; its proxy keeps running and answering")
        self.listening_before = sum(LISTENING_LINE in ln for ln in self.proxy_log(a))
        try:
            real_logon.disconnect_session(a.session.session_id)
            r.check(True, f"WTSDisconnectSession({a.session.session_id}) succeeded")
        except OSError as exc:
            r.check(False, f"WTSDisconnectSession({a.session.session_id}) failed: {exc}")
            return
        state: list[str] = []

        def disconnected() -> bool:
            state[:] = [s.state for s in real_logon.sessions_of(a.name)]
            return state == ["Disconnected"]

        r.check(wait_until(disconnected, 60, 2), f"{a.label}'s session is Disconnected (states: {state})")
        time.sleep(3)
        self._stop_clients(a)
        r.log(f"    sessions now: {self._sessions_line()}")
        if b is not None:
            r.check(
                [s.state for s in real_logon.sessions_of(b.name)] == ["Active"], f"{b.label}'s session is still Active"
            )
        procs = self.proxies(a)
        r.check(
            {int(str(p["ProcessId"])) for p in procs} == a.proxy_pids
            and all(int(str(p["SessionId"])) == a.session.session_id for p in procs),
            f"{a.label}'s proxy is still running: the same process(es), in the disconnected session",
        )
        if b is not None:
            r.check({int(str(p["ProcessId"])) for p in self.proxies(b)} == b.proxy_pids, f"{b.label}'s proxy is unaffected")
        code_h, body_h = http_request(a.url[0], "GET", f"/{a.url[1]}/_proxy/health")
        r.check(
            code_h == 403 and error_type(body_h) == "peer_sid_mismatch",
            f"{a.label}'s proxy still listens and still refuses the administrator (got {code_h} {error_type(body_h)})",
        )
        ran = self.run_task(a, "session", tag="disconnected", interactive=True)
        states_after = [s.state for s in real_logon.sessions_of(a.name)]
        r.check(ran, f"{a.label}: a probe ran in the disconnected session (task scheduler, 'only when logged on')")
        r.check(states_after == ["Disconnected"], f"{a.label}'s session was still Disconnected when the probe finished ({states_after})")
        if ran:
            self._check_probe(a, "disconnected")

    def phase_reconnect(self) -> None:
        r = self.report
        a = self.roaming
        if a is None:
            r.log("    skipped: no account has a Remote Desktop session to reconnect")
            return
        assert a.session is not None  # noqa: S101 - for the type checker
        r.section(f"9. {a.label} reconnects with mstsc: the same session, the same proxy, the Run entry not run again")
        since = utc_now()
        real_logon.write_default_rdp(f"{self.computer}\\{a.name}", credssp=True, host=a.host)
        client = real_logon.start_client(a.host)
        a.clients.append(client)
        seen: list[real_logon.Session] = []

        def back() -> bool:
            seen[:] = real_logon.sessions_of(a.name)
            return len(seen) == 1 and seen[0].state == "Active"

        ok = wait_until(back, 120, 3)
        r.log(f"    sessions now: {self._sessions_line()}")
        if not ok:
            texts = real_logon.window_texts(client.pid) if client.poll() is None else []
            for line in texts:
                r.log("    " + line)
            self._screenshot("multi-session-reconnect.png")
            self._diagnostics(5)
        r.check(ok, f"{a.label} has exactly one session again, and it is Active")
        r.check(
            ok and seen[0].session_id == a.session.session_id,
            f"it is the SAME session id {a.session.session_id} (got {seen[0].session_id if seen else '-'})",
        )
        # Give Explorer time to run Run entries, if it were going to.
        time.sleep(30)
        procs = self.proxies(a)
        pids = {int(str(p["ProcessId"])) for p in procs}
        roots = [p for p in procs if int(str(p["ParentProcessId"])) not in pids]
        r.check(pids == a.proxy_pids, f"{a.label}'s proxy is the same process(es) as before the disconnect ({sorted(pids)})")
        r.check(len(roots) == 1, f"{a.label}: exactly one proxy ({len(procs)} processes)")
        explorer = process_info(a.explorer_pid or 0)
        r.check(
            str(explorer.get("Name") or "").lower() == "explorer.exe" and explorer.get("OwnerSid") == a.sid,
            f"{a.label}'s Explorer is the same process as before (it was not restarted)",
        )
        events = [e for e in self.creations(a, since) if str(e.get("name") or "").lower().endswith("\\entragate-bg.exe")]
        r.check(not events, f"no EntraGate process was created for {a.label} since the reconnect (process creation events: {len(events)})")
        lines = self.proxy_log(a)
        listening = sum(LISTENING_LINE in ln for ln in lines)
        r.check(
            listening == self.listening_before and not any(SECOND_COPY_LINE in ln for ln in lines),
            f"proxy.log shows no new start and no refused second copy ({listening} start(s) before and after)",
        )
        r.check(self.run_task(a, "session", tag="reconnected", interactive=True), f"{a.label}: a probe ran in the reconnected session")
        self._check_probe(a, "reconnected")

    def phase_log_off(self) -> None:
        r = self.report
        r.section("10. Both accounts log off")
        for user in self.users:
            for session in real_logon.sessions_of(user.name):
                code, out = run(["logoff.exe", str(session.session_id)], timeout=120)
                r.check(code == 0, f"{user.label}: logoff {session.session_id} exits with code 0 (got {code}) {' '.join(out.split())[:200]}")
        for user in self.users:
            r.check(wait_until(lambda user=user: not real_logon.sessions_of(user.name), 120, 2), f"{user.label}: no session left")
            r.check(wait_until(lambda user=user: not self.proxies(user), 60, 2), f"{user.label}: its proxy ended with its session")
            self._stop_clients(user)

    def cleanup(self) -> None:
        r = self.report
        r.section("Cleanup (sessions, credentials, tasks, accounts, profiles, folders, machine settings)")
        for user in self.users:
            self._stop_clients(user)
            with contextlib.suppress(OSError):
                real_logon.delete_credentials(f"TERMSRV/{user.host}")
            for session in real_logon.sessions_of(user.name):
                run(["logoff.exe", str(session.session_id)], timeout=120)
        steps: list[tuple[str, str]] = []
        if self.machine_ca_set:
            steps.append(("machine-wide REQUESTS_CA_BUNDLE", "[Environment]::SetEnvironmentVariable('REQUESTS_CA_BUNDLE', $null, 'Machine')"))
        for user in self.users:
            steps += [
                (f"{user.label} tasks", f"Get-ScheduledTask -TaskName '{user.task}*' | Unregister-ScheduledTask -Confirm:$false"),
                (f"{user.label} account", f"Remove-LocalUser -Name '{user.name}'"),
            ]
            if user.sid:
                steps.append(
                    (f"{user.label} profile",
                     f"Get-CimInstance Win32_UserProfile | Where-Object {{ $_.SID -eq '{user.sid}' }} | Remove-CimInstance")
                )
        for what, command in steps:
            code, out = powershell(f"$ErrorActionPreference = 'Stop'; {command}", timeout=300)
            detail = "" if code == 0 else ": " + " ".join(out.split())[:200]
            r.log(f"    remove the {what}: {'done' if code == 0 else 'failed (best effort; the runner is discarded)'}{detail}")
        # The out folders hold URL secrets in the state files: remove them.
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.rmtree(self.ca_dir, ignore_errors=True)

    def main(self) -> int:
        r = self.report
        r.log("EntraGate multi-session end-to-end test: two users at once, disconnect and reconnect")
        phases = (
            self.phase_accounts,
            self.phase_package,
            self.phase_install,
            self.phase_logons,
            self.phase_proxies,
            self.phase_in_session,
            self.phase_sign_in,
            self.phase_disconnect,
            self.phase_reconnect,
            self.phase_log_off,
        )
        leaked: list[str] = []
        failed_in: dict[str, int] = {}  # phase name -> failed checks; absent: not run
        try:
            for phase in phases:
                failures_before = len(r.failures)
                try:
                    phase()
                except Exception as exc:
                    r.check(False, f"{phase.__name__} stopped with {type(exc).__name__}: {exc}")
                    failed_in[phase.__name__] = len(r.failures) - failures_before
                    if phase in (self.phase_accounts, self.phase_package, self.phase_install, self.phase_logons):
                        break
                failed_in[phase.__name__] = len(r.failures) - failures_before
        finally:
            for user in self.users:
                outputs = sorted(user.out.glob("*.log")) + sorted(user.out.glob("*.txt")) if user.out.exists() else []
                for path in outputs:
                    with contextlib.suppress(OSError):
                        (self.artifacts / f"multi-session-{user.label}-{path.name}").write_text(
                            r.redact(path.read_text(encoding="utf-8", errors="replace")), encoding="utf-8"
                        )
                if user.install_root is not None:
                    for log in sorted(user.install_root.glob("proxy.log*")):
                        with contextlib.suppress(OSError):
                            (self.artifacts / f"multi-session-{user.label}-{log.name}.txt").write_text(
                                r.redact(log.read_text(encoding="utf-8", errors="replace")), encoding="utf-8"
                            )
            self.cleanup()
            self.idp.close()
            self.upstream.close()
            r.section("Result")
            r.log(f"{r.passed} checks passed, {len(r.failures)} failed")
            r.log(f"two users signed in interactively at the same time: {self.concurrent}")
            r.log(f"A's session was moved to the console to make room for B (tscon): {self.a_on_console}")
            groups = {
                "A, two users logged on at the same time": ("phase_logons", "phase_proxies", "phase_in_session", "phase_sign_in"),
                "B, disconnect and reconnect": ("phase_disconnect", "phase_reconnect"),
            }
            for what, names in groups.items():
                if what.startswith("A") and "phase_logons" in failed_in and not self.concurrent:
                    outcome = "NOT POSSIBLE on this runner (see section 4); only the parts for one user ran"
                elif not all(n in failed_in for n in names):
                    outcome = "not (completely) reached"
                else:
                    count = sum(failed_in[n] for n in names)
                    outcome = "every check passed" if count == 0 else f"{count} check(s) failed"
                r.log(f"{what}: {outcome}")
            for failure in r.failures:
                r.log(f"  FAILED: {failure}")
            secrets_seen = r.secrets
            r.close()
            leaked = [
                f.name
                for f in self.artifacts.iterdir()
                if f.is_file() and f.suffix != ".png"
                and any(s in f.read_text(encoding="utf-8", errors="replace") for s in secrets_seen)
            ]
            for name in leaked:  # cannot happen; never upload such a file
                (self.artifacts / name).unlink()
                print(f"FAILED: artifact {name} contained a secret and was deleted", flush=True)
        return 1 if r.failures or leaked else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--zip", required=True, help="Path to the built entragate-windows-x64.zip")
    parser.add_argument("--artifacts", required=True, help="Folder for the redacted transcript and logs")
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("ENTRAGATE_E2E_DISPOSABLE_MACHINE") != "1":
        print(
            "Refusing to run: this test creates two local user accounts, signs them in through "
            "Remote Desktop and changes machine settings. It runs only inside GitHub Actions "
            "with ENTRAGATE_E2E_DISPOSABLE_MACHINE=1.",
            file=sys.stderr,
        )
        return 2
    return MultiSessionScenario(args).main()


if __name__ == "__main__":
    sys.exit(main())
