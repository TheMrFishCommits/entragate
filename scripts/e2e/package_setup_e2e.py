"""End-to-end test of a built EntraGate package: Setup, upgrade, control commands, Uninstall.

FOR DISPOSABLE CI MACHINES ONLY. This script runs the real install and uninstall scripts of
a built package. It edits the current user's PATH in HKCU, publishes user environment
variables, registers logon autostart and starts the proxy. It refuses to run unless it is
inside GitHub Actions and ENTRAGATE_E2E_DISPOSABLE_MACHINE=1 is set.

What it uses: made-up tenant and client IDs and a stand-in upstream on loopback that only
counts requests. For the sign-in part (phase 4b) the config is switched to a stand-in
identity provider (``stand_ins.StandInIdP``, HTTPS on loopback in the shape of an AD FS
authority, with a certificate authority made for this run and trusted only through
``REQUESTS_CA_BUNDLE`` in the environment of the commands this script starts) and to a
stand-in upstream that records requests. Nothing is sent to Microsoft Entra ID or to a
gateway.

How Setup is run: Setup.cmd always attempts the Microsoft sign-in, which cannot complete
here, so the installer is started exactly as Setup.cmd starts it
(powershell.exe -NoProfile -ExecutionPolicy Bypass -File install-user.ps1) with the
script's own -SkipLogin switch added. Uninstall is run through the real Uninstall.cmd, from
the installed bin folder with that folder as the working directory (what a double-click
does), with standard input closed so that its final "pause" returns.

The URL secret and the stand-in tokens are never printed: all output goes through a
redactor, the output of commands is captured to a file and printed only after the current
secret is known, and only SHA-256 hashes of secrets are compared.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import winreg
from collections.abc import Callable
from pathlib import Path
from typing import Any

ENV_KEY = "Environment"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "EntraGate"
URL_RE = re.compile(r"^http://127\.0\.0\.1:(\d+)/([A-Za-z0-9_-]{32,128})$")
ANY_URL_SECRET_RE = re.compile(r"(http://(?:127\.0\.0\.1|localhost):\d+/)[A-Za-z0-9_-]{32,128}")
INSTALLED_FILES = (
    "entragate.exe",
    "entragate-bg.exe",
    "Status.cmd",
    "Sign-In.cmd",
    "Uninstall.cmd",
    "uninstall-user.ps1",
)
PACKAGE_FILES = (*INSTALLED_FILES, "Setup.cmd", "install-user.ps1", "config.example.toml", "README.md")
QUOTED_SEED = '"C:\\EntraGate E2E\\quoted dir"'
VAR_SEED = "%USERPROFILE%\\entragate-e2e-var-entry"


class Report:
    """Collects check results and writes a redacted transcript."""

    def __init__(self, transcript: Path) -> None:
        self.failures: list[str] = []
        self.passed = 0
        self._secrets: dict[str, str] = {}
        self._transcript = transcript.open("w", encoding="utf-8")

    def add_secret(self, secret: str | None, label: str = "<url-secret>") -> None:
        if secret:
            self._secrets[secret] = label

    @property
    def secrets(self) -> frozenset[str]:
        return frozenset(self._secrets)

    def redact(self, text: str) -> str:
        for secret in sorted(self._secrets, key=len, reverse=True):
            text = text.replace(secret, self._secrets[secret])
        return ANY_URL_SECRET_RE.sub(r"\1<url-secret>", text)

    def log(self, text: str = "") -> None:
        clean = self.redact(text)
        print(clean, flush=True)
        self._transcript.write(clean + "\n")
        self._transcript.flush()

    def section(self, title: str) -> None:
        self.log("")
        self.log(f"===== {title} =====")

    def check(self, condition: object, what: str) -> bool:
        if condition:
            self.passed += 1
            self.log(f"  ok    {what}")
        else:
            self.failures.append(what)
            self.log(f"  FAIL  {what}")
        return bool(condition)

    def close(self) -> None:
        self._transcript.close()


class Upstream:
    """Stand-in gateway on loopback. It answers 200 and counts what reaches it."""

    def __init__(self) -> None:
        self.hits = 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
                outer.hits += 1
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                body = b'{"stand_in":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _answer

            def log_message(self, *_args: object) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()


# ----------------------------------------------------------------------------- helpers


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 300,
    env: dict[str, str] | None = None,
) -> tuple[int | None, str]:
    """Run a command with standard input closed. Returns (exit code, combined output).

    Output goes to a file, not a pipe, so that a background process the command starts can
    never keep this call waiting. The caller decides when the output is printed.
    """
    with tempfile.TemporaryFile() as sink:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT
        )
        try:
            code: int | None = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            code = None
        sink.seek(0)
        raw = sink.read()
    for encoding in ("utf-8", "mbcs"):
        try:
            return code, raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return code, raw.decode("utf-8", errors="replace")


def reg_read(subkey: str, name: str) -> tuple[str | None, int | None]:
    """Raw registry value (unexpanded) and its kind, or (None, None) if it is absent."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_QUERY_VALUE) as key:
            value, kind = winreg.QueryValueEx(key, name)
            return str(value), int(kind)
    except FileNotFoundError:
        return None, None


def reg_write(subkey: str, name: str, value: str, kind: int) -> None:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, name, 0, kind, value)


def path_entries(raw: str | None) -> list[str]:
    return [e for e in (raw or "").split(";") if e.strip()]


def normalise_path_entry(entry: str) -> str:
    text = entry.strip()
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        text = text[1:-1].strip()
    return winreg.ExpandEnvironmentStrings(text).strip().rstrip("\\").lower()


def count_in_path(raw: str | None, folder: Path) -> int:
    want = normalise_path_entry(str(folder))
    return sum(1 for e in path_entries(raw) if normalise_path_entry(e) == want)


def kind_name(kind: int | None) -> str:
    return {winreg.REG_SZ: "REG_SZ", winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ", None: "absent"}.get(
        kind, str(kind)
    )


def entragate_processes() -> list[dict[str, object]]:
    """Every process named entragate*.exe, with parent PID and executable path."""
    script = (
        "$p = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'entragate*' } | "
        "Select-Object ProcessId, ParentProcessId, Name, ExecutablePath); "
        "if ($p.Count) { ConvertTo-Json -InputObject $p -Compress } else { '[]' }"
    )
    code, out = run(["powershell.exe", "-NoProfile", "-Command", script], timeout=120)
    if code != 0:
        raise RuntimeError(f"process listing failed with exit code {code}: {out[:300]}")
    loaded = json.loads(out.strip() or "[]")
    return loaded if isinstance(loaded, list) else [loaded]


def processes_under(folder: Path) -> list[dict[str, object]]:
    prefix = str(folder).rstrip("\\").lower() + "\\"
    return [
        p for p in entragate_processes() if str(p.get("ExecutablePath") or "").lower().startswith(prefix)
    ]


def proxy_roots(procs: list[dict[str, object]]) -> list[int]:
    """PIDs whose parent is not itself one of the listed processes.

    A single-file build runs the proxy as the child of a small launcher, so one running
    proxy is one root with at most one child.
    """
    pids = {int(str(p["ProcessId"])) for p in procs}
    return [int(str(p["ProcessId"])) for p in procs if int(str(p["ParentProcessId"])) not in pids]


def wait_until(predicate: Callable[[], object], seconds: float, interval: float = 1.0) -> bool:
    deadline = time.monotonic() + seconds
    while True:
        if predicate():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)


def port_listening(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def http_request(
    port: int,
    method: str,
    target: str,
    *,
    host: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, object] | None]:
    """One request to the proxy. Returns (status, parsed JSON body or None)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host if host is not None else f"127.0.0.1:{port}")
        for name, value in (headers or {}).items():
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        data = resp.read()
        try:
            parsed = json.loads(data)
        except ValueError:
            parsed = None
        return resp.status, parsed if isinstance(parsed, dict) else None
    finally:
        conn.close()


def error_type(parsed: dict[str, object] | None) -> object:
    err = (parsed or {}).get("error")
    return err.get("type") if isinstance(err, dict) else None


# ----------------------------------------------------------------------------- the test


class Scenario:
    def __init__(self, args: argparse.Namespace) -> None:
        self.repo = Path(__file__).resolve().parents[2]
        self.zip_path = Path(args.zip).resolve()
        self.artifacts = Path(args.artifacts).resolve()
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.report = Report(self.artifacts / "e2e-transcript.txt")
        self.work = Path(tempfile.mkdtemp(prefix="entragate-e2e-"))
        self.package = self.work / "entragate"
        self.install_root = Path(os.environ["LOCALAPPDATA"]) / "entragate"
        self.bin = self.install_root / "bin"
        self.cli = self.bin / "entragate.exe"
        self.user_config = self.install_root / "config.toml"
        self.upstream = Upstream()
        self.version = self._source_version()
        self.path_before_install: list[str] = []
        self.path_seeds_kept: list[str] = []
        self.path_kind = winreg.REG_EXPAND_SZ
        self.upstream_self_tests = 0
        self.token_cache = self.install_root / "token_cache.bin"
        self.signed_in = False
        # Set by phase 4b for phase 4c: the stand-ins and the environment that trusts them.
        self.sign_in_stand_ins: tuple[Any, Any, dict[str, str]] | None = None
        self._closers: list[Callable[[], None]] = []

    # -- small utilities -------------------------------------------------------

    def _source_version(self) -> str:
        text = (self.repo / "src" / "entragate" / "__init__.py").read_text(encoding="utf-8")
        match = re.search(r'__version__\s*=\s*"([^"]+)"', text)
        if not match:
            raise RuntimeError("could not read __version__")
        return match.group(1)

    def current_url(self) -> tuple[int, str] | None:
        """(port, secret) from the published user environment variable, or None."""
        value, _kind = reg_read(ENV_KEY, "ENTRAGATE_URL")
        match = URL_RE.match(value or "")
        if not match:
            return None
        self.report.add_secret(match.group(2))
        return int(match.group(1)), match.group(2)

    def learn_secrets(self) -> None:
        """Pick up the current secret from every place it is stored, before printing output."""
        self.current_url()
        for name in ("runtime.json", "published_env.json"):
            with contextlib.suppress(OSError, ValueError):
                text = (self.install_root / name).read_text(encoding="utf-8")
                for match in ANY_URL_SECRET_RE.finditer(text):
                    self.report.add_secret(match.group(0).rsplit("/", 1)[1])

    def run_logged(
        self,
        title: str,
        cmd: list[str],
        *,
        cwd: Path | None = None,
        timeout: float = 300,
        env: dict[str, str] | None = None,
    ) -> tuple[int | None, str]:
        code, out = run(cmd, cwd=cwd, timeout=timeout, env=env)
        self.learn_secrets()
        self.report.log(f"--- {title}: exit code {'TIMEOUT' if code is None else code}")
        for line in out.splitlines():
            self.report.log("    | " + line)
        return code, out

    def cli_run(
        self, *cli_args: str, timeout: float = 180, env: dict[str, str] | None = None
    ) -> tuple[int | None, str]:
        return self.run_logged(
            "entragate " + " ".join(cli_args), [str(self.cli), *cli_args], timeout=timeout, env=env
        )

    def status_json(self) -> dict[str, object]:
        # Standard output only: a warning on standard error must not break the JSON.
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [str(self.cli), "status", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
            check=False,
        )
        code, out = done.returncode, done.stdout.decode("utf-8", errors="replace")
        self.learn_secrets()
        if code != 0:
            self.report.log(f"    status --json failed with exit code {code}: {out[:500]}")
            self.report.log("    " + done.stderr.decode("utf-8", errors="replace")[:500])
            return {}
        try:
            loaded = json.loads(out)
        except ValueError:
            self.report.log("    status --json did not print JSON: " + out[:500])
            return {}
        return loaded if isinstance(loaded, dict) else {}

    def save_logs(self, label: str) -> None:
        """Redacted copies of the proxy log for the failure artifact."""
        for log in sorted(self.install_root.glob("proxy.log*")):
            with contextlib.suppress(OSError):
                text = log.read_text(encoding="utf-8", errors="replace")
                (self.artifacts / f"{label}-{log.name}.txt").write_text(
                    self.report.redact(text), encoding="utf-8"
                )

    def log_has_no_secret(self) -> bool:
        clean = True
        for log in self.install_root.glob("proxy.log*"):
            with contextlib.suppress(OSError):
                text = log.read_text(encoding="utf-8", errors="replace")
                if any(secret in text for secret in self.report.secrets):
                    clean = False
        return clean

    def one_running_proxy(self, what: str) -> dict[str, object]:
        """Assert exactly one running proxy and return its status."""
        r = self.report
        status = self.status_json()
        r.check(status.get("running") is True, f"{what}: status reports the proxy as running")
        procs = processes_under(self.bin)
        roots = proxy_roots(procs)
        r.log(f"    processes under bin: {[(p['Name'], p['ProcessId'], p['ParentProcessId']) for p in procs]}")
        r.check(
            len(roots) == 1 and 1 <= len(procs) <= 2,
            f"{what}: exactly one proxy process (launcher and its child at most), found {len(procs)} "
            f"processes with {len(roots)} root(s)",
        )
        pids = {int(str(p["ProcessId"])) for p in procs}
        r.check(status.get("pid") in pids, f"{what}: the PID in status is one of those processes")
        r.check(
            all(str(p["Name"]).lower() == "entragate-bg.exe" for p in procs),
            f"{what}: the proxy runs as the windowless entragate-bg.exe",
        )
        return status

    # -- phases ----------------------------------------------------------------

    def phase_package(self) -> None:
        r = self.report
        r.section("1. Package: checksum and contents")
        sha_file = Path(str(self.zip_path) + ".sha256")
        r.check(self.zip_path.is_file(), f"the build produced {self.zip_path.name}")
        r.check(sha_file.is_file(), f"the build produced {sha_file.name}")
        recorded = sha_file.read_text(encoding="ascii").split()
        actual = hashlib.sha256(self.zip_path.read_bytes()).hexdigest()
        r.check(
            len(recorded) == 2 and recorded[0].lower() == actual and recorded[1] == self.zip_path.name,
            "the .sha256 file names the zip and matches its SHA-256",
        )
        code, _out = self.run_logged(
            "Expand-Archive",
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                f"Expand-Archive -LiteralPath '{self.zip_path}' -DestinationPath '{self.package}'",
            ],
        )
        r.check(code == 0, "the zip unpacks into a fresh folder")
        missing = [f for f in PACKAGE_FILES if not (self.package / f).is_file()]
        r.check(not missing, f"the package contains the documented files (missing: {missing})")
        r.check(not (self.package / "config.toml").exists(), "the package ships no config.toml of its own")

    def phase_prepare(self) -> None:
        r = self.report
        r.section("2a. Prepare: config in the package folder, seeded user PATH")
        r.check(not self.install_root.exists(), "nothing is installed yet (%LOCALAPPDATA%\\entragate absent)")
        r.check(reg_read(RUN_KEY, RUN_VALUE)[0] is None, "no autostart entry yet")
        try:
            winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY).Close()
            r.log("    the runner account has an HKCU Run key")
        except FileNotFoundError:
            r.log("    the runner account has no HKCU Run key yet")
        r.check(reg_read(ENV_KEY, "ENTRAGATE_URL")[0] is None, "ENTRAGATE_URL is not set yet")

        # A pre-configured package (config.toml next to Setup.cmd), with made-up IDs and the
        # stand-in upstream. auto_interactive_login is off so that no browser is opened.
        (self.package / "config.toml").write_text(
            "[azure_ad]\n"
            'tenant_id = "00000000-0000-0000-0000-000000000000"\n'
            'client_id = "11111111-1111-1111-1111-111111111111"\n'
            'scopes = ["api://22222222-2222-2222-2222-222222222222/.default"]\n'
            'auth_mode = "interactive"\n'
            "auto_interactive_login = false\n\n"
            "[gateway]\n"
            f'upstream_base_url = "http://127.0.0.1:{self.upstream.port}"\n'
            "trust_env_proxy = false\n\n"
            "[server]\n"
            'host = "127.0.0.1"\n'
            "port = 0\n"
            "publish_hkcu_env = true\n\n"
            "[server.env_exports]\n"
            'ENTRAGATE_URL = "{url}"\n'
            'OPENAI_BASE_URL = "{url}/openai/v1"\n',
            encoding="utf-8",
        )

        existing, existing_kind = reg_read(ENV_KEY, "Path")
        r.log(f"    user Path before seeding: kind {kind_name(existing_kind)}, {len(path_entries(existing))} entries")
        self.path_seeds_kept = [QUOTED_SEED, VAR_SEED, *path_entries(existing)]
        # The bin folder is already present, written with a trailing backslash.
        seeded = [QUOTED_SEED, VAR_SEED, str(self.bin) + "\\", *path_entries(existing)]
        reg_write(ENV_KEY, "Path", ";".join(seeded), winreg.REG_EXPAND_SZ)
        self.path_before_install = seeded
        raw, kind = reg_read(ENV_KEY, "Path")
        r.check(
            path_entries(raw) == seeded and kind == winreg.REG_EXPAND_SZ,
            "user Path seeded as REG_EXPAND_SZ with a quoted entry, a %VAR% entry and the bin folder "
            "with a trailing backslash",
        )

    def run_setup(self, title: str) -> tuple[int | None, str]:
        # Exactly what Setup.cmd runs, plus the installer's own -SkipLogin switch.
        return self.run_logged(
            title,
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(self.package / "install-user.ps1"),
                "-SkipLogin",
            ],
            cwd=self.package,
            timeout=600,
        )

    def phase_first_setup(self) -> None:
        r = self.report
        r.section("2b. First Setup (install-user.ps1 -SkipLogin)")
        code, out = self.run_setup("Setup, first run")
        r.check(code == 0, f"Setup exits with code 0 (got {code})")
        r.check("Done!" in out, "Setup ends with Done!")
        r.check("Copied pre-configured config.toml" in out, "Setup says it copied the bundled config.toml")

        r.log("  Installed files")
        missing = [f for f in INSTALLED_FILES if not (self.bin / f).is_file()]
        r.check(not missing, f"the documented files are in %LOCALAPPDATA%\\entragate\\bin (missing: {missing})")
        same = all(
            (self.bin / f).is_file()
            and hashlib.sha256((self.bin / f).read_bytes()).digest()
            == hashlib.sha256((self.package / f).read_bytes()).digest()
            for f in INSTALLED_FILES
        )
        r.check(same, "the installed files are byte-identical to the package's")
        r.check(
            self.user_config.is_file()
            and self.user_config.read_bytes() == (self.package / "config.toml").read_bytes(),
            "the bundled config was copied to %LOCALAPPDATA%\\entragate\\config.toml",
        )

        r.log("  User PATH")
        raw, kind = reg_read(ENV_KEY, "Path")
        r.check(count_in_path(raw, self.bin) == 1, "the user Path contains the bin folder exactly once")
        r.check(
            path_entries(raw) == self.path_before_install,
            "every Path entry is unchanged (the trailing-backslash entry was recognised, nothing added, "
            "the quoted and %VAR% entries are as written)",
        )
        r.check(kind == winreg.REG_EXPAND_SZ, f"the Path value kind is still REG_EXPAND_SZ (is {kind_name(kind)})")
        r.check(
            reg_read(ENV_KEY, "ENTRAGATE_PATH_REFRESH")[0] is None,
            "the helper variable used to announce the change is not left behind",
        )

        r.log("  Autostart")
        command, command_kind = reg_read(RUN_KEY, RUN_VALUE)
        expected = subprocess.list2cmdline([str(self.bin / "entragate-bg.exe"), "serve"])
        r.check(
            command == expected and command_kind == winreg.REG_SZ,
            "HKCU\\...\\Run\\EntraGate starts the installed entragate-bg.exe with 'serve'",
        )

        r.log("  Running proxy and status")
        status = self.one_running_proxy("after Setup")
        published = self.current_url()
        r.check(published is not None, "ENTRAGATE_URL is published as http://127.0.0.1:<port>/<secret>")
        if published is None:
            return
        port, secret = published
        r.check(41000 <= port <= 49151, f"the port {port} is inside the documented range 41000-49151")
        r.check(status.get("address") == f"http://127.0.0.1:{port}", "status reports the same address")
        r.check(status.get("version") == self.version, f"status --json reports version {self.version}")
        r.check(status.get("authenticated") is False, "status reports that nobody is signed in")
        r.check(
            str(status.get("config_path") or "").lower() == str(self.user_config).lower(),
            "status reports the per-user config file",
        )
        r.check(
            status.get("upstream_base_url") == f"http://127.0.0.1:{self.upstream.port}",
            "status reports the configured upstream",
        )
        code, text = self.cli_run("status")
        r.check(code == 0, "entragate status exits with code 0")
        r.check(f"entragate v{self.version}" in text, f"entragate status prints version {self.version}")
        r.check("Proxy Running:  YES" in text and "<private-secret>" in text, "entragate status shows the proxy running")
        r.check("Not signed in" in text, "entragate status shows Not signed in")
        r.check(
            secret not in text and secret not in json.dumps(status) and secret not in out,
            "neither status, status --json nor the Setup output contains the URL secret",
        )

        r.log("  Published environment variables")
        url = f"http://127.0.0.1:{port}/{secret}"
        value, value_kind = reg_read(ENV_KEY, "ENTRAGATE_URL")
        r.check(value == url and value_kind == winreg.REG_SZ, "ENTRAGATE_URL is a REG_SZ user variable")
        r.check(
            reg_read(ENV_KEY, "OPENAI_BASE_URL")[0] == url + "/openai/v1",
            "the second configured export (OPENAI_BASE_URL = {url}/openai/v1) is published too",
        )
        code, env_out = run([str(self.cli), "env", "--shell", "cmd"], timeout=120)  # never printed
        env_lines = set(env_out.split())
        r.check(
            code == 0
            and f"ENTRAGATE_URL={url}" in env_lines
            and f"OPENAI_BASE_URL={url}/openai/v1" in env_lines,
            "entragate env prints the same values as the published variables",
        )

        self.phase_requests(port, secret)

    def phase_requests(self, port: int, secret: str) -> None:
        r = self.report
        r.log("  Requests to the running proxy")
        before = self.upstream.hits
        status, _body = http_request(self.upstream.port, "GET", "/self-test")
        self.upstream_self_tests += 1
        r.check(
            status == 200 and self.upstream.hits == before + 1,
            "the stand-in upstream is reachable and counts requests",
        )
        baseline = self.upstream.hits

        status, body = http_request(port, "GET", f"/{secret}/_proxy/health")
        r.check(status == 200 and (body or {}).get("status") == "ok", "health endpoint answers 200 status ok")
        r.check(
            (body or {}).get("port") == port and (body or {}).get("authenticated") is False,
            "health reports the port and that nobody is signed in",
        )
        status, body = http_request(port, "GET", "/_proxy/health")
        r.check(
            status == 403 and error_type(body) == "url_secret_required",
            f"a request without the secret is refused: 403 url_secret_required (got {status} {error_type(body)})",
        )
        status, body = http_request(port, "GET", "/" + "A" * len(secret) + "/_proxy/health")
        r.check(
            status == 403 and error_type(body) == "url_secret_required",
            f"a request with a wrong secret is refused: 403 url_secret_required (got {status} {error_type(body)})",
        )
        status, body = http_request(port, "GET", f"/{secret}/_proxy/health", host=f"evil.example:{port}")
        r.check(
            status == 403 and error_type(body) == "invalid_host",
            f"a bad Host header is refused: 403 invalid_host (got {status} {error_type(body)})",
        )
        status, body = http_request(
            port, "GET", f"/{secret}/_proxy/health", headers={"Origin": "https://evil.example"}
        )
        r.check(
            status == 403 and error_type(body) == "origin_not_allowed",
            f"a web-page Origin is refused: 403 origin_not_allowed (got {status} {error_type(body)})",
        )
        payload = b'{"model":"stand-in","messages":[]}'
        status, body = http_request(
            port,
            "POST",
            f"/{secret}/openai/v1/chat/completions",
            headers={"Content-Type": "application/json"},
            body=payload,
        )
        r.check(
            status == 401 and error_type(body) == "missing_api_key",
            f"a forwarded request without an API key gets 401 missing_api_key (got {status} {error_type(body)})",
        )
        status, body = http_request(
            port,
            "POST",
            f"/{secret}/openai/v1/chat/completions",
            headers={"Content-Type": "application/json", "Authorization": "Bearer made-up-api-key"},
            body=payload,
        )
        err = (body or {}).get("error")
        r.check(
            status == 401 and error_type(body) == "entra_auth_error",
            f"a forwarded request without sign-in gets 401 entra_auth_error (got {status} {error_type(body)})",
        )
        r.check(
            isinstance(err, dict) and err.get("code") == 401 and isinstance(err.get("message"), str),
            "that answer is the documented JSON error object (message, type, code)",
        )
        r.check(self.upstream.hits == baseline, "nothing reached the stand-in upstream")
        r.check(self.log_has_no_secret(), "proxy.log does not contain the URL secret")

    def phase_second_setup(self) -> None:
        r = self.report
        r.section("3. Second Setup over the running proxy (upgrade)")
        before = self.current_url()
        old_status = self.status_json()
        old_pids = {int(str(p["ProcessId"])) for p in processes_under(self.bin)}
        if not r.check(before is not None and old_status.get("running") is True, "a proxy is running before the second Setup"):
            return
        assert before is not None  # noqa: S101 - for the type checker
        old_port, old_secret = before

        # The user edits their config; Setup must keep it although the package has another one.
        marker = "\n# edited by the user after the first Setup\n"
        with self.user_config.open("a", encoding="utf-8") as fh:
            fh.write(marker)
        config_before = self.user_config.read_bytes()

        # This time the bin folder is NOT in the user Path, and the value is a plain REG_SZ:
        # Setup has to add the entry and keep the kind.
        reg_write(ENV_KEY, "Path", ";".join(self.path_seeds_kept), winreg.REG_SZ)
        self.path_kind = winreg.REG_SZ

        code, out = self.run_setup("Setup, second run")
        r.check(code == 0, f"the second Setup exits with code 0 (got {code})")
        r.check("Done!" in out, "the second Setup ends with Done!")
        r.check("Using existing config" in out, "Setup says it uses the existing config")
        r.check(self.user_config.read_bytes() == config_before, "the user's edited config.toml is untouched")

        status = self.one_running_proxy("after the second Setup")
        new_pids = {int(str(p["ProcessId"])) for p in processes_under(self.bin)}
        r.check(not (old_pids & new_pids), "the previous proxy processes are gone (a new proxy was started)")
        after = self.current_url()
        r.check(after is not None, "ENTRAGATE_URL is still published")
        if after is not None:
            r.check(after[0] == old_port, "the port is unchanged")
            r.check(
                sha256_text(after[1]) == sha256_text(old_secret),
                "the URL secret is unchanged (SHA-256 of the secret compared)",
            )
            r.check(status.get("address") == f"http://127.0.0.1:{after[0]}", "status reports the same address")
            code_h, body = http_request(after[0], "GET", f"/{after[1]}/_proxy/health")
            r.check(code_h == 200 and (body or {}).get("status") == "ok", "the new proxy answers its health endpoint")

        raw, kind = reg_read(ENV_KEY, "Path")
        r.check(count_in_path(raw, self.bin) == 1, "the user Path contains the bin folder exactly once")
        r.check(
            path_entries(raw) == [*self.path_seeds_kept, str(self.bin)],
            "the bin folder was appended and every other Path entry is unchanged",
        )
        r.check(kind == winreg.REG_SZ, f"the Path value kind is still REG_SZ (is {kind_name(kind)})")
        r.check(secret_free(out, self.report), "the Setup output does not contain the URL secret")

    def phase_commands(self) -> None:
        r = self.report
        r.section("4. rotate-secret, restart, stop, the autostart command, start")
        before = self.current_url()
        status = self.status_json()
        if not r.check(before is not None and status.get("running") is True, "a proxy is running before the commands"):
            return
        assert before is not None  # noqa: S101 - for the type checker
        port, old_secret = before
        pid = status.get("pid")

        code, out = self.cli_run("rotate-secret")
        r.check(code == 0, f"rotate-secret exits with code 0 (got {code})")
        rotated = self.current_url()
        r.check(rotated is not None, "ENTRAGATE_URL is published after the rotation")
        if rotated is None:
            return
        new_secret = rotated[1]
        r.check(rotated[0] == port, "the port is unchanged by the rotation")
        r.check(
            sha256_text(new_secret) != sha256_text(old_secret),
            "the published secret changed (SHA-256 of the secrets compared)",
        )
        r.check(old_secret not in out and new_secret not in out, "rotate-secret prints neither secret")
        r.check(self.status_json().get("pid") == pid, "the same proxy process is still running")
        code_h, body = http_request(port, "GET", f"/{old_secret}/_proxy/health")
        r.check(
            code_h == 403 and error_type(body) == "url_secret_required",
            "the old URL is refused immediately (403 url_secret_required)",
        )
        code_h, body = http_request(port, "GET", f"/{new_secret}/_proxy/health")
        r.check(code_h == 200, "the new URL is accepted")
        r.check(
            reg_read(ENV_KEY, "OPENAI_BASE_URL")[0] == f"http://127.0.0.1:{port}/{new_secret}/openai/v1",
            "the second published variable carries the new secret too",
        )

        code, _out = self.cli_run("restart")
        r.check(code == 0, f"restart exits with code 0 (got {code})")
        status = self.one_running_proxy("after restart")
        r.check(status.get("pid") != pid, "restart started a new process")
        self._same_url("after restart", port, new_secret)

        code, _out = self.cli_run("stop")
        r.check(code == 0, f"stop exits with code 0 (got {code})")
        r.check(self.status_json().get("running") is False, "after stop, status reports the proxy as not running")
        r.check(
            wait_until(lambda: not processes_under(self.bin), 20),
            "after stop, no EntraGate process is left (the launcher ends a moment after the proxy)",
        )
        r.check(not port_listening(port), "after stop, nothing listens on the port")
        code, text = self.cli_run("status")
        r.check(code == 0 and "Proxy Running:  NO" in text, "entragate status shows Proxy Running: NO")
        r.log(
            "    note: ENTRAGATE_URL is "
            + ("still published" if reg_read(ENV_KEY, "ENTRAGATE_URL")[0] else "no longer published")
            + " while the proxy is stopped"
        )

        r.log("  The registered autostart command, run the way logon runs it")
        command, _kind = reg_read(RUN_KEY, RUN_VALUE)
        if r.check(bool(command), "the autostart entry is still registered"):
            subprocess.Popen(  # noqa: S603 - the command Setup registered, from HKCU
                str(command),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
                close_fds=True,
            )
            r.check(
                wait_until(lambda: self.status_json().get("running") is True, 60, 2),
                "the autostart command brings the proxy up",
            )
            self.one_running_proxy("after the autostart command")
            self._same_url("after the autostart command", port, new_secret)
            code, _out = self.cli_run("stop")
            r.check(code == 0, f"stop exits with code 0 again (got {code})")
            r.check(wait_until(lambda: not processes_under(self.bin), 20), "no EntraGate process is left")

        code, _out = self.cli_run("start")
        r.check(code == 0, f"start exits with code 0 (got {code})")
        self.one_running_proxy("after start")
        self._same_url("after start", port, new_secret)
        code, out = self.cli_run("start")
        r.check(code == 0 and "already running" in out, "a second start does nothing and says so")
        self.one_running_proxy("after a second start")
        r.check(self.log_has_no_secret(), "proxy.log contains neither the old nor the new URL secret")

    def phase_token_injection(self) -> None:
        """Sign in through the installed Sign-In.cmd against a stand-in identity provider and
        send requests through the installed, running proxy.

        The config is changed the way IT would change it (edit config.toml, then
        ``entragate restart``): the documented ``azure_ad.authority`` setting points at the
        stand-in, ``auth_mode`` is ``device_code`` (no browser), and the upstream is a
        stand-in that records what it receives. The job's certificate authority is trusted
        only through ``REQUESTS_CA_BUNDLE`` in the environment of the commands started here;
        the proxy inherits it from ``entragate restart``.
        """
        # Imported here: the other drivers reuse this module without the cryptography package.
        from stand_ins import (
            JobCA,
            RecordingUpstream,
            StandInIdP,
            token_injection_checks,
        )

        r = self.report
        r.section("4b. Sign-in and token injection through the installed proxy (stand-in identity provider)")
        before = self.current_url()
        if not r.check(before is not None and self.status_json().get("running") is True, "a proxy is running"):
            return
        assert before is not None  # noqa: S101 - for the type checker
        port, secret = before

        ca = JobCA(self.work / "job-ca")
        idp = StandInIdP(ca, on_secret=lambda value: r.add_secret(value, "<stand-in-token>"))
        upstream = RecordingUpstream(events=4, ack_timeout=15)
        self._closers += [idp.close, upstream.close]
        r.log(f"    stand-in identity provider: https://127.0.0.1:{idp.port}/adfs; recording upstream: port {upstream.port}")
        r.check(
            not self.token_cache.exists(), "no token cache exists before the sign-in (nobody was signed in)"
        )

        self.user_config.write_text(
            "[azure_ad]\n"
            'tenant_id = "00000000-0000-0000-0000-000000000000"\n'
            'client_id = "11111111-1111-1111-1111-111111111111"\n'
            'scopes = ["api://22222222-2222-2222-2222-222222222222/.default"]\n'
            f'authority = "{idp.authority}"\n'
            'auth_mode = "device_code"\n'
            "auto_interactive_login = false\n\n"
            "[gateway]\n"
            f'upstream_base_url = "{upstream.base}"\n'
            "trust_env_proxy = false\n\n"
            "[server]\n"
            'host = "127.0.0.1"\n'
            "port = 0\n"
            "publish_hkcu_env = true\n\n"
            "[server.env_exports]\n"
            'ENTRAGATE_URL = "{url}"\n'
            'OPENAI_BASE_URL = "{url}/openai/v1"\n',
            encoding="utf-8",
        )
        env = dict(os.environ, REQUESTS_CA_BUNDLE=str(ca.ca_file))
        code, _out = self.cli_run("restart", env=env)
        r.check(code == 0, f"entragate restart after the config change exits with code 0 (got {code})")
        status = self.one_running_proxy("after the restart with the new config")
        self._same_url("after the restart with the new config", port, secret)
        r.check(
            status.get("upstream_base_url") == upstream.base and status.get("authenticated") is False,
            "status reports the new upstream and that nobody is signed in",
        )

        # Sign-In.cmd runs the installed `entragate login --force`; started from the bin folder
        # with standard input closed, so that its final "pause" returns.
        code, out = self.run_logged(
            "Sign-In.cmd", ["cmd.exe", "/d", "/c", str(self.bin / "Sign-In.cmd")], cwd=self.bin, timeout=300, env=env
        )
        r.check("Signed in as: e2e-user@stand-in.test" in out, "Sign-In.cmd (entragate login --force) signs in")
        r.check("approved automatically" in out, "the device-code message of the identity provider was shown")
        r.check(idp.grants == ["urn:ietf:params:oauth:grant-type:device_code"], "one device-code grant was made")
        r.check(
            all(line.startswith(("GET /adfs/", "POST /adfs/")) for line in idp.requests),
            "everything the sign-in sent went to the configured authority",
        )
        self.signed_in = bool(idp.access_tokens)
        r.check(self.token_cache.is_file(), "the token cache was written to %LOCALAPPDATA%\\entragate\\token_cache.bin")
        cache_bytes = self.token_cache.read_bytes() if self.token_cache.is_file() else b""
        r.check(
            bool(cache_bytes) and not any(t.encode() in cache_bytes for t in idp.access_tokens),
            "the token cache does not hold the token in plain text (DPAPI-encrypted)",
        )
        code, out = self.cli_run("login", env=env)
        r.check(
            code == 0 and "Signed in as: e2e-user@stand-in.test" in out and len(idp.grants) == 1,
            "a second `entragate login` uses the cached session (no new grant)",
        )
        status = self.status_json()
        r.check(
            status.get("authenticated") is True and status.get("account") == "e2e-user@stand-in.test",
            "status --json reports the signed-in account",
        )
        code_h, body = http_request(port, "GET", f"/{secret}/_proxy/health")
        r.check(
            code_h == 200 and (body or {}).get("authenticated") is True,
            "the running proxy took over the sign-in without a restart (health reports signed in)",
        )

        for passed, what in token_injection_checks(port, secret, idp, upstream):
            r.check(passed, what)
        r.check(self.log_has_no_secret(), "proxy.log contains neither the URL secret nor any stand-in token")
        self.one_running_proxy("after the requests")
        if self.signed_in:
            self.sign_in_stand_ins = (idp, upstream, env)

    def phase_token_lifetime(self) -> None:
        """Token expiry and refresh, a refused refresh token, and a new sign-in, through the
        installed proxy that is already signed in (phase 4b), without restarting it.

        The stand-in identity provider issues access tokens that the sign-in library caches
        for 20 seconds (it treats a token with less than 5 minutes left as expired), then
        refuses the refresh tokens it has issued. ``auto_interactive_login`` is false.
        """
        from stand_ins import token_lifetime_checks

        r = self.report
        r.section("4c. Token expiry and refresh, a refused refresh token, sign-in again (installed proxy)")
        before = self.current_url()
        if not r.check(
            self.sign_in_stand_ins is not None and before is not None, "the proxy is signed in (phase 4b)"
        ):
            return
        assert self.sign_in_stand_ins is not None and before is not None  # noqa: S101 - for the type checker
        idp, upstream, env = self.sign_in_stand_ins
        port, secret = before
        pid = self.status_json().get("pid")
        api_key = "lifetime-key-" + secrets.token_hex(8)
        r.add_secret(api_key, "<api-key>")

        def sign_in(force: bool) -> bool:
            if force:
                # Sign-In.cmd runs `entragate login --force`.
                _code, out = self.run_logged(
                    "Sign-In.cmd",
                    ["cmd.exe", "/d", "/c", str(self.bin / "Sign-In.cmd")],
                    cwd=self.bin,
                    timeout=300,
                    env=env,
                )
            else:
                _code, out = self.cli_run("login", env=env)
            return "Signed in as: e2e-user@stand-in.test" in out

        notes: list[str] = []
        results = token_lifetime_checks(
            port, secret, idp, upstream, sign_in, api_key=api_key, valid_seconds=20, notes=notes
        )
        for passed, what in results:
            r.check(passed, what)
        for text in notes:
            r.log("    note: " + text)

        status = self.one_running_proxy("after the expiry, the refusal and the new sign-in")
        r.check(status.get("pid") == pid, "the same proxy process served all of it (it was not restarted)")
        code_h, body = http_request(port, "GET", f"/{secret}/_proxy/health")
        r.check(
            code_h == 200 and (body or {}).get("authenticated") is True,
            "health reports the account as signed in again",
        )
        r.log("  proxy.log")
        lines = self.proxy_log_lines("Entra ID token acquisition failed")
        for line in lines[:3]:
            r.log("    | " + line)
        r.check(bool(lines), "proxy.log records the failed token acquisition (one line per refused request)")
        r.check(
            self.log_has_no_secret(),
            "proxy.log contains no access, refresh or ID token, device code, API key or URL secret",
        )

    def proxy_log_lines(self, needle: str) -> list[str]:
        """Redacted lines of proxy.log* that contain ``needle``."""
        found: list[str] = []
        for log in sorted(self.install_root.glob("proxy.log*")):
            with contextlib.suppress(OSError):
                text = log.read_text(encoding="utf-8", errors="replace")
                found += [self.report.redact(line.strip())[:300] for line in text.splitlines() if needle in line]
        return found

    def _same_url(self, what: str, port: int, secret: str) -> None:
        r = self.report
        now = self.current_url()
        r.check(
            now is not None and now[0] == port and sha256_text(now[1]) == sha256_text(secret),
            f"{what}: same port and same URL secret (SHA-256 compared)",
        )
        if now is not None:
            code, body = http_request(now[0], "GET", f"/{now[1]}/_proxy/health")
            r.check(code == 200 and (body or {}).get("status") == "ok", f"{what}: health endpoint answers")

    def phase_uninstall(self) -> None:
        r = self.report
        r.section("5. Uninstall (Uninstall.cmd from the installed bin folder)")
        self.save_logs("before-uninstall")
        published = self.current_url()
        port = published[0] if published else None
        if self.signed_in:
            r.check(self.token_cache.is_file(), "a real token cache is present before Uninstall (signed in in 4b)")
        uninstall_cmd = self.bin / "Uninstall.cmd"
        if not r.check(uninstall_cmd.is_file(), "Uninstall.cmd is in the installed bin folder"):
            return
        # A double-click starts the script with its own folder as the working directory.
        code, out = self.run_logged(
            "Uninstall.cmd", ["cmd.exe", "/d", "/c", str(uninstall_cmd)], cwd=self.bin, timeout=600
        )
        r.check(code == 0, f"Uninstall.cmd exits with code 0 (got {code})")
        r.check("Uninstalled entragate" in out, "Uninstall reports that it finished")
        r.check(
            "cannot be found" not in out and "cannot find" not in out.lower(),
            "Uninstall prints no 'cannot be found' error while removing its own folder",
        )
        r.check(secret_free(out, self.report), "the Uninstall output does not contain the URL secret")
        self.check_uninstalled(port)

        r.section("5b. Uninstall again from the unpacked package (nothing installed)")
        code, out = self.run_logged(
            "Uninstall.cmd, second run",
            ["cmd.exe", "/d", "/c", str(self.package / "Uninstall.cmd")],
            cwd=self.package,
            timeout=600,
        )
        r.check(code == 0, f"a second Uninstall exits with code 0 (got {code})")
        self.check_uninstalled(port)

    def check_uninstalled(self, port: int | None) -> None:
        r = self.report
        r.check(wait_until(lambda: not processes_under(self.bin), 20), "no EntraGate process is left")
        if port is not None:
            r.check(not port_listening(port), "nothing listens on the proxy's port")
        r.check(not self.bin.exists(), "the bin folder is gone")
        left = sorted(str(p.relative_to(self.install_root)) for p in self.install_root.rglob("*")) if self.install_root.exists() else []
        r.check(
            not self.install_root.exists(),
            "%LOCALAPPDATA%\\entragate is gone, as the user guide says (config, URL secret, token cache and "
            f"logs included); left behind: {left if self.install_root.exists() else 'nothing'}",
        )
        raw, kind = reg_read(ENV_KEY, "Path")
        r.check(count_in_path(raw, self.bin) == 0, "the bin folder is no longer in the user Path")
        r.check(
            path_entries(raw) == self.path_seeds_kept,
            "the other Path entries (quoted, %VAR% and the ones that were there before) are intact and in order",
        )
        r.check(
            kind == self.path_kind,
            f"the Path value kind is unchanged ({kind_name(self.path_kind)}, is {kind_name(kind)})",
        )
        r.check(reg_read(RUN_KEY, RUN_VALUE)[0] is None, "the autostart entry is gone")
        r.check(reg_read(ENV_KEY, "ENTRAGATE_URL")[0] is None, "ENTRAGATE_URL is removed")
        r.check(reg_read(ENV_KEY, "OPENAI_BASE_URL")[0] is None, "the second published variable is removed")
        r.check(
            reg_read(ENV_KEY, "ENTRAGATE_PATH_REFRESH")[0] is None,
            "the helper variable used to announce the change is not left behind",
        )

    # -- driver ----------------------------------------------------------------

    def main(self) -> int:
        r = self.report
        r.log(f"EntraGate package end-to-end test, source version {self.version}")
        phases = (
            self.phase_package,
            self.phase_prepare,
            self.phase_first_setup,
            self.phase_second_setup,
            self.phase_commands,
            self.phase_token_injection,
            self.phase_token_lifetime,
            self.phase_uninstall,
        )
        try:
            for phase in phases:
                try:
                    phase()
                except Exception as exc:
                    self.learn_secrets()
                    r.check(False, f"{phase.__name__} stopped with {type(exc).__name__}: {exc}")
            r.section("Upstream")
            r.check(
                self.upstream.hits == self.upstream_self_tests,
                f"the stand-in upstream saw nothing but the test's own {self.upstream_self_tests} self-test "
                f"request(s) (saw {self.upstream.hits})",
            )
        finally:
            self.save_logs("final")
            self.upstream.close()
            for close in self._closers:
                with contextlib.suppress(Exception):
                    close()
            r.section("Result")
            r.log(f"{r.passed} checks passed, {len(r.failures)} failed")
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
                print(f"FAILED: artifact {name} contained a URL secret and was deleted", flush=True)
            shutil.rmtree(self.work, ignore_errors=True)
        return 1 if r.failures or leaked else 0


def secret_free(text: str, report: Report) -> bool:
    return not any(secret in text for secret in report.secrets)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--zip", required=True, help="Path to the built entragate-windows-x64.zip")
    parser.add_argument("--artifacts", required=True, help="Folder for the redacted transcript and logs")
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("ENTRAGATE_E2E_DISPOSABLE_MACHINE") != "1":
        print(
            "Refusing to run: this test installs and uninstalls EntraGate for the current user "
            "(user PATH, user environment variables, logon autostart). It runs only inside GitHub "
            "Actions with ENTRAGATE_E2E_DISPOSABLE_MACHINE=1.",
            file=sys.stderr,
        )
        return 2
    return Scenario(args).main()


if __name__ == "__main__":
    sys.exit(main())
