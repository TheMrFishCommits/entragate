"""End-to-end test of an upgrade: Setup of an older release, then Setup of this one over it.

FOR DISPOSABLE CI MACHINES ONLY. Like ``package_setup_e2e.py`` this runs the real
installers of built packages for the current account and refuses to run unless it is
inside GitHub Actions and ENTRAGATE_E2E_DISPOSABLE_MACHINE=1 is set.

Both packages are run the way Setup.cmd runs them, with the installer's own -SkipLogin
switch (no tenant). The older package's proxy is still running when the new Setup starts,
as it would be for a user who simply runs the new Setup.cmd. Which version is running is
read from the proxy itself (its instance proof, which also proves that it holds the URL
secret), not from the command line.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import winreg
from pathlib import Path

from package_setup_e2e import (
    ENV_KEY,
    INSTALLED_FILES,
    RUN_KEY,
    RUN_VALUE,
    URL_RE,
    Report,
    Upstream,
    count_in_path,
    http_request,
    path_entries,
    port_listening,
    processes_under,
    proxy_roots,
    reg_read,
    run,
    secret_free,
    sha256_text,
    wait_until,
)

PROOF_CONTEXT = b"entragate:instance-proof:v2:"  # instance._PROOF_CONTEXT, unchanged since 0.3.0


class UpgradeScenario:
    def __init__(self, args: argparse.Namespace) -> None:
        self.repo = Path(__file__).resolve().parents[2]
        self.old_zip = Path(args.old_zip).resolve()
        self.new_zip = Path(args.new_zip).resolve()
        self.old_version = args.old_version
        self.artifacts = Path(args.artifacts).resolve()
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.report = Report(self.artifacts / "upgrade-transcript.txt")
        self.work = Path(tempfile.mkdtemp(prefix="entragate-upgrade-"))
        self.old_pkg = self.work / "old"
        self.new_pkg = self.work / "new"
        self.install_root = Path(os.environ["LOCALAPPDATA"]) / "entragate"
        self.bin = self.install_root / "bin"
        self.cli = self.bin / "entragate.exe"
        self.user_config = self.install_root / "config.toml"
        self.upstream = Upstream()
        self.version = self._source_version()
        self.path_before: list[str] = []
        self.created_run_key = False

    def _source_version(self) -> str:
        text = (self.repo / "src" / "entragate" / "__init__.py").read_text(encoding="utf-8")
        match = re.search(r'__version__\s*=\s*"([^"]+)"', text)
        if not match:
            raise RuntimeError("could not read __version__")
        return match.group(1)

    def current_url(self) -> tuple[int, str] | None:
        value, _kind = reg_read(ENV_KEY, "ENTRAGATE_URL")
        match = URL_RE.match(value or "")
        if not match:
            return None
        self.report.add_secret(match.group(2))
        return int(match.group(1)), match.group(2)

    def run_logged(self, title: str, cmd: list[str], *, cwd: Path | None = None) -> tuple[int | None, str]:
        code, out = run(cmd, cwd=cwd, timeout=600)
        self.current_url()
        self.report.log(f"--- {title}: exit code {'TIMEOUT' if code is None else code}")
        for line in out.splitlines():
            self.report.log("    | " + line)
        return code, out

    def setup(self, package: Path, title: str) -> tuple[int | None, str]:
        return self.run_logged(
            title,
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(package / "install-user.ps1"),
                "-SkipLogin",
            ],
            cwd=package,
        )

    def proof(self, port: int, secret: str) -> dict[str, object] | None:
        """The running proxy's instance proof, if it verifies with ``secret``."""
        nonce = secrets.token_urlsafe(24)
        status, body = http_request(port, "GET", f"/_entragate/proof?nonce={nonce}")
        expected = hmac.new(
            secret.encode("ascii"), PROOF_CONTEXT + str(port).encode("ascii") + b":" + nonce.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if status != 200 or not body or not hmac.compare_digest(str(body.get("proof") or ""), expected):
            return None
        return body

    def one_proxy(self, what: str) -> set[int]:
        r = self.report
        procs = processes_under(self.bin)
        roots = proxy_roots(procs)
        r.log(f"    processes under bin: {[(p['Name'], p['ProcessId'], p['ParentProcessId']) for p in procs]}")
        r.check(
            len(roots) == 1 and 1 <= len(procs) <= 2,
            f"{what}: exactly one proxy process (launcher and its child at most), found {len(procs)}",
        )
        return {int(str(p["ProcessId"])) for p in procs}

    def expand(self, label: str, zip_path: Path, target: Path) -> bool:
        sha_file = Path(str(zip_path) + ".sha256")
        recorded = sha_file.read_text(encoding="ascii").split() if sha_file.is_file() else []
        actual = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        self.report.check(
            len(recorded) == 2 and recorded[0].lower() == actual, f"{label} package: the zip matches its .sha256"
        )
        code, _out = self.run_logged(
            f"Expand-Archive {label} package",
            ["powershell.exe", "-NoProfile", "-Command", f"Expand-Archive -LiteralPath '{zip_path}' -DestinationPath '{target}'"],
        )
        return code == 0

    def config_text(self, marker: str) -> str:
        return (
            f"# {marker}\n"
            "[azure_ad]\n"
            'tenant_id = "00000000-0000-0000-0000-000000000000"\n'
            'client_id = "11111111-1111-1111-1111-111111111111"\n'
            'scopes = ["api://22222222-2222-2222-2222-222222222222/.default"]\n'
            "auto_interactive_login = false\n\n"
            "[gateway]\n"
            f'upstream_base_url = "http://127.0.0.1:{self.upstream.port}"\n'
            "trust_env_proxy = false\n"
        )

    # -- phases ----------------------------------------------------------------

    def phase_old(self) -> tuple[int, str, set[int]] | None:
        r = self.report
        r.section(f"1. Setup of the older release {self.old_version}")
        r.check(not self.install_root.exists(), "nothing is installed yet")
        if not (self.expand(self.old_version, self.old_zip, self.old_pkg) and self.expand(self.version, self.new_zip, self.new_pkg)):
            r.check(False, "both packages unpack")
            return None
        (self.old_pkg / "config.toml").write_text(self.config_text("config of the older package"), encoding="utf-8")
        (self.new_pkg / "config.toml").write_text(self.config_text("config of the NEW package (must not be used)"), encoding="utf-8")
        self.path_before = path_entries(reg_read(ENV_KEY, "Path")[0])

        # 0.3.0 cannot register autostart for an account without a Run key (fixed in 0.3.1).
        # Every account that has signed in interactively has that key, this runner's does not.
        try:
            winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY).Close()
        except FileNotFoundError:
            winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY).Close()
            self.created_run_key = True
            r.log("    note: created the empty HKCU Run key first, as every interactively used account has it")
        if not self.created_run_key:
            r.log("    the account already has an HKCU Run key (needed by 0.3.0)")

        code, out = self.setup(self.old_pkg, f"Setup {self.old_version}")
        r.check(code == 0 and "Done!" in out, f"Setup of {self.old_version} exits with code 0 and Done! (got {code})")
        url = self.current_url()
        if not r.check(url is not None, f"{self.old_version} publishes ENTRAGATE_URL"):
            return None
        assert url is not None  # noqa: S101 - for the type checker
        port, secret = url
        pids = self.one_proxy(f"after Setup {self.old_version}")
        proof = self.proof(port, secret)
        r.check(proof is not None, "the running proxy proves it holds the published URL secret")
        r.check(
            (proof or {}).get("version") == self.old_version,
            f"the running proxy reports version {self.old_version} (got {(proof or {}).get('version')})",
        )
        r.check(count_in_path(reg_read(ENV_KEY, "Path")[0], self.bin) == 1, "the user Path contains the bin folder once")
        return port, secret, pids

    def phase_new(self, port: int, secret: str, old_pids: set[int]) -> None:
        r = self.report
        r.section(f"2. Setup of this version ({self.version}) over the running {self.old_version}")
        config_before = self.user_config.read_bytes()
        r.check(b"config of the older package" in config_before, "the user config is the one the older Setup installed")
        code, out = self.setup(self.new_pkg, f"Setup {self.version}")
        r.check(code == 0 and "Done!" in out, f"the new Setup exits with code 0 and Done! (got {code})")
        r.check("Using existing config" in out, "the new Setup says it uses the existing config")
        r.check(self.user_config.read_bytes() == config_before, "the user's config.toml is unchanged (the new package's was not used)")
        r.check(secret_free(out, r), "the Setup output does not contain the URL secret")

        missing = [f for f in INSTALLED_FILES if not (self.bin / f).is_file()]
        same = not missing and all(
            hashlib.sha256((self.bin / f).read_bytes()).digest() == hashlib.sha256((self.new_pkg / f).read_bytes()).digest()
            for f in INSTALLED_FILES
        )
        r.check(same, f"the installed files are now the new package's (missing: {missing})")

        new_pids = self.one_proxy("after the upgrade")
        r.check(not (old_pids & new_pids), f"the {self.old_version} proxy processes are gone")
        after = self.current_url()
        r.check(after is not None and after[0] == port, "the port is unchanged")
        r.check(
            after is not None and sha256_text(after[1]) == sha256_text(secret),
            "the URL secret is unchanged (SHA-256 of the secret compared)",
        )
        proof = self.proof(port, secret)
        r.check(proof is not None, "the new proxy proves it holds the same URL secret")
        r.check(
            (proof or {}).get("version") == self.version,
            f"the running proxy reports the new version {self.version} (got {(proof or {}).get('version')})",
        )
        r.check((proof or {}).get("pid") in new_pids, "the proof comes from one of the new processes")
        status, body = http_request(port, "GET", f"/{secret}/_proxy/health")
        r.check(status == 200 and (body or {}).get("status") == "ok", "the old URL still works with the new proxy (health 200)")
        code, text = self.run_logged("entragate status", [str(self.cli), "status"])
        r.check(code == 0 and f"entragate v{self.version}" in text and "Proxy Running:  YES" in text, "entragate status shows the new version, running")

        raw = reg_read(ENV_KEY, "Path")[0]
        r.check(count_in_path(raw, self.bin) == 1, "the user Path contains the bin folder exactly once")
        r.check(path_entries(raw) == [*self.path_before, str(self.bin)], "no other Path entry changed")
        command, kind = reg_read(RUN_KEY, RUN_VALUE)
        r.check(
            command == subprocess.list2cmdline([str(self.bin / "entragate-bg.exe"), "serve"]) and kind == winreg.REG_SZ,
            "the autostart entry starts the installed entragate-bg.exe",
        )

    def phase_uninstall(self, port: int | None) -> None:
        r = self.report
        r.section("3. Uninstall (this version's Uninstall.cmd)")
        code, out = self.run_logged(
            "Uninstall.cmd", ["cmd.exe", "/d", "/c", str(self.bin / "Uninstall.cmd")], cwd=self.bin
        )
        r.check(code == 0 and "Uninstalled entragate" in out, f"Uninstall exits with code 0 (got {code})")
        r.check(wait_until(lambda: not processes_under(self.bin), 20), "no EntraGate process is left")
        if port is not None:
            r.check(not port_listening(port), "nothing listens on the port")
        r.check(not self.install_root.exists(), "%LOCALAPPDATA%\\entragate is gone")
        r.check(path_entries(reg_read(ENV_KEY, "Path")[0]) == self.path_before, "the user Path is as before")
        r.check(reg_read(RUN_KEY, RUN_VALUE)[0] is None, "the autostart entry is gone")
        r.check(reg_read(ENV_KEY, "ENTRAGATE_URL")[0] is None, "ENTRAGATE_URL is removed")

    def main(self) -> int:
        r = self.report
        r.log(f"EntraGate upgrade end-to-end test: {self.old_version} -> {self.version}")
        port: int | None = None
        try:
            try:
                started = self.phase_old()
                if started is not None:
                    port, secret, pids = started
                    self.phase_new(port, secret, pids)
            except Exception as exc:
                r.check(False, f"the upgrade stopped with {type(exc).__name__}: {exc}")
            try:
                self.phase_uninstall(port)
            except Exception as exc:
                r.check(False, f"Uninstall stopped with {type(exc).__name__}: {exc}")
            r.check(self.upstream.hits == 0, "nothing reached the stand-in upstream")
        finally:
            for log in sorted(self.install_root.glob("proxy.log*")):
                (self.artifacts / f"upgrade-{log.name}.txt").write_text(
                    r.redact(log.read_text(encoding="utf-8", errors="replace")), encoding="utf-8"
                )
            self.upstream.close()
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--old-zip", required=True, help="entragate-windows-x64.zip of the older release")
    parser.add_argument("--old-version", required=True, help="the version the older release reports")
    parser.add_argument("--new-zip", required=True, help="entragate-windows-x64.zip of this version")
    parser.add_argument("--artifacts", required=True, help="Folder for the redacted transcript and logs")
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("ENTRAGATE_E2E_DISPOSABLE_MACHINE") != "1":
        print(
            "Refusing to run: this test installs and uninstalls EntraGate for the current user. "
            "It runs only inside GitHub Actions with ENTRAGATE_E2E_DISPOSABLE_MACHINE=1.",
            file=sys.stderr,
        )
        return 2
    return UpgradeScenario(args).main()


if __name__ == "__main__":
    sys.exit(main())
