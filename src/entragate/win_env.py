"""Per-user port allocation, runtime metadata, Windows HKCU env publishing, and autostart."""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import subprocess  # nosec B404
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from entragate.dpapi import DPAPIError, protect_bytes, unprotect_bytes
from entragate.logsafe import register_secret

logger = logging.getLogger(__name__)

APP_DIR_NAME = "entragate"
AUTOSTART_VALUE_NAME = "EntraGate"

# Stay below the Windows dynamic (ephemeral) port range, which starts at 49152, so that
# ordinary outbound connections cannot occupy a user's preferred port.
DEFAULT_PORT_MIN = 41000
DEFAULT_PORT_MAX = 49151

URL_AUTH_FILE_NAME = "url_secret.bin"
LAST_PORT_FILE_NAME = "last_port"
PUBLISHED_ENV_FILE_NAME = "published_env.json"
_URL_SECRET_ENTROPY = b"entragate:local-url-secret:v1"
_URL_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

HWND_BROADCAST = 0xFFFF
WM_SETTINGCHANGE = 0x001A
SMTO_ABORTIFHUNG = 0x0002


def get_app_data_dir() -> Path:
    """Return per-user local data directory (%LOCALAPPDATA%\\entragate)."""
    base = os.environ.get("LOCALAPPDATA")
    path = Path(base) / APP_DIR_NAME if base else Path.home() / f".{APP_DIR_NAME}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_runtime_file_path() -> Path:
    return get_app_data_dir() / "runtime.json"


def compute_preferred_port(
    user_sid: str, port_min: int = DEFAULT_PORT_MIN, port_max: int = DEFAULT_PORT_MAX
) -> int:
    """Compute a stable, deterministic preferred port for a Windows User SID."""
    if port_min < 1024 or port_max > 65535 or port_min > port_max:
        raise ValueError(f"Invalid port range {port_min}..{port_max}")
    span = port_max - port_min + 1
    digest = hashlib.sha256(user_sid.upper().encode("utf-8")).digest()
    offset = int.from_bytes(digest[:4], "big") % span
    return port_min + offset


def find_available_port(
    preferred_port: int,
    *,
    port_min: int = DEFAULT_PORT_MIN,
    port_max: int = DEFAULT_PORT_MAX,
    host: str = "127.0.0.1",
) -> int:
    """Try preferred_port first; if busy, scan upward (wrapping within range)."""
    span = port_max - port_min + 1
    start_offset = (preferred_port - port_min) % span

    for step in range(min(span, 500)):
        candidate = port_min + ((start_offset + step) % span)
        if _is_port_bindable(host, candidate):
            return candidate

    # Last resort: let OS assign an ephemeral port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _is_port_bindable(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        # On Windows, do NOT set SO_REUSEADDR when checking for port availability,
        # because SO_REUSEADDR allows hijacking an already-bound port!
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def get_last_port_path() -> Path:
    return get_app_data_dir() / LAST_PORT_FILE_NAME


def read_last_port(port_min: int = DEFAULT_PORT_MIN, port_max: int = DEFAULT_PORT_MAX) -> int | None:
    """Port the proxy last listened on, if it is still inside the configured range."""
    try:
        value = int(get_last_port_path().read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None
    return value if port_min <= value <= port_max else None


def write_last_port(port: int) -> None:
    path = get_last_port_path()
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    with contextlib.suppress(OSError):
        tmp.write_text(str(int(port)), encoding="ascii")
        os.replace(tmp, path)


def resolve_first_choice_port(
    user_sid: str, port_min: int = DEFAULT_PORT_MIN, port_max: int = DEFAULT_PORT_MAX
) -> int:
    """Port to try first: the one used last time, otherwise the SID-derived default.

    Remembering the last port keeps a user's URL stable even after their SID-derived port
    turned out to be taken once (two users can hash to the same port).
    """
    last = read_last_port(port_min, port_max)
    return last if last is not None else compute_preferred_port(user_sid, port_min, port_max)


def get_url_secret_path() -> Path:
    return get_app_data_dir() / URL_AUTH_FILE_NAME


class UrlSecretError(RuntimeError):
    """The stored URL secret exists but cannot be read (wrong user, damaged file...)."""


def _read_url_secret(path: Path) -> str | None:
    """Return the stored secret, or None if there is no usable one.

    A file that exists but cannot be *opened* right now (locked by another process, access
    denied) is not the same as a damaged one: that raises ``UrlSecretError`` so that no
    caller, not even ``serve``, replaces a secret a running proxy may be using.
    """
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise UrlSecretError(
            f"Your stored private URL secret ({path}) could not be opened ({type(exc).__name__}). "
            "Try again in a moment."
        ) from exc
    try:
        if not raw:
            return None
        plaintext = unprotect_bytes(raw, entropy=_URL_SECRET_ENTROPY) if sys.platform == "win32" else raw
        value = plaintext.decode("ascii")
    except (DPAPIError, UnicodeDecodeError):
        return None
    if not _URL_SECRET_RE.fullmatch(value):
        return None
    register_secret(value)
    return value


def _new_secret_file(path: Path) -> tuple[str, Path]:
    """Write a fresh secret to a uniquely named temp file next to ``path``."""
    value = secrets.token_urlsafe(32)
    register_secret(value)
    payload = value.encode("ascii")
    data = (
        protect_bytes(payload, entropy=_URL_SECRET_ENTROPY, description="entragate local URL secret")
        if sys.platform == "win32"
        else payload
    )
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    tmp.write_bytes(data)
    return value, tmp


def load_or_create_url_secret(*, repair: bool = False) -> str:
    """Return this user's private URL secret, creating it on first use.

    The secret is the first path segment of the proxy URL (``http://127.0.0.1:<port>/<secret>``).
    It is what actually authorises a local caller: the loopback port is reachable by every
    user on a shared host, and the TCP owner-PID lookup alone is not a strong identity proof.
    It is stored DPAPI-encrypted under ``%LOCALAPPDATA%`` and stays stable across restarts so
    that already-open terminals keep working.

    A missing file is created (atomically: if two processes race, both end up with the same
    secret). A file that exists but cannot be read is only replaced when ``repair`` is true,
    which only ``serve`` passes; read-only commands raise ``UrlSecretError`` instead, so that
    ``status`` or ``env`` can never silently invalidate the secret a running proxy is using.
    """
    path = get_url_secret_path()
    existing = _read_url_secret(path)
    if existing:
        return existing

    if not path.exists():
        value, tmp = _new_secret_file(path)
        try:
            # os.rename never overwrites on Windows, so this is an atomic create-if-absent.
            if sys.platform == "win32":
                os.rename(tmp, path)
            else:  # pragma: no cover - Windows-only product; keeps the test suite portable
                os.link(tmp, path)
                tmp.unlink()
            return value
        except FileExistsError:
            with contextlib.suppress(OSError):
                tmp.unlink()
            existing = _read_url_secret(path)
            if existing:
                return existing

    if repair:
        logger.warning(
            "The stored private URL secret could not be read and has been replaced. Harnesses "
            "using the old URL must be restarted (or given the new URL from `entragate env`)."
        )
        return replace_url_secret()
    raise UrlSecretError(
        f"Your stored private URL secret ({path}) cannot be read. Run `entragate rotate-secret` "
        "to create a new one, then restart your harnesses."
    )


def replace_url_secret() -> str:
    """Generate, store and return a brand-new URL secret (the previous one stops being valid
    for any proxy started afterwards)."""
    path = get_url_secret_path()
    value, tmp = _new_secret_file(path)
    try:
        os.replace(tmp, path)
    except OSError:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return value


def build_proxy_url(host: str, port: int, url_secret: str) -> str:
    return f"http://{host}:{port}/{url_secret}"


@dataclass(frozen=True)
class RuntimeInfo:
    url: str
    host: str
    port: int
    pid: int
    user_sid: str
    started_at: str
    routes: dict[str, str]


def write_runtime_info(info: RuntimeInfo) -> Path:
    path = get_runtime_file_path()
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    payload = {
        "url": info.url,
        "host": info.host,
        "port": info.port,
        "pid": info.pid,
        "user_sid": info.user_sid,
        "started_at": info.started_at,
        "routes": info.routes,
    }
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    return path


def read_runtime_info() -> RuntimeInfo | None:
    path = get_runtime_file_path()
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return RuntimeInfo(
            url=data["url"],
            host=data["host"],
            port=int(data["port"]),
            pid=int(data["pid"]),
            user_sid=data["user_sid"],
            started_at=data["started_at"],
            routes=dict(data.get("routes", {})),
        )
    except Exception:
        return None


def remove_runtime_info_if_owned(expected_pid: int) -> None:
    info = read_runtime_info()
    if info and info.pid == expected_pid:
        with contextlib.suppress(OSError):
            get_runtime_file_path().unlink(missing_ok=True)


def now_iso_utc() -> str:
    return datetime.now(UTC).isoformat()


def set_hkcu_env_vars(env_map: dict[str, str]) -> None:
    """Persist per-user environment variables in HKCU\\Environment (no admin needed)
    and broadcast WM_SETTINGCHANGE so new shells/apps pick them up immediately.
    """
    if sys.platform != "win32" or not env_map:
        return

    import winreg

    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Environment",
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        for name, value in env_map.items():
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)

    _record_published_env(env_map)
    _broadcast_environment_change()


def _published_env_path() -> Path:
    return get_app_data_dir() / PUBLISHED_ENV_FILE_NAME


def _record_published_env(env_map: dict[str, str]) -> None:
    """Remember what was published so uninstall can remove exactly that and nothing else."""
    path = _published_env_path()
    known: dict[str, str] = {}
    with contextlib.suppress(OSError, ValueError):
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            known = {str(k): str(v) for k, v in loaded.items()}
    known.update(env_map)
    with contextlib.suppress(OSError):
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(known, indent=2), encoding="utf-8")
        os.replace(tmp, path)


def remove_published_hkcu_env_vars() -> list[str]:
    """Delete the HKCU\\Environment values this tool wrote, unless the user changed them since.

    Returns the names that were removed.
    """
    path = _published_env_path()
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if sys.platform != "win32" or not isinstance(loaded, dict):
        return []

    import winreg

    removed: list[str] = []
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE
    ) as key:
        for name, published in loaded.items():
            try:
                current, _kind = winreg.QueryValueEx(key, str(name))
            except OSError:
                continue
            if current == published:
                with contextlib.suppress(OSError):
                    winreg.DeleteValue(key, str(name))
                    removed.append(str(name))
    with contextlib.suppress(OSError):
        path.unlink()
    if removed:
        _broadcast_environment_change()
    return removed


def _broadcast_environment_change() -> None:
    if sys.platform != "win32":
        return
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        result = ctypes.c_size_t(0)
        user32.SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            "Environment",
            SMTO_ABORTIFHUNG,
            2000,
            ctypes.byref(result),
        )
    except Exception as exc:
        logger.debug("WM_SETTINGCHANGE broadcast skipped: %s", exc)


def background_serve_command(config_path: Path | None = None) -> list[str]:
    """Command line that runs ``serve`` without a console window.

    Standalone builds use the windowless ``entragate-bg.exe`` next to the running
    executable; source installs use ``pythonw.exe -m entragate``.
    """
    exe = Path(sys.executable).resolve()
    if getattr(sys, "frozen", False):
        bg_exe = exe.with_name("entragate-bg.exe")
        parts = [str(bg_exe if bg_exe.exists() else exe), "serve"]
    else:
        pythonw = exe.with_name("pythonw.exe")
        parts = [str(pythonw if pythonw.exists() else exe), "-m", "entragate", "serve"]
    if config_path is not None:
        parts.extend(["--config", str(config_path.resolve())])
    return parts


def start_background_proxy(config_path: Path | None = None) -> None:
    """Launch ``serve`` detached from this console (it keeps running after the CLI exits)."""
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    # Fixed argv built from our own executable path; no shell, no user-controlled input.
    subprocess.Popen(  # noqa: S603  # nosec B603
        background_serve_command(config_path),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
        close_fds=True,
    )


def install_hkcu_autostart(config_path: Path | None = None) -> str:
    """Register per-user logon autostart in HKCU\\...\\Run (no admin needed).

    Supports both standalone PyInstaller EXEs (preferring windowless entragate-bg.exe)
    and standard Python environments (preferring pythonw.exe).
    """
    if sys.platform != "win32":
        raise RuntimeError("Autostart registry installation is only supported on Windows")

    import winreg

    command = subprocess.list2cmdline(background_serve_command(config_path))

    # CreateKeyEx, not OpenKey: an account that has never signed in interactively (or a
    # trimmed profile) has no Run key yet, and opening it would fail with "file not found".
    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        winreg.SetValueEx(key, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, command)

    return command


def uninstall_hkcu_autostart() -> bool:
    """Remove per-user logon autostart entry from HKCU\\...\\Run."""
    if sys.platform != "win32":
        raise RuntimeError("Autostart registry removal is only supported on Windows")

    import winreg

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
        return True
    except FileNotFoundError:
        return False
