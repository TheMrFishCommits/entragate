"""Per-user port allocation, runtime metadata, Windows HKCU env publishing, and autostart."""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import logging
import os
import socket
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

logger = logging.getLogger(__name__)

APP_DIR_NAME = "entragate"
AUTOSTART_VALUE_NAME = "EntraGate"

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


def compute_preferred_port(user_sid: str, port_min: int = 41000, port_max: int = 49999) -> int:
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
    port_min: int = 41000,
    port_max: int = 49999,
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
    tmp = path.with_suffix(".json.tmp")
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

    _broadcast_environment_change()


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


def install_hkcu_autostart(config_path: Path | None = None) -> str:
    """Register per-user logon autostart in HKCU\\...\\Run (no admin needed).

    Supports both standalone PyInstaller EXEs (preferring windowless entragate-bg.exe)
    and standard Python environments (preferring pythonw.exe).
    """
    if sys.platform != "win32":
        raise RuntimeError("Autostart registry installation is only supported on Windows")

    import winreg

    exe = Path(sys.executable).resolve()
    if getattr(sys, "frozen", False):
        bg_exe = exe.with_name("entragate-bg.exe")
        launcher = str(bg_exe if bg_exe.exists() else exe)
        cmd_parts = [f'"{launcher}"', "serve"]
    else:
        pythonw = exe.with_name("pythonw.exe")
        launcher = str(pythonw if pythonw.exists() else exe)
        cmd_parts = [f'"{launcher}"', "-m", "entragate", "serve"]

    if config_path is not None:
        cmd_parts.extend(["--config", f'"{config_path.resolve()}"'])
    command = " ".join(cmd_parts)

    with winreg.OpenKey(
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
