"""Tests for the CLI commands the installer and users rely on."""

from __future__ import annotations

import asyncio
import json

import pytest

# Shared helpers: a proxy started through run_proxy_server, and "some other program" on a port.
from test_instance_and_lifecycle import _config as _lifecycle_config
from test_instance_and_lifecycle import _foreign_listener, _free_port, _running_proxy

import entragate.cli as cli_module
from entragate.auth import AuthStatus
from entragate.cli import main
from entragate.instance import INSTANCE_PROOF_PATH
from entragate.win_env import (
    get_url_secret_path,
    load_or_create_url_secret,
    write_last_port,
)
from entragate.win_peer_auth import ListenerOwner

_TOML = """
[azure_ad]
tenant_id = "t"
client_id = "c"
scopes = ["api://gw/.default"]

[gateway]
upstream_base_url = "https://gw.example"
"""


@pytest.fixture
def appdata(tmp_path, monkeypatch):
    local = tmp_path / "local"
    machine = tmp_path / "programdata"
    local.mkdir()
    machine.mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("PROGRAMDATA", str(machine))
    monkeypatch.delenv("ENTRAGATE_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    return local


def test_config_path_exits_3_and_prints_nothing_when_no_config(appdata, capsys):
    assert main(["config-path"]) == 3
    assert capsys.readouterr().out == ""


def test_config_path_prints_the_resolved_file(appdata, capsys):
    cfg = appdata / "entragate" / "config.toml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(_TOML, encoding="utf-8")
    assert main(["config-path"]) == 0
    assert capsys.readouterr().out.strip() == str(cfg)


def test_env_prints_a_url_that_contains_the_private_secret(appdata, capsys):
    cfg = appdata / "entragate" / "config.toml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(_TOML, encoding="utf-8")
    assert main(["env", "--shell", "sh"]) == 0
    out = capsys.readouterr().out
    secret = load_or_create_url_secret()
    assert out.startswith("export ENTRAGATE_URL='http://127.0.0.1:")
    assert out.strip().endswith(f"/{secret}'")


def test_rotate_secret_without_a_running_proxy_replaces_the_stored_secret(appdata, capsys):
    before = load_or_create_url_secret()
    assert main(["rotate-secret"]) == 0
    after = load_or_create_url_secret()
    assert after != before
    assert get_url_secret_path().exists()
    out = capsys.readouterr().out
    assert before not in out
    assert after not in out


def test_env_ignores_a_stale_runtime_file(appdata, capsys):
    """runtime.json from an older version (no secret in the URL) or from before a rotation."""
    cfg = appdata / "entragate" / "config.toml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(_TOML, encoding="utf-8")
    (appdata / "entragate" / "runtime.json").write_text(
        json.dumps(
            {
                "url": "http://127.0.0.1:43821",
                "host": "127.0.0.1",
                "port": 43821,
                "pid": 4,
                "user_sid": "S-1-5-21-1-2-3-1001",
                "started_at": "2026-01-01T00:00:00+00:00",
                "routes": {},
            }
        ),
        encoding="utf-8",
    )
    assert main(["env", "--shell", "sh"]) == 0
    out = capsys.readouterr().out.strip()
    assert out.endswith(f"/{load_or_create_url_secret()}'")
    assert out != "export ENTRAGATE_URL='http://127.0.0.1:43821'"


# --------------------------------------------------------------------------------------
# rotate-secret / status against a busy port (helpers shared with the lifecycle tests)
# --------------------------------------------------------------------------------------
_TOML_WIDE_PORTS = _TOML + """
[server]
port_min = 1024
port_max = 65535
publish_hkcu_env = false
"""


def _write_wide_port_config(appdata) -> None:
    """Config whose port range accepts any port, so ``write_last_port`` steers the usual port."""
    cfg = appdata / "entragate" / "config.toml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(_TOML_WIDE_PORTS, encoding="utf-8")


def _use_listener_owner(monkeypatch, owner: ListenerOwner) -> None:
    """Replace the CLI's WindowsPeerVerifier: fixed SID, fixed answer for the port's owner."""

    class _Verifier:
        def __init__(self, *, strict_session_id: bool = False) -> None:
            self.expected_sid = "S-1-5-21-1000-2000-3000-1001"
            self.expected_session_id = 1
            self.strict_session_id = strict_session_id

        def loopback_listener_owner(self, port: int) -> ListenerOwner:
            return owner

    monkeypatch.setattr(cli_module, "WindowsPeerVerifier", _Verifier)


@pytest.mark.parametrize(
    "owner",
    [ListenerOwner(pid=None, same_user=None), ListenerOwner(pid=123, same_user=True)],
    ids=["owner-unknown", "owner-is-me"],
)
async def test_rotate_secret_refuses_while_an_unproven_listener_may_be_my_proxy(
    appdata, capsys, monkeypatch, owner
):
    _write_wide_port_config(appdata)
    _use_listener_owner(monkeypatch, owner)
    port = _free_port()
    write_last_port(port)
    before = load_or_create_url_secret()
    seen: list[str] = []

    async with _foreign_listener(port, seen):
        # main() probes with blocking sockets; the listener runs on this event loop.
        code = await asyncio.to_thread(main, ["rotate-secret"])

    assert code == 1
    err = capsys.readouterr().err
    assert "NOT changed" in err
    assert str(port) in err
    assert load_or_create_url_secret() == before
    assert seen
    assert all(path.startswith(INSTANCE_PROOF_PATH) for path in seen)
    assert not any(before in path for path in seen)


async def test_rotate_secret_with_force_replaces_the_secret_despite_an_unproven_listener(
    appdata, capsys, monkeypatch
):
    _write_wide_port_config(appdata)
    _use_listener_owner(monkeypatch, ListenerOwner(pid=None, same_user=None))
    port = _free_port()
    write_last_port(port)
    before = load_or_create_url_secret()
    seen: list[str] = []

    async with _foreign_listener(port, seen):
        code = await asyncio.to_thread(main, ["rotate-secret", "--force"])

    assert code == 0
    after = load_or_create_url_secret()
    assert after != before
    assert not any(before in path or after in path for path in seen)
    out = capsys.readouterr().out
    assert before not in out
    assert after not in out


async def test_rotate_secret_replaces_the_secret_when_another_user_holds_the_port(
    appdata, capsys, monkeypatch
):
    _write_wide_port_config(appdata)
    _use_listener_owner(monkeypatch, ListenerOwner(pid=123, same_user=False))
    port = _free_port()
    write_last_port(port)
    before = load_or_create_url_secret()
    seen: list[str] = []

    async with _foreign_listener(port, seen):
        code = await asyncio.to_thread(main, ["rotate-secret"])

    assert code == 0
    after = load_or_create_url_secret()
    assert after != before
    assert not any(before in path or after in path for path in seen)


def _all_keys(value) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {k for v in value.values() for k in _all_keys(v)}
    if isinstance(value, list):
        return {k for v in value for k in _all_keys(v)}
    return set()


async def test_status_never_shows_the_private_url_or_secret(appdata, capsys, monkeypatch):
    class _SignedOut:
        def __init__(self, _config) -> None:
            pass

        def get_status(self) -> AuthStatus:
            return AuthStatus(authenticated=False)

    _write_wide_port_config(appdata)
    _use_listener_owner(monkeypatch, ListenerOwner(pid=None, same_user=None))
    monkeypatch.setattr(cli_module, "EntraTokenProvider", _SignedOut)
    write_last_port(_free_port())

    async with _running_proxy(_lifecycle_config()) as runtime:
        secret = load_or_create_url_secret()
        json_code = await asyncio.to_thread(main, ["status", "--json"])
        json_out = capsys.readouterr().out
        text_code = await asyncio.to_thread(main, ["status"])
        text_out = capsys.readouterr().out

    assert json_code == 0
    assert text_code == 0
    payload = json.loads(json_out)
    assert payload["running"] is True  # it found the proxy, so it had the URL to hand
    assert payload["address"] == f"http://127.0.0.1:{runtime.port}"
    assert "url" not in _all_keys(payload)
    assert secret not in json_out
    assert secret not in text_out
