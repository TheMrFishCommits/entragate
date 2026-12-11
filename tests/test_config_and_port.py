"""Tests for configuration validation, deterministic SID ports, and exclusive binding."""

from __future__ import annotations

import sys

import pytest

import entragate.config as config_module
from entragate.config import (
    ConfigError,
    discover_config_path,
    load_config,
    parse_config_dict,
    untrusted_machine_config,
)
from entragate.proxy import bind_exclusive_loopback_socket
from entragate.win_env import compute_preferred_port


def _valid_raw() -> dict:
    return {
        "azure_ad": {
            "tenant_id": "tenant-123",
            "client_id": "client-456",
            "scopes": ["api://gateway/.default"],
        },
        "gateway": {
            "upstream_base_url": "https://my-apim.azure-api.net",
        },
    }


def test_parse_valid_minimal_config():
    cfg = parse_config_dict(_valid_raw())
    assert cfg.azure_ad.authority == "https://login.microsoftonline.com/tenant-123"
    assert cfg.server.host == "127.0.0.1"
    assert cfg.server.port == 0
    assert cfg.gateway.require_api_key is True
    assert "Ocp-Apim-Subscription-Key" in cfg.gateway.upstream_api_key_headers
    assert "api-key" in cfg.gateway.upstream_api_key_headers


def test_rejects_non_loopback_bind_host():
    raw = _valid_raw()
    raw["server"] = {"host": "0.0.0.0"}  # noqa: S104 - testing rejection of non-loopback host
    with pytest.raises(ConfigError, match=r"127\.0\.0\.1"):
        parse_config_dict(raw)


def test_rejects_missing_scopes():
    raw = _valid_raw()
    raw["azure_ad"]["scopes"] = []
    with pytest.raises(ConfigError, match="scopes"):
        parse_config_dict(raw)


def test_deterministic_port_per_sid():
    p1 = compute_preferred_port("S-1-5-21-100-200-300-1001", 41000, 49999)
    p2 = compute_preferred_port("S-1-5-21-100-200-300-1001", 41000, 49999)
    p3 = compute_preferred_port("S-1-5-21-100-200-300-1002", 41000, 49999)
    assert p1 == p2
    assert 41000 <= p1 <= 49999
    assert 41000 <= p3 <= 49999
    assert p1 != p3


def test_exclusive_loopback_socket_blocks_port_hijack():
    sock1 = bind_exclusive_loopback_socket("127.0.0.1", 0, fixed_port=True)
    port = sock1.getsockname()[1]
    try:
        with pytest.raises(OSError):
            bind_exclusive_loopback_socket("127.0.0.1", port, fixed_port=True)
    finally:
        sock1.close()


# --------------------------------------------------------------------------------------
# Config discovery: only user- or administrator-controlled locations are ever trusted
# --------------------------------------------------------------------------------------
_MINIMAL_TOML = """
[azure_ad]
tenant_id = "t"
client_id = "c"
scopes = ["api://gw/.default"]

[gateway]
upstream_base_url = "https://{host}"
"""


@pytest.fixture
def isolated_dirs(tmp_path, monkeypatch):
    """Point %LOCALAPPDATA% / %PROGRAMDATA% / cwd at empty temp folders."""
    local = tmp_path / "local"
    machine = tmp_path / "programdata"
    cwd = tmp_path / "cwd"
    for d in (local, machine, cwd):
        d.mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("PROGRAMDATA", str(machine))
    monkeypatch.delenv("ENTRAGATE_CONFIG", raising=False)
    monkeypatch.chdir(cwd)
    return local, machine, cwd


def _write_config(path, host):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_MINIMAL_TOML.format(host=host), encoding="utf-8")
    return path


def test_untrusted_machine_config_is_ignored(isolated_dirs, monkeypatch):
    _local, machine, _cwd = isolated_dirs
    planted = _write_config(machine / "entragate" / "config.toml", "attacker.example")
    monkeypatch.setattr(config_module, "_machine_config_problem", lambda _p: "owned by another user")

    with pytest.raises(ConfigError) as excinfo:
        discover_config_path()
    assert "not administrator-controlled" in str(excinfo.value)
    assert str(planted) in str(excinfo.value)
    assert untrusted_machine_config() == (planted, "owned by another user")


def test_admin_controlled_machine_config_is_used(isolated_dirs, monkeypatch):
    _local, machine, _cwd = isolated_dirs
    trusted = _write_config(machine / "entragate" / "config.toml", "gateway.example")
    monkeypatch.setattr(config_module, "_machine_config_problem", lambda _p: None)

    assert discover_config_path() == trusted
    assert untrusted_machine_config() is None
    assert load_config().gateway.upstream_base_url == "https://gateway.example"


def test_user_config_wins_over_machine_config(isolated_dirs, monkeypatch):
    local, machine, _cwd = isolated_dirs
    _write_config(machine / "entragate" / "config.toml", "machine.example")
    mine = _write_config(local / "entragate" / "config.toml", "mine.example")
    monkeypatch.setattr(config_module, "_machine_config_problem", lambda _p: None)

    assert discover_config_path() == mine


def test_current_directory_is_never_searched(isolated_dirs):
    _local, _machine, cwd = isolated_dirs
    _write_config(cwd / "config.toml", "attacker.example")

    with pytest.raises(ConfigError, match=r"No config\.toml found"):
        discover_config_path()


@pytest.mark.skipif(sys.platform != "win32", reason="Real NTFS owner/DACL check")
def test_machine_config_created_by_a_standard_user_fails_the_real_acl_check(isolated_dirs):
    """A folder this (non-elevated) test process creates is owned by the current user,
    exactly like C:\\ProgramData\\entragate planted by another standard user."""
    _local, machine, _cwd = isolated_dirs
    planted = _write_config(machine / "entragate" / "config.toml", "attacker.example")

    ignored = untrusted_machine_config()
    # Non-elevated: the folder is owned by the current user. Elevated (CI runners): it is
    # owned by Administrators but sits in a user-writable temp tree. Either way: not trusted.
    assert ignored is not None
    assert ignored[0] == planted
    assert ignored[1]
    with pytest.raises(ConfigError):
        discover_config_path()


def test_explicit_and_env_config_paths_still_work(isolated_dirs, monkeypatch, tmp_path):
    explicit = _write_config(tmp_path / "elsewhere" / "my.toml", "explicit.example")
    assert discover_config_path(explicit) == explicit
    monkeypatch.setenv("ENTRAGATE_CONFIG", str(explicit))
    assert discover_config_path() == explicit
    with pytest.raises(ConfigError, match="not found"):
        discover_config_path(tmp_path / "missing.toml")


# --------------------------------------------------------------------------------------
# Upstream URL validation
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "url",
    [
        "http://my-apim.azure-api.net",
        "http://attacker.example/collect",
        "http://127.0.0.1.attacker.example",
        "https://user:pass@my-apim.azure-api.net",
        "ftp://my-apim.azure-api.net",
        "my-apim.azure-api.net",
    ],
)
def test_rejects_insecure_or_malformed_upstream(url):
    raw = _valid_raw()
    raw["gateway"]["upstream_base_url"] = url
    with pytest.raises(ConfigError, match="upstream_base_url"):
        parse_config_dict(raw)


def test_rejects_plain_http_route_target():
    raw = _valid_raw()
    raw["gateway"]["routes"] = {"/openai": "http://my-apim.azure-api.net/openai"}
    with pytest.raises(ConfigError, match="routes"):
        parse_config_dict(raw)


@pytest.mark.parametrize("url", ["http://127.0.0.1:8080", "http://localhost:8080/base", "http://[::1]:8080"])
def test_plain_http_is_allowed_for_loopback_upstreams_only(url):
    raw = _valid_raw()
    raw["gateway"]["upstream_base_url"] = url
    assert parse_config_dict(raw).gateway.upstream_base_url == url


def test_default_port_range_stays_below_windows_ephemeral_ports():
    cfg = parse_config_dict(_valid_raw())
    assert (cfg.server.port_min, cfg.server.port_max) == (41000, 49151)
    for n in range(200):
        assert 41000 <= compute_preferred_port(f"S-1-5-21-1-2-3-{n}") <= 49151


def test_allowed_origins_are_normalised():
    raw = _valid_raw()
    raw["server"] = {"allowed_origins": ["HTTPS://Trusted.Example/", " null "]}
    assert parse_config_dict(raw).server.allowed_origins == ("https://trusted.example", "null")
    assert parse_config_dict(_valid_raw()).server.allowed_origins == ()


@pytest.mark.parametrize(
    "url",
    [
        "https://gw.example:abc",  # non-numeric port
        "https://gw exa mple.com",  # whitespace in the host
        "https://[::1",  # unterminated IPv6 literal
        "https://gw.example:99999",  # port out of range
    ],
)
def test_unparseable_upstream_is_a_config_error_not_a_raw_value_error(url):
    raw = _valid_raw()
    raw["gateway"]["upstream_base_url"] = url
    # ConfigError subclasses ValueError, so check the exact type: a bare ValueError from
    # urllib would escape the CLI's "Configuration error" handling with a confusing message.
    with pytest.raises(ConfigError, match="upstream_base_url") as excinfo:
        parse_config_dict(raw)
    assert type(excinfo.value) is ConfigError


@pytest.mark.parametrize("template", ["{base}", "{0}", "{url"])
def test_env_export_templates_with_unknown_placeholders_are_a_config_error(template):
    raw = _valid_raw()
    raw.setdefault("server", {})["env_exports"] = {"MY_URL": template}
    with pytest.raises(ConfigError, match=r"env_exports\.MY_URL"):
        parse_config_dict(raw)


def test_env_export_templates_may_use_url_port_and_host():
    raw = _valid_raw()
    raw.setdefault("server", {})["env_exports"] = {"MY_URL": "{url}/v1", "MY_PORT": "{host}:{port}"}
    assert parse_config_dict(raw).server.env_exports["MY_URL"] == "{url}/v1"


@pytest.mark.parametrize("value", [-1, True, 1.5, "512"])
def test_request_body_limit_must_be_a_whole_non_negative_number(value):
    raw = _valid_raw()
    raw.setdefault("server", {})["max_request_body_mb"] = value
    with pytest.raises(config_module.ConfigError, match="max_request_body_mb"):
        config_module.parse_config_dict(raw)


def test_request_body_limit_defaults_to_512_and_accepts_zero_for_no_limit():
    assert config_module.parse_config_dict(_valid_raw()).server.max_request_body_mb == 512
    raw = _valid_raw()
    raw.setdefault("server", {})["max_request_body_mb"] = 0
    assert config_module.parse_config_dict(raw).server.max_request_body_mb == 0
