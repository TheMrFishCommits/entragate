"""Tests for configuration validation, deterministic SID ports, and exclusive binding."""

from __future__ import annotations

import pytest

from entragate.config import ConfigError, parse_config_dict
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
