"""Configuration loading and validation for entragate."""

from __future__ import annotations

import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from entragate.win_env import get_app_data_dir

DEFAULT_INCOMING_API_KEY_HEADERS = (
    "Ocp-Apim-Subscription-Key",
    "api-key",
    "x-api-key",
    "x-goog-api-key",
    "Authorization",
)

DEFAULT_INCOMING_API_KEY_QUERY_PARAMS = (
    "subscription-key",
    "api-key",
    "key",
)

DEFAULT_UPSTREAM_API_KEY_HEADERS = (
    "Ocp-Apim-Subscription-Key",
    "api-key",
)


class ConfigError(ValueError):
    """Raised when configuration is missing or invalid."""


@dataclass(frozen=True)
class AzureADConfig:
    tenant_id: str
    client_id: str
    scopes: tuple[str, ...]
    authority: str
    auth_mode: str = "interactive"  # interactive | broker | device_code
    auto_interactive_login: bool = True
    login_timeout_seconds: int = 180
    login_hint: str | None = None
    token_cache_path: Path | None = None

    @property
    def resolved_token_cache_path(self) -> Path:
        if self.token_cache_path is not None:
            return self.token_cache_path
        return get_app_data_dir() / "token_cache.bin"


@dataclass(frozen=True)
class GatewayConfig:
    upstream_base_url: str
    routes: dict[str, str] = field(default_factory=dict)
    jwt_header: str = "Authorization"
    jwt_prefix: str = "Bearer "
    upstream_api_key_headers: tuple[str, ...] = DEFAULT_UPSTREAM_API_KEY_HEADERS
    incoming_api_key_headers: tuple[str, ...] = DEFAULT_INCOMING_API_KEY_HEADERS
    incoming_api_key_query_params: tuple[str, ...] = DEFAULT_INCOMING_API_KEY_QUERY_PARAMS
    require_api_key: bool = True
    extra_headers: dict[str, str] = field(default_factory=dict)
    timeout_seconds: float = 600.0
    ssl_verify: bool = True
    ssl_ca_bundle: str | None = None
    use_system_truststore: bool = True
    trust_env_proxy: bool = True


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 0  # 0 => deterministic per-user port from Windows SID
    port_min: int = 41000
    port_max: int = 49999
    strict_session_id: bool = False
    publish_hkcu_env: bool = True
    env_exports: dict[str, str] = field(
        default_factory=lambda: {"ENTRAGATE_URL": "{url}"}
    )


@dataclass(frozen=True)
class LoggingConfig:
    level: str = "INFO"
    log_file: Path | None = None

    @property
    def resolved_log_file(self) -> Path:
        if self.log_file is not None:
            return self.log_file
        return get_app_data_dir() / "proxy.log"


@dataclass(frozen=True)
class ProxyConfig:
    azure_ad: AzureADConfig
    gateway: GatewayConfig
    server: ServerConfig = field(default_factory=ServerConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    source_path: Path | None = None


def discover_config_path(explicit_path: str | Path | None = None) -> Path:
    """Resolve config file using Terminal-Server-friendly precedence."""
    candidates: list[Path] = []
    if explicit_path:
        p = Path(explicit_path).expanduser()
        if not p.exists():
            raise ConfigError(f"Config file not found: {p}")
        return p

    env_path = os.environ.get("ENTRAGATE_CONFIG")
    if env_path:
        p = Path(env_path).expanduser()
        if not p.exists():
            raise ConfigError(f"ENTRAGATE_CONFIG points to missing file: {p}")
        return p

    candidates.append(get_app_data_dir() / "config.toml")
    program_data = os.environ.get("PROGRAMDATA")
    if program_data:
        candidates.append(Path(program_data) / "entragate" / "config.toml")
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / "config.toml")
    candidates.append(Path.cwd() / "config.toml")

    for candidate in candidates:
        if candidate.exists():
            return candidate

    searched = "\n  - ".join(str(c) for c in candidates)
    raise ConfigError(
        "No config.toml found. Pass --config or create one at:\n  - " + searched
    )


def _validate_http_url(url: str, field_name: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConfigError(f"{field_name} must be a valid http(s) URL, got: {url!r}")
    return cleaned


def parse_config_dict(raw: dict[str, Any], *, source_path: Path | None = None) -> ProxyConfig:
    ad_raw = raw.get("azure_ad") or {}
    gw_raw = raw.get("gateway") or {}
    srv_raw = raw.get("server") or {}
    log_raw = raw.get("logging") or {}

    tenant_id = str(ad_raw.get("tenant_id", "")).strip()
    client_id = str(ad_raw.get("client_id", "")).strip()
    scopes_raw = ad_raw.get("scopes") or []
    if isinstance(scopes_raw, str):
        scopes = tuple(s.strip() for s in scopes_raw.split(",") if s.strip())
    else:
        scopes = tuple(str(s).strip() for s in scopes_raw if str(s).strip())

    if not tenant_id:
        raise ConfigError("azure_ad.tenant_id is required")
    if not client_id:
        raise ConfigError("azure_ad.client_id is required")
    if not scopes:
        raise ConfigError("azure_ad.scopes must contain at least one Entra ID scope")

    authority = str(
        ad_raw.get("authority") or f"https://login.microsoftonline.com/{tenant_id}"
    ).strip()
    auth_mode = str(ad_raw.get("auth_mode", "interactive")).strip().lower()
    if auth_mode not in ("interactive", "broker", "device_code"):
        raise ConfigError(
            f"azure_ad.auth_mode must be interactive, broker, or device_code; got {auth_mode!r}"
        )

    token_cache_raw = ad_raw.get("token_cache_path")
    token_cache_path = Path(os.path.expandvars(str(token_cache_raw))).expanduser() if token_cache_raw else None

    azure_ad = AzureADConfig(
        tenant_id=tenant_id,
        client_id=client_id,
        scopes=scopes,
        authority=authority,
        auth_mode=auth_mode,
        auto_interactive_login=bool(ad_raw.get("auto_interactive_login", True)),
        login_timeout_seconds=int(ad_raw.get("login_timeout_seconds", 180)),
        login_hint=(str(ad_raw["login_hint"]).strip() if ad_raw.get("login_hint") else None),
        token_cache_path=token_cache_path,
    )

    upstream_base_raw = str(gw_raw.get("upstream_base_url", "")).strip()
    if not upstream_base_raw:
        raise ConfigError("gateway.upstream_base_url is required")
    upstream_base_url = _validate_http_url(upstream_base_raw, "gateway.upstream_base_url")

    routes_raw = gw_raw.get("routes") or {}
    routes: dict[str, str] = {}
    for prefix, target in routes_raw.items():
        norm_prefix = "/" + str(prefix).strip().strip("/")
        if norm_prefix == "/":
            raise ConfigError("gateway.routes cannot use '/' (use gateway.upstream_base_url instead)")
        routes[norm_prefix] = _validate_http_url(str(target), f"gateway.routes[{prefix!r}]")

    upstream_api_key_headers = tuple(
        str(h).strip()
        for h in (gw_raw.get("upstream_api_key_headers") or DEFAULT_UPSTREAM_API_KEY_HEADERS)
        if str(h).strip()
    )
    incoming_api_key_headers = tuple(
        str(h).strip()
        for h in (gw_raw.get("incoming_api_key_headers") or DEFAULT_INCOMING_API_KEY_HEADERS)
        if str(h).strip()
    )
    raw_query_params = (
        gw_raw.get("incoming_api_key_query_params")
        if "incoming_api_key_query_params" in gw_raw
        else DEFAULT_INCOMING_API_KEY_QUERY_PARAMS
    )
    incoming_api_key_query_params = tuple(
        str(q).strip() for q in (raw_query_params or ()) if str(q).strip()
    )

    extra_headers = {
        str(k).strip(): str(v)
        for k, v in (gw_raw.get("extra_headers") or {}).items()
        if str(k).strip()
    }

    gateway = GatewayConfig(
        upstream_base_url=upstream_base_url,
        routes=routes,
        jwt_header=str(gw_raw.get("jwt_header", "Authorization")).strip(),
        jwt_prefix=str(gw_raw.get("jwt_prefix", "Bearer ")),
        upstream_api_key_headers=upstream_api_key_headers,
        incoming_api_key_headers=incoming_api_key_headers,
        incoming_api_key_query_params=incoming_api_key_query_params,
        require_api_key=bool(gw_raw.get("require_api_key", True)),
        extra_headers=extra_headers,
        timeout_seconds=float(gw_raw.get("timeout_seconds", 600.0)),
        ssl_verify=bool(gw_raw.get("ssl_verify", True)),
        ssl_ca_bundle=(
            os.path.expandvars(str(gw_raw["ssl_ca_bundle"]))
            if gw_raw.get("ssl_ca_bundle")
            else None
        ),
        use_system_truststore=bool(gw_raw.get("use_system_truststore", True)),
        trust_env_proxy=bool(gw_raw.get("trust_env_proxy", True)),
    )

    host = str(srv_raw.get("host", "127.0.0.1")).strip()
    if host != "127.0.0.1":
        raise ConfigError(
            f"server.host MUST be '127.0.0.1' for Windows TCP peer-SID isolation (got {host!r})"
        )

    port = int(srv_raw.get("port", 0))
    port_min = int(srv_raw.get("port_min", 41000))
    port_max = int(srv_raw.get("port_max", 49999))
    if port != 0 and not (1024 <= port <= 65535):
        raise ConfigError(f"server.port must be 0 or in 1024..65535, got {port}")
    if port_min < 1024 or port_max > 65535 or port_min > port_max:
        raise ConfigError(f"Invalid server port range: {port_min}..{port_max}")

    env_exports_raw = srv_raw.get("env_exports")
    if env_exports_raw is None:
        env_exports = {"ENTRAGATE_URL": "{url}"}
    else:
        env_exports = {str(k).strip(): str(v) for k, v in env_exports_raw.items() if str(k).strip()}

    server = ServerConfig(
        host=host,
        port=port,
        port_min=port_min,
        port_max=port_max,
        strict_session_id=bool(srv_raw.get("strict_session_id", False)),
        publish_hkcu_env=bool(srv_raw.get("publish_hkcu_env", True)),
        env_exports=env_exports,
    )

    log_file_raw = log_raw.get("log_file")
    log_file = Path(os.path.expandvars(str(log_file_raw))).expanduser() if log_file_raw else None
    logging_cfg = LoggingConfig(
        level=str(log_raw.get("level", "INFO")).strip().upper(),
        log_file=log_file,
    )

    return ProxyConfig(
        azure_ad=azure_ad,
        gateway=gateway,
        server=server,
        logging=logging_cfg,
        source_path=source_path,
    )


def load_config(explicit_path: str | Path | None = None) -> ProxyConfig:
    path = discover_config_path(explicit_path)
    try:
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {path}: {exc}") from exc
    return parse_config_dict(raw, source_path=path)
