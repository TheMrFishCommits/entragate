"""Configuration loading and validation for entragate."""

from __future__ import annotations

import logging
import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from entragate.win_acl import admin_control_problem
from entragate.win_env import DEFAULT_PORT_MAX, DEFAULT_PORT_MIN, get_app_data_dir

logger = logging.getLogger(__name__)

LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})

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
    port_min: int = DEFAULT_PORT_MIN
    port_max: int = DEFAULT_PORT_MAX
    strict_session_id: bool = False
    # Extra browser/webview Origin values allowed to call the proxy (see proxy._origin_allowed)
    allowed_origins: tuple[str, ...] = ()
    # Largest request body the proxy forwards, in MiB (0 = no limit)
    max_request_body_mb: int = 512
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


def machine_config_path() -> Path | None:
    """Location of the optional machine-wide config (``%PROGRAMDATA%\\entragate\\config.toml``)."""
    program_data = os.environ.get("PROGRAMDATA")
    if not program_data:
        return None
    return Path(program_data) / "entragate" / "config.toml"


def _machine_config_problem(path: Path) -> str | None:
    """Why the machine-wide config must not be trusted (None when it is admin-controlled)."""
    return admin_control_problem(path)


def untrusted_machine_config() -> tuple[Path, str] | None:
    """Return ``(path, reason)`` if a machine-wide config exists but is being ignored."""
    path = machine_config_path()
    if path is None or not path.exists():
        return None
    problem = _machine_config_problem(path)
    return (path, problem) if problem else None


def discover_config_path(explicit_path: str | Path | None = None) -> Path:
    """Resolve the config file.

    Precedence: ``--config`` -> ``ENTRAGATE_CONFIG`` -> ``%LOCALAPPDATA%\\entragate`` ->
    ``%PROGRAMDATA%\\entragate`` (only if admin-controlled) -> folder of the frozen exe.

    The config decides where the user's Entra ID token and API key are sent, so it is only
    ever read from places the current user or an administrator controls. The machine-wide
    file is skipped unless its NTFS owner and DACL show that standard users cannot modify
    or replace it, and the current working directory is never searched.
    """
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

    candidates: list[Path] = [get_app_data_dir() / "config.toml"]
    machine_path = machine_config_path()
    if machine_path is not None:
        candidates.append(machine_path)
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / "config.toml")

    skipped: list[str] = []
    for candidate in candidates:
        if not candidate.exists():
            continue
        if candidate == machine_path:
            problem = _machine_config_problem(candidate)
            if problem:
                logger.warning(
                    "Ignoring machine-wide config %s because it is not administrator-controlled (%s).",
                    candidate,
                    problem,
                )
                skipped.append(f"{candidate} (ignored: {problem})")
                continue
        return candidate

    searched = "\n  - ".join(str(c) for c in candidates)
    message = "No config.toml found. Pass --config or create one at:\n  - " + searched
    if skipped:
        message += "\nIgnored as not administrator-controlled:\n  - " + "\n  - ".join(skipped)
    raise ConfigError(message)


def _validate_upstream_url(url: str, field_name: str) -> str:
    """Require https:// for upstreams. Plain http:// is accepted only for loopback targets
    (local development and tests), because the request carries the user's Entra ID token.
    """
    cleaned = url.strip().rstrip("/")
    try:
        parsed = urlparse(cleaned)
        _port = parsed.port  # raises ValueError for a non-numeric or out-of-range port
        valid = (
            parsed.scheme in ("http", "https")
            and bool(parsed.netloc)
            and bool(parsed.hostname)
            and not any(ch.isspace() or ord(ch) < 0x20 for ch in cleaned)
        )
    except ValueError:
        valid = False
    if not valid or parsed.hostname is None:
        raise ConfigError(f"{field_name} must be a valid https URL, got: {url!r}")
    if parsed.scheme == "http" and parsed.hostname.lower() not in LOOPBACK_HOSTNAMES:
        raise ConfigError(
            f"{field_name} must use https:// (plain http:// would send the Entra ID token "
            f"and API key unencrypted), got: {url!r}"
        )
    if parsed.username or parsed.password:
        raise ConfigError(f"{field_name} must not contain embedded credentials")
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
    upstream_base_url = _validate_upstream_url(upstream_base_raw, "gateway.upstream_base_url")

    routes_raw = gw_raw.get("routes") or {}
    routes: dict[str, str] = {}
    for prefix, target in routes_raw.items():
        norm_prefix = "/" + str(prefix).strip().strip("/")
        if norm_prefix == "/":
            raise ConfigError("gateway.routes cannot use '/' (use gateway.upstream_base_url instead)")
        routes[norm_prefix] = _validate_upstream_url(str(target), f"gateway.routes[{prefix!r}]")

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
    port_min = int(srv_raw.get("port_min", DEFAULT_PORT_MIN))
    port_max = int(srv_raw.get("port_max", DEFAULT_PORT_MAX))
    if port != 0 and not (1024 <= port <= 65535):
        raise ConfigError(f"server.port must be 0 or in 1024..65535, got {port}")
    if port_min < 1024 or port_max > 65535 or port_min > port_max:
        raise ConfigError(f"Invalid server port range: {port_min}..{port_max}")

    env_exports_raw = srv_raw.get("env_exports")
    if env_exports_raw is None:
        env_exports = {"ENTRAGATE_URL": "{url}"}
    else:
        env_exports = {str(k).strip(): str(v) for k, v in env_exports_raw.items() if str(k).strip()}
    for name, template in env_exports.items():
        try:
            template.format(url="", port=0, host="")
        except (KeyError, IndexError, ValueError) as exc:
            raise ConfigError(
                f"server.env_exports.{name}: only {{url}}, {{port}} and {{host}} may be used "
                f"in the value ({type(exc).__name__}: {exc})"
            ) from exc

    allowed_origins_raw = srv_raw.get("allowed_origins") or []
    if isinstance(allowed_origins_raw, str):
        allowed_origins_raw = [allowed_origins_raw]
    allowed_origins = tuple(
        str(o).strip().rstrip("/").lower() for o in allowed_origins_raw if str(o).strip()
    )

    max_request_body_mb = srv_raw.get("max_request_body_mb", 512)
    if (
        isinstance(max_request_body_mb, bool)
        or not isinstance(max_request_body_mb, int)
        or max_request_body_mb < 0
    ):
        raise ConfigError(
            "server.max_request_body_mb must be a whole number of MiB: 0 (no limit) or more"
        )

    server = ServerConfig(
        host=host,
        port=port,
        port_min=port_min,
        port_max=port_max,
        strict_session_id=bool(srv_raw.get("strict_session_id", False)),
        allowed_origins=allowed_origins,
        max_request_body_mb=max_request_body_mb,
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
