"""Command-line interface for entragate."""

from __future__ import annotations

import argparse
import asyncio
import http.client
import json
import logging
import sys
from dataclasses import replace
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from entragate import __version__
from entragate.auth import AuthenticationError, EntraTokenProvider
from entragate.config import ConfigError, ProxyConfig, load_config
from entragate.proxy import run_proxy_server
from entragate.win_env import (
    compute_preferred_port,
    install_hkcu_autostart,
    read_runtime_info,
    uninstall_hkcu_autostart,
)
from entragate.win_peer_auth import WindowsPeerVerifier


def _configure_logging(config: ProxyConfig) -> None:
    level = getattr(logging, config.logging.level.upper(), logging.INFO)
    log_file = config.logging.resolved_log_file
    log_file.parent.mkdir(parents=True, exist_ok=True)

    handlers: list[logging.Handler] = [
        RotatingFileHandler(
            log_file,
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
    ]
    # pythonw.exe has sys.stderr == None
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler(sys.stderr))

    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s [%(name)s] %(message)s",
        handlers=handlers,
        force=True,
    )


def _cmd_serve(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if args.port is not None:
        config = replace(config, server=replace(config.server, port=args.port))
    if args.no_hkcu_env:
        config = replace(config, server=replace(config.server, publish_hkcu_env=False))

    _configure_logging(config)

    verifier = WindowsPeerVerifier(strict_session_id=config.server.strict_session_id)
    token_provider = EntraTokenProvider(config.azure_ad)

    if args.login_first:
        status = token_provider.login_interactive_sync(force_prompt=False)
        logging.getLogger(__name__).info(
            "Signed in to Entra ID as %s", status.username or "unknown"
        )

    try:
        asyncio.run(run_proxy_server(config, token_provider, verifier))
    except KeyboardInterrupt:
        return 0
    return 0


def _cmd_login(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    _configure_logging(config)
    provider = EntraTokenProvider(config.azure_ad)
    try:
        status = provider.login_interactive_sync(force_prompt=args.force)
    except AuthenticationError as exc:
        print(f"Login failed: {exc}", file=sys.stderr)
        return 1

    print(f"Signed in as: {status.username or 'unknown'}")
    print(f"Tenant ID:    {status.tenant_id or config.azure_ad.tenant_id}")
    print(f"Token cache:  {status.cache_path} (DPAPI encrypted for current Windows user)")
    return 0


def _cmd_logout(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    provider = EntraTokenProvider(config.azure_ad)
    provider.logout()
    print("Signed out and cleared per-user DPAPI token cache.")
    return 0


def _probe_local_health(host: str, port: int) -> dict[str, Any] | None:
    """Query local proxy /_proxy/health strictly over loopback HTTP (never arbitrary URL schemes)."""
    if host != "127.0.0.1" or not (1 <= port <= 65535):
        return None
    conn = http.client.HTTPConnection(host, port, timeout=2.0)
    try:
        conn.request("GET", "/_proxy/health")
        resp = conn.getresponse()
        if resp.status == 200:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict):
                return data
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        conn.close()
    return None


def _cmd_status(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    verifier = WindowsPeerVerifier(strict_session_id=config.server.strict_session_id)
    provider = EntraTokenProvider(config.azure_ad)
    auth_status = provider.get_status()
    runtime = read_runtime_info()

    preferred_port = (
        config.server.port
        if config.server.port != 0
        else compute_preferred_port(
            verifier.expected_sid, config.server.port_min, config.server.port_max
        )
    )
    live_health = _probe_local_health(runtime.host, runtime.port) if runtime else None

    payload = {
        "version": __version__,
        "config_path": str(config.source_path) if config.source_path else None,
        "user_sid": verifier.expected_sid,
        "session_id": verifier.expected_session_id,
        "preferred_port": preferred_port,
        "running": live_health is not None,
        "url": runtime.url if live_health and runtime else None,
        "pid": runtime.pid if live_health and runtime else None,
        "authenticated": auth_status.authenticated,
        "account": auth_status.username,
        "tenant_id": auth_status.tenant_id,
        "upstream_base_url": config.gateway.upstream_base_url,
    }

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    running_str = f"YES ({payload['url']}, PID {payload['pid']})" if payload["running"] else "NO"
    auth_str = (
        f"Signed in as {payload['account'] or 'unknown'}"
        if payload["authenticated"]
        else "Not signed in"
    )
    print(f"entragate v{__version__}")
    print(f"  Config:         {payload['config_path']}")
    print(f"  Windows SID:    {payload['user_sid']} (Session {payload['session_id']})")
    print(f"  Preferred Port: {payload['preferred_port']}")
    print(f"  Proxy Running:  {running_str}")
    print(f"  Microsoft Auth: {auth_str}")
    print(f"  Upstream:       {payload['upstream_base_url']}")
    return 0


def _cmd_env(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    runtime = read_runtime_info()
    if runtime:
        proxy_url = runtime.url
        port = runtime.port
        host = runtime.host
    else:
        verifier = WindowsPeerVerifier(strict_session_id=config.server.strict_session_id)
        host = config.server.host
        port = (
            config.server.port
            if config.server.port != 0
            else compute_preferred_port(
                verifier.expected_sid, config.server.port_min, config.server.port_max
            )
        )
        proxy_url = f"http://{host}:{port}"

    exports = {
        k: v.format(url=proxy_url, port=port, host=host)
        for k, v in config.server.env_exports.items()
    }

    for k, v in exports.items():
        if args.shell == "powershell":
            escaped = v.replace("'", "''")
            print(f"$env:{k} = '{escaped}'")
        elif args.shell == "cmd":
            print(f"set {k}={v}")
        else:
            escaped = v.replace("'", "'\"'\"'")
            print(f"export {k}='{escaped}'")
    return 0


def _cmd_install_autostart(args: argparse.Namespace) -> int:
    config_path = Path(args.config) if args.config else None
    cmd = install_hkcu_autostart(config_path)
    print("Installed per-user Windows logon autostart (HKCU\\...\\Run):")
    print(f"  {cmd}")
    return 0


def _cmd_uninstall_autostart(_args: argparse.Namespace) -> int:
    removed = uninstall_hkcu_autostart()
    if removed:
        print("Removed per-user Windows logon autostart entry.")
    else:
        print("No autostart entry was installed.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="entragate",
        description="Per-user local Azure EntraGate for Windows Terminal Servers.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the per-user proxy server")
    p_serve.add_argument("--config", "-c", help="Path to config.toml")
    p_serve.add_argument("--port", type=int, help="Override listen port (0 = deterministic SID port)")
    p_serve.add_argument("--login-first", action="store_true", help="Sign in to Microsoft before listening")
    p_serve.add_argument("--no-hkcu-env", action="store_true", help="Do not update HKCU\\Environment")
    p_serve.set_defaults(func=_cmd_serve)

    p_login = sub.add_parser("login", help="Sign in to Microsoft Entra ID and cache encrypted token")
    p_login.add_argument("--config", "-c", help="Path to config.toml")
    p_login.add_argument("--force", action="store_true", help="Force interactive account picker")
    p_login.set_defaults(func=_cmd_login)

    p_logout = sub.add_parser("logout", help="Clear current user's encrypted token cache")
    p_logout.add_argument("--config", "-c", help="Path to config.toml")
    p_logout.set_defaults(func=_cmd_logout)

    p_status = sub.add_parser("status", help="Show user SID, proxy port, and Entra ID auth status")
    p_status.add_argument("--config", "-c", help="Path to config.toml")
    p_status.add_argument("--json", action="store_true", help="Output status as JSON")
    p_status.set_defaults(func=_cmd_status)

    p_env = sub.add_parser("env", help="Print shell commands to export this user's proxy URL")
    p_env.add_argument("--config", "-c", help="Path to config.toml")
    p_env.add_argument(
        "--shell",
        choices=["powershell", "cmd", "sh"],
        default="powershell",
        help="Shell syntax (default: powershell)",
    )
    p_env.set_defaults(func=_cmd_env)

    p_install = sub.add_parser("install-autostart", help="Start proxy automatically at user logon (HKCU, no admin)")
    p_install.add_argument("--config", "-c", help="Optional explicit path to config.toml")
    p_install.set_defaults(func=_cmd_install_autostart)

    p_uninstall = sub.add_parser("uninstall-autostart", help="Remove user logon autostart entry")
    p_uninstall.set_defaults(func=_cmd_uninstall_autostart)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
