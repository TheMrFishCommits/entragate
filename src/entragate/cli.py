"""Command-line interface for entragate."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
from dataclasses import replace
from logging.handlers import RotatingFileHandler
from pathlib import Path

from entragate import __version__
from entragate.auth import AuthenticationError, EntraTokenProvider
from entragate.config import (
    ConfigError,
    ProxyConfig,
    discover_config_path,
    load_config,
    untrusted_machine_config,
)
from entragate.instance import (
    PortState,
    ProcessExitWaiter,
    RunningInstance,
    find_running_instance,
    port_has_listener,
    request_secret_rotation,
    request_shutdown,
    survey_ports,
)
from entragate.logsafe import install_log_protection
from entragate.proxy import AlreadyRunningError, PortUnavailableError, run_proxy_server
from entragate.win_env import (
    UrlSecretError,
    build_proxy_url,
    install_hkcu_autostart,
    load_or_create_url_secret,
    read_runtime_info,
    remove_published_hkcu_env_vars,
    replace_url_secret,
    resolve_first_choice_port,
    start_background_proxy,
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
    # The private URL secret and raw malformed request lines must never reach a log.
    install_log_protection(handlers)


def _cmd_serve(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if args.port is not None:
        if args.port != 0 and not 1024 <= args.port <= 65535:
            print(f"Error: --port must be 0 or in 1024..65535, got {args.port}", file=sys.stderr)
            return 1
        config = replace(config, server=replace(config.server, port=args.port))
    if args.no_hkcu_env:
        config = replace(config, server=replace(config.server, publish_hkcu_env=False))

    _configure_logging(config)
    log = logging.getLogger(__name__)
    log.info("Using config %s", config.source_path)

    # Config discovery runs before logging is set up, so repeat this warning into proxy.log.
    ignored = untrusted_machine_config()
    if ignored is not None:
        log.warning(
            "Machine-wide config %s is being IGNORED because it is not administrator-controlled (%s).",
            ignored[0],
            ignored[1],
        )

    verifier = WindowsPeerVerifier(strict_session_id=config.server.strict_session_id)
    token_provider = EntraTokenProvider(config.azure_ad)

    if args.login_first:
        try:
            status = token_provider.login_interactive_sync(force_prompt=False)
        except AuthenticationError as exc:
            print(f"Login failed: {exc}", file=sys.stderr)
            return 1
        logging.getLogger(__name__).info(
            "Signed in to Entra ID as %s", status.username or "unknown"
        )

    try:
        asyncio.run(run_proxy_server(config, token_provider, verifier))
    except AlreadyRunningError as exc:
        log.info("%s; not starting a second copy.", exc)
        print(f"{exc}; not starting a second copy.")
        return 0
    except PortUnavailableError as exc:
        log.error("%s", exc)
        print(f"Error: {exc}", file=sys.stderr)
        return 1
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


def _first_choice_port(config: ProxyConfig, user_sid: str) -> int:
    srv = config.server
    if srv.port != 0:
        return srv.port
    return resolve_first_choice_port(user_sid, srv.port_min, srv.port_max)


def _find_own_proxy(config: ProxyConfig, user_sid: str, url_secret: str) -> RunningInstance | None:
    """Locate this user's running proxy via the proof handshake (never sends the secret)."""
    runtime = read_runtime_info()
    candidates = [
        runtime.port if runtime and runtime.host == config.server.host else None,
        _first_choice_port(config, user_sid),
    ]
    return find_running_instance(config.server.host, candidates, url_secret)


def _cmd_status(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    verifier = WindowsPeerVerifier(strict_session_id=config.server.strict_session_id)
    provider = EntraTokenProvider(config.azure_ad)
    auth_status = provider.get_status()

    url_secret = load_or_create_url_secret()
    usual_port = _first_choice_port(config, verifier.expected_sid)
    live = _find_own_proxy(config, verifier.expected_sid, url_secret)
    ignored = untrusted_machine_config()

    payload = {
        "version": __version__,
        "config_path": str(config.source_path) if config.source_path else None,
        "ignored_machine_config": (
            {"path": str(ignored[0]), "reason": ignored[1]} if ignored else None
        ),
        "user_sid": verifier.expected_sid,
        "session_id": verifier.expected_session_id,
        "preferred_port": usual_port,
        "running": live is not None,
        # The address is safe to show. The full URL contains this user's private URL
        # secret and is deliberately not part of status output (use `entragate env`).
        "address": f"http://{live.host}:{live.port}" if live else None,
        "pid": live.pid if live else None,
        "authenticated": auth_status.authenticated,
        "account": auth_status.username,
        "tenant_id": auth_status.tenant_id,
        "upstream_base_url": config.gateway.upstream_base_url,
    }

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    running_str = (
        f"YES ({payload['address']}/<private-secret>, PID {payload['pid']})"
        if payload["running"]
        else "NO"
    )
    auth_str = (
        f"Signed in as {payload['account'] or 'unknown'}"
        if payload["authenticated"]
        else "Not signed in"
    )
    print(f"entragate v{__version__}")
    print(f"  Config:         {payload['config_path']}")
    if ignored:
        print(f"  WARNING:        ignoring untrusted machine-wide config {ignored[0]}")
        print(f"                  ({ignored[1]})")
    print(f"  Windows SID:    {payload['user_sid']} (Session {payload['session_id']})")
    print(f"  Usual Port:     {payload['preferred_port']}")
    print(f"  Proxy Running:  {running_str}")
    print(f"  Microsoft Auth: {auth_str}")
    print(f"  Upstream:       {payload['upstream_base_url']}")
    if payload["running"]:
        print("  Full URL:       run `entragate env` (the URL contains your private secret)")
    hints = []
    if not payload["authenticated"]:
        hints.append("sign in with `entragate login` (or Sign-In.cmd)")
    if not payload["running"]:
        hints.append("start the proxy with `entragate start`")
    if hints:
        print("  Next step:      " + "; then ".join(hints))
    return 0


def _cmd_env(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    runtime = read_runtime_info()
    url_secret = load_or_create_url_secret()
    # Trust runtime.json only if it describes the current secret: a file left behind by a
    # crashed proxy, an older version, or from before a rotation would give a dead URL.
    if runtime and runtime.url == build_proxy_url(runtime.host, runtime.port, url_secret):
        proxy_url = runtime.url
        port = runtime.port
        host = runtime.host
    else:
        verifier = WindowsPeerVerifier(strict_session_id=config.server.strict_session_id)
        host = config.server.host
        port = _first_choice_port(config, verifier.expected_sid)
        proxy_url = build_proxy_url(host, port, url_secret)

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


def _cmd_config_path(args: argparse.Namespace) -> int:
    """Print the config file that would be used. Exit 3 (and print nothing) if there is none."""
    try:
        path = discover_config_path(args.config)
    except ConfigError:
        return 3
    print(path)
    return 0


def _cmd_rotate_secret(args: argparse.Namespace) -> int:
    try:
        url_secret: str | None = load_or_create_url_secret()
    except UrlSecretError:
        url_secret = None  # unreadable: nothing can be proven with it, only replaced

    runtime = read_runtime_info()
    host = "127.0.0.1"
    candidates: list[int | None] = [runtime.port if runtime and runtime.host == host else None]
    try:
        config = load_config(args.config)
    except ConfigError:
        # No usable config: rely on the port a running proxy recorded for itself.
        verifier = WindowsPeerVerifier()
    else:
        verifier = WindowsPeerVerifier(strict_session_id=config.server.strict_session_id)
        candidates.append(_first_choice_port(config, verifier.expected_sid))

    if url_secret is not None:
        states = survey_ports(host, candidates, url_secret, attempts=3)
    else:
        states = [
            PortState(port=port, listening=port_has_listener(host, port))
            for port in dict.fromkeys(p for p in candidates if p is not None)
        ]
    live = next((s.instance for s in states if s.instance is not None), None)

    if live is None and not args.force:
        # "Could not get a proof" is not "no proxy": a proxy of yours that is hung or still
        # starting would keep accepting the old URL. Only a port held by another user's
        # process is known not to be yours.
        for state in states:
            if not state.unproven:
                continue
            owner = verifier.loopback_listener_owner(state.port)
            if owner.same_user is False:
                continue
            print(
                f"Something is listening on your EntraGate port {state.port}"
                + (f" (PID {owner.pid})" if owner.pid else "")
                + " but did not confirm that it is your proxy, so your private URL secret was "
                "NOT changed: a running proxy would keep accepting the old URL.\n"
                "Run `entragate stop` (or end that process), then run this command again. "
                "To replace the stored secret anyway, add --force.",
                file=sys.stderr,
            )
            return 1

    if live is not None and url_secret is not None:
        if not request_secret_rotation(live, url_secret):
            print(
                "The running proxy did not confirm the rotation, so it is not certain which "
                "URL it accepts now. Run `entragate restart`, then this command again; "
                "proxy.log has the details." + _version_hint(live),
                file=sys.stderr,
            )
            return 1
        print(f"Rotated your private URL secret. The running proxy (PID {live.pid}) now accepts only the new URL.")
    else:
        replace_url_secret()
        print("Rotated your private URL secret. The proxy uses the new URL the next time it starts.")
    print("Open a new terminal (or run `entragate env`) for the new URL, and update any harness")
    print("where you pasted the old one.")
    return 0


# A little longer than the proxy gives in-flight responses to finish (proxy.SHUTDOWN_DRAIN_SECONDS).
STOP_EXIT_WAIT_SECONDS = 40.0


def _version_hint(live: RunningInstance) -> str:
    if live.version is None or live.version == __version__:
        return ""
    return (
        f" The running proxy is version {live.version} and this command is {__version__}; "
        "end that process in Task Manager (or sign out and in), then start EntraGate again."
    )


def _locate(args: argparse.Namespace) -> tuple[RunningInstance | None, str]:
    config = load_config(args.config)
    verifier = WindowsPeerVerifier(strict_session_id=config.server.strict_session_id)
    url_secret = load_or_create_url_secret()
    return _find_own_proxy(config, verifier.expected_sid, url_secret), url_secret


def _wait_for(args: argparse.Namespace, *, running: bool, seconds: float) -> RunningInstance | None:
    deadline = time.monotonic() + seconds
    while True:
        live, _secret = _locate(args)
        if (live is not None) == running or time.monotonic() >= deadline:
            return live
        time.sleep(0.5)


def _cmd_stop(args: argparse.Namespace) -> int:
    live, url_secret = _locate(args)
    if live is None:
        print("EntraGate is not running.")
        return 0
    waiter = ProcessExitWaiter(live.pid)
    try:
        if (
            not request_shutdown(live, url_secret)
            or _wait_for(args, running=False, seconds=15) is not None
        ):
            print(
                f"EntraGate (PID {live.pid}) did not stop. See proxy.log."
                + _version_hint(live),
                file=sys.stderr,
            )
            return 1
        # The listener is closed; responses that were still streaming get time to finish.
        if not waiter.wait(STOP_EXIT_WAIT_SECONDS):
            print(
                f"EntraGate (PID {live.pid}) no longer accepts requests but has not exited "
                "yet. See proxy.log.",
                file=sys.stderr,
            )
            return 1
    finally:
        waiter.close()
    print(f"Stopped EntraGate (PID {live.pid}).")
    return 0


def _cmd_start(args: argparse.Namespace) -> int:
    live, _secret = _locate(args)
    if live is not None:
        print(f"EntraGate is already running on http://{live.host}:{live.port} (PID {live.pid}).")
        return 0
    start_background_proxy(Path(args.config) if args.config else None)
    live = _wait_for(args, running=True, seconds=30)
    if live is None:
        print("EntraGate did not start within 30 seconds. See proxy.log.", file=sys.stderr)
        return 1
    print(f"Started EntraGate on http://{live.host}:{live.port} (PID {live.pid}).")
    return 0


def _cmd_restart(args: argparse.Namespace) -> int:
    code = _cmd_stop(args)
    return code if code != 0 else _cmd_start(args)


def _cmd_clear_env(_args: argparse.Namespace) -> int:
    removed = remove_published_hkcu_env_vars()
    if removed:
        print("Removed from your user environment: " + ", ".join(removed))
    else:
        print("No EntraGate environment variables to remove.")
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

    p_cfg = sub.add_parser("config-path", help="Print the config file that would be used (exit 3 if none)")
    p_cfg.add_argument("--config", "-c", help="Path to config.toml")
    p_cfg.set_defaults(func=_cmd_config_path)

    p_rotate = sub.add_parser(
        "rotate-secret", help="Replace your private URL secret now (old URLs stop working)"
    )
    p_rotate.add_argument("--config", "-c", help="Path to config.toml")
    p_rotate.add_argument(
        "--force",
        action="store_true",
        help="Replace the stored secret even if a running proxy could not be confirmed",
    )
    p_rotate.set_defaults(func=_cmd_rotate_secret)

    for name, func, text in (
        ("start", _cmd_start, "Start the proxy in the background (no-op if it is already running)"),
        ("stop", _cmd_stop, "Stop your running proxy cleanly"),
        ("restart", _cmd_restart, "Stop and start the proxy (use after editing config.toml)"),
    ):
        p_ctl = sub.add_parser(name, help=text)
        p_ctl.add_argument("--config", "-c", help="Path to config.toml")
        p_ctl.set_defaults(func=func)

    p_clear = sub.add_parser(
        "clear-env", help="Remove the HKCU environment variables EntraGate published"
    )
    p_clear.set_defaults(func=_cmd_clear_env)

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
