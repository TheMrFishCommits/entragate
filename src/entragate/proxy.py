"""Async streaming HTTP reverse proxy.

Every request must pass four local gates before the user's Entra ID token is touched:

1. Windows TCP peer-SID check (the connecting process belongs to this Windows user).
2. ``Host`` header check (defeats DNS-rebinding from a browser).
3. ``Origin`` check (web pages may not call the proxy).
4. The per-user URL secret in the first path segment.

Gate 4 is the authorisation boundary. Gate 1 is defence in depth: the TCP table reports
the PID that created a socket, which is not a strong proof of who is using it.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import re
import secrets
import socket
import ssl
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit
from weakref import WeakKeyDictionary

import aiohttp
from aiohttp import web
from yarl import URL

from entragate import __version__
from entragate.auth import AuthenticationError, EntraUnreachableError, TokenProvider
from entragate.config import ProxyConfig
from entragate.dpapi import DPAPIError
from entragate.headers import (
    MissingApiKeyError,
    build_upstream_request,
    filter_response_headers,
)
from entragate.instance import (
    CONTROL_ACTION_PATHS,
    INSTANCE_PROOF_PATH,
    RunningInstance,
    compute_control_mac,
    compute_instance_proof,
    inspect_port,
    is_valid_nonce,
)
from entragate.logsafe import install_log_protection, register_secret
from entragate.win_env import (
    DEFAULT_PORT_MAX,
    DEFAULT_PORT_MIN,
    RuntimeInfo,
    build_proxy_url,
    compute_preferred_port,
    load_or_create_url_secret,
    now_iso_utc,
    read_runtime_info,
    remove_runtime_info_if_owned,
    replace_url_secret,
    resolve_first_choice_port,
    set_hkcu_env_vars,
    write_last_port,
    write_runtime_info,
)
from entragate.win_peer_auth import ListenerOwner, PeerAuthResult, WindowsPeerVerifier

logger = logging.getLogger(__name__)


def _request_key(name: str, value_type: type) -> Any:
    # web.RequestKey only exists in recent aiohttp releases; older ones take plain strings.
    factory = getattr(web, "RequestKey", None)
    return factory(name, value_type) if factory is not None else f"entragate.{name}"


PEER_AUTH_KEY = _request_key("peer_auth", PeerAuthResult)
LOCAL_PATH_KEY = _request_key("local_path", str)
LOCAL_QUERY_KEY = _request_key("local_query", str)
CORS_ORIGIN_KEY = _request_key("cors_origin", str)

MANAGEMENT_PREFIX = "/_proxy"
# First path segments that belong to EntraGate itself and are never forwarded upstream,
# however they are spelled (extra slashes, percent-encoding, letter case).
RESERVED_FIRST_SEGMENTS = frozenset({"_proxy", "_entragate"})
# How often a busy port is asked for an instance proof at startup before it is treated
# as "not my proxy" (a proxy that is still starting needs a moment to answer).
STARTUP_PROBE_ATTEMPTS = 3
# Minimum gap between forced Entra ID token refreshes triggered by upstream 401s.
FORCED_REFRESH_COOLDOWN_SECONDS = 30.0
# Host names a local harness may legitimately use to reach the loopback listener.
LOCAL_HOST_NAMES = ("127.0.0.1", "localhost")
# Origin schemes of browser extensions. Like web pages they are refused unless the exact
# origin is listed in server.allowed_origins.
BROWSER_EXTENSION_SCHEMES = frozenset(
    {
        "chrome-extension",
        "moz-extension",
        "safari-web-extension",
        "ms-browser-extension",
        "extension",
    }
)
# One-time challenges handed out with an instance proof (see instance._control).
CONTROL_CHALLENGE_TTL_SECONDS = 30.0
# How long a clean stop waits for responses that are still streaming.
SHUTDOWN_DRAIN_SECONDS = 30.0
_CONTROL_PATH_ACTIONS = {path: action for action, path in CONTROL_ACTION_PATHS.items()}


class AlreadyRunningError(RuntimeError):
    """This user's EntraGate is already running (proven with the instance-proof handshake)."""

    def __init__(self, instance: RunningInstance) -> None:
        super().__init__(
            f"EntraGate is already running for this user on http://{instance.host}:{instance.port}"
            + (f" (PID {instance.pid})" if instance.pid else "")
        )
        self.instance = instance


class _RequestBodyTooLarge(Exception):
    """A streamed request body went over server.max_request_body_mb."""


class PortUnavailableError(RuntimeError):
    """The fixed ``server.port`` is held by something that is not this user's EntraGate."""


def _build_ssl_context(config: ProxyConfig) -> ssl.SSLContext | bool:
    gw = config.gateway
    if not gw.ssl_verify:
        logger.warning("gateway.ssl_verify=false: TLS certificate verification is DISABLED!")
        return False

    if gw.ssl_ca_bundle:
        return ssl.create_default_context(cafile=gw.ssl_ca_bundle)

    if gw.use_system_truststore:
        try:
            import truststore  # type: ignore[import-not-found]

            return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        except ImportError:
            pass

    return ssl.create_default_context()


def _error_json(status: int, message: str, err_type: str) -> web.Response:
    """Return an OpenAI/Anthropic-friendly JSON error body."""
    return web.json_response(
        {
            "error": {
                "message": message,
                "type": err_type,
                "code": status,
            }
        },
        status=status,
    )


def bind_exclusive_loopback_socket(
    host: str,
    preferred_port: int,
    *,
    fixed_port: bool = False,
    port_min: int = DEFAULT_PORT_MIN,
    port_max: int = DEFAULT_PORT_MAX,
) -> socket.socket:
    """Bind a TCP socket on 127.0.0.1 with SO_EXCLUSIVEADDRUSE (prevents port hijacking on Windows)."""
    if host != "127.0.0.1":
        raise ValueError(f"Refusing to bind non-loopback host {host!r}")

    def _try_bind(port: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((host, port))
        sock.listen(128)
        sock.setblocking(False)
        return sock

    if fixed_port:
        return _try_bind(preferred_port)

    span = port_max - port_min + 1
    start_offset = (preferred_port - port_min) % span
    for step in range(min(span, 500)):
        candidate = port_min + ((start_offset + step) % span)
        try:
            return _try_bind(candidate)
        except OSError:
            continue

    # Last resort: OS ephemeral port
    return _try_bind(0)


def split_local_target(raw_target: str, url_secret: str) -> tuple[str, str] | None:
    """Validate the URL secret in a raw request target and strip it.

    ``raw_target`` is the request-target exactly as the client sent it
    (``/<secret>/openai/v1/x?y=1``). Returns ``(local_path, raw_query)`` with the secret
    removed and percent-encoding untouched, or ``None`` if the secret is missing or wrong.
    """
    if not raw_target.startswith("/"):
        return None
    path_part, _, raw_query = raw_target.partition("?")
    first, sep, rest = path_part[1:].partition("/")
    supplied = first.encode("utf-8", "surrogateescape")
    if not hmac.compare_digest(supplied, url_secret.encode("ascii")):
        return None
    return ("/" + rest if sep else "/"), raw_query


def has_dot_segment(raw_path: str) -> bool:
    r"""True if the path could be read as containing a ``.`` or ``..`` segment.

    The path is forwarded byte-for-byte, so how it is finally normalised is up to the
    gateway and the backend behind it. To leave them nothing to traverse with, this also
    catches the usual disguises: percent-encoding (up to three layers), encoded ``/``
    and ``\`` separators, and ``;parameter`` suffixes.
    """
    decoded = raw_path
    for _ in range(3):
        for piece in re.split(r"[/\\]", decoded):
            if piece.partition(";")[0] in (".", ".."):
                return True
        further = unquote(decoded)
        if further == decoded:
            break
        decoded = further
    return False


def first_path_segment(raw_path: str) -> str:
    """First non-empty path segment, percent-decoded and lower-cased ("" if there is none)."""
    for segment in raw_path.split("/"):
        if segment:
            return unquote(segment).lower()
    return ""


class EntraGateApp:
    """Encapsulates the aiohttp proxy application, local request gates, and upstream client."""

    def __init__(
        self,
        config: ProxyConfig,
        token_provider: TokenProvider,
        peer_verifier: WindowsPeerVerifier,
        *,
        url_secret: str,
        on_secret_rotated: Callable[[str], None] | None = None,
        on_shutdown_requested: Callable[[], None] | None = None,
    ) -> None:
        if len(url_secret) < 32:
            raise ValueError("url_secret must be at least 32 characters")
        self.config = config
        self.token_provider = token_provider
        self.peer_verifier = peer_verifier
        self._url_secret = url_secret
        register_secret(url_secret)  # never let it appear in log output
        self._on_secret_rotated = on_secret_rotated
        self._on_shutdown_requested = on_shutdown_requested
        self._allowed_origins = frozenset(config.server.allowed_origins)
        self._transport_auth_cache: WeakKeyDictionary[asyncio.BaseTransport, PeerAuthResult] = (
            WeakKeyDictionary()
        )
        self._client_session: aiohttp.ClientSession | None = None
        self._last_forced_refresh: float | None = None
        # Challenges are self-describing (see _issue_challenge); only those already used by
        # a holder of the secret are remembered, until they expire.
        self._challenge_key = secrets.token_bytes(32)
        self._used_challenges: dict[str, float] = {}
        self._max_body_bytes = config.server.max_request_body_mb * 1024 * 1024
        self.bound_port: int | None = None

    def create_web_app(self) -> web.Application:
        app = web.Application(
            middlewares=[self._gate_middleware],
            client_max_size=0,  # Do not buffer/cap large multimodal payloads in aiohttp
        )
        app.on_startup.append(self._on_startup)
        app.on_cleanup.append(self._on_cleanup)
        app.on_response_prepare.append(self._on_response_prepare)

        # One catch-all route: the URL secret is checked in constant time by the gate
        # middleware (never by the router), then _handle_entry dispatches on the remainder.
        app.router.add_route("*", "/{tail:.*}", self._handle_entry)
        return app

    async def _on_startup(self, app: web.Application) -> None:
        ssl_ctx = _build_ssl_context(self.config)
        connector = aiohttp.TCPConnector(
            ssl=ssl_ctx,
            limit=100,
        )
        timeout = aiohttp.ClientTimeout(
            total=None,  # Allow arbitrarily long SSE streams
            connect=30,
            sock_connect=30,
            sock_read=self.config.gateway.timeout_seconds,
        )
        self._client_session = aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            auto_decompress=False,
            trust_env=self.config.gateway.trust_env_proxy,
        )

    async def _on_cleanup(self, app: web.Application) -> None:
        if self._client_session is not None:
            await self._client_session.close()
            self._client_session = None

    async def _on_response_prepare(
        self, request: web.Request, response: web.StreamResponse
    ) -> None:
        """Let a caller whose Origin passed every gate read the answer (CORS).

        Anything the upstream said about CORS is replaced: who may call is decided here.
        """
        for name in {n.lower() for n in response.headers if n.lower().startswith("access-control-")}:
            response.headers.popall(name, None)
        origin = request.get(CORS_ORIGIN_KEY)
        if origin is None:
            return
        response.headers["Access-Control-Allow-Origin"] = origin
        if "origin" not in ",".join(response.headers.getall("Vary", [])).lower():
            response.headers.add("Vary", "Origin")
        requested_method = request.headers.get("Access-Control-Request-Method")
        if request.method == "OPTIONS" and requested_method:
            response.headers["Access-Control-Allow-Methods"] = requested_method
            response.headers["Access-Control-Allow-Headers"] = request.headers.get(
                "Access-Control-Request-Headers", ""
            )
            response.headers["Access-Control-Max-Age"] = "600"
        else:
            response.headers["Access-Control-Expose-Headers"] = "*"

    def _verify_request_peer(self, request: web.Request) -> PeerAuthResult:
        transport = request.transport
        if transport is None:
            return PeerAuthResult(allowed=False, reason="Missing client transport")

        cached = self._transport_auth_cache.get(transport)
        if cached is not None:
            return cached

        peername = transport.get_extra_info("peername")
        sockname = transport.get_extra_info("sockname")
        if not peername or not sockname or len(peername) < 2 or len(sockname) < 2:
            result = PeerAuthResult(
                allowed=False,
                reason="Unable to read socket peername/sockname",
            )
        else:
            result = self.peer_verifier.verify_peer(
                str(peername[0]),
                int(peername[1]),
                str(sockname[0]),
                int(sockname[1]),
            )

        self._transport_auth_cache[transport] = result
        return result

    def _host_allowed(self, request: web.Request) -> bool:
        """Accept only ``127.0.0.1:<port>`` / ``localhost:<port>`` in the Host header.

        A browser that was DNS-rebound to this listener still sends the attacker's host
        name here, so this check stops rebinding regardless of the other gates.
        """
        transport = request.transport
        sockname = transport.get_extra_info("sockname") if transport is not None else None
        if not sockname or len(sockname) < 2:
            return False
        host_header = request.headers.get("Host", "").strip().lower()
        return host_header in {f"{name}:{int(sockname[1])}" for name in LOCAL_HOST_NAMES}

    def _origin_allowed(self, origin: str) -> bool:
        """Reject browser-originated calls from web pages.

        Native harnesses and SDKs do not send ``Origin``. Web pages always do on
        cross-origin requests, and sandboxed pages send ``null``. Browser extensions are
        refused as well. Desktop webviews that use their own scheme (``vscode-webview://``
        ...) are allowed; anything else must be listed in ``server.allowed_origins``.
        """
        normalized = origin.strip().rstrip("/").lower()
        if normalized in self._allowed_origins:
            return True
        if normalized == "null":
            return False
        try:
            scheme = urlsplit(normalized).scheme
        except ValueError:
            return False  # unparseable Origin
        return scheme not in ("http", "https", "") and scheme not in BROWSER_EXTENSION_SCHEMES

    @web.middleware
    async def _gate_middleware(
        self, request: web.Request, handler: Any
    ) -> web.StreamResponse:
        # Nothing below may log request.path / raw_path: until gate 4 passes it may hold
        # a guessed secret, and after it passes it holds the real one.
        auth = self._verify_request_peer(request)
        is_proof = (
            request.method == "GET" and request.raw_path.partition("?")[0] == INSTANCE_PROOF_PATH
        )
        # With strict_session_id the same user's CLI in another RDS session is refused like
        # any other caller, but it may still ask for the instance proof. Otherwise it could
        # not tell that the proxy is running and would start a second one. The proof reveals
        # nothing, and the caller is this same Windows user.
        proof_only = (
            is_proof
            and not auth.allowed
            and auth.peer_sid is not None
            and auth.peer_sid.upper() == self.peer_verifier.expected_sid.upper()
        )
        if not auth.allowed and not proof_only:
            peername = request.transport.get_extra_info("peername") if request.transport else None
            logger.warning(
                "BLOCKED unauthorized local connection from %s (%s): %s",
                peername,
                request.method,
                auth.reason,
            )
            resp = _error_json(
                403,
                "Access denied: this local EntraGate belongs to another Windows user.",
                "peer_sid_mismatch",
            )
            resp.force_close()
            return resp

        if not self._host_allowed(request):
            logger.warning(
                "BLOCKED %s request with unexpected Host header (pid=%s).",
                request.method,
                auth.peer_pid,
            )
            return _error_json(
                403,
                "Access denied: unexpected Host header. Use the http://127.0.0.1:<port>/... URL "
                "shown by `entragate env`.",
                "invalid_host",
            )

        origin = request.headers.get("Origin")
        if origin is not None and not self._origin_allowed(origin):
            logger.warning(
                "BLOCKED %s request from browser origin %r (pid=%s).",
                request.method,
                origin[:200],
                auth.peer_pid,
            )
            return _error_json(
                403,
                "Access denied: web pages may not call EntraGate. If this is a trusted local "
                "app, add its origin to server.allowed_origins.",
                "origin_not_allowed",
            )

        if is_proof:
            return self._instance_proof_response(request)

        control_action = (
            _CONTROL_PATH_ACTIONS.get(request.raw_path.partition("?")[0])
            if request.method == "POST"
            else None
        )
        if control_action is not None:
            return await self._handle_control(request, control_action, auth)

        target = split_local_target(request.raw_path, self._url_secret)
        if target is None:
            logger.warning(
                "BLOCKED %s request without a valid URL secret (pid=%s).",
                request.method,
                auth.peer_pid,
            )
            return _error_json(
                403,
                "Access denied: missing or wrong private URL secret. Open a new terminal or run "
                "`entragate env` to get your current EntraGate URL.",
                "url_secret_required",
            )

        local_path, raw_query = target
        if has_dot_segment(local_path):
            return _error_json(
                400,
                "Request path must not contain '.' or '..' segments.",
                "invalid_path",
            )

        request[PEER_AUTH_KEY] = auth
        request[LOCAL_PATH_KEY] = local_path
        request[LOCAL_QUERY_KEY] = raw_query
        if origin is not None:
            request[CORS_ORIGIN_KEY] = origin
            if request.method == "OPTIONS" and request.headers.get("Access-Control-Request-Method"):
                # CORS pre-flight from an allowed origin: answered here, never forwarded.
                # _on_response_prepare adds the grant.
                return web.Response(status=204)
        return await handler(request)

    async def _handle_entry(self, request: web.Request) -> web.StreamResponse:
        """Dispatch on the path that remains after the URL secret has been stripped."""
        local_path = request[LOCAL_PATH_KEY]
        if first_path_segment(local_path) in RESERVED_FIRST_SEGMENTS:
            # Local management namespace: never forwarded upstream. Only the exact spellings
            # below are endpoints; look-alikes (//_proxy/..., %5Fproxy/...) get the 404.
            route = (request.method, local_path)
            if route == ("GET", f"{MANAGEMENT_PREFIX}/health"):
                return await self._handle_health(request)
            if route == ("POST", f"{MANAGEMENT_PREFIX}/login"):
                return await self._handle_login(request)
            if route == ("POST", f"{MANAGEMENT_PREFIX}/logout"):
                return await self._handle_logout(request)
            return _error_json(404, "Unknown EntraGate management endpoint.", "not_found")
        return await self._handle_proxy(request)

    def _instance_proof_response(self, request: web.Request) -> web.Response:
        """Prove to this user's own CLI that this process holds the URL secret.

        Reachable without the secret on purpose (the caller must not have to reveal it), but
        only after the peer, Host and Origin gates. The answer is an HMAC over the caller's
        nonce, so it discloses nothing about the secret.
        """
        nonce = dict(parse_qsl(request.raw_path.partition("?")[2])).get("nonce", "")
        transport = request.transport
        sockname = transport.get_extra_info("sockname") if transport is not None else None
        if not is_valid_nonce(nonce) or not sockname or len(sockname) < 2:
            return _error_json(400, "Missing or malformed nonce.", "invalid_nonce")
        return web.json_response(
            {
                "challenge": self._issue_challenge(),
                # Bound to the port the caller actually reached, so a proof relayed from a
                # proxy on some other port does not verify.
                "proof": compute_instance_proof(self._url_secret, nonce, int(sockname[1])),
                "pid": os.getpid(),
                "version": __version__,
            },
            headers={"Cache-Control": "no-store"},
        )

    def _issue_challenge(self) -> str:
        """A fresh one-time value that a control command must be bound to.

        The challenge carries its own expiry and a tag made with a key that never leaves
        this process, so nothing has to be stored when one is handed out: asking for many
        of them cannot use up memory or push out a challenge someone else is about to use.
        """
        nonce = secrets.token_hex(16)
        expires = format(int((time.monotonic() + CONTROL_CHALLENGE_TTL_SECONDS) * 1000), "x")
        return nonce + self._challenge_tag(nonce, expires) + expires

    def _challenge_tag(self, nonce: str, expires: str) -> str:
        message = f"{nonce}:{expires}".encode("ascii")
        return hmac.new(self._challenge_key, message, hashlib.sha256).hexdigest()[:32]

    def _challenge_expiry(self, challenge: str) -> float | None:
        """Expiry (monotonic milliseconds) of a challenge this process issued, else None."""
        if not challenge.isascii() or not (65 <= len(challenge) <= 96):
            return None
        nonce, tag, expires = challenge[:32], challenge[32:64], challenge[64:]
        if not hmac.compare_digest(
            tag.encode("ascii"), self._challenge_tag(nonce, expires).encode("ascii")
        ):
            return None
        return float(int(expires, 16))

    async def _handle_control(
        self, request: web.Request, action: str, auth: PeerAuthResult
    ) -> web.Response:
        """Rotate the secret or shut down, for a caller that proves it holds the secret.

        The proof is a MAC over this action, this port and a challenge issued moments ago,
        so the secret is not in the request and the request cannot be replayed.
        """
        query = dict(parse_qsl(request.raw_path.partition("?")[2]))
        challenge = query.get("challenge", "")
        supplied = query.get("mac", "")
        transport = request.transport
        sockname = transport.get_extra_info("sockname") if transport is not None else None
        now_ms = time.monotonic() * 1000
        expires = self._challenge_expiry(challenge)
        valid = False
        if (
            expires is not None
            and expires > now_ms
            and challenge not in self._used_challenges
            and sockname
            and len(sockname) >= 2
        ):
            expected = compute_control_mac(self._url_secret, action, challenge, int(sockname[1]))
            valid = hmac.compare_digest(
                supplied.encode("utf-8", "surrogateescape"), expected.encode("ascii")
            )
        if not valid:
            logger.warning("BLOCKED control request without valid proof (pid=%s).", auth.peer_pid)
            return _error_json(
                403, "Access denied: missing or invalid control proof.", "control_proof_required"
            )
        # Single use. Only a caller that holds the secret gets this far, so only such a
        # caller can add to this table, and entries leave it when they expire.
        for stale in [c for c, until in self._used_challenges.items() if until <= now_ms]:
            del self._used_challenges[stale]
        self._used_challenges[challenge] = expires if expires is not None else now_ms
        if action == "rotate-secret":
            return await self._handle_rotate_secret(auth.peer_pid)
        if self._on_shutdown_requested is None:
            return _error_json(404, "Unknown EntraGate management endpoint.", "not_found")
        logger.info("Shutdown requested (pid=%s).", auth.peer_pid)
        # Let this response go out before the server starts closing.
        asyncio.get_running_loop().call_later(0.2, self._on_shutdown_requested)
        return web.json_response({"stopping": True})

    async def _handle_rotate_secret(self, peer_pid: int | None) -> web.Response:
        """Switch to a fresh URL secret right now; every previously issued URL stops working."""
        try:
            new_secret = await asyncio.to_thread(replace_url_secret)
        except (OSError, DPAPIError) as exc:
            logger.error("Could not store a new URL secret: %s", exc)
            return _error_json(500, "Could not store a new URL secret.", "rotate_failed")
        self._url_secret = new_secret
        published = True
        if self._on_secret_rotated is not None:
            try:
                await asyncio.to_thread(self._on_secret_rotated, new_secret)
            except Exception as exc:
                # The rotation itself is done and must be reported as done; only the
                # convenience copies (runtime.json / HKCU environment) are stale.
                published = False
                logger.error("Secret was rotated but the new URL could not be published: %s", exc)
        logger.warning(
            "Private URL secret rotated on request (pid=%s). Previously issued URLs no longer work.",
            peer_pid,
        )
        return web.json_response({"rotated": True, "published": published})

    async def _handle_health(self, request: web.Request) -> web.Response:
        status = self.token_provider.get_status()
        return web.json_response(
            {
                "status": "ok",
                "host": self.config.server.host,
                "port": self.bound_port,
                "user_sid": self.peer_verifier.expected_sid,
                "authenticated": status.authenticated,
                "auth_busy": status.busy,
                "account": status.username,
                "tenant_id": status.tenant_id,
                "upstream_base_url": self.config.gateway.upstream_base_url,
                "routes": self.config.gateway.routes,
            }
        )

    async def _handle_login(self, request: web.Request) -> web.Response:
        query = dict(parse_qsl(request[LOCAL_QUERY_KEY], keep_blank_values=True))
        force = query.get("force", "").lower() in ("1", "true", "yes")
        try:
            status = await self.token_provider.login_interactive(force_prompt=force)
        except EntraUnreachableError as exc:
            return _error_json(503, str(exc), "entra_unreachable")
        except AuthenticationError as exc:
            return _error_json(401, str(exc), "entra_auth_error")
        return web.json_response(
            {
                "authenticated": status.authenticated,
                "account": status.username,
                "tenant_id": status.tenant_id,
            }
        )

    async def _handle_logout(self, request: web.Request) -> web.Response:
        # logout() waits on the token lock, which an open interactive sign-in can hold
        # for minutes; keep that wait off the event loop.
        await asyncio.to_thread(self.token_provider.logout)
        return web.json_response({"authenticated": False})

    @staticmethod
    def _is_token_related_401(upstream_resp: aiohttp.ClientResponse) -> bool:
        """Could a different Entra ID token fix this upstream 401?

        A 401 that names a non-Bearer scheme (APIM answers a bad subscription key with
        ``WWW-Authenticate: AzureApiManagementKey ...``) cannot be fixed by a new JWT, and a
        harness with a wrong key would otherwise make every request hit Entra ID and be
        sent upstream twice.
        """
        challenges = upstream_resp.headers.getall("WWW-Authenticate", [])
        return not challenges or any("bearer" in challenge.lower() for challenge in challenges)

    def _claim_forced_refresh(self) -> bool:
        """Rate limit forced refreshes: True at most once per cooldown period."""
        now = time.monotonic()
        last = self._last_forced_refresh
        if last is not None and now - last < FORCED_REFRESH_COOLDOWN_SECONDS:
            return False
        self._last_forced_refresh = now
        return True

    async def _handle_proxy(self, request: web.Request) -> web.StreamResponse:
        client_session = self._client_session
        if client_session is None:
            return _error_json(503, "Proxy client session is not initialized", "proxy_not_ready")
        start = time.monotonic()

        # Raw (still percent-encoded) path and query with the URL secret already removed.
        local_path = request[LOCAL_PATH_KEY]
        raw_query = request[LOCAL_QUERY_KEY]

        if "websocket" in request.headers.get("Upgrade", "").lower():
            return _error_json(
                501,
                "EntraGate does not relay WebSocket connections. Configure the client to use "
                "HTTP (streaming responses over HTTP are supported).",
                "websocket_not_supported",
            )

        max_body = self._max_body_bytes
        content_length_hdr = request.headers.get("Content-Length")
        too_large = _error_json(
            413,
            f"Request body is larger than {self.config.server.max_request_body_mb} MiB "
            "(server.max_request_body_mb in config.toml).",
            "request_too_large",
        )
        if (
            max_body
            and content_length_hdr is not None
            and content_length_hdr.isdigit()
            and int(content_length_hdr) > max_body
        ):
            too_large.force_close()  # the body is not read
            return too_large

        # 1. Fail fast if harness omitted a required API key (avoid unnecessary browser login popup)
        if self.config.gateway.require_api_key:
            try:
                build_upstream_request(
                    path=local_path,
                    raw_query=raw_query,
                    incoming_headers=request.headers.items(),
                    entra_jwt="validation-placeholder",
                    gateway=self.config.gateway,
                )
            except MissingApiKeyError as exc:
                return _error_json(401, str(exc), "missing_api_key")

        # 2. Acquire per-user Entra ID JWT (silent refresh or singleflight interactive login)
        try:
            jwt_token = await self.token_provider.get_access_token()
        except EntraUnreachableError as exc:
            return _error_json(503, str(exc), "entra_unreachable")
        except AuthenticationError as exc:
            logger.error("Entra ID token acquisition failed: %s", exc)
            return _error_json(401, str(exc), "entra_auth_error")

        # 3. Buffer normal-sized JSON payloads (allows clean Content-Length + single 401 JWT retry);
        #    stream huge or chunked request bodies directly to avoid high RAM usage.
        max_retryable_body = 16 * 1024 * 1024  # 16 MiB
        body_bytes: bytes | None = None
        stream_body = False

        if request.can_read_body:
            if content_length_hdr is not None and content_length_hdr.isdigit() and int(content_length_hdr) <= max_retryable_body:
                body_bytes = await request.read()
            else:
                stream_body = True

        peer_auth: PeerAuthResult = request[PEER_AUTH_KEY]
        # Set once response headers have gone to the harness; after that an error can no
        # longer be reported as a JSON body.
        started: list[web.StreamResponse] = []
        over_limit: list[bool] = []

        async def _limited_body() -> Any:
            sent = 0
            async for chunk in request.content.iter_any():
                sent += len(chunk)
                if max_body and sent > max_body:
                    over_limit.append(True)
                    raise _RequestBodyTooLarge
                yield chunk

        async def _send_upstream(
            current_jwt: str, *, allow_retry_on_401: bool
        ) -> web.StreamResponse:
            try:
                remapped = build_upstream_request(
                    path=local_path,
                    raw_query=raw_query,
                    incoming_headers=request.headers.items(),
                    entra_jwt=current_jwt,
                    gateway=self.config.gateway,
                )
            except MissingApiKeyError as exc:
                return _error_json(401, str(exc), "missing_api_key")

            req_headers = remapped.headers
            data_arg: Any = None
            if stream_body:
                # Avoid sending both Content-Length and Transfer-Encoding: chunked
                req_headers = [(k, v) for k, v in req_headers if k.lower() != "content-length"]
                data_arg = _limited_body()
            elif body_bytes is not None:
                data_arg = body_bytes

            async with client_session.request(
                method=request.method,
                # encoded=True: forward the path exactly as the harness encoded it.
                url=URL(remapped.upstream_url, encoded=True),
                headers=req_headers,
                data=data_arg,
                allow_redirects=False,
            ) as upstream_resp:
                if (
                    upstream_resp.status == 401
                    and allow_retry_on_401
                    and not stream_body
                    and self._is_token_related_401(upstream_resp)
                ):
                    # Inside the cooldown no new refresh is forced, but a request that ran in
                    # parallel may already have fetched a newer token: replay with that one
                    # instead of handing the harness a 401 it did nothing to cause.
                    force = self._claim_forced_refresh()
                    if force:
                        logger.info(
                            "Upstream returned 401 for %s %s; attempting forced Entra ID token refresh.",
                            request.method,
                            local_path,
                        )
                    try:
                        refreshed_jwt = await self.token_provider.get_access_token(
                            force_refresh=force
                        )
                    except AuthenticationError as exc:
                        logger.warning("Token refresh after upstream 401 failed: %s", exc)
                    else:
                        if refreshed_jwt != current_jwt:
                            return await _send_upstream(
                                refreshed_jwt, allow_retry_on_401=False
                            )

                resp_headers = filter_response_headers(upstream_resp.headers.items())
                downstream = web.StreamResponse(
                    status=upstream_resp.status,
                    reason=upstream_resp.reason,
                    headers=resp_headers,
                )
                await downstream.prepare(request)
                started.append(downstream)

                async for chunk in upstream_resp.content.iter_any():
                    if chunk:
                        await downstream.write(chunk)

                await downstream.write_eof()

                elapsed_ms = (time.monotonic() - start) * 1000.0
                logger.info(
                    "%s %s -> %d (%.0fms, pid=%s, key=%s)",
                    request.method,
                    local_path,
                    upstream_resp.status,
                    elapsed_ms,
                    peer_auth.peer_pid,
                    remapped.extracted_api_key_source or "none",
                )
                return downstream

        try:
            return await _send_upstream(jwt_token, allow_retry_on_401=True)

        except asyncio.CancelledError:
            logger.debug("Client disconnected during %s %s", request.method, local_path)
            raise
        except (aiohttp.ClientError, ConnectionError, TimeoutError, _RequestBodyTooLarge) as exc:
            detail = str(exc) or type(exc).__name__
            if over_limit and not started:
                logger.warning(
                    "Refused %s %s: streamed request body over the size limit.",
                    request.method,
                    local_path,
                )
                too_large.force_close()
                return too_large
            if started:
                # Headers are already out, so a 502 body would corrupt the stream. Whether the
                # upstream broke or the harness left cannot be told apart reliably from the
                # exception type, so reset the connection in both cases: a harness that is
                # still there then sees a failed response, never a short "complete" one.
                transport = request.transport
                if transport is None or transport.is_closing():
                    logger.debug(
                        "Harness disconnected during %s %s: %s", request.method, local_path, detail
                    )
                else:
                    logger.warning(
                        "Response stream broke mid-response for %s %s: %s",
                        request.method,
                        local_path,
                        detail,
                    )
                    transport.abort()
                return started[-1]
            if not isinstance(exc, (aiohttp.ClientError, TimeoutError)):
                raise
            logger.error(
                "Upstream request failed for %s %s: %s", request.method, local_path, detail
            )
            # The detail can name internal hosts and addresses: it goes to the log only.
            return _error_json(
                502,
                f"Failed to reach the Azure AI Gateway upstream ({type(exc).__name__}). "
                "See proxy.log for details.",
                "upstream_connection_error",
            )


def _publish_endpoint(
    config: ProxyConfig, peer_verifier: WindowsPeerVerifier, port: int, url_secret: str
) -> None:
    """Record the current private URL in runtime.json and, if enabled, HKCU\\Environment."""
    srv = config.server
    proxy_url = build_proxy_url(srv.host, port, url_secret)
    write_runtime_info(
        RuntimeInfo(
            url=proxy_url,
            host=srv.host,
            port=port,
            pid=os.getpid(),
            user_sid=peer_verifier.expected_sid,
            started_at=now_iso_utc(),
            routes=config.gateway.routes,
        )
    )
    if srv.publish_hkcu_env and srv.env_exports:
        rendered = {
            k: v.format(url=proxy_url, port=port, host=srv.host) for k, v in srv.env_exports.items()
        }
        try:
            set_hkcu_env_vars(rendered)
            logger.info("Published per-user HKCU env vars: %s", ", ".join(rendered.keys()))
        except Exception as exc:
            logger.warning("Could not publish HKCU environment variables: %s", exc)


async def run_proxy_server(
    config: ProxyConfig,
    token_provider: TokenProvider,
    peer_verifier: WindowsPeerVerifier,
    *,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Bind exclusive per-user loopback socket, publish runtime/env info, and serve.

    Raises ``AlreadyRunningError`` if this user's proxy is already running, and
    ``PortUnavailableError`` if a fixed ``server.port`` is taken by something else.
    """
    install_log_protection()
    srv = config.server
    fixed = srv.port != 0
    # serve is the one place allowed to replace an unreadable secret file.
    url_secret = load_or_create_url_secret(repair=True)
    first_choice = (
        srv.port
        if fixed
        else resolve_first_choice_port(peer_verifier.expected_sid, srv.port_min, srv.port_max)
    )

    # One proxy per user. A previous run may have ended up on another port than the one
    # tried first now; ask that port for an instance proof (which can neither be fooled by
    # another user's process nor leak the URL secret to it).
    previous = read_runtime_info()
    if previous is not None and previous.host == srv.host and previous.port != first_choice:
        state = await asyncio.to_thread(
            inspect_port, srv.host, previous.port, url_secret, attempts=STARTUP_PROBE_ATTEMPTS
        )
        if state.instance is not None:
            raise AlreadyRunningError(state.instance)

    # Bind first and investigate only if that fails: there is no gap between "checked that
    # the port is free" and "took it" in which a second start could slip through.
    moved_reason: str | None = None
    sock: socket.socket | None = None
    bind_error: OSError | None = None
    shadow: ListenerOwner | None = None
    try:
        sock = bind_exclusive_loopback_socket(srv.host, first_choice, fixed_port=True)
    except OSError as exc:
        bind_error = exc
    else:
        # The bind succeeds even if another process listens on all addresses (0.0.0.0 / ::)
        # at this port, and that process receives loopback requests whenever EntraGate is
        # not running. If it is not this user's, give the port up as if it were taken.
        shadow = await asyncio.to_thread(peer_verifier.wildcard_listener_owner, first_choice)
        if shadow is not None and shadow.same_user is not True:
            sock.close()
            sock = None
        else:
            shadow = None

    if sock is None:
        if shadow is not None:
            owner = shadow
            moved_reason = "foreign"
            url_secret = replace_url_secret()
        else:
            state = await asyncio.to_thread(
                inspect_port, srv.host, first_choice, url_secret, attempts=STARTUP_PROBE_ATTEMPTS
            )
            if state.instance is not None:
                raise AlreadyRunningError(state.instance) from None
            owner = peer_verifier.loopback_listener_owner(first_choice)

        if moved_reason is not None:
            pass
        elif not state.listening:
            # Nothing is listening, yet the port cannot be bound (for example it lies in a
            # range Windows has reserved). No one is receiving requests there.
            moved_reason = "unbindable"
        elif owner.same_user is True:
            # One of this user's own programs: stale URLs reach nobody else.
            moved_reason = "own-process"
        else:
            # Another user's process, or one that cannot be identified. Harnesses with a
            # saved URL will send it their requests (URL secret included), so retire that
            # secret now.
            moved_reason = "foreign"
            url_secret = replace_url_secret()

        if fixed:
            message = (
                f"Port {first_choice} (server.port in config.toml) is "
                + (
                    "not available on this machine"
                    if moved_reason == "unbindable"
                    else "in use by another process"
                    + (f" (PID {owner.pid})" if owner.pid else "")
                    + " that is not your EntraGate"
                )
                + ", so EntraGate cannot start"
                + (f" ({bind_error})." if bind_error else ".")
            )
            if moved_reason == "foreign":
                message += (
                    " Your private URL secret has been replaced because that process may have "
                    "received requests meant for EntraGate; restart your harnesses once "
                    "EntraGate is running again."
                )
            raise PortUnavailableError(message) from bind_error

        fallback = compute_preferred_port(peer_verifier.expected_sid, srv.port_min, srv.port_max)
        if fallback == first_choice:
            # first_choice may still be bindable (wildcard-listener case): never return to it.
            fallback = first_choice + 1 if first_choice < srv.port_max else srv.port_min
        sock = bind_exclusive_loopback_socket(
            srv.host,
            fallback,
            fixed_port=False,
            port_min=srv.port_min,
            port_max=srv.port_max,
        )
        moved_owner_pid = owner.pid

    actual_port = int(sock.getsockname()[1])
    if not fixed and srv.port_min <= actual_port <= srv.port_max:
        write_last_port(actual_port)

    # listen_address is safe to log; the full URL carries the private URL secret and is not.
    listen_address = f"http://{srv.host}:{actual_port}"

    stop = stop_event if stop_event is not None else asyncio.Event()
    proxy = EntraGateApp(
        config,
        token_provider,
        peer_verifier,
        url_secret=url_secret,
        on_secret_rotated=lambda new_secret: _publish_endpoint(
            config, peer_verifier, actual_port, new_secret
        ),
        on_shutdown_requested=stop.set,
    )
    proxy.bound_port = actual_port
    app = proxy.create_web_app()

    try:
        runner = web.AppRunner(app, access_log=None, shutdown_timeout=SHUTDOWN_DRAIN_SECONDS)
        await runner.setup()
        site = web.SockSite(runner, sock)
        await site.start()
    except BaseException:
        sock.close()
        raise

    # Off the event loop: publishing broadcasts a settings change to every window, which
    # can take seconds, and the listener is already accepting requests.
    await asyncio.to_thread(_publish_endpoint, config, peer_verifier, actual_port, url_secret)

    if moved_reason == "foreign":
        logger.warning(
            "Port %d (your usual EntraGate port) was in use by another process%s, so EntraGate "
            "moved to %d and replaced your private URL secret. Harnesses that still use the old "
            "URL are talking to that other process, not to EntraGate: restart them (or paste the "
            "new URL from `entragate env`), and tell your administrator if this keeps happening.",
            first_choice,
            f" (PID {moved_owner_pid})" if moved_owner_pid else "",
            actual_port,
        )
    elif moved_reason == "own-process":
        logger.warning(
            "Port %d (your usual EntraGate port) is held by another of your own programs "
            "(PID %s) that does not answer as EntraGate, so EntraGate moved to %d. Your private "
            "URL secret is unchanged. Restart your harnesses (or open a new terminal) so they "
            "pick up the new port. If PID %s is a hung EntraGate, end it in Task Manager.",
            first_choice,
            moved_owner_pid,
            actual_port,
            moved_owner_pid,
        )
    elif moved_reason == "unbindable":
        logger.warning(
            "Port %d (your usual EntraGate port) could not be bound although nothing is "
            "listening on it (Windows may have reserved it), so EntraGate moved to %d. Restart "
            "your harnesses (or open a new terminal) so they pick up the new port.",
            first_choice,
            actual_port,
        )

    logger.info(
        "EntraGate listening on %s (PID=%d, UserSID=%s, StrictSession=%s)",
        listen_address,
        os.getpid(),
        peer_verifier.expected_sid,
        srv.strict_session_id,
    )
    logger.info("Upstream Azure AI Gateway: %s", config.gateway.upstream_base_url)

    try:
        await stop.wait()
    finally:
        logger.info("Shutting down EntraGate...")
        await runner.cleanup()
        remove_runtime_info_if_owned(os.getpid())
