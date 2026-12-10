"""Async streaming HTTP reverse proxy with Windows TCP peer-SID enforcement."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import ssl
import time
from typing import Any
from weakref import WeakKeyDictionary

import aiohttp
from aiohttp import web

from entragate.auth import AuthenticationError, TokenProvider
from entragate.config import ProxyConfig
from entragate.headers import (
    MissingApiKeyError,
    build_upstream_request,
    filter_response_headers,
)
from entragate.win_env import (
    RuntimeInfo,
    compute_preferred_port,
    now_iso_utc,
    remove_runtime_info_if_owned,
    set_hkcu_env_vars,
    write_runtime_info,
)
from entragate.win_peer_auth import PeerAuthResult, WindowsPeerVerifier

logger = logging.getLogger(__name__)
PEER_AUTH_KEY: web.RequestKey[PeerAuthResult] = web.RequestKey("peer_auth", PeerAuthResult)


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
    port_min: int = 41000,
    port_max: int = 49999,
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


class EntraGateApp:
    """Encapsulates the aiohttp proxy application, peer-SID verifier, and upstream client."""

    def __init__(
        self,
        config: ProxyConfig,
        token_provider: TokenProvider,
        peer_verifier: WindowsPeerVerifier,
    ) -> None:
        self.config = config
        self.token_provider = token_provider
        self.peer_verifier = peer_verifier
        self._transport_auth_cache: WeakKeyDictionary[asyncio.BaseTransport, PeerAuthResult] = (
            WeakKeyDictionary()
        )
        self._client_session: aiohttp.ClientSession | None = None
        self.bound_port: int | None = None

    def create_web_app(self) -> web.Application:
        app = web.Application(
            middlewares=[self._peer_sid_middleware],
            client_max_size=0,  # Do not buffer/cap large multimodal payloads in aiohttp
        )
        app.on_startup.append(self._on_startup)
        app.on_cleanup.append(self._on_cleanup)

        # Local management endpoints (still protected by _peer_sid_middleware!)
        app.router.add_get("/_proxy/health", self._handle_health)
        app.router.add_post("/_proxy/login", self._handle_login)
        app.router.add_post("/_proxy/logout", self._handle_logout)

        # Catch-all reverse proxy for every HTTP method and path
        app.router.add_route("*", "/{tail:.*}", self._handle_proxy)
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

    @web.middleware
    async def _peer_sid_middleware(
        self, request: web.Request, handler: Any
    ) -> web.StreamResponse:
        auth = self._verify_request_peer(request)
        if not auth.allowed:
            peername = request.transport.get_extra_info("peername") if request.transport else None
            logger.warning(
                "BLOCKED unauthorized local connection from %s to %s %s: %s",
                peername,
                request.method,
                request.path,
                auth.reason,
            )
            resp = _error_json(
                403,
                "Access denied: this local EntraGate belongs to another Windows user.",
                "peer_sid_mismatch",
            )
            resp.force_close()
            return resp

        request[PEER_AUTH_KEY] = auth
        return await handler(request)

    async def _handle_health(self, request: web.Request) -> web.Response:
        status = self.token_provider.get_status()
        return web.json_response(
            {
                "status": "ok",
                "host": self.config.server.host,
                "port": self.bound_port,
                "user_sid": self.peer_verifier.expected_sid,
                "authenticated": status.authenticated,
                "account": status.username,
                "tenant_id": status.tenant_id,
                "upstream_base_url": self.config.gateway.upstream_base_url,
                "routes": self.config.gateway.routes,
            }
        )

    async def _handle_login(self, request: web.Request) -> web.Response:
        force = request.query.get("force", "").lower() in ("1", "true", "yes")
        try:
            status = await self.token_provider.login_interactive(force_prompt=force)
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
        self.token_provider.logout()
        return web.json_response({"authenticated": False})

    async def _handle_proxy(self, request: web.Request) -> web.StreamResponse:
        client_session = self._client_session
        if client_session is None:
            return _error_json(503, "Proxy client session is not initialized", "proxy_not_ready")
        start = time.monotonic()

        # 1. Fail fast if harness omitted a required API key (avoid unnecessary browser login popup)
        if self.config.gateway.require_api_key:
            try:
                build_upstream_request(
                    path=request.path,
                    raw_query=request.query_string,
                    incoming_headers=request.headers.items(),
                    entra_jwt="validation-placeholder",
                    gateway=self.config.gateway,
                )
            except MissingApiKeyError as exc:
                return _error_json(401, str(exc), "missing_api_key")

        # 2. Acquire per-user Entra ID JWT (silent refresh or singleflight interactive login)
        try:
            jwt_token = await self.token_provider.get_access_token()
        except AuthenticationError as exc:
            logger.error("Entra ID token acquisition failed: %s", exc)
            return _error_json(401, str(exc), "entra_auth_error")

        # 3. Buffer normal-sized JSON payloads (allows clean Content-Length + single 401 JWT retry);
        #    stream huge or chunked request bodies directly to avoid high RAM usage.
        max_retryable_body = 16 * 1024 * 1024  # 16 MiB
        content_length_hdr = request.headers.get("Content-Length")
        body_bytes: bytes | None = None
        stream_body = False

        if request.can_read_body:
            if content_length_hdr is not None and content_length_hdr.isdigit() and int(content_length_hdr) <= max_retryable_body:
                body_bytes = await request.read()
            else:
                stream_body = True

        peer_auth: PeerAuthResult = request[PEER_AUTH_KEY]

        async def _send_upstream(
            current_jwt: str, *, allow_retry_on_401: bool
        ) -> web.StreamResponse:
            try:
                remapped = build_upstream_request(
                    path=request.path,
                    raw_query=request.query_string,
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
                data_arg = request.content.iter_any()
            elif body_bytes is not None:
                data_arg = body_bytes

            async with client_session.request(
                method=request.method,
                url=remapped.upstream_url,
                headers=req_headers,
                data=data_arg,
                allow_redirects=False,
            ) as upstream_resp:
                if upstream_resp.status == 401 and allow_retry_on_401 and not stream_body:
                    logger.info(
                        "Upstream returned 401 for %s %s; attempting forced Entra ID token refresh.",
                        request.method,
                        request.path,
                    )
                    try:
                        refreshed_jwt = await self.token_provider.get_access_token(
                            force_refresh=True
                        )
                    except AuthenticationError as exc:
                        logger.warning("Forced token refresh after 401 failed: %s", exc)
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

                async for chunk in upstream_resp.content.iter_any():
                    if chunk:
                        await downstream.write(chunk)

                await downstream.write_eof()

                elapsed_ms = (time.monotonic() - start) * 1000.0
                logger.info(
                    "%s %s -> %d (%.0fms, pid=%s, key=%s)",
                    request.method,
                    request.path,
                    upstream_resp.status,
                    elapsed_ms,
                    peer_auth.peer_pid,
                    remapped.extracted_api_key_source or "none",
                )
                return downstream

        try:
            return await _send_upstream(jwt_token, allow_retry_on_401=True)

        except asyncio.CancelledError:
            logger.debug("Client disconnected during %s %s", request.method, request.path)
            raise
        except aiohttp.ClientError as exc:
            logger.error("Upstream request failed for %s %s: %s", request.method, request.path, exc)
            return _error_json(
                502,
                f"Failed to reach Azure AI Gateway upstream: {exc}",
                "upstream_connection_error",
            )


async def run_proxy_server(
    config: ProxyConfig,
    token_provider: TokenProvider,
    peer_verifier: WindowsPeerVerifier,
    *,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Bind exclusive per-user loopback socket, publish runtime/env info, and serve."""
    srv = config.server
    if srv.port != 0:
        sock = bind_exclusive_loopback_socket(
            srv.host, srv.port, fixed_port=True
        )
    else:
        preferred = compute_preferred_port(
            peer_verifier.expected_sid, srv.port_min, srv.port_max
        )
        sock = bind_exclusive_loopback_socket(
            srv.host,
            preferred,
            fixed_port=False,
            port_min=srv.port_min,
            port_max=srv.port_max,
        )

    actual_port = int(sock.getsockname()[1])
    proxy_url = f"http://{srv.host}:{actual_port}"

    proxy = EntraGateApp(config, token_provider, peer_verifier)
    proxy.bound_port = actual_port
    app = proxy.create_web_app()

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.SockSite(runner, sock)
    await site.start()

    runtime = RuntimeInfo(
        url=proxy_url,
        host=srv.host,
        port=actual_port,
        pid=os.getpid(),
        user_sid=peer_verifier.expected_sid,
        started_at=now_iso_utc(),
        routes=config.gateway.routes,
    )
    write_runtime_info(runtime)

    if srv.publish_hkcu_env and srv.env_exports:
        rendered = {k: v.format(url=proxy_url, port=actual_port, host=srv.host) for k, v in srv.env_exports.items()}
        try:
            set_hkcu_env_vars(rendered)
            logger.info("Published per-user HKCU env vars: %s", ", ".join(rendered.keys()))
        except Exception as exc:
            logger.warning("Could not publish HKCU environment variables: %s", exc)

    logger.info(
        "EntraGate listening on %s (PID=%d, UserSID=%s, StrictSession=%s)",
        proxy_url,
        os.getpid(),
        peer_verifier.expected_sid,
        srv.strict_session_id,
    )
    logger.info("Upstream Azure AI Gateway: %s", config.gateway.upstream_base_url)

    try:
        if stop_event is not None:
            await stop_event.wait()
        else:
            await asyncio.Event().wait()
    finally:
        logger.info("Shutting down EntraGate...")
        await runner.cleanup()
        remove_runtime_info_if_owned(os.getpid())
