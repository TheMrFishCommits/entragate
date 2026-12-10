"""End-to-end integration tests for the streaming EntraGate."""

from __future__ import annotations

import asyncio
import json
import sys

import aiohttp
import pytest
from aiohttp import web

from entragate.auth import AuthStatus
from entragate.config import (
    AzureADConfig,
    GatewayConfig,
    ProxyConfig,
    ServerConfig,
)
from entragate.proxy import EntraGateApp, bind_exclusive_loopback_socket
from entragate.win_peer_auth import PeerAuthResult, WindowsPeerVerifier


class _FakeTokenProvider:
    def __init__(self, tokens: list[str] | None = None) -> None:
        self._tokens = list(tokens or ["jwt-token-v1"])
        self.calls: list[bool] = []
        self.logged_out = False

    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        self.calls.append(force_refresh)
        if force_refresh and len(self._tokens) > 1:
            return self._tokens[-1]
        return self._tokens[0]

    async def login_interactive(self, *, force_prompt: bool = False) -> AuthStatus:
        return AuthStatus(authenticated=True, username="alice@contoso.com", tenant_id="tid")

    def logout(self) -> None:
        self.logged_out = True

    def get_status(self) -> AuthStatus:
        return AuthStatus(
            authenticated=not self.logged_out,
            username=None if self.logged_out else "alice@contoso.com",
            tenant_id="tid",
        )


class _AlwaysDenyVerifier(WindowsPeerVerifier):
    def __init__(self) -> None:
        self.expected_sid = "S-1-5-21-1000-2000-3000-1001"
        self.expected_session_id = 1
        self.strict_session_id = False

    def verify_peer(self, peer_ip: str, peer_port: int, local_ip: str, local_port: int) -> PeerAuthResult:
        return PeerAuthResult(
            allowed=False,
            reason="Peer SID mismatch (simulated other Terminal Server user)",
            peer_pid=99999,
            peer_sid="S-1-5-21-1000-2000-3000-9999",
        )


async def _start_mock_upstream() -> tuple[web.AppRunner, str, list[dict]]:
    received: list[dict] = []

    async def handle_echo(request: web.Request) -> web.Response:
        body = await request.text()
        received.append(
            {
                "method": request.method,
                "path": request.path,
                "query": request.query_string,
                "headers": dict(request.headers),
                "body": body,
            }
        )
        return web.json_response(
            {
                "ok": True,
                "received_auth": request.headers.get("Authorization"),
                "received_apim_key": request.headers.get("Ocp-Apim-Subscription-Key"),
                "received_api_key": request.headers.get("api-key"),
                "received_x_api_key": request.headers.get("x-api-key"),
                "body": body,
            }
        )

    async def handle_sse(request: web.Request) -> web.StreamResponse:
        received.append({"path": request.path, "headers": dict(request.headers)})
        resp = web.StreamResponse(
            status=200,
            headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"},
        )
        await resp.prepare(request)
        for idx in range(3):
            await resp.write(f"data: chunk-{idx}\n\n".encode())
            await asyncio.sleep(0.01)
        await resp.write(b"data: [DONE]\n\n")
        await resp.write_eof()
        return resp

    async def handle_retry_401(request: web.Request) -> web.Response:
        auth = request.headers.get("Authorization")
        if auth == "Bearer expired-jwt":
            return web.json_response({"error": "token expired"}, status=401)
        return web.json_response({"ok": True, "auth": auth})

    app = web.Application()
    app.router.add_route("*", "/openai/v1/sse", handle_sse)
    app.router.add_route("*", "/openai/v1/retry401", handle_retry_401)
    app.router.add_route("*", "/{tail:.*}", handle_echo)

    runner = web.AppRunner(app)
    await runner.setup()
    sock = bind_exclusive_loopback_socket("127.0.0.1", 0, fixed_port=True)
    port = sock.getsockname()[1]
    site = web.SockSite(runner, sock)
    await site.start()
    return runner, f"http://127.0.0.1:{port}", received


async def _start_proxy(
    upstream_url: str,
    token_provider: _FakeTokenProvider,
    verifier: WindowsPeerVerifier,
) -> tuple[web.AppRunner, str]:
    cfg = ProxyConfig(
        azure_ad=AzureADConfig(
            tenant_id="tid",
            client_id="cid",
            scopes=("api://gw/.default",),
            authority="https://login.microsoftonline.com/tid",
        ),
        gateway=GatewayConfig(
            upstream_base_url=upstream_url,
            routes={
                "/openai": f"{upstream_url}/openai",
                "/anthropic": f"{upstream_url}/anthropic",
            },
        ),
        server=ServerConfig(publish_hkcu_env=False),
    )
    proxy_app = EntraGateApp(cfg, token_provider, verifier)
    sock = bind_exclusive_loopback_socket("127.0.0.1", 0, fixed_port=True)
    port = sock.getsockname()[1]
    proxy_app.bound_port = port

    runner = web.AppRunner(proxy_app.create_web_app())
    await runner.setup()
    site = web.SockSite(runner, sock)
    await site.start()
    return runner, f"http://127.0.0.1:{port}"


@pytest.mark.skipif(sys.platform != "win32", reason="Uses real WindowsPeerVerifier")
async def test_end_to_end_openai_anthropic_sse_and_401_retry():
    up_runner, up_url, _received = await _start_mock_upstream()
    tokens = _FakeTokenProvider(["expired-jwt", "fresh-jwt-v2"])
    verifier = WindowsPeerVerifier(strict_session_id=True)
    px_runner, px_url = await _start_proxy(up_url, tokens, verifier)

    try:
        async with aiohttp.ClientSession() as client:
            # 1. Health endpoint works for same user and never exposes JWT
            async with client.get(f"{px_url}/_proxy/health") as resp:
                assert resp.status == 200
                health = await resp.json()
                assert health["authenticated"] is True
                assert health["account"] == "alice@contoso.com"
                assert "expired-jwt" not in json.dumps(health)

            # 2. OpenAI-style harness (Authorization: Bearer <apim-key>)
            async with client.post(
                f"{px_url}/openai/v1/chat/completions",
                headers={"Authorization": "Bearer my-apim-sub-key"},
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
            ) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["received_auth"] == "Bearer expired-jwt"
                assert data["received_apim_key"] == "my-apim-sub-key"
                assert data["received_api_key"] == "my-apim-sub-key"

            # 3. Anthropic-style harness (x-api-key: <apim-key>)
            async with client.post(
                f"{px_url}/anthropic/v1/messages",
                headers={"x-api-key": "claude-apim-key"},
                json={"model": "claude-sonnet", "max_tokens": 10},
            ) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["received_auth"] == "Bearer expired-jwt"
                assert data["received_apim_key"] == "claude-apim-key"
                assert data["received_x_api_key"] is None

            # 4. SSE streaming passthrough
            async with client.post(
                f"{px_url}/openai/v1/sse",
                headers={"Authorization": "Bearer stream-key"},
                json={"stream": True},
            ) as resp:
                assert resp.status == 200
                assert "text/event-stream" in resp.headers.get("Content-Type", "")
                chunks = [line.decode("utf-8") async for line in resp.content]
                combined = "".join(chunks)
                assert "data: chunk-0" in combined
                assert "data: chunk-2" in combined
                assert "data: [DONE]" in combined

            # 5. Upstream 401 triggers forced JWT refresh and succeeds on retry
            async with client.post(
                f"{px_url}/openai/v1/retry401",
                headers={"api-key": "retry-key"},
                json={"hello": "world"},
            ) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["auth"] == "Bearer fresh-jwt-v2"
                assert True in tokens.calls

            # 6. Missing API key fails fast with 401
            async with client.post(f"{px_url}/openai/v1/chat/completions", json={}) as resp:
                assert resp.status == 401
                err = await resp.json()
                assert err["error"]["type"] == "missing_api_key"
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_other_terminal_server_user_is_blocked_with_403():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider(["secret-alice-jwt"])
    deny_verifier = _AlwaysDenyVerifier()
    px_runner, px_url = await _start_proxy(up_url, tokens, deny_verifier)

    try:
        async with aiohttp.ClientSession() as client:
            async with client.post(
                f"{px_url}/openai/v1/chat/completions",
                headers={"Authorization": "Bearer stolen-key"},
                json={"model": "gpt-4o"},
            ) as resp:
                assert resp.status == 403
                body = await resp.json()
                assert body["error"]["type"] == "peer_sid_mismatch"

            # Management endpoint must also be blocked!
            async with client.get(f"{px_url}/_proxy/health") as resp:
                assert resp.status == 403

        # Crucial: Alice's token provider and upstream gateway were NEVER touched!
        assert tokens.calls == []
        assert received == []
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()
