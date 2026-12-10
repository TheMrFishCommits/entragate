"""End-to-end integration tests for the streaming EntraGate."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import socket
import sys
from collections.abc import Callable

import aiohttp
import pytest
from aiohttp import web
from yarl import URL

from entragate.auth import AuthStatus
from entragate.config import (
    AzureADConfig,
    GatewayConfig,
    ProxyConfig,
    ServerConfig,
)
from entragate.proxy import (
    EntraGateApp,
    bind_exclusive_loopback_socket,
    has_dot_segment,
    split_local_target,
)
from entragate.win_env import load_or_create_url_secret
from entragate.win_peer_auth import PeerAuthResult, WindowsPeerVerifier

TEST_URL_SECRET = "test-url-secret-0123456789abcdefghijklmnopq"
WRONG_URL_SECRET = "evil-url-secret-0123456789abcdefghijklmnopq"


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


class _AlwaysAllowVerifier(WindowsPeerVerifier):
    """Lets the tests exercise the Host / Origin / URL-secret gates on their own.

    It also models the case those gates exist for: the peer-SID check passing for a
    caller that should not have been let through.
    """

    def __init__(self) -> None:
        self.expected_sid = "S-1-5-21-1000-2000-3000-1001"
        self.expected_session_id = 1
        self.strict_session_id = False

    def verify_peer(self, peer_ip: str, peer_port: int, local_ip: str, local_port: int) -> PeerAuthResult:
        return PeerAuthResult(allowed=True, reason="ok", peer_pid=4242, peer_sid=self.expected_sid)


async def _start_mock_upstream() -> tuple[web.AppRunner, str, list[dict]]:
    received: list[dict] = []

    async def handle_echo(request: web.Request) -> web.Response:
        body = await request.text()
        received.append(
            {
                "method": request.method,
                "path": request.path,
                "raw_path": request.raw_path,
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

    async def handle_bad_subscription_key(request: web.Request) -> web.Response:
        received.append({"path": request.path, "headers": dict(request.headers)})
        return web.json_response(
            {"statusCode": 401, "message": "Access denied due to invalid subscription key."},
            status=401,
            headers={
                "WWW-Authenticate": 'AzureApiManagementKey realm="https://gw/openai",name="Ocp-Apim-Subscription-Key",type="header"'
            },
        )

    async def handle_always_invalid_token(request: web.Request) -> web.Response:
        received.append({"path": request.path, "headers": dict(request.headers)})
        return web.json_response(
            {"error": "invalid_token"},
            status=401,
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )

    async def handle_broken_stream(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse(status=200, headers={"Content-Type": "text/event-stream"})
        await resp.prepare(request)
        await resp.write(b"data: partial\n\n")
        await asyncio.sleep(0.05)
        assert request.transport is not None
        request.transport.abort()  # upstream dies without finishing the chunked body
        return resp

    app = web.Application()
    app.router.add_route("*", "/openai/v1/sse", handle_sse)
    app.router.add_route("*", "/openai/v1/retry401", handle_retry_401)
    app.router.add_route("*", "/openai/v1/badkey", handle_bad_subscription_key)
    app.router.add_route("*", "/openai/v1/alwaysinvalid", handle_always_invalid_token)
    app.router.add_route("*", "/openai/v1/broken", handle_broken_stream)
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
    *,
    allowed_origins: tuple[str, ...] = (),
    timeout_seconds: float = 600.0,
    url_secret: str = TEST_URL_SECRET,
    on_secret_rotated: Callable[[str], None] | None = None,
) -> tuple[web.AppRunner, str, str]:
    """Start the proxy. Returns (runner, url-with-secret, bare http://127.0.0.1:port)."""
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
            timeout_seconds=timeout_seconds,
        ),
        server=ServerConfig(publish_hkcu_env=False, allowed_origins=allowed_origins),
    )
    proxy_app = EntraGateApp(
        cfg, token_provider, verifier, url_secret=url_secret, on_secret_rotated=on_secret_rotated
    )
    sock = bind_exclusive_loopback_socket("127.0.0.1", 0, fixed_port=True)
    port = sock.getsockname()[1]
    proxy_app.bound_port = port

    # access_log=None exactly like run_proxy_server: aiohttp's access log line contains the
    # request target, i.e. the URL secret.
    runner = web.AppRunner(proxy_app.create_web_app(), access_log=None)
    await runner.setup()
    site = web.SockSite(runner, sock)
    await site.start()
    address = f"http://127.0.0.1:{port}"
    return runner, f"{address}/{url_secret}", address


@pytest.mark.skipif(sys.platform != "win32", reason="Uses real WindowsPeerVerifier")
async def test_end_to_end_openai_anthropic_sse_and_401_retry():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider(["expired-jwt", "fresh-jwt-v2"])
    verifier = WindowsPeerVerifier(strict_session_id=True)
    px_runner, px_url, _address = await _start_proxy(up_url, tokens, verifier)

    try:
        async with aiohttp.ClientSession() as client:
            # 1. Health endpoint works for same user and never exposes JWT
            async with client.get(f"{px_url}/_proxy/health") as resp:
                assert resp.status == 200
                health = await resp.json()
                assert health["authenticated"] is True
                assert health["account"] == "alice@contoso.com"
                assert "expired-jwt" not in json.dumps(health)
                assert TEST_URL_SECRET not in json.dumps(health)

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
            # The URL secret is stripped before the request leaves the machine
            assert received[-1]["raw_path"] == "/openai/v1/chat/completions"
            assert TEST_URL_SECRET not in json.dumps(received[-1])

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
    px_runner, px_url, _address = await _start_proxy(up_url, tokens, deny_verifier)

    try:
        async with aiohttp.ClientSession() as client:
            # Even with the correct URL secret, another Windows user is refused.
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


async def test_requests_without_the_url_secret_are_rejected():
    """The URL secret is the authorisation boundary: passing the peer-SID check is not enough."""
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider(["secret-alice-jwt"])
    px_runner, _px_url, address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())

    try:
        async with aiohttp.ClientSession() as client:
            for url in (
                f"{address}/openai/v1/chat/completions",
                f"{address}/{WRONG_URL_SECRET}/openai/v1/chat/completions",
                f"{address}/{TEST_URL_SECRET[:-1]}/openai/v1/chat/completions",
                f"{address}/{TEST_URL_SECRET}x/openai/v1/chat/completions",
                f"{address}/openai/{TEST_URL_SECRET}/v1/chat/completions",
            ):
                async with client.post(
                    url, headers={"Authorization": "Bearer some-key"}, json={"model": "gpt-4o"}
                ) as resp:
                    assert resp.status == 403, url
                    body = await resp.json()
                    assert body["error"]["type"] == "url_secret_required"
                    assert TEST_URL_SECRET not in json.dumps(body)

            # Management endpoints need it too
            async with client.get(f"{address}/_proxy/health") as resp:
                assert resp.status == 403
            async with client.post(f"{address}/_proxy/logout") as resp:
                assert resp.status == 403

        assert tokens.calls == []
        assert tokens.logged_out is False
        assert received == []
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_dns_rebinding_host_header_is_rejected():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider()
    px_runner, px_url, address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())
    port = URL(address).port

    try:
        async with aiohttp.ClientSession() as client:
            for bad_host in ("attacker.example", f"attacker.example:{port}", f"127.0.0.1:{port + 1}", "127.0.0.1"):
                async with client.post(
                    f"{px_url}/openai/v1/chat/completions",
                    headers={"Host": bad_host, "Authorization": "Bearer k"},
                    json={},
                ) as resp:
                    assert resp.status == 403, bad_host
                    assert (await resp.json())["error"]["type"] == "invalid_host"
            assert tokens.calls == []
            assert received == []

            # "localhost:<port>" is a legitimate way to address the loopback listener
            async with client.post(
                f"{px_url}/openai/v1/chat/completions",
                headers={"Host": f"localhost:{port}", "Authorization": "Bearer k"},
                json={},
            ) as resp:
                assert resp.status == 200
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_browser_origins_are_rejected_unless_allow_listed():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider()
    px_runner, px_url, _address = await _start_proxy(
        up_url, tokens, _AlwaysAllowVerifier(), allowed_origins=("https://trusted.example",)
    )
    url = f"{px_url}/openai/v1/chat/completions"

    try:
        async with aiohttp.ClientSession() as client:
            for origin in ("https://evil.example", "http://127.0.0.1:8080", "http://localhost:3000", "null", "garbage"):
                async with client.post(
                    url, headers={"Origin": origin, "Authorization": "Bearer k"}, json={}
                ) as resp:
                    assert resp.status == 403, origin
                    assert (await resp.json())["error"]["type"] == "origin_not_allowed"
            assert tokens.calls == []
            assert received == []

            # Desktop webviews with their own scheme, and explicitly allow-listed origins, pass
            for origin in ("vscode-webview://abc123", "https://trusted.example", "HTTPS://Trusted.Example/"):
                async with client.post(
                    url, headers={"Origin": origin, "Authorization": "Bearer k"}, json={}
                ) as resp:
                    assert resp.status == 200, origin
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_encoded_path_and_query_reach_upstream_unchanged():
    up_runner, up_url, received = await _start_mock_upstream()
    px_runner, px_url, _address = await _start_proxy(up_url, _FakeTokenProvider(), _AlwaysAllowVerifier())

    try:
        async with aiohttp.ClientSession() as client:
            # %2F, %3F and %23 must stay encoded: decoding them would change which resource
            # (or which query) the gateway sees. %26 inside a value must not become a separator.
            target = f"{px_url}/openai/v1/files/a%2Fb%3Fc%23d%20e?filter=x%26y&q=a+b%20c&flag&when=1:2/3,4&api-version=2024-10-21&key=harness-key"
            async with client.get(URL(target, encoded=True)) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["received_apim_key"] == "harness-key"

        assert received[-1]["raw_path"] == (
            "/openai/v1/files/a%2Fb%3Fc%23d%20e?filter=x%26y&q=a+b%20c&flag&when=1:2/3,4&api-version=2024-10-21"
        )
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_dot_segments_are_rejected_before_touching_tokens_or_upstream():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider()
    px_runner, px_url, _address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())

    try:
        async with aiohttp.ClientSession() as client:
            for tail in (
                "/openai/../anthropic/v1/messages",
                "/openai/%2e%2e/anthropic/v1/messages",
                "/openai/%2E%2e/admin",
                "/openai/./v1/models",
                "/openai/v1/..",
            ):
                async with client.get(
                    URL(px_url + tail, encoded=True), headers={"api-key": "k"}
                ) as resp:
                    assert resp.status == 400, tail
                    assert (await resp.json())["error"]["type"] == "invalid_path"
        assert tokens.calls == []
        assert received == []
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_management_namespace_is_never_forwarded_upstream():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider()
    px_runner, px_url, _address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())

    try:
        async with aiohttp.ClientSession() as client:
            for method, tail in (
                ("GET", "/_proxy"),
                ("GET", "/_proxy/unknown"),
                ("GET", "/_proxy/login"),  # wrong method
                ("POST", "/_proxy/health"),  # wrong method
            ):
                async with client.request(method, px_url + tail, headers={"api-key": "k"}) as resp:
                    assert resp.status == 404, (method, tail)

            async with client.post(f"{px_url}/_proxy/logout") as resp:
                assert resp.status == 200
                assert (await resp.json()) == {"authenticated": False}
        assert tokens.logged_out is True
        assert tokens.calls == []
        assert received == []
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_401_for_a_bad_subscription_key_does_not_force_a_token_refresh():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider(["jwt-v1", "jwt-v2"])
    px_runner, px_url, _address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())

    try:
        async with aiohttp.ClientSession() as client:
            for _ in range(3):
                async with client.post(
                    f"{px_url}/openai/v1/badkey", headers={"api-key": "wrong-key"}, json={}
                ) as resp:
                    assert resp.status == 401
                    assert "AzureApiManagementKey" in resp.headers["WWW-Authenticate"]
        # No forced refresh against Entra ID, and each request reached the gateway exactly once
        assert tokens.calls == [False, False, False]
        assert len(received) == 3
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_forced_token_refresh_is_rate_limited():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider(["jwt-v1", "jwt-v2"])
    px_runner, px_url, _address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())

    try:
        async with aiohttp.ClientSession() as client:
            for _ in range(4):
                async with client.post(
                    f"{px_url}/openai/v1/alwaysinvalid", headers={"api-key": "k"}, json={}
                ) as resp:
                    assert resp.status == 401
        # Only the first 401 inside the cooldown window triggers a forced refresh + replay
        assert tokens.calls.count(True) == 1
        assert len(received) == 5
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_upstream_failure_mid_stream_is_not_reported_as_a_complete_response():
    up_runner, up_url, _received = await _start_mock_upstream()
    px_runner, px_url, _address = await _start_proxy(up_url, _FakeTokenProvider(), _AlwaysAllowVerifier())

    try:
        async with aiohttp.ClientSession() as client:
            with pytest.raises(aiohttp.ClientError):
                async with client.post(
                    f"{px_url}/openai/v1/broken", headers={"api-key": "k"}, json={"stream": True}
                ) as resp:
                    assert resp.status == 200
                    await resp.read()
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_url_secret_and_credentials_never_reach_the_log(caplog: pytest.LogCaptureFixture):
    up_runner, up_url, _received = await _start_mock_upstream()
    tokens = _FakeTokenProvider(["super-secret-jwt"])
    px_runner, px_url, address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())
    port = URL(address).port

    try:
        # Root logger at DEBUG: every logger counts (aiohttp.access / aiohttp.server too), and
        # caplog's handler has no redacting filter here, so nothing may log the secret at all.
        with caplog.at_level(logging.DEBUG):
            async with aiohttp.ClientSession() as client:
                ok = f"{px_url}/openai/v1/chat/completions?api-key=query-key"
                async with client.post(ok, json={}) as resp:
                    assert resp.status == 200
                async with client.post(ok, headers={"Origin": "https://evil.example"}, json={}) as resp:
                    assert resp.status == 403
                async with client.post(ok, headers={"Host": f"evil.example:{port}"}, json={}) as resp:
                    assert resp.status == 403
                async with client.post(
                    f"{address}/{WRONG_URL_SECRET}/openai/v1/x", headers={"api-key": "header-key"}, json={}
                ) as resp:
                    assert resp.status == 403
                async with client.post(f"{px_url}/openai/v1/alwaysinvalid", headers={"api-key": "header-key"}, json={}) as resp:
                    assert resp.status == 401

        assert "/openai/v1/chat/completions" in caplog.text  # requests are logged...
        for forbidden in (TEST_URL_SECRET, WRONG_URL_SECRET, "super-secret-jwt", "query-key", "header-key"):
            assert forbidden not in caplog.text  # ...but never secrets
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


def test_split_local_target_strips_only_an_exact_secret_segment():
    s = TEST_URL_SECRET
    assert split_local_target(f"/{s}/openai/v1/x?a=1&b=%26", s) == ("/openai/v1/x", "a=1&b=%26")
    assert split_local_target(f"/{s}", s) == ("/", "")
    assert split_local_target(f"/{s}/", s) == ("/", "")
    assert split_local_target(f"/{s}?x=1", s) == ("/", "x=1")
    assert split_local_target(f"/{s}//double", s) == ("//double", "")

    assert split_local_target("/openai/v1/x", s) is None
    assert split_local_target(f"/{s}x/openai", s) is None
    assert split_local_target(f"/{s[:-1]}/openai", s) is None
    assert split_local_target(f"/{s.upper()}/openai", s) is None
    assert split_local_target(f"http://127.0.0.1/{s}/openai", s) is None
    assert split_local_target(f"/x?/{s}/openai", s) is None
    assert split_local_target("", s) is None
    assert split_local_target("*", s) is None


def test_has_dot_segment():
    assert has_dot_segment("/a/../b")
    assert has_dot_segment("/a/%2e%2E/b")
    assert has_dot_segment("/a/./b")
    assert has_dot_segment("/..")
    assert not has_dot_segment("/a/b.c/..d/e..")
    assert not has_dot_segment("/v1/files/a%2Fb")


@pytest.mark.parametrize(
    "path",
    [
        "/a/%2e%2e/b",  # percent-encoded ..
        "/a%2F..%2Fb",  # encoded separators around ..
        "/a/..%5Cb",  # encoded backslash separator
        "/a/..;x/b",  # ;parameter suffix
        "/a/%252e%252e/b",  # double-encoded ..
    ],
)
def test_has_dot_segment_sees_through_disguised_traversal(path):
    assert has_dot_segment(path) is True


@pytest.mark.parametrize(
    "path", ["/v1/models/gpt-4.1", "/a/b..c/d", "/a/.hidden/b", "/files/a%2Fb"]
)
def test_has_dot_segment_allows_ordinary_dotted_names(path):
    assert has_dot_segment(path) is False


def test_short_url_secret_is_refused():
    cfg = ProxyConfig(
        azure_ad=AzureADConfig(
            tenant_id="tid", client_id="cid", scopes=("s",), authority="https://login.microsoftonline.com/tid"
        ),
        gateway=GatewayConfig(upstream_base_url="https://gw.example"),
    )
    with pytest.raises(ValueError, match="url_secret"):
        EntraGateApp(cfg, _FakeTokenProvider(), _AlwaysAllowVerifier(), url_secret="short")


async def test_unparseable_origin_is_refused_with_403_not_a_server_error():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider()
    px_runner, px_url, _address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())

    try:
        async with aiohttp.ClientSession() as client, client.post(
            f"{px_url}/openai/v1/chat/completions",
            headers={"Origin": "http://[::1", "Authorization": "Bearer k"},
            json={},
        ) as resp:
            assert resp.status == 403
            assert (await resp.json())["error"]["type"] == "origin_not_allowed"
        assert tokens.calls == []
        assert received == []
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_management_namespace_look_alikes_are_404_and_never_forwarded():
    up_runner, up_url, received = await _start_mock_upstream()
    tokens = _FakeTokenProvider()
    px_runner, px_url, _address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())

    try:
        async with aiohttp.ClientSession() as client:
            for tail in (
                "//_proxy/health",
                "/%5Fproxy/health",
                "/_PROXY/health",
                "/_proxy/unknown",
                f"/_entragate/proof?nonce={'n' * 32}",
                "/_entragate/anything",
            ):
                async with client.get(
                    URL(px_url + tail, encoded=True), headers={"api-key": "k"}
                ) as resp:
                    assert resp.status == 404, tail
                    assert (await resp.json())["error"]["type"] == "not_found", tail
        assert tokens.calls == []
        assert received == []
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


def _closed_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def test_unreachable_upstream_gives_502_without_revealing_its_address(caplog):
    dead_port = _closed_loopback_port()
    dead_upstream = f"http://127.0.0.1:{dead_port}"
    px_runner, px_url, _address = await _start_proxy(
        dead_upstream, _FakeTokenProvider(), _AlwaysAllowVerifier()
    )

    try:
        with caplog.at_level(logging.ERROR, logger="entragate"):
            async with aiohttp.ClientSession() as client, client.post(
                f"{px_url}/openai/v1/chat/completions", headers={"api-key": "k"}, json={}
            ) as resp:
                assert resp.status == 502
                body = await resp.json()
        message = body["error"]["message"]
        assert body["error"]["type"] == "upstream_connection_error"
        assert "ClientConnectorError" in message  # names the exception type...
        assert str(dead_port) not in message  # ...but not the internal address
        assert "127.0.0.1" not in message
        # The detail goes to the log, where an administrator can see it.
        assert f"127.0.0.1:{dead_port}" in caplog.text
    finally:
        await px_runner.cleanup()


@contextlib.asynccontextmanager
async def _silent_upstream():
    """Accepts connections and reads requests, but never answers."""
    writers: list[asyncio.StreamWriter] = []

    async def on_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writers.append(writer)
        with contextlib.suppress(ConnectionError, OSError):
            while await reader.read(4096):
                pass

    server = await asyncio.start_server(on_connect, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    finally:
        for writer in writers:
            writer.close()
        server.close()
        await server.wait_closed()


async def test_upstream_read_timeout_gives_502_that_names_the_timeout():
    async with _silent_upstream() as up_url:
        px_runner, px_url, _address = await _start_proxy(
            up_url, _FakeTokenProvider(), _AlwaysAllowVerifier(), timeout_seconds=0.3
        )
        try:
            async with aiohttp.ClientSession() as client, client.post(
                f"{px_url}/openai/v1/chat/completions", headers={"api-key": "k"}, json={}
            ) as resp:
                assert resp.status == 502
                message = (await resp.json())["error"]["message"]
        finally:
            await px_runner.cleanup()
    # str(TimeoutError()) is "", so a message built from str(exc) alone would end in ": "
    # or "()" and tell the user nothing.
    named = re.search(r"\(([^)]*)\)", message)
    assert named is not None, message
    assert "Timeout" in named.group(1), message


class _StaleUntilForcedTokens(_FakeTokenProvider):
    """Returns the cached token; only a forced refresh replaces "stale" with "fresh"."""

    def __init__(self) -> None:
        super().__init__(["stale"])
        self.cached = "stale"

    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        self.calls.append(force_refresh)
        if force_refresh:
            self.cached = "fresh"
        return self.cached


async def test_concurrent_401s_share_one_forced_refresh_and_all_succeed():
    seen: list[str | None] = []

    async def handler(request: web.Request) -> web.Response:
        auth = request.headers.get("Authorization")
        seen.append(auth)
        if auth == "Bearer stale":
            await asyncio.sleep(0.1)  # keep every first attempt in flight together
            return web.json_response(
                {"error": "expired"}, status=401, headers={"WWW-Authenticate": "Bearer"}
            )
        return web.json_response({"ok": True, "auth": auth})

    up_app = web.Application()
    up_app.router.add_route("*", "/{tail:.*}", handler)
    up_runner = web.AppRunner(up_app)
    await up_runner.setup()
    up_sock = bind_exclusive_loopback_socket("127.0.0.1", 0, fixed_port=True)
    await web.SockSite(up_runner, up_sock).start()
    up_url = f"http://127.0.0.1:{up_sock.getsockname()[1]}"

    tokens = _StaleUntilForcedTokens()
    px_runner, px_url, _address = await _start_proxy(up_url, tokens, _AlwaysAllowVerifier())

    async def one(client: aiohttp.ClientSession) -> tuple[int, dict]:
        async with client.post(
            f"{px_url}/openai/v1/chat/completions", headers={"api-key": "k"}, json={}
        ) as resp:
            return resp.status, await resp.json()

    try:
        async with aiohttp.ClientSession() as client:
            results = await asyncio.gather(*(one(client) for _ in range(6)))
        assert [status for status, _body in results] == [200] * 6
        assert all(body["auth"] == "Bearer fresh" for _status, body in results)
        assert tokens.calls.count(True) == 1
        # Every request really did hit the 401 first (the race was exercised).
        assert seen.count("Bearer stale") == 6
        assert seen.count("Bearer fresh") == 6
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()


async def test_rotation_succeeds_even_if_publishing_the_new_url_fails(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    old_secret = load_or_create_url_secret()

    def broken_publish(_new_secret: str) -> None:
        raise OSError("runtime.json is locked")

    up_runner, up_url, received = await _start_mock_upstream()
    px_runner, px_url, address = await _start_proxy(
        up_url,
        _FakeTokenProvider(),
        _AlwaysAllowVerifier(),
        url_secret=old_secret,
        on_secret_rotated=broken_publish,
    )

    try:
        async with aiohttp.ClientSession() as client:
            async with client.post(f"{px_url}/_proxy/rotate-secret") as resp:
                assert resp.status == 200
                assert await resp.json() == {"rotated": True, "published": False}

            new_secret = load_or_create_url_secret()
            assert new_secret != old_secret
            async with client.get(f"{address}/{new_secret}/_proxy/health") as resp:
                assert resp.status == 200
            async with client.get(f"{address}/{old_secret}/_proxy/health") as resp:
                assert resp.status == 403
        assert received == []
    finally:
        await px_runner.cleanup()
        await up_runner.cleanup()
