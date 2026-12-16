"""Device-code sign-in with a configured authority, through the real sign-in library.

Uses the stand-in identity provider from ``scripts/e2e/stand_ins.py`` (HTTPS on loopback
with a certificate authority made for the test) in the shape of an AD FS authority, which
the sign-in library accepts without asking Microsoft about it. Any attempt to reach a host
other than 127.0.0.1 is sent to a proxy that does not exist, so the test fails if the
library contacts Microsoft Entra ID.
"""

from __future__ import annotations

import asyncio
import contextlib
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from aiohttp import web

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "e2e"))

from stand_ins import (
    DEVICE_CODE_GRANT,
    JobCA,
    RecordingUpstream,
    StandInIdP,
    token_injection_checks,
    token_lifetime_checks,
)

from entragate.auth import AuthenticationError, EntraTokenProvider
from entragate.config import AzureADConfig, GatewayConfig, ProxyConfig, ServerConfig
from entragate.proxy import EntraGateApp, bind_exclusive_loopback_socket
from entragate.win_peer_auth import WindowsPeerVerifier

URL_SECRET = "device-code-test-secret-0123456789abcdefghij"

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="DPAPI token cache")


@pytest.fixture
def idp(tmp_path, monkeypatch):
    ca = JobCA(tmp_path / "ca")
    server = StandInIdP(ca)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(ca.ca_file))
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")  # nothing listens there
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    yield server
    server.close()


def _config(tmp_path, idp: StandInIdP) -> AzureADConfig:
    return AzureADConfig(
        tenant_id="00000000-0000-0000-0000-000000000000",
        client_id="11111111-1111-1111-1111-111111111111",
        scopes=("api://22222222-2222-2222-2222-222222222222/.default",),
        authority=idp.authority,
        auth_mode="device_code",
        auto_interactive_login=False,
        token_cache_path=tmp_path / "token_cache.bin",
    )


def test_device_code_sign_in_against_a_configured_authority_then_silent_and_forced_refresh(
    tmp_path, idp
):
    messages: list[str] = []
    login = EntraTokenProvider(_config(tmp_path, idp), on_device_code_message=messages.append)
    status = login.login_interactive_sync(force_prompt=True)
    assert status.authenticated is True
    assert status.username == "e2e-user@stand-in.test"
    assert len(messages) == 1 and "approved automatically" in messages[0]
    assert idp.grants == [DEVICE_CODE_GRANT]

    # A second process (the proxy) uses the saved cache: the cached token, no new grant.
    proxy = EntraTokenProvider(_config(tmp_path, idp))
    assert proxy.get_access_token_sync() == idp.access_tokens[-1]
    assert idp.grants == [DEVICE_CODE_GRANT]

    refreshed = proxy.get_access_token_sync(force_refresh=True)
    assert idp.grants == [DEVICE_CODE_GRANT, "refresh_token"]
    assert refreshed == idp.access_tokens[-1] != idp.access_tokens[0]
    assert all(r.startswith(("GET /adfs/", "POST /adfs/")) for r in idp.requests)


@contextlib.contextmanager
def _running_proxy(config: ProxyConfig) -> Iterator[int]:
    """An in-process proxy on a loopback port that starts while nobody is signed in."""
    proxy_app = EntraGateApp(
        config, EntraTokenProvider(config.azure_ad), WindowsPeerVerifier(), url_secret=URL_SECRET
    )
    sock = bind_exclusive_loopback_socket("127.0.0.1", 0, fixed_port=True)
    port = sock.getsockname()[1]
    proxy_app.bound_port = port
    loop = asyncio.new_event_loop()
    runner = web.AppRunner(proxy_app.create_web_app(), access_log=None)
    loop.run_until_complete(runner.setup())
    loop.run_until_complete(web.SockSite(runner, sock).start())
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        asyncio.run_coroutine_threadsafe(runner.cleanup(), loop).result(30)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)
        loop.close()


def _proxy_config(tmp_path, idp: StandInIdP, upstream: RecordingUpstream) -> ProxyConfig:
    return ProxyConfig(
        azure_ad=_config(tmp_path, idp),
        gateway=GatewayConfig(upstream_base_url=upstream.base, trust_env_proxy=False),
        server=ServerConfig(publish_hkcu_env=False),
    )


def test_signed_in_requests_streams_and_401_replay_through_the_proxy(tmp_path, idp):
    """What the CI job checks against the installed proxy, here against an in-process one.

    The proxy starts while nobody is signed in; the sign-in then happens in another
    provider (as `entragate login` does in its own process).
    """
    upstream = RecordingUpstream(events=4, ack_timeout=10)
    config = _proxy_config(tmp_path, idp, upstream)
    try:
        with _running_proxy(config) as port:
            EntraTokenProvider(config.azure_ad, on_device_code_message=lambda _m: None).login_interactive_sync()
            results = token_injection_checks(port, URL_SECRET, idp, upstream)
    finally:
        upstream.close()
    failed = [what for ok, what in results if not ok]
    assert not failed
    assert len(results) >= 15


def test_token_expiry_refresh_refused_refresh_token_and_sign_in_again_through_the_proxy(tmp_path, idp):
    """An expired token is refreshed without user interaction; a refused refresh token gives
    401 entra_auth_error (no hang, no sign-in started by the proxy); `entragate login` in
    another process restores service without restarting the proxy. The CI job runs the same
    checks against the installed proxy."""
    upstream = RecordingUpstream(events=1, ack_timeout=10)
    config = _proxy_config(tmp_path, idp, upstream)

    def sign_in(force: bool) -> bool:
        # A new provider each time, as `entragate login` runs in its own process.
        login = EntraTokenProvider(config.azure_ad, on_device_code_message=lambda _m: None)
        try:
            return login.login_interactive_sync(force_prompt=force).authenticated
        except AuthenticationError:
            return False

    notes: list[str] = []
    try:
        with _running_proxy(config) as port:
            assert sign_in(False)
            results = token_lifetime_checks(
                port, URL_SECRET, idp, upstream, sign_in, api_key="lifetime-test-key", valid_seconds=6, notes=notes
            )
    finally:
        upstream.close()
    print("\n".join(notes))  # what the proxy did that is observed, not asserted
    failed = [what for ok, what in results if not ok]
    assert not failed
    assert len(results) >= 18
