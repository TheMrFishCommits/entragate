"""Instance-proof handshake, single-instance guard, port memory and URL-secret rotation."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import sys
import time

import aiohttp
import pytest
from aiohttp import web

import entragate.instance as instance_module
from entragate.auth import AuthStatus
from entragate.config import AzureADConfig, GatewayConfig, ProxyConfig, ServerConfig
from entragate.instance import (
    INSTANCE_PROOF_PATH,
    PortState,
    ProcessExitWaiter,
    RunningInstance,
    compute_instance_proof,
    find_running_instance,
    inspect_port,
    is_valid_nonce,
    port_has_listener,
    probe_own_instance,
    request_secret_rotation,
    request_shutdown,
)
from entragate.proxy import AlreadyRunningError, PortUnavailableError, run_proxy_server
from entragate.win_env import (
    load_or_create_url_secret,
    read_last_port,
    read_runtime_info,
    write_last_port,
)
from entragate.win_peer_auth import (
    ListenerOwner,
    PeerAuthResult,
    WindowsPeerVerifier,
    loopback_listener_pid,
)


class _AllowVerifier(WindowsPeerVerifier):
    def __init__(self) -> None:
        self.expected_sid = "S-1-5-21-1000-2000-3000-1001"
        self.expected_session_id = 1
        self.strict_session_id = False

    def verify_peer(self, peer_ip: str, peer_port: int, local_ip: str, local_port: int) -> PeerAuthResult:
        return PeerAuthResult(allowed=True, reason="ok", peer_pid=4242, peer_sid=self.expected_sid)


class _Tokens:
    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        return "jwt"

    async def login_interactive(self, *, force_prompt: bool = False) -> AuthStatus:
        return AuthStatus(authenticated=True)

    def logout(self) -> None:
        pass

    def get_status(self) -> AuthStatus:
        return AuthStatus(authenticated=True, username="alice@contoso.com", tenant_id="tid")


@pytest.fixture(autouse=True)
def _isolated_appdata(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))


_handed_out_ports: set[int] = set()


def _free_port() -> int:
    """A loopback port that is free right now and was not handed out before in this run."""
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
        if port not in _handed_out_ports:
            _handed_out_ports.add(port)
            return port
    raise AssertionError("no unused loopback port found")


def _config(port: int = 0) -> ProxyConfig:
    return ProxyConfig(
        azure_ad=AzureADConfig(
            tenant_id="tid", client_id="cid", scopes=("s",), authority="https://login.microsoftonline.com/tid"
        ),
        gateway=GatewayConfig(upstream_base_url="http://127.0.0.1:9"),
        # Wide range so the tests can steer the first-choice port through the "last port" file.
        server=ServerConfig(port=port, port_min=1024, port_max=65535, publish_hkcu_env=False),
    )


@contextlib.asynccontextmanager
async def _running_proxy(config: ProxyConfig, verifier: WindowsPeerVerifier | None = None):
    stop = asyncio.Event()
    task = asyncio.create_task(
        run_proxy_server(config, _Tokens(), verifier or _AllowVerifier(), stop_event=stop)
    )
    try:
        for _ in range(500):
            if task.done():
                task.result()  # surface startup errors
            runtime = read_runtime_info()
            if runtime is not None and runtime.pid == os.getpid():
                break
            await asyncio.sleep(0.02)
        else:
            raise AssertionError("proxy did not start")
        yield runtime
    finally:
        stop.set()
        with contextlib.suppress(asyncio.CancelledError):
            await task


@contextlib.asynccontextmanager
async def _foreign_listener(port: int, record: list[str]):
    """Some other program on the port: answers every request, knows no secret."""

    async def handler(request: web.Request) -> web.Response:
        record.append(request.raw_path)
        return web.json_response({"proof": "0" * 64, "pid": 1, "rotated": True})

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    try:
        yield
    finally:
        await runner.cleanup()


def test_proof_is_bound_to_the_secret_and_the_nonce():
    proof = compute_instance_proof("a" * 43, "n" * 32, 41000)
    assert len(proof) == 64
    assert proof != compute_instance_proof("b" * 43, "n" * 32, 41000)
    assert proof != compute_instance_proof("a" * 43, "m" * 32, 41000)
    # Bound to the port too: an answer relayed from a proxy on another port is useless.
    assert proof != compute_instance_proof("a" * 43, "n" * 32, 41001)
    assert is_valid_nonce("n" * 22)
    assert not is_valid_nonce("short")
    assert not is_valid_nonce("has space " * 4)
    assert not is_valid_nonce("n" * 200)


def test_probe_never_talks_to_non_loopback_hosts():
    assert probe_own_instance("example.com", 80, "a" * 43) is None
    assert probe_own_instance("127.0.0.1", 0, "a" * 43) is None


async def test_running_proxy_proves_itself_without_being_sent_the_secret():
    port = _free_port()
    write_last_port(port)
    async with _running_proxy(_config()) as runtime:
        secret = load_or_create_url_secret()
        assert runtime.port == port
        assert runtime.url == f"http://127.0.0.1:{port}/{secret}"

        found = await asyncio.to_thread(probe_own_instance, "127.0.0.1", port, secret)
        assert found is not None
        assert found.pid == os.getpid()

        # A caller holding a different secret is not convinced, and learns nothing.
        assert await asyncio.to_thread(probe_own_instance, "127.0.0.1", port, "x" * 43) is None

        async with aiohttp.ClientSession() as client:
            async with client.get(f"http://127.0.0.1:{port}{INSTANCE_PROOF_PATH}?nonce={'n' * 32}") as resp:
                assert resp.status == 200
                body = await resp.text()
                assert secret not in body
                assert json.loads(body)["proof"] == compute_instance_proof(secret, "n" * 32, port)
            async with client.get(f"http://127.0.0.1:{port}{INSTANCE_PROOF_PATH}?nonce=bad") as resp:
                assert resp.status == 400
            # Only GET on the exact path skips the URL-secret gate.
            async with client.post(f"http://127.0.0.1:{port}{INSTANCE_PROOF_PATH}?nonce={'n' * 32}") as resp:
                assert resp.status == 403
            async with client.get(f"http://127.0.0.1:{port}{INSTANCE_PROOF_PATH}/x?nonce={'n' * 32}") as resp:
                assert resp.status == 403

    assert read_runtime_info() is None  # cleaned up on shutdown
    assert read_last_port(1024, 65535) == port


async def test_second_start_is_refused_while_the_first_is_running():
    write_last_port(_free_port())
    async with _running_proxy(_config()) as runtime:
        secret = load_or_create_url_secret()
        with pytest.raises(AlreadyRunningError) as excinfo:
            await run_proxy_server(_config(), _Tokens(), _AllowVerifier(), stop_event=asyncio.Event())
        assert excinfo.value.instance.port == runtime.port
        assert excinfo.value.instance.pid == os.getpid()
        # The refused start changed nothing.
        assert load_or_create_url_secret() == secret
        assert read_runtime_info() == runtime


async def test_usual_port_held_by_another_program_moves_the_proxy_and_retires_the_secret(caplog):
    usual = _free_port()
    write_last_port(usual)
    old_secret = load_or_create_url_secret()
    seen: list[str] = []

    async with _foreign_listener(usual, seen):
        with caplog.at_level("WARNING", logger="entragate"):
            async with _running_proxy(_config()) as runtime:
                new_secret = load_or_create_url_secret()
                assert runtime.port != usual
                assert new_secret != old_secret
                assert runtime.url.endswith(f":{runtime.port}/{new_secret}")
                assert read_last_port(1024, 65535) == runtime.port
                moved_to = runtime.port

    # The other program was only ever asked for a proof; it never saw either secret.
    assert seen
    assert all(path.startswith(INSTANCE_PROOF_PATH) for path in seen)
    assert not any(old_secret in path or new_secret in path for path in seen)
    assert "replaced your private URL secret" in caplog.text
    assert old_secret not in caplog.text
    assert new_secret not in caplog.text

    # Next start: the remembered port is used again and the secret stays put.
    async with _running_proxy(_config()) as runtime:
        assert runtime.port == moved_to
        assert load_or_create_url_secret() == new_secret


async def test_fixed_port_in_use_fails_instead_of_moving():
    port = _free_port()
    seen: list[str] = []
    secret = load_or_create_url_secret()
    async with _foreign_listener(port, seen):
        with pytest.raises(PortUnavailableError) as excinfo:
            await run_proxy_server(_config(port), _Tokens(), _AllowVerifier(), stop_event=asyncio.Event())
    assert str(port) in str(excinfo.value)
    assert "server.port" in str(excinfo.value)
    # The occupant could not be identified as this user's own process, so the secret it may
    # have been sent by harnesses is retired; it was never sent the secret by EntraGate.
    assert load_or_create_url_secret() != secret
    assert not any(secret in path for path in seen)
    assert read_runtime_info() is None


async def test_rotation_takes_effect_immediately_on_the_running_proxy():
    write_last_port(_free_port())
    async with _running_proxy(_config()) as runtime:
        old_secret = load_or_create_url_secret()
        base = f"http://127.0.0.1:{runtime.port}"
        live = await asyncio.to_thread(find_running_instance, "127.0.0.1", [runtime.port], old_secret)
        assert live is not None

        assert await asyncio.to_thread(request_secret_rotation, live, old_secret) is True

        new_secret = load_or_create_url_secret()
        assert new_secret != old_secret
        republished = read_runtime_info()
        assert republished is not None
        assert republished.url == f"{base}/{new_secret}"

        async with aiohttp.ClientSession() as client:
            async with client.get(f"{base}/{old_secret}/_proxy/health") as resp:
                assert resp.status == 403
            async with client.get(f"{base}/{new_secret}/_proxy/health") as resp:
                assert resp.status == 200
                assert new_secret not in await resp.text()

        # The old secret can no longer drive the management endpoint either.
        assert await asyncio.to_thread(request_secret_rotation, live, old_secret) is False
        assert load_or_create_url_secret() == new_secret


async def test_impostor_listener_fails_the_instance_proof_and_never_sees_the_secret():
    """A listener that cannot produce the proof is not accepted and is told nothing.

    The control commands repeat the proof themselves and never put the secret in a request,
    so even calling them directly against such a listener (which answers "rotated" to
    everything) neither succeeds nor reveals the secret.
    """
    port = _free_port()
    seen: list[str] = []
    secret = load_or_create_url_secret()
    claimed = RunningInstance(host="127.0.0.1", port=port, pid=1, version=None)
    async with _foreign_listener(port, seen):
        assert await asyncio.to_thread(find_running_instance, "127.0.0.1", [port], secret) is None
        assert await asyncio.to_thread(request_secret_rotation, claimed, secret) is False
        assert await asyncio.to_thread(request_shutdown, claimed, secret) is False
    assert seen  # the impostor was asked for a proof...
    assert not any(secret in path for path in seen)  # ...and never sent the secret
    assert all(path.startswith(INSTANCE_PROOF_PATH) for path in seen)  # no command either
    assert load_or_create_url_secret() == secret


async def test_shutdown_request_stops_the_proxy_cleanly():
    write_last_port(_free_port())
    stop = asyncio.Event()
    task = asyncio.create_task(run_proxy_server(_config(), _Tokens(), _AllowVerifier(), stop_event=stop))
    for _ in range(500):
        runtime = read_runtime_info()
        if runtime is not None:
            break
        await asyncio.sleep(0.02)
    assert runtime is not None
    secret = load_or_create_url_secret()
    live = await asyncio.to_thread(find_running_instance, "127.0.0.1", [runtime.port], secret)
    assert live is not None

    # Wrong secret: refused, proxy keeps running.
    assert await asyncio.to_thread(request_shutdown, live, "x" * 43) is False
    assert not task.done()

    assert await asyncio.to_thread(request_shutdown, live, secret) is True
    await asyncio.wait_for(task, timeout=5)
    assert read_runtime_info() is None
    assert await asyncio.to_thread(find_running_instance, "127.0.0.1", [runtime.port], secret) is None


# --------------------------------------------------------------------------------------
# "Unproven is not absent": the proof, the peer gate, and startup recovery
# --------------------------------------------------------------------------------------
class _SameUserOtherSessionVerifier(_AllowVerifier):
    """strict_session_id: this same Windows user, connecting from another RDS session."""

    def verify_peer(self, peer_ip: str, peer_port: int, local_ip: str, local_port: int) -> PeerAuthResult:
        return PeerAuthResult(
            allowed=False,
            reason="session",
            peer_pid=1,
            peer_sid=self.expected_sid,
            peer_session_id=7,
        )


class _RefusedPeerVerifier(_AllowVerifier):
    def __init__(self, peer_sid: str | None) -> None:
        super().__init__()
        self._peer_sid = peer_sid

    def verify_peer(self, peer_ip: str, peer_port: int, local_ip: str, local_port: int) -> PeerAuthResult:
        return PeerAuthResult(allowed=False, reason="other user", peer_pid=1, peer_sid=self._peer_sid)


class _KnownOwnerVerifier(_AllowVerifier):
    """Answers "whose process holds this port?" with a fixed ListenerOwner."""

    def __init__(self, owner: ListenerOwner) -> None:
        super().__init__()
        self._owner = owner
        self.asked: list[int] = []

    def loopback_listener_owner(self, port: int) -> ListenerOwner:
        self.asked.append(port)
        return self._owner


def _already_set_event() -> asyncio.Event:
    """A stop event for starts that must be refused: if one is not, it returns at once."""
    event = asyncio.Event()
    event.set()
    return event


async def test_same_user_in_another_session_gets_the_proof_but_nothing_else():
    write_last_port(_free_port())
    async with _running_proxy(_config(), _SameUserOtherSessionVerifier()) as runtime:
        secret = load_or_create_url_secret()
        base = f"http://127.0.0.1:{runtime.port}"
        nonce = "n" * 32
        async with aiohttp.ClientSession() as client:
            async with client.get(f"{base}{INSTANCE_PROOF_PATH}?nonce={nonce}") as resp:
                assert resp.status == 200
                body = await resp.json()
                assert body["proof"] == compute_instance_proof(secret, nonce, runtime.port)
            # The proof exemption covers nothing else, not even with the right secret.
            async with client.post(f"{base}{INSTANCE_PROOF_PATH}?nonce={nonce}") as resp:
                assert resp.status == 403
            async with client.get(f"{base}/{secret}/_proxy/health") as resp:
                assert resp.status == 403
                assert (await resp.json())["error"]["type"] == "peer_sid_mismatch"
            async with client.post(
                f"{base}/{secret}/openai/v1/chat/completions", headers={"api-key": "k"}, json={}
            ) as resp:
                assert resp.status == 403
                assert (await resp.json())["error"]["type"] == "peer_sid_mismatch"

        found = await asyncio.to_thread(probe_own_instance, "127.0.0.1", runtime.port, secret)
        assert found is not None
        assert found.pid == os.getpid()


@pytest.mark.parametrize("peer_sid", ["S-1-5-21-1000-2000-3000-9999", None])
async def test_another_user_or_an_unidentified_peer_does_not_get_the_proof(peer_sid):
    write_last_port(_free_port())
    async with _running_proxy(_config(), _RefusedPeerVerifier(peer_sid)) as runtime:
        secret = load_or_create_url_secret()
        async with aiohttp.ClientSession() as client, client.get(
            f"http://127.0.0.1:{runtime.port}{INSTANCE_PROOF_PATH}?nonce={'n' * 32}"
        ) as resp:
            assert resp.status == 403
            assert (await resp.json())["error"]["type"] == "peer_sid_mismatch"
        assert await asyncio.to_thread(probe_own_instance, "127.0.0.1", runtime.port, secret) is None


async def test_second_start_is_refused_when_the_running_proxy_only_answers_the_proof():
    write_last_port(_free_port())
    async with _running_proxy(_config(), _SameUserOtherSessionVerifier()) as runtime:
        secret = load_or_create_url_secret()
        last_port = read_last_port(1024, 65535)
        with pytest.raises(AlreadyRunningError) as excinfo:
            await run_proxy_server(
                _config(), _Tokens(), _SameUserOtherSessionVerifier(), stop_event=_already_set_event()
            )
        assert excinfo.value.instance.port == runtime.port
        # The refused start changed nothing: not the secret, not runtime.json, not last_port.
        assert load_or_create_url_secret() == secret
        assert read_runtime_info() == runtime
        assert read_last_port(1024, 65535) == last_port


async def test_inspect_port_tells_free_proven_and_unproven_ports_apart():
    free = _free_port()
    state = await asyncio.to_thread(inspect_port, "127.0.0.1", free, "x" * 43)
    assert state == PortState(port=free, listening=False)
    assert state.unproven is False

    write_last_port(_free_port())
    async with _running_proxy(_config()) as runtime:
        secret = load_or_create_url_secret()
        state = await asyncio.to_thread(inspect_port, "127.0.0.1", runtime.port, secret)
        assert state.listening is True
        assert state.instance is not None
        assert state.instance.port == runtime.port
        assert state.instance.pid == os.getpid()
        assert state.unproven is False

    occupied = _free_port()
    seen: list[str] = []
    async with _foreign_listener(occupied, seen):
        state = await asyncio.to_thread(inspect_port, "127.0.0.1", occupied, secret)
    assert state.listening is True
    assert state.instance is None
    assert state.unproven is True
    assert not any(secret in path for path in seen)


async def test_probe_gives_up_on_a_listener_that_trickles_bytes_forever():
    writers: list[asyncio.StreamWriter] = []

    async def trickle(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writers.append(writer)
        with contextlib.suppress(ConnectionError, OSError):
            writer.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
            while True:  # a header that never ends, one byte at a time
                await asyncio.sleep(0.2)
                writer.write(b"x")
                await writer.drain()

    server = await asyncio.start_server(trickle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        started = time.monotonic()
        # wait_for: if the deadline were per socket operation, fail instead of hanging.
        result = await asyncio.wait_for(
            asyncio.to_thread(probe_own_instance, "127.0.0.1", port, "x" * 43, timeout=1.0),
            timeout=5,
        )
        elapsed = time.monotonic() - started
    finally:
        for writer in writers:
            writer.close()
        server.close()
        await server.wait_closed()
    assert result is None
    assert elapsed < 2.5
    assert writers  # the probe really did connect and receive the trickle


@pytest.mark.skipif(sys.platform != "win32", reason="Reads the Windows TCP listener table")
async def test_port_checks_read_the_listener_table_and_never_bind_the_port(monkeypatch):
    def must_not_bind(host: str, port: int) -> bool:
        raise AssertionError(f"test-bind of {host}:{port}: only the listener table may be read")

    monkeypatch.setattr(instance_module, "_is_port_bindable", must_not_bind)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = int(listener.getsockname()[1])
        assert loopback_listener_pid(port) == os.getpid()
        assert port_has_listener("127.0.0.1", port) is True
        state = await asyncio.to_thread(inspect_port, "127.0.0.1", port, "x" * 43, timeout=0.3)
        assert state.unproven is True

    free = _free_port()
    assert loopback_listener_pid(free) is None
    assert port_has_listener("127.0.0.1", free) is False
    assert (await asyncio.to_thread(inspect_port, "127.0.0.1", free, "x" * 43)).listening is False
    assert await asyncio.to_thread(find_running_instance, "127.0.0.1", [free], "x" * 43) is None


async def test_usual_port_held_by_my_own_other_program_moves_the_proxy_and_keeps_the_secret(caplog):
    usual = _free_port()
    write_last_port(usual)
    old_secret = load_or_create_url_secret()
    seen: list[str] = []
    verifier = _KnownOwnerVerifier(ListenerOwner(pid=123, same_user=True))

    async with _foreign_listener(usual, seen):
        with caplog.at_level("WARNING", logger="entragate"):
            async with _running_proxy(_config(), verifier) as runtime:
                assert runtime.port != usual
                assert load_or_create_url_secret() == old_secret
                assert runtime.url == f"http://127.0.0.1:{runtime.port}/{old_secret}"

    assert verifier.asked == [usual]
    assert seen
    assert all(path.startswith(INSTANCE_PROOF_PATH) for path in seen)
    assert "held by another of your own programs" in caplog.text
    assert "PID 123" in caplog.text
    assert "URL secret is unchanged" in caplog.text
    assert "replaced your private URL secret" not in caplog.text


async def test_fixed_port_held_by_my_own_other_program_fails_and_keeps_the_secret():
    port = _free_port()
    seen: list[str] = []
    secret = load_or_create_url_secret()
    verifier = _KnownOwnerVerifier(ListenerOwner(pid=123, same_user=True))
    async with _foreign_listener(port, seen):
        with pytest.raises(PortUnavailableError) as excinfo:
            await run_proxy_server(_config(port), _Tokens(), verifier, stop_event=_already_set_event())
    message = str(excinfo.value)
    assert str(port) in message
    assert "PID 123" in message
    assert "replaced" not in message
    assert load_or_create_url_secret() == secret
    assert read_runtime_info() is None
    assert not any(secret in path for path in seen)


class _WildcardListenerVerifier(_AllowVerifier):
    """Reports another process listening on all addresses at one port."""

    def __init__(self, port: int, owner: ListenerOwner) -> None:
        super().__init__()
        self._port = port
        self._owner = owner

    def wildcard_listener_owner(self, port: int) -> ListenerOwner | None:
        return self._owner if port == self._port else None


async def test_all_address_listener_of_another_user_moves_the_proxy_and_retires_the_secret(caplog):
    # The usual port can be bound on 127.0.0.1, but another user's process listens on it
    # on all addresses and gets the requests whenever the proxy is down.
    usual = _free_port()
    write_last_port(usual)
    old_secret = load_or_create_url_secret()
    verifier = _WildcardListenerVerifier(usual, ListenerOwner(pid=456, same_user=False))

    with caplog.at_level("WARNING", logger="entragate"):
        async with _running_proxy(_config(), verifier) as runtime:
            assert runtime.port != usual
            assert load_or_create_url_secret() != old_secret
    assert "replaced your private URL secret" in caplog.text
    assert "PID 456" in caplog.text


async def test_all_address_listener_of_my_own_changes_nothing():
    usual = _free_port()
    write_last_port(usual)
    old_secret = load_or_create_url_secret()
    verifier = _WildcardListenerVerifier(usual, ListenerOwner(pid=456, same_user=True))
    async with _running_proxy(_config(), verifier) as runtime:
        assert runtime.port == usual
        assert load_or_create_url_secret() == old_secret


async def test_fixed_port_with_another_users_all_address_listener_fails():
    port = _free_port()
    old_secret = load_or_create_url_secret()
    verifier = _WildcardListenerVerifier(port, ListenerOwner(pid=456, same_user=False))
    with pytest.raises(PortUnavailableError) as excinfo:
        await run_proxy_server(_config(port), _Tokens(), verifier, stop_event=_already_set_event())
    assert "PID 456" in str(excinfo.value)
    assert load_or_create_url_secret() != old_secret
    assert read_runtime_info() is None


@pytest.mark.skipif(sys.platform != "win32", reason="Waits on a Windows process handle")
def test_exit_waiter_follows_the_process_it_was_opened_for():
    import subprocess

    child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
    waiter = ProcessExitWaiter(child.pid)
    try:
        assert waiter.available
        assert waiter.wait(0.1) is False  # still running
        child.communicate(timeout=10)  # closes stdin, the child exits
        assert waiter.wait(10) is True
    finally:
        waiter.close()
        child.kill()
    # Nothing to watch (no PID): reported as "gone" rather than blocking.
    assert ProcessExitWaiter(None).wait(5) is True
