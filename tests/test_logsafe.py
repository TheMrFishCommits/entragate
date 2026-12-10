"""The private URL secret (and raw malformed request lines) never reach log output."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import socket
import sys

from aiohttp.http_exceptions import BadHttpMessage

from entragate import logsafe
from entragate.auth import AuthStatus
from entragate.config import AzureADConfig, GatewayConfig, ProxyConfig, ServerConfig
from entragate.logsafe import (
    REDACTED,
    MalformedRequestFilter,
    SecretRedactingFilter,
    install_log_protection,
    register_secret,
)
from entragate.proxy import run_proxy_server
from entragate.win_env import (
    load_or_create_url_secret,
    read_runtime_info,
    write_last_port,
)
from entragate.win_peer_auth import PeerAuthResult, WindowsPeerVerifier

_FORMAT = "%(levelname)s [%(name)s] %(message)s"


def _record(
    msg: str,
    args: tuple = (),
    *,
    name: str = "entragate.test",
    level: int = logging.INFO,
    exc_info=None,
) -> logging.LogRecord:
    return logging.LogRecord(name, level, __file__, 1, msg, args, exc_info)


def _exc_info(exc: BaseException):
    try:
        raise exc
    except BaseException:
        return sys.exc_info()


def _fresh_secret() -> str:
    value = secrets.token_urlsafe(32)
    register_secret(value)
    return value


# --------------------------------------------------------------------------------------
# SecretRedactingFilter
# --------------------------------------------------------------------------------------
def test_redacting_filter_removes_a_registered_secret_from_the_message():
    secret = _fresh_secret()
    record = _record(f"GET /{secret}/openai/v1/x")
    assert SecretRedactingFilter().filter(record) is True
    out = logging.Formatter(_FORMAT).format(record)
    assert secret not in out
    assert f"GET /{REDACTED}/openai/v1/x" in out


def test_redacting_filter_removes_a_registered_secret_from_percent_args():
    secret = _fresh_secret()
    record = _record("request %s from pid=%d", (f"/{secret}/v1/models", 42))
    SecretRedactingFilter().filter(record)
    out = logging.Formatter(_FORMAT).format(record)
    assert secret not in out
    assert f"request /{REDACTED}/v1/models from pid=42" in out


def test_redacting_filter_removes_a_registered_secret_from_traceback_text():
    secret = _fresh_secret()
    record = _record(
        "handler failed", level=logging.ERROR, exc_info=_exc_info(ValueError(f"bad target /{secret}/x"))
    )
    SecretRedactingFilter().filter(record)
    out = logging.Formatter(_FORMAT).format(record)
    assert "Traceback" in out  # the traceback itself is kept...
    assert "ValueError: bad target /" + REDACTED + "/x" in out
    assert secret not in out  # ...without the secret


def test_redacting_filter_redacts_existing_exc_text_and_stack_info():
    secret = _fresh_secret()
    record = _record("x")
    record.exc_text = f"Traceback ...\nOSError: {secret}"
    record.stack_info = f"Stack (most recent call last):\n  {secret}"
    SecretRedactingFilter().filter(record)
    out = logging.Formatter(_FORMAT).format(record)
    assert secret not in out


def test_redacting_filter_leaves_unregistered_text_untouched():
    unregistered = secrets.token_urlsafe(32)  # never registered
    record = _record("value %s and %d%%", (unregistered, 5))
    SecretRedactingFilter().filter(record)
    assert record.getMessage() == f"value {unregistered} and 5%"


def test_short_values_are_never_registered_as_secrets():
    register_secret("abc")  # would otherwise redact every "abc" in every log line
    record = _record("abcdef")
    SecretRedactingFilter().filter(record)
    assert record.getMessage() == "abcdef"


# --------------------------------------------------------------------------------------
# MalformedRequestFilter
# --------------------------------------------------------------------------------------
def test_malformed_request_record_is_reduced_to_one_line_without_the_raw_request():
    raw_line = "GET /raw-request-line-with-secret/v1/x?q=a b HTTP/1.1"
    exc = BadHttpMessage(f"Expected HTTP/:\n  b'{raw_line}'\n      ^")
    record = _record(
        "Error handling request from %s",
        ("127.0.0.1",),
        name="aiohttp.server",
        level=logging.ERROR,
        exc_info=_exc_info(exc),
    )
    assert MalformedRequestFilter().filter(record) is True
    out = logging.Formatter(_FORMAT).format(record)
    assert "raw-request-line-with-secret" not in out
    assert "Traceback" not in out
    assert "\n" not in out
    assert "BadHttpMessage" in out
    assert record.levelno == logging.WARNING
    assert record.exc_info is None


def test_malformed_request_filter_leaves_other_exceptions_alone():
    info = _exc_info(RuntimeError("handler bug"))
    record = _record("Unhandled exception", name="aiohttp.server", level=logging.ERROR, exc_info=info)
    MalformedRequestFilter().filter(record)
    assert record.exc_info is info
    assert record.levelno == logging.ERROR
    assert "Traceback" in logging.Formatter(_FORMAT).format(record)


def test_install_log_protection_defaults_to_the_root_handlers_and_is_idempotent():
    handler = logging.NullHandler()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        install_log_protection()
        install_log_protection()
    finally:
        root.removeHandler(handler)
    assert sum(isinstance(f, SecretRedactingFilter) for f in handler.filters) == 1
    server_filters = logging.getLogger("aiohttp.server").filters
    assert server_filters.count(logsafe._malformed_filter) == 1


# --------------------------------------------------------------------------------------
# Integration: malformed request lines that carry the real URL secret
# --------------------------------------------------------------------------------------
class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.setFormatter(logging.Formatter(_FORMAT))
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        # Formatter.format appends exc_text / stack_info, so tracebacks are checked too.
        self.lines.append(self.format(record))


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
        return AuthStatus(authenticated=True)


async def _send_raw(port: int, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(payload)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), timeout=5)
    except (ConnectionError, OSError):
        return b""
    finally:
        writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await writer.wait_closed()


async def test_malformed_request_lines_never_put_the_url_secret_in_the_log(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        write_last_port(s.getsockname()[1])
    config = ProxyConfig(
        azure_ad=AzureADConfig(
            tenant_id="tid", client_id="cid", scopes=("s",), authority="https://login.microsoftonline.com/tid"
        ),
        gateway=GatewayConfig(upstream_base_url="http://127.0.0.1:9"),
        server=ServerConfig(port_min=1024, port_max=65535, publish_hkcu_env=False),
    )

    # Production setup: protected handlers on the root logger (cli._configure_logging).
    protected = _ListHandler()
    install_log_protection([protected])
    # An unprotected handler on aiohttp's own logger sees records before any root handler's
    # redaction runs, so it shows what MalformedRequestFilter alone leaves behind.
    raw_server = _ListHandler()
    root = logging.getLogger()
    server_logger = logging.getLogger("aiohttp.server")
    old_level = root.level
    root.addHandler(protected)
    server_logger.addHandler(raw_server)
    root.setLevel(logging.DEBUG)

    stop = asyncio.Event()
    task = asyncio.create_task(run_proxy_server(config, _Tokens(), _AllowVerifier(), stop_event=stop))
    try:
        for _ in range(200):
            if task.done():
                task.result()
            runtime = read_runtime_info()
            if runtime is not None and runtime.pid == os.getpid():
                break
            await asyncio.sleep(0.02)
        else:
            raise AssertionError("proxy did not start")
        secret = load_or_create_url_secret()
        port = runtime.port
        host = f"Host: 127.0.0.1:{port}\r\n\r\n".encode()
        s = secret.encode()

        for request_line in (
            b"GET /" + s + b"/v1/x?q=a b HTTP/1.1\r\n",  # unencoded space in the query
            b"GET /" + s + b"/v1/\xff\xfe\x80caf\xc3 HTTP/1.1\r\n",  # raw non-ASCII bytes
            b"GET /" + s + b"/v1/x HTTP/9.Z\r\n",  # bad HTTP version
            b"GET /" + s + b"/" + b"a" * 9000 + b" HTTP/1.1\r\n",  # over aiohttp's line limit
        ):
            await _send_raw(port, request_line + host)
        await asyncio.sleep(0.05)
    finally:
        stop.set()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        root.removeHandler(protected)
        server_logger.removeHandler(raw_server)
        root.setLevel(old_level)

    # The malformed lines really were rejected by aiohttp (the test exercised that path).
    assert any("Rejected a malformed HTTP request" in line for line in protected.lines)
    for line in protected.lines + raw_server.lines:
        assert secret not in line
    for line in raw_server.lines:
        assert "Traceback" not in line
        assert "HTTP/1.1" not in line
