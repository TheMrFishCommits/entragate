"""Recognise this user's own running EntraGate without revealing the URL secret.

The CLI and a second ``entragate serve`` both need to know whether "whatever is listening
on my port" really is this user's proxy. On a shared host that port may be held by a
different user's process, so sending it the URL secret to find out would give the secret
away. Instead the caller sends a random nonce and the proxy answers with
``HMAC-SHA256(url_secret, port || nonce)``: only a process that already holds the secret
can produce the answer, the answer is worthless for any other nonce, and an answer relayed
from a proxy on a different port does not verify.

"No proof" is not the same as "not mine": a proxy that is still starting, is busy, or
refuses the caller answers nothing. ``inspect_port`` therefore reports three states
(free, proven, occupied-but-unproven) and callers decide what an unproven port means.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import socket
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from entragate.win_env import _is_port_bindable
from entragate.win_peer_auth import loopback_listener_pid

INSTANCE_PROOF_PATH = "/_entragate/proof"
# Control commands. They are authorised with a MAC over a one-time challenge from the proxy,
# so the URL secret itself never travels in a request made by the command line.
CONTROL_ACTION_PATHS = {
    "rotate-secret": "/_entragate/rotate-secret",
    "shutdown": "/_entragate/shutdown",
}
_PROOF_CONTEXT = b"entragate:instance-proof:v2:"
_CONTROL_CONTEXT = b"entragate:control:v1:"
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{22,128}$")
_MAX_RESPONSE_BYTES = 16 * 1024
DEFAULT_PROBE_TIMEOUT_SECONDS = 2.0
_RETRY_PAUSE_SECONDS = 0.5


@dataclass(frozen=True)
class RunningInstance:
    host: str
    port: int
    pid: int | None
    version: str | None


@dataclass(frozen=True)
class PortState:
    """What was found on one candidate port."""

    port: int
    listening: bool
    instance: RunningInstance | None = None

    @property
    def unproven(self) -> bool:
        """Something is listening there but did not prove it is this user's proxy."""
        return self.listening and self.instance is None


class ProcessExitWaiter:
    """Wait for one specific process to end.

    The handle is opened before the process is asked to stop, so the wait is tied to that
    process and not to whatever might reuse its PID afterwards.
    """

    _SYNCHRONIZE = 0x00100000

    def __init__(self, pid: int | None) -> None:
        self._handle: int | None = None
        self._kernel32: Any = None
        if pid is None or pid <= 0 or sys.platform != "win32":
            return
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        self._kernel32 = kernel32
        self._handle = kernel32.OpenProcess(self._SYNCHRONIZE, False, pid) or None

    @property
    def available(self) -> bool:
        return self._handle is not None

    def wait(self, seconds: float) -> bool:
        """True once the process has ended (or cannot be watched), False on timeout."""
        if self._handle is None:
            return True
        return bool(
            self._kernel32.WaitForSingleObject(self._handle, max(0, int(seconds * 1000))) == 0
        )

    def close(self) -> None:
        if self._handle is not None:
            self._kernel32.CloseHandle(self._handle)
            self._handle = None


def is_valid_nonce(nonce: str) -> bool:
    return bool(_NONCE_RE.fullmatch(nonce))


def compute_instance_proof(url_secret: str, nonce: str, port: int) -> str:
    """HMAC-SHA256 over a domain-separated ``port:nonce``, keyed with the URL secret."""
    message = _PROOF_CONTEXT + str(int(port)).encode("ascii") + b":" + nonce.encode("ascii")
    return hmac.new(url_secret.encode("ascii"), message, hashlib.sha256).hexdigest()


def compute_control_mac(url_secret: str, action: str, challenge: str, port: int) -> str:
    """HMAC-SHA256 that authorises one control ``action`` for one ``challenge`` on one port."""
    message = (
        _CONTROL_CONTEXT
        + action.encode("ascii")
        + b":"
        + str(int(port)).encode("ascii")
        + b":"
        + challenge.encode("ascii")
    )
    return hmac.new(url_secret.encode("ascii"), message, hashlib.sha256).hexdigest()


def _loopback_request(
    method: str, host: str, port: int, target: str, timeout: float
) -> tuple[int, dict[str, Any]] | None:
    """One plain-HTTP request to 127.0.0.1 only (never an arbitrary host or URL scheme).

    ``timeout`` is a deadline for the whole exchange, not per socket operation, so a
    listener that trickles its answer cannot stall the caller. Only a small JSON object
    with a ``Content-Length`` is accepted.
    """
    if host != "127.0.0.1" or not (1 <= port <= 65535):
        return None
    deadline = time.monotonic() + timeout
    request = (
        f"{method} {target} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Accept: application/json\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    buf = b""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(request)
            while len(buf) < _MAX_RESPONSE_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                sock.settimeout(remaining)
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if _response_complete(buf):
                    break
        return _parse_json_response(buf)
    except (OSError, ValueError):
        return None


def _split_response(buf: bytes) -> tuple[int, int | None, bytes] | None:
    """Return (status, content_length, body_so_far) once the header block is complete."""
    head, sep, body = buf.partition(b"\r\n\r\n")
    if not sep:
        return None
    lines = head.split(b"\r\n")
    parts = lines[0].split(b" ", 2)
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/1."):
        raise ValueError("not an HTTP response")
    status = int(parts[1])
    length: int | None = None
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    return status, length, body


def _response_complete(buf: bytes) -> bool:
    parsed = _split_response(buf)
    return parsed is not None and parsed[1] is not None and len(parsed[2]) >= parsed[1]


def _parse_json_response(buf: bytes) -> tuple[int, dict[str, Any]] | None:
    parsed = _split_response(buf)
    if parsed is None:
        return None
    status, length, body = parsed
    if length is None or len(body) < length:
        return None
    data = json.loads(body[:length].decode("utf-8"))
    return (status, data) if isinstance(data, dict) else None


def _probe(
    host: str, port: int, url_secret: str, timeout: float
) -> tuple[RunningInstance, str | None] | None:
    """Proof handshake; returns the proven instance and the one-time challenge it issued."""
    nonce = secrets.token_urlsafe(32)
    result = _loopback_request("GET", host, port, f"{INSTANCE_PROOF_PATH}?nonce={nonce}", timeout)
    if result is None or result[0] != 200:
        return None
    data = result[1]
    proof = data.get("proof")
    if not isinstance(proof, str):
        return None
    expected = compute_instance_proof(url_secret, nonce, port)
    if not hmac.compare_digest(proof.encode("utf-8", "replace"), expected.encode("ascii")):
        return None
    pid = data.get("pid")
    version = data.get("version")
    challenge = data.get("challenge")
    instance = RunningInstance(
        host=host,
        port=port,
        pid=pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
        version=version if isinstance(version, str) else None,
    )
    return instance, challenge if isinstance(challenge, str) and is_valid_nonce(challenge) else None


def probe_own_instance(
    host: str, port: int, url_secret: str, *, timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS
) -> RunningInstance | None:
    """Return the instance on ``host:port`` if it proves it holds ``url_secret``, else None.

    The secret itself is never sent.
    """
    found = _probe(host, port, url_secret, timeout)
    return found[0] if found is not None else None


def port_has_listener(host: str, port: int) -> bool:
    """True if some process is listening on the port.

    Reads the OS listener table, which does not touch the port. Only if that is unavailable
    does it fall back to a test ``bind()`` (which briefly occupies the port).
    """
    try:
        return loopback_listener_pid(port) is not None
    except OSError:
        return not _is_port_bindable(host, port)


def inspect_port(
    host: str,
    port: int,
    url_secret: str,
    *,
    attempts: int = 1,
    timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
) -> PortState:
    """Classify a port as free, this user's proxy (proven), or occupied but unproven.

    ``attempts`` > 1 gives a proxy that is still starting or momentarily busy time to answer.
    """
    for attempt in range(max(1, attempts)):
        if not port_has_listener(host, port):
            return PortState(port=port, listening=False)
        found = probe_own_instance(host, port, url_secret, timeout=timeout)
        if found is not None:
            return PortState(port=port, listening=True, instance=found)
        if attempt + 1 < attempts:
            time.sleep(_RETRY_PAUSE_SECONDS)
    return PortState(port=port, listening=True)


def survey_ports(
    host: str,
    ports: Iterable[int | None],
    url_secret: str,
    *,
    attempts: int = 1,
    timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
) -> list[PortState]:
    """``inspect_port`` for each distinct valid candidate, in order; stops at the first proof."""
    seen: set[int] = set()
    states: list[PortState] = []
    for port in ports:
        if port is None or port in seen or not (1 <= port <= 65535):
            continue
        seen.add(port)
        state = inspect_port(host, port, url_secret, attempts=attempts, timeout=timeout)
        states.append(state)
        if state.instance is not None:
            break
    return states


def find_running_instance(
    host: str,
    ports: Iterable[int | None],
    url_secret: str,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
) -> RunningInstance | None:
    """Check candidate ports (in order) for this user's own running proxy.

    None means "not proven", which covers both "nothing there" and "something there that
    did not answer". Use ``survey_ports`` when that difference matters.
    """
    for state in survey_ports(host, ports, url_secret, timeout=timeout):
        if state.instance is not None:
            return state.instance
    return None


def _control(
    instance: RunningInstance, url_secret: str, action: str, confirm_key: str, timeout: float
) -> bool:
    """Run one control command against this user's proxy without ever sending the secret.

    The listener first has to prove again that it holds the secret, and hands out a one-time
    challenge with that proof. The command is then authorised with a MAC over the action,
    the port and that challenge. A listener that is not the proxy gets no command at all,
    and a MAC it might capture is valid for nothing else.
    """
    deadline = time.monotonic() + timeout
    found = _probe(
        instance.host, instance.port, url_secret, min(timeout, DEFAULT_PROBE_TIMEOUT_SECONDS)
    )
    if found is None or found[1] is None:
        return False
    challenge = found[1]
    mac = compute_control_mac(url_secret, action, challenge, instance.port)
    result = _loopback_request(
        "POST",
        instance.host,
        instance.port,
        f"{CONTROL_ACTION_PATHS[action]}?challenge={challenge}&mac={mac}",
        max(0.5, deadline - time.monotonic()),
    )
    return result is not None and result[0] == 200 and result[1].get(confirm_key) is True


def request_secret_rotation(
    instance: RunningInstance, url_secret: str, *, timeout: float = 10.0
) -> bool:
    """Ask this user's running proxy to switch to a fresh URL secret immediately."""
    return _control(instance, url_secret, "rotate-secret", "rotated", timeout)


def request_shutdown(instance: RunningInstance, url_secret: str, *, timeout: float = 10.0) -> bool:
    """Ask this user's running proxy to exit cleanly."""
    return _control(instance, url_secret, "shutdown", "stopping", timeout)
