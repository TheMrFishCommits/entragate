"""Kernel-enforced Windows TCP peer-SID verification for Terminal Server isolation.

On Windows Terminal Servers (RDSH / AVD multi-session), 127.0.0.1 is shared across
all logged-in users. This module uses GetExtendedTcpTable + OpenProcessToken to
verify that the process owning the connecting loopback TCP socket belongs to the
exact same Windows User SID (and optionally the same RDS Session ID) as this proxy.

Security posture: strictly FAIL-CLOSED. Any lookup failure, access denial (typical
when another user's process connects), or SID mismatch rejects the connection.
"""

from __future__ import annotations

import ctypes
import ipaddress
import logging
import os
import socket
import struct
import sys
from ctypes import wintypes
from dataclasses import dataclass
from typing import Protocol

logger = logging.getLogger(__name__)

# Win32 constants
AF_INET = 2
AF_INET6 = 23
TCP_TABLE_OWNER_PID_LISTENER = 3
TCP_TABLE_OWNER_PID_CONNECTIONS = 4
NO_ERROR = 0
ERROR_INSUFFICIENT_BUFFER = 122

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1

# Valid TCP states for an active client socket making an HTTP request
# (includes half-closed FIN_WAIT states when a client calls shutdown(SHUT_WR))
MIB_TCP_STATE_ESTAB = 5
MIB_TCP_STATE_FIN_WAIT1 = 6
MIB_TCP_STATE_FIN_WAIT2 = 7
MIB_TCP_STATE_CLOSE_WAIT = 8
ACTIVE_CLIENT_TCP_STATES = frozenset(
    {
        MIB_TCP_STATE_ESTAB,
        MIB_TCP_STATE_FIN_WAIT1,
        MIB_TCP_STATE_FIN_WAIT2,
        MIB_TCP_STATE_CLOSE_WAIT,
    }
)


@dataclass(frozen=True)
class PeerAuthResult:
    allowed: bool
    reason: str
    peer_pid: int | None = None
    peer_sid: str | None = None
    peer_session_id: int | None = None


@dataclass(frozen=True)
class ListenerOwner:
    """Who holds a loopback listening port. ``same_user`` is None when it cannot be told."""

    pid: int | None
    same_user: bool | None


@dataclass(frozen=True)
class TcpConnectionRow:
    state: int
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    owning_pid: int


class PeerInspectorBackend(Protocol):
    """Abstraction over Win32 calls to enable deterministic unit testing."""

    def get_current_user_sid(self) -> str: ...
    def get_current_session_id(self) -> int: ...
    def list_ipv4_tcp_connections(self) -> list[TcpConnectionRow]: ...
    def get_process_sid(self, pid: int) -> str | None: ...
    def get_process_session_id(self, pid: int) -> int | None: ...


class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", wintypes.DWORD),
    ]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [
        ("User", _SID_AND_ATTRIBUTES),
    ]


def _dword_to_ipv4(dword_addr: int) -> str:
    return socket.inet_ntoa(struct.pack("=I", dword_addr))


def _dword_to_port(dword_port: int) -> int:
    return socket.ntohs(dword_port & 0xFFFF)


class WindowsPeerInspectorBackend:
    """Real Win32 implementation using iphlpapi, kernel32, and advapi32."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise RuntimeError("WindowsPeerInspectorBackend requires Windows")

        self._iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        self._iphlpapi.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
            wintypes.ULONG,
            ctypes.c_int,
            wintypes.ULONG,
        ]
        self._iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

        self._kernel32.GetCurrentProcess.argtypes = []
        self._kernel32.GetCurrentProcess.restype = wintypes.HANDLE

        self._kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        self._kernel32.OpenProcess.restype = wintypes.HANDLE

        self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel32.CloseHandle.restype = wintypes.BOOL

        self._kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        self._kernel32.LocalFree.restype = ctypes.c_void_p

        self._kernel32.ProcessIdToSessionId.argtypes = [
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._kernel32.ProcessIdToSessionId.restype = wintypes.BOOL

        self._advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        self._advapi32.OpenProcessToken.restype = wintypes.BOOL

        self._advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._advapi32.GetTokenInformation.restype = wintypes.BOOL

        self._advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self._advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    def _sid_from_process_handle(self, process_handle: wintypes.HANDLE) -> str | None:
        token_handle = wintypes.HANDLE()
        if not self._advapi32.OpenProcessToken(
            process_handle, TOKEN_QUERY, ctypes.byref(token_handle)
        ):
            return None

        try:
            needed = wintypes.DWORD(0)
            self._advapi32.GetTokenInformation(
                token_handle, TOKEN_USER_CLASS, None, 0, ctypes.byref(needed)
            )
            if needed.value == 0:
                return None

            buf = ctypes.create_string_buffer(needed.value)
            if not self._advapi32.GetTokenInformation(
                token_handle, TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
            ):
                return None

            token_user = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
            sid_str_ptr = ctypes.c_void_p()
            if not self._advapi32.ConvertSidToStringSidW(
                token_user.User.Sid, ctypes.byref(sid_str_ptr)
            ):
                return None

            try:
                if sid_str_ptr.value is None:
                    return None
                return ctypes.wstring_at(sid_str_ptr.value)
            finally:
                self._kernel32.LocalFree(sid_str_ptr)
        finally:
            self._kernel32.CloseHandle(token_handle)

    def get_current_user_sid(self) -> str:
        sid = self._sid_from_process_handle(self._kernel32.GetCurrentProcess())
        if not sid:
            raise OSError("Failed to resolve current Windows User SID")
        return sid

    def get_current_session_id(self) -> int:
        session = self.get_process_session_id(os.getpid())
        if session is None:
            raise OSError("Failed to resolve current Windows Session ID")
        return session

    def get_process_sid(self, pid: int) -> str | None:
        if pid <= 0:
            return None
        if pid == os.getpid():
            return self.get_current_user_sid()

        handle = self._kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, pid
        )
        if not handle:
            return None

        try:
            return self._sid_from_process_handle(handle)
        finally:
            self._kernel32.CloseHandle(handle)

    def get_process_session_id(self, pid: int) -> int | None:
        if pid <= 0:
            return None
        session_id = wintypes.DWORD(0)
        if not self._kernel32.ProcessIdToSessionId(pid, ctypes.byref(session_id)):
            return None
        return int(session_id.value)

    def list_ipv4_tcp_connections(self) -> list[TcpConnectionRow]:
        return self._read_tcp_table(TCP_TABLE_OWNER_PID_CONNECTIONS)

    def list_ipv4_tcp_listeners(self) -> list[TcpConnectionRow]:
        """Listening IPv4 sockets (remote address/port are meaningless for these rows)."""
        return self._read_tcp_table(TCP_TABLE_OWNER_PID_LISTENER)

    def list_ipv6_tcp_listeners(self) -> list[TcpConnectionRow]:
        """Listening IPv6 sockets (a dual-stack ``::`` listener also receives IPv4 traffic)."""
        buf = self._fetch_tcp_table(AF_INET6, TCP_TABLE_OWNER_PID_LISTENER)
        # MIB_TCP6ROW_OWNER_PID: local addr[16], scope, port, remote addr[16], scope, port,
        # state, owning pid = 56 bytes.
        row_size = 56
        num_entries = struct.unpack_from("=I", buf, 0)[0]
        rows: list[TcpConnectionRow] = []
        for i in range(num_entries):
            offset = 4 + i * row_size
            if offset + row_size > len(buf):
                break
            local_port, = struct.unpack_from("=I", buf, offset + 20)
            state, pid = struct.unpack_from("=II", buf, offset + 48)
            rows.append(
                TcpConnectionRow(
                    state=int(state),
                    local_ip=str(ipaddress.IPv6Address(buf[offset : offset + 16])),
                    local_port=_dword_to_port(local_port),
                    remote_ip="::",
                    remote_port=0,
                    owning_pid=int(pid),
                )
            )
        return rows

    def _read_tcp_table(self, table_class: int) -> list[TcpConnectionRow]:
        raw = self._fetch_tcp_table(AF_INET, table_class)
        num_entries = struct.unpack_from("=I", raw, 0)[0]
        row_size = ctypes.sizeof(_MIB_TCPROW_OWNER_PID)
        rows: list[TcpConnectionRow] = []

        for i in range(num_entries):
            offset = 4 + i * row_size
            if offset + row_size > len(raw):
                break
            row = _MIB_TCPROW_OWNER_PID.from_buffer_copy(raw, offset)
            rows.append(
                TcpConnectionRow(
                    state=int(row.dwState),
                    local_ip=_dword_to_ipv4(row.dwLocalAddr),
                    local_port=_dword_to_port(row.dwLocalPort),
                    remote_ip=_dword_to_ipv4(row.dwRemoteAddr),
                    remote_port=_dword_to_port(row.dwRemotePort),
                    owning_pid=int(row.dwOwningPid),
                )
            )
        return rows

    def _fetch_tcp_table(self, family: int, table_class: int) -> bytes:
        size = wintypes.DWORD(0)
        # Initial size probe
        ret = self._iphlpapi.GetExtendedTcpTable(
            None,
            ctypes.byref(size),
            False,
            family,
            table_class,
            0,
        )
        if ret not in (NO_ERROR, ERROR_INSUFFICIENT_BUFFER):
            raise OSError(f"GetExtendedTcpTable probe failed with code {ret}")

        # Loop in case the table grows between probe and fetch
        for _ in range(5):
            buf_size = max(size.value + 4096, 4096)
            buf = ctypes.create_string_buffer(buf_size)
            size = wintypes.DWORD(buf_size)
            ret = self._iphlpapi.GetExtendedTcpTable(
                buf,
                ctypes.byref(size),
                False,
                family,
                table_class,
                0,
            )
            if ret == NO_ERROR:
                break
            if ret != ERROR_INSUFFICIENT_BUFFER:
                raise OSError(f"GetExtendedTcpTable failed with code {ret}")
        else:
            raise OSError("GetExtendedTcpTable kept returning ERROR_INSUFFICIENT_BUFFER")
        return buf.raw


_shared_backend: WindowsPeerInspectorBackend | None = None


def loopback_listener_pid(port: int) -> int | None:
    """PID that owns the listening socket on ``127.0.0.1:<port>`` (or ``0.0.0.0:<port>``).

    Returns None when nothing is listening. Raises ``OSError`` when the TCP table cannot be
    read (including on non-Windows platforms), so callers can fall back to another check.
    Unlike a test ``bind()``, this never occupies the port, so it cannot collide with a
    proxy that is starting at the same moment.
    """
    global _shared_backend
    if sys.platform != "win32":
        raise OSError("TCP listener table is only available on Windows")
    if _shared_backend is None:
        _shared_backend = WindowsPeerInspectorBackend()
    return _pick_listener_pid(_shared_backend.list_ipv4_tcp_listeners(), port)


def _pick_listener_pid(rows: list[TcpConnectionRow], port: int) -> int | None:
    wildcard: int | None = None
    for row in rows:
        if row.local_port != port:
            continue
        if row.local_ip == "127.0.0.1":
            return row.owning_pid
        if row.local_ip == "0.0.0.0":  # noqa: S104  # nosec B104 - comparing, not binding
            wildcard = row.owning_pid
    return wildcard


class WindowsPeerVerifier:
    """Verifies incoming loopback TCP connections belong to the current Windows user."""

    def __init__(
        self,
        *,
        strict_session_id: bool = False,
        backend: PeerInspectorBackend | None = None,
    ) -> None:
        self._backend: PeerInspectorBackend = backend or WindowsPeerInspectorBackend()
        self.strict_session_id = strict_session_id
        self.expected_sid: str = self._backend.get_current_user_sid()
        self.expected_session_id: int = self._backend.get_current_session_id()

    def loopback_listener_owner(self, port: int) -> ListenerOwner:
        """Best-effort answer to "whose process is listening on my port?".

        Used only to choose a recovery path and a log message (never to grant access):
        ``same_user`` is None whenever the listener table or the owning process cannot be
        inspected, and callers must treat None as "possibly another user".
        """
        backend = getattr(self, "_backend", None)
        lister = getattr(backend, "list_ipv4_tcp_listeners", None)
        if backend is None or lister is None:
            return ListenerOwner(pid=None, same_user=None)
        try:
            pid = _pick_listener_pid(lister(), port)
            if pid is None:
                return ListenerOwner(pid=None, same_user=None)
            sid = backend.get_process_sid(pid)
        except Exception as exc:
            logger.debug("Listener owner lookup failed for port %d: %s", port, exc)
            return ListenerOwner(pid=None, same_user=None)
        if not sid:
            # A standard user cannot open another user's process: most likely not ours.
            return ListenerOwner(pid=pid, same_user=False)
        return ListenerOwner(pid=pid, same_user=sid.upper() == self.expected_sid.upper())

    def wildcard_listener_owner(self, port: int) -> ListenerOwner | None:
        """Another process listening on *all* addresses (``0.0.0.0`` or ``::``) at ``port``.

        An exclusive bind on ``127.0.0.1:<port>`` succeeds even while such a listener exists,
        and that listener receives loopback connections whenever the proxy is not running.
        Returns None when there is none or the listener tables cannot be read; prefers
        reporting a listener that is not this user's. Best effort, like
        ``loopback_listener_owner``: used to choose a recovery path, never to grant access.
        """
        backend = getattr(self, "_backend", None)
        if backend is None:
            return None
        pids: list[int] = []
        for lister_name, any_addr in (
            ("list_ipv4_tcp_listeners", str(ipaddress.IPv4Address(0))),  # the all-addresses row
            ("list_ipv6_tcp_listeners", "::"),
        ):
            lister = getattr(backend, lister_name, None)
            if lister is None:
                continue
            try:
                rows = lister()
            except Exception as exc:
                logger.debug("Wildcard listener lookup (%s) failed: %s", lister_name, exc)
                continue
            pids.extend(
                row.owning_pid
                for row in rows
                if row.local_port == port and row.local_ip == any_addr and row.owning_pid != os.getpid()
            )
        found: ListenerOwner | None = None
        for pid in dict.fromkeys(pids):
            try:
                sid = backend.get_process_sid(pid)
            except Exception:
                sid = None
            same = bool(sid) and sid.upper() == self.expected_sid.upper()
            if not same:
                return ListenerOwner(pid=pid, same_user=False)
            found = found or ListenerOwner(pid=pid, same_user=True)
        return found

    def verify_peer(
        self,
        peer_ip: str,
        peer_port: int,
        local_ip: str,
        local_port: int,
    ) -> PeerAuthResult:
        """Verify that the process owning (peer_ip, peer_port) -> (local_ip, local_port)
        runs under the exact same Windows User SID (and Session ID if strict).
        """
        if peer_ip != "127.0.0.1" or local_ip != "127.0.0.1":
            return PeerAuthResult(
                allowed=False,
                reason=f"Non-loopback IPv4 connection rejected ({peer_ip}:{peer_port} -> {local_ip}:{local_port})",
            )

        try:
            rows = self._backend.list_ipv4_tcp_connections()
        except Exception as exc:
            logger.error("TCP table lookup failed; failing closed: %s", exc)
            return PeerAuthResult(
                allowed=False,
                reason=f"TCP table lookup failed: {exc}",
            )

        # Match the CLIENT's socket entry in the OS TCP table:
        # client local = (peer_ip, peer_port), client remote = (local_ip, local_port)
        matched_pids: set[int] = set()
        for row in rows:
            if (
                row.local_ip == peer_ip
                and row.local_port == peer_port
                and row.remote_ip == local_ip
                and row.remote_port == local_port
                and row.state in ACTIVE_CLIENT_TCP_STATES
            ):
                matched_pids.add(row.owning_pid)

        if not matched_pids:
            return PeerAuthResult(
                allowed=False,
                reason=f"No active owning PID found for {peer_ip}:{peer_port} -> {local_ip}:{local_port}",
            )

        if len(matched_pids) > 1:
            return PeerAuthResult(
                allowed=False,
                reason=f"Ambiguous owning PIDs {sorted(matched_pids)} for {peer_ip}:{peer_port}",
            )

        peer_pid = next(iter(matched_pids))
        peer_sid = self._backend.get_process_sid(peer_pid)
        if not peer_sid:
            return PeerAuthResult(
                allowed=False,
                reason=f"Cannot inspect token for PID {peer_pid} (likely another user or elevated process)",
                peer_pid=peer_pid,
            )

        if peer_sid.upper() != self.expected_sid.upper():
            return PeerAuthResult(
                allowed=False,
                reason=f"Peer SID mismatch (PID {peer_pid} belongs to another Windows user)",
                peer_pid=peer_pid,
                peer_sid=peer_sid,
            )

        peer_session_id = self._backend.get_process_session_id(peer_pid)
        if self.strict_session_id and (
            peer_session_id is None or peer_session_id != self.expected_session_id
        ):
            return PeerAuthResult(
                allowed=False,
                reason=(
                    f"Peer session ID mismatch (PID {peer_pid} in session {peer_session_id}, "
                    f"expected {self.expected_session_id})"
                ),
                peer_pid=peer_pid,
                peer_sid=peer_sid,
                peer_session_id=peer_session_id,
            )

        return PeerAuthResult(
            allowed=True,
            reason="ok",
            peer_pid=peer_pid,
            peer_sid=peer_sid,
            peer_session_id=peer_session_id,
        )
