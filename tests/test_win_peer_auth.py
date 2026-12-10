"""Unit and real-Win32 tests for Windows kernel TCP peer-SID verification."""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import pytest

from entragate.win_peer_auth import (
    MIB_TCP_STATE_ESTAB,
    ListenerOwner,
    TcpConnectionRow,
    WindowsPeerVerifier,
    _pick_listener_pid,
)

MIB_TCP_STATE_LISTEN = 2


class _FakeBackend:
    def __init__(
        self,
        *,
        my_sid: str = "S-1-5-21-1000-2000-3000-1001",
        my_session: int = 2,
        rows: list[TcpConnectionRow] | None = None,
        pid_sids: dict[int, str | None] | None = None,
        pid_sessions: dict[int, int | None] | None = None,
    ) -> None:
        self._my_sid = my_sid
        self._my_session = my_session
        self._rows = rows or []
        self._pid_sids = pid_sids or {}
        self._pid_sessions = pid_sessions or {}

    def get_current_user_sid(self) -> str:
        return self._my_sid

    def get_current_session_id(self) -> int:
        return self._my_session

    def list_ipv4_tcp_connections(self) -> list[TcpConnectionRow]:
        return list(self._rows)

    def get_process_sid(self, pid: int) -> str | None:
        return self._pid_sids.get(pid)

    def get_process_session_id(self, pid: int) -> int | None:
        return self._pid_sessions.get(pid)


def test_allows_matching_user_sid():
    backend = _FakeBackend(
        rows=[
            TcpConnectionRow(MIB_TCP_STATE_ESTAB, "127.0.0.1", 55111, "127.0.0.1", 43210, 9001),
            TcpConnectionRow(MIB_TCP_STATE_ESTAB, "127.0.0.1", 43210, "127.0.0.1", 55111, 1234),
        ],
        pid_sids={9001: "S-1-5-21-1000-2000-3000-1001"},
        pid_sessions={9001: 2},
    )
    verifier = WindowsPeerVerifier(backend=backend)
    res = verifier.verify_peer("127.0.0.1", 55111, "127.0.0.1", 43210)
    assert res.allowed is True
    assert res.peer_pid == 9001
    assert res.peer_sid == "S-1-5-21-1000-2000-3000-1001"


def test_blocks_different_user_sid():
    backend = _FakeBackend(
        rows=[
            TcpConnectionRow(MIB_TCP_STATE_ESTAB, "127.0.0.1", 55112, "127.0.0.1", 43210, 9002),
        ],
        pid_sids={9002: "S-1-5-21-1000-2000-3000-1002"},  # Different user!
        pid_sessions={9002: 3},
    )
    verifier = WindowsPeerVerifier(backend=backend)
    res = verifier.verify_peer("127.0.0.1", 55112, "127.0.0.1", 43210)
    assert res.allowed is False
    assert "mismatch" in res.reason.lower()


def test_blocks_when_open_process_denied():
    # Standard non-admin user gets ACCESS_DENIED (None) when inspecting another user's PID
    backend = _FakeBackend(
        rows=[
            TcpConnectionRow(MIB_TCP_STATE_ESTAB, "127.0.0.1", 55113, "127.0.0.1", 43210, 9003),
        ],
        pid_sids={9003: None},
    )
    verifier = WindowsPeerVerifier(backend=backend)
    res = verifier.verify_peer("127.0.0.1", 55113, "127.0.0.1", 43210)
    assert res.allowed is False
    assert res.peer_pid == 9003


def test_blocks_non_loopback_ip():
    backend = _FakeBackend()
    verifier = WindowsPeerVerifier(backend=backend)
    res = verifier.verify_peer("10.0.0.42", 55114, "127.0.0.1", 43210)
    assert res.allowed is False


def test_blocks_missing_tcp_table_row():
    backend = _FakeBackend(rows=[])
    verifier = WindowsPeerVerifier(backend=backend)
    res = verifier.verify_peer("127.0.0.1", 55115, "127.0.0.1", 43210)
    assert res.allowed is False


def test_strict_session_id_blocks_same_user_different_rds_session():
    backend = _FakeBackend(
        my_session=2,
        rows=[
            TcpConnectionRow(MIB_TCP_STATE_ESTAB, "127.0.0.1", 55116, "127.0.0.1", 43210, 9006),
        ],
        pid_sids={9006: "S-1-5-21-1000-2000-3000-1001"},
        pid_sessions={9006: 4},
    )
    verifier = WindowsPeerVerifier(strict_session_id=True, backend=backend)
    res = verifier.verify_peer("127.0.0.1", 55116, "127.0.0.1", 43210)
    assert res.allowed is False
    assert "session" in res.reason.lower()


@pytest.mark.skipif(sys.platform != "win32", reason="Real Win32 GetExtendedTcpTable test")
def test_real_windows_kernel_peer_sid_attribution_for_child_process():
    """Verify real GetExtendedTcpTable + OpenProcessToken identifies a child process's exact PID and SID."""
    verifier = WindowsPeerVerifier(strict_session_id=True)
    assert verifier.expected_sid.startswith("S-1-5-")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(5.0)
    srv_port = srv.getsockname()[1]

    # Spawn a real separate Python child process that connects to our socket,
    # sends its real os.getpid() (important when sys.executable is a Windows venv launcher shim),
    # and waits for acknowledgement.
    child_code = (
        "import os, socket;"
        f"s = socket.create_connection(('127.0.0.1', {srv_port}));"
        "s.sendall(f'{os.getpid()}\\n'.encode());"
        "s.recv(16);"
        "s.close()"
    )
    proc = subprocess.Popen([sys.executable, "-c", child_code])
    try:
        conn, peer_addr = srv.accept()
        try:
            actual_child_pid = int(conn.recv(64).decode().strip())
            local_addr = conn.getsockname()
            result = verifier.verify_peer(
                peer_addr[0], peer_addr[1], local_addr[0], local_addr[1]
            )
            assert result.allowed is True, result.reason
            assert result.peer_pid == actual_child_pid
            assert result.peer_pid != os.getpid()
            assert result.peer_sid == verifier.expected_sid
            assert result.peer_session_id == verifier.expected_session_id
            conn.sendall(b"ok")
        finally:
            conn.close()
    finally:
        proc.wait(timeout=5)
        srv.close()


# --------------------------------------------------------------------------------------
# Who holds a loopback listening port?
# --------------------------------------------------------------------------------------
MY_SID = "S-1-5-21-1000-2000-3000-1001"
WILDCARD = "0.0.0.0"  # noqa: S104 - a listener-table value, never bound


class _ListenerBackend(_FakeBackend):
    def __init__(self, listeners: list[TcpConnectionRow], **kwargs) -> None:
        super().__init__(**kwargs)
        self._listeners = listeners

    def list_ipv4_tcp_listeners(self) -> list[TcpConnectionRow]:
        return list(self._listeners)


class _BrokenListenerBackend(_FakeBackend):
    def list_ipv4_tcp_listeners(self) -> list[TcpConnectionRow]:
        raise OSError("GetExtendedTcpTable failed with code 5")


def _listen(ip: str, port: int, pid: int) -> TcpConnectionRow:
    return TcpConnectionRow(MIB_TCP_STATE_LISTEN, ip, port, WILDCARD, 0, pid)


def test_pick_listener_pid_prefers_the_loopback_row_over_the_wildcard_row():
    rows = [_listen(WILDCARD, 41000, 111), _listen("127.0.0.1", 41000, 222), _listen("127.0.0.1", 41001, 333)]
    assert _pick_listener_pid(rows, 41000) == 222
    assert _pick_listener_pid(list(reversed(rows)), 41000) == 222


def test_pick_listener_pid_falls_back_to_the_wildcard_row_and_is_none_when_absent():
    rows = [_listen(WILDCARD, 41000, 111), _listen("10.0.0.5", 41002, 444)]
    assert _pick_listener_pid(rows, 41000) == 111
    assert _pick_listener_pid(rows, 41002) is None  # bound to another interface only
    assert _pick_listener_pid(rows, 41003) is None
    assert _pick_listener_pid([], 41000) is None


@pytest.mark.parametrize(
    ("owner_sid", "expected_same_user"),
    [
        (MY_SID, True),
        (MY_SID.lower(), True),  # SID comparison is case-insensitive
        ("S-1-5-21-1000-2000-3000-1002", False),  # another user's process
        (None, False),  # cannot open the process: most likely another user's
    ],
)
def test_loopback_listener_owner_compares_the_owning_process_sid(owner_sid, expected_same_user):
    backend = _ListenerBackend([_listen("127.0.0.1", 41000, 9100)], pid_sids={9100: owner_sid})
    owner = WindowsPeerVerifier(backend=backend).loopback_listener_owner(41000)
    assert owner == ListenerOwner(pid=9100, same_user=expected_same_user)


def test_loopback_listener_owner_is_unknown_when_nothing_listens():
    backend = _ListenerBackend([_listen("127.0.0.1", 41001, 9100)], pid_sids={9100: MY_SID})
    assert WindowsPeerVerifier(backend=backend).loopback_listener_owner(41000) == ListenerOwner(None, None)


@pytest.mark.parametrize("backend", [_FakeBackend(), _BrokenListenerBackend()], ids=["no-method", "raises"])
def test_loopback_listener_owner_is_unknown_when_the_table_cannot_be_read(backend):
    assert WindowsPeerVerifier(backend=backend).loopback_listener_owner(41000) == ListenerOwner(None, None)


class _DualStackBackend(_ListenerBackend):
    def __init__(self, v4: list[TcpConnectionRow], v6: list[TcpConnectionRow], **kwargs) -> None:
        super().__init__(v4, **kwargs)
        self._v6 = v6

    def list_ipv6_tcp_listeners(self) -> list[TcpConnectionRow]:
        return list(self._v6)


OTHER_SID = "S-1-5-21-1000-2000-3000-1002"


def test_wildcard_listener_owner_reports_another_users_all_address_listener():
    # A bind on 127.0.0.1 succeeds next to these, so they must be found another way.
    for v4, v6 in (
        ([_listen(WILDCARD, 41000, 9200)], []),
        ([], [_listen("::", 41000, 9200)]),
    ):
        backend = _DualStackBackend(v4, v6, pid_sids={9200: OTHER_SID})
        owner = WindowsPeerVerifier(backend=backend).wildcard_listener_owner(41000)
        assert owner == ListenerOwner(pid=9200, same_user=False)


def test_wildcard_listener_owner_prefers_the_listener_that_is_not_mine():
    backend = _DualStackBackend(
        [_listen(WILDCARD, 41000, 9100)],
        [_listen("::", 41000, 9200)],
        pid_sids={9100: MY_SID, 9200: None},  # 9200 cannot be opened: treat as not mine
    )
    owner = WindowsPeerVerifier(backend=backend).wildcard_listener_owner(41000)
    assert owner == ListenerOwner(pid=9200, same_user=False)


def test_wildcard_listener_owner_ignores_specific_addresses_other_ports_and_broken_tables():
    backend = _DualStackBackend(
        [_listen("127.0.0.1", 41000, 9200), _listen(WILDCARD, 41001, 9200)],
        [_listen("::1", 41000, 9200)],
        pid_sids={9200: OTHER_SID},
    )
    assert WindowsPeerVerifier(backend=backend).wildcard_listener_owner(41000) is None
    assert WindowsPeerVerifier(backend=_BrokenListenerBackend()).wildcard_listener_owner(41000) is None
    assert WindowsPeerVerifier(backend=_FakeBackend()).wildcard_listener_owner(41000) is None


@pytest.mark.skipif(sys.platform != "win32", reason="Reads the Windows TCP listener tables")
def test_real_listener_tables_show_a_dual_stack_wildcard_listener():
    import socket as _socket

    from entragate.win_peer_auth import WindowsPeerInspectorBackend

    with _socket.socket(_socket.AF_INET6, _socket.SOCK_STREAM) as sock:
        sock.setsockopt(_socket.IPPROTO_IPV6, _socket.IPV6_V6ONLY, 0)
        sock.bind(("::", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        rows = WindowsPeerInspectorBackend().list_ipv6_tcp_listeners()
        assert any(r.local_ip == "::" and r.local_port == port and r.owning_pid == os.getpid() for r in rows)
