"""Logon autostart registration. Uses a fake registry: the real HKCU is never touched."""

from __future__ import annotations

import sys
import types

import pytest

from entragate import win_env

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


class _FakeKey:
    def __init__(self, values: dict[str, tuple[int, str]]) -> None:
        self.values = values

    def __enter__(self) -> _FakeKey:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def _fake_winreg(keys: dict[str, dict[str, tuple[int, str]]]) -> types.ModuleType:
    """A registry that holds only the keys in ``keys``; opening any other key fails."""
    mod = types.ModuleType("winreg")
    mod.HKEY_CURRENT_USER = object()  # type: ignore[attr-defined]
    mod.KEY_SET_VALUE = 2  # type: ignore[attr-defined]
    mod.REG_SZ = 1  # type: ignore[attr-defined]

    def open_key(_root: object, sub_key: str, _reserved: int = 0, _access: int = 0) -> _FakeKey:
        if sub_key not in keys:
            raise FileNotFoundError(2, "The system cannot find the file specified")
        return _FakeKey(keys[sub_key])

    def create_key_ex(_root: object, sub_key: str, _reserved: int = 0, _access: int = 0) -> _FakeKey:
        return _FakeKey(keys.setdefault(sub_key, {}))

    def set_value_ex(key: _FakeKey, name: str, _reserved: int, kind: int, value: str) -> None:
        key.values[name] = (kind, value)

    def delete_value(key: _FakeKey, name: str) -> None:
        if name not in key.values:
            raise FileNotFoundError(2, "The system cannot find the file specified")
        del key.values[name]

    mod.OpenKey = open_key  # type: ignore[attr-defined]
    mod.CreateKeyEx = create_key_ex  # type: ignore[attr-defined]
    mod.SetValueEx = set_value_ex  # type: ignore[attr-defined]
    mod.DeleteValue = delete_value  # type: ignore[attr-defined]
    return mod


@pytest.mark.skipif(sys.platform != "win32", reason="autostart is Windows-only")
def test_autostart_is_registered_when_the_user_has_no_run_key_yet(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # An account that has never signed in interactively has no HKCU\...\Run key at all.
    keys: dict[str, dict[str, tuple[int, str]]] = {}
    monkeypatch.setitem(sys.modules, "winreg", _fake_winreg(keys))

    assert win_env.uninstall_hkcu_autostart() is False  # nothing to remove, no error

    command = win_env.install_hkcu_autostart()

    assert keys[RUN_KEY][win_env.AUTOSTART_VALUE_NAME] == (1, command)
    assert command.endswith(" serve")
    assert win_env.uninstall_hkcu_autostart() is True
    assert win_env.AUTOSTART_VALUE_NAME not in keys[RUN_KEY]
