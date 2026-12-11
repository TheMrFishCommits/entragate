"""Tests for the NTFS owner/DACL check that gates the machine-wide config."""

from __future__ import annotations

import ctypes
import getpass
import os
import subprocess
import sys
from pathlib import Path

import pytest

from entragate.win_acl import (
    DIR_TAMPER_MASK,
    FILE_TAMPER_MASK,
    _object_tamper_problem,
    admin_control_problem,
)

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="NTFS security descriptors only")


def test_windows_system_file_is_admin_controlled():
    hosts = Path(os.environ["SYSTEMROOT"]) / "System32" / "drivers" / "etc" / "services"
    assert admin_control_problem(hosts) is None


def test_hard_linked_file_is_rejected():
    # System DLLs are hard-linked from the component store: a trusted owner alone does not
    # make a path trustworthy when the same file is reachable under another name.
    kernel32 = Path(os.environ["SYSTEMROOT"]) / "System32" / "kernel32.dll"
    if os.stat(kernel32).st_nlink < 2:
        pytest.skip("kernel32.dll is not hard-linked on this system")
    problem = admin_control_problem(kernel32)
    assert problem is not None
    assert "hard link" in problem


def test_programdata_root_does_not_let_users_replace_existing_children():
    # Users may add new folders under C:\ProgramData (that is the attack), but they cannot
    # delete or re-permission what an administrator put there.
    assert _object_tamper_problem(Path(os.environ["PROGRAMDATA"]), DIR_TAMPER_MASK) is None


def _is_elevated() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def _icacls(*args: str) -> None:
    subprocess.run(["icacls", *args], check=True, capture_output=True)  # noqa: S607


def test_file_in_a_user_owned_folder_is_not_admin_controlled(tmp_path):
    # tmp_path is a folder the current user controls, so the file must be rejected whether
    # or not this process is elevated (the folder DACL alone is enough to fail it).
    target = tmp_path / "config.toml"
    target.write_text("x = 1", encoding="utf-8")
    problem = admin_control_problem(target)
    assert problem is not None
    assert "owned by" in problem or "is allowed to modify" in problem


def test_file_created_by_a_standard_user_is_rejected_by_the_owner_check(tmp_path):
    if _is_elevated():
        pytest.skip("elevated: new files are owned by Administrators; covered by the DACL test below")
    target = tmp_path / "config.toml"
    target.write_text("x = 1", encoding="utf-8")
    problem = _object_tamper_problem(target, FILE_TAMPER_MASK)
    assert problem is not None
    assert "owned by" in problem
    assert "not by SYSTEM or Administrators" in problem


def test_file_dacl_decides_when_owner_is_trusted(tmp_path):
    # Needs an Administrators-owned file, which only an elevated process can produce.
    if not _is_elevated():
        pytest.skip("not elevated: cannot create an Administrators-owned file")

    writable = tmp_path / "writable.toml"
    writable.write_text("x = 1", encoding="utf-8")
    _icacls(str(writable), "/setowner", "*S-1-5-32-544")
    _icacls(str(writable), "/grant", "*S-1-1-0:(W)")  # Everyone may write
    problem = _object_tamper_problem(writable, FILE_TAMPER_MASK)
    assert problem is not None
    assert "is allowed to modify it" in problem

    locked = tmp_path / "locked.toml"
    locked.write_text("x = 1", encoding="utf-8")
    _icacls(str(locked), "/setowner", "*S-1-5-32-544")
    # Separate steps: drop inherited entries, grant the two trusted principals, then remove
    # any explicit entry the creating account still has (some Python versions create
    # temporary files with one).
    _icacls(str(locked), "/inheritance:r")
    _icacls(str(locked), "/grant:r", "*S-1-5-18:(F)", "*S-1-5-32-544:(F)")
    _icacls(str(locked), "/remove:g", getpass.getuser())
    assert _object_tamper_problem(locked, FILE_TAMPER_MASK) is None


def test_missing_file_fails_closed(tmp_path):
    assert admin_control_problem(tmp_path / "nope" / "config.toml") is not None


def test_junction_or_symlink_is_rejected(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "config.toml").write_text("x = 1", encoding="utf-8")
    link = tmp_path / "link"
    try:
        import _winapi

        _winapi.CreateJunction(str(real), str(link))
    except (ImportError, OSError) as exc:
        pytest.skip(f"cannot create a junction here: {exc}")
    problem = admin_control_problem(link / "config.toml")
    assert problem is not None
    assert "junction" in problem
