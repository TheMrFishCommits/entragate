"""Tests for the NTFS owner/DACL check that gates the machine-wide config."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from entragate.win_acl import (
    DIR_TAMPER_MASK,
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


def test_file_in_a_user_owned_folder_is_not_admin_controlled(tmp_path):
    target = tmp_path / "config.toml"
    target.write_text("x = 1", encoding="utf-8")
    problem = admin_control_problem(target)
    if problem is None:
        pytest.skip("test process creates Administrators-owned files (elevated); nothing to assert")
    assert "owned by" in problem or "is allowed to modify" in problem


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
