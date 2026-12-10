"""Tests for the per-user private URL secret."""

from __future__ import annotations

import json
import re
import sys

import pytest

import entragate.win_env as win_env
from entragate.win_env import (
    UrlSecretError,
    background_serve_command,
    build_proxy_url,
    get_url_secret_path,
    load_or_create_url_secret,
    read_last_port,
    replace_url_secret,
    resolve_first_choice_port,
    write_last_port,
)


@pytest.fixture(autouse=True)
def _isolated_appdata(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))


def test_secret_is_created_once_and_stays_stable():
    first = load_or_create_url_secret()
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", first)  # 256 bits, URL-safe
    assert load_or_create_url_secret() == first
    assert get_url_secret_path().exists()


def test_replace_produces_and_persists_a_different_secret():
    first = load_or_create_url_secret()
    second = replace_url_secret()
    assert second != first
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", second)
    assert load_or_create_url_secret() == second


def test_last_port_is_remembered_and_range_checked():
    sid = "S-1-5-21-1-2-3-1001"
    default = resolve_first_choice_port(sid, 41000, 49151)
    assert 41000 <= default <= 49151
    assert read_last_port() is None

    write_last_port(42424)
    assert read_last_port() == 42424
    assert resolve_first_choice_port(sid, 41000, 49151) == 42424
    # A remembered port outside the configured range is ignored, not trusted.
    assert resolve_first_choice_port(sid, 45000, 49151) == resolve_first_choice_port(
        "S-1-5-21-1-2-3-1001", 45000, 49151
    )
    assert read_last_port(45000, 49151) is None

    (get_url_secret_path().parent / "last_port").write_text("not-a-number", encoding="ascii")
    assert read_last_port() is None
    assert resolve_first_choice_port(sid, 41000, 49151) == default


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI at-rest protection is Windows-only")
def test_secret_is_not_stored_in_plaintext():
    secret = load_or_create_url_secret()
    assert secret.encode("ascii") not in get_url_secret_path().read_bytes()


@pytest.mark.parametrize("garbage", [b"", b"not-a-dpapi-blob", b"\x00" * 64])
def test_corrupt_secret_file_is_replaced_only_by_serve(garbage):
    path = get_url_secret_path()
    path.write_bytes(garbage)
    # Read-only commands (status, env, stop...) must not silently swap the secret out from
    # under a proxy that may still be running with the old one.
    with pytest.raises(UrlSecretError):
        load_or_create_url_secret()
    assert path.read_bytes() == garbage
    # serve (repair=True) and rotate-secret may.
    secret = load_or_create_url_secret(repair=True)
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", secret)
    assert load_or_create_url_secret() == secret


def test_creating_the_secret_leaves_no_temp_files_and_never_overwrites():
    first = load_or_create_url_secret()
    folder = get_url_secret_path().parent
    assert [p.name for p in folder.iterdir() if p.name.endswith(".tmp")] == []
    # A second "first use" (another process racing) must end up with the same secret.
    assert load_or_create_url_secret() == first
    replace_url_secret()
    assert [p.name for p in folder.iterdir() if p.name.endswith(".tmp")] == []


def test_proxy_url_shape():
    assert build_proxy_url("127.0.0.1", 41234, "s" * 43) == "http://127.0.0.1:41234/" + "s" * 43


def test_published_env_names_are_recorded_for_uninstall(tmp_path):
    win_env._record_published_env({"ENTRAGATE_URL": "http://127.0.0.1:1/a"})
    win_env._record_published_env({"OPENAI_BASE_URL": "http://127.0.0.1:1/a/openai/v1"})
    recorded = json.loads((tmp_path / "entragate" / "published_env.json").read_text(encoding="utf-8"))
    assert recorded == {
        "ENTRAGATE_URL": "http://127.0.0.1:1/a",
        "OPENAI_BASE_URL": "http://127.0.0.1:1/a/openai/v1",
    }


def test_background_command_runs_serve_with_the_given_config(tmp_path):
    cmd = background_serve_command(tmp_path / "my config.toml")
    assert cmd[-3:] == ["serve", "--config", str((tmp_path / "my config.toml").resolve())]
    assert background_serve_command()[-1] == "serve"


def test_secret_file_that_cannot_be_opened_is_never_replaced_not_even_by_serve(monkeypatch):
    secret = load_or_create_url_secret()
    path = get_url_secret_path()
    stored = path.read_bytes()
    real_read = type(path).read_bytes

    def locked(self):
        if self == path:
            raise PermissionError(13, "The process cannot access the file")
        return real_read(self)

    # A transient failure to open the file is not corruption: repairing here would swap the
    # secret out from under a proxy that is running with the stored one.
    with monkeypatch.context() as patched:
        patched.setattr(type(path), "read_bytes", locked)
        for repair in (False, True):
            with pytest.raises(UrlSecretError):
                load_or_create_url_secret(repair=repair)
    assert path.read_bytes() == stored
    assert load_or_create_url_secret() == secret
