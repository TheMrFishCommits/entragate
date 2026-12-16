"""EntraTokenProvider.get_status() must never wait on the token lock."""

from __future__ import annotations

import base64
import json
import threading

import msal
import pytest
import requests

from entragate.auth import (
    AuthenticationError,
    EntraTokenProvider,
    EntraUnreachableError,
)
from entragate.config import AzureADConfig


def _provider(tmp_path) -> EntraTokenProvider:
    return EntraTokenProvider(
        AzureADConfig(
            tenant_id="tid",
            client_id="cid",
            scopes=("api://gw/.default",),
            authority="https://login.microsoftonline.com/tid",
            token_cache_path=tmp_path / "token_cache.bin",
        )
    )


def test_status_reports_signed_out_without_touching_the_network(tmp_path):
    status = _provider(tmp_path).get_status()
    assert status.authenticated is False
    assert status.busy is False


def test_status_does_not_block_while_an_interactive_login_holds_the_lock(tmp_path):
    provider = _provider(tmp_path)
    results = []

    # Simulates acquire_token_interactive(), which holds the lock for up to 180 seconds.
    with provider._lock:
        worker = threading.Thread(target=lambda: results.append(provider.get_status()), daemon=True)
        worker.start()
        worker.join(timeout=2.0)
        assert not worker.is_alive(), "get_status() blocked on the token lock"

    assert results[0].authenticated is False
    assert results[0].busy is True
    assert provider.get_status().busy is False


def _offline_provider(tmp_path) -> EntraTokenProvider:
    return EntraTokenProvider(
        AzureADConfig(
            tenant_id="tid",
            client_id="cid",
            scopes=("api://gw/.default",),
            authority="https://login.microsoftonline.com/tid",
            token_cache_path=tmp_path / "token_cache.bin",
            auto_interactive_login=False,
        )
    )


def test_nobody_signed_in_is_answered_without_contacting_entra(tmp_path, monkeypatch):
    provider = _offline_provider(tmp_path)

    def _no_network():
        raise AssertionError("Entra ID was contacted although nobody is signed in")

    monkeypatch.setattr(provider, "_ensure_app", _no_network)
    with pytest.raises(AuthenticationError) as excinfo:
        provider.get_access_token_sync()
    assert not isinstance(excinfo.value, EntraUnreachableError)
    assert "entragate login" in str(excinfo.value)


@pytest.mark.parametrize(
    "failure",
    [
        requests.exceptions.ProxyError("proxy http://proxy.internal:3128 refused"),
        requests.exceptions.ConnectionError("could not resolve login host via proxy.internal"),
        msal.exceptions.MsalServiceError(
            "HTTP Error: 503 via proxy.internal", error=None, error_description=None
        ),
    ],
)
def test_unreachable_entra_is_a_clear_error_without_the_network_detail(tmp_path, monkeypatch, failure):
    provider = _offline_provider(tmp_path)
    monkeypatch.setattr(
        provider, "_select_cached_account_offline", lambda: {"username": "alice@contoso.com"}
    )

    def _fail():
        raise failure

    monkeypatch.setattr(provider, "_ensure_app", _fail)
    for call in (provider.get_access_token_sync, provider.login_interactive_sync):
        with pytest.raises(EntraUnreachableError) as excinfo:
            call()
        assert "proxy.internal" not in str(excinfo.value)
        assert "Could not contact Microsoft Entra ID" in str(excinfo.value)


@pytest.mark.parametrize(
    "failure",
    [
        ValueError("Unable to get authority configuration: check your tenant name"),
        PermissionError("token cache is locked by another program"),
        RuntimeError("sign-in window timed out"),
    ],
)
def test_other_sign_in_failures_are_reported_as_what_they_are_not_as_a_network_problem(
    tmp_path, monkeypatch, failure
):
    provider = _offline_provider(tmp_path)
    monkeypatch.setattr(
        provider, "_select_cached_account_offline", lambda: {"username": "alice@contoso.com"}
    )

    def _fail():
        raise failure

    monkeypatch.setattr(provider, "_ensure_app", _fail)
    for call in (provider.get_access_token_sync, provider.login_interactive_sync):
        with pytest.raises(AuthenticationError) as excinfo:
            call()
        assert not isinstance(excinfo.value, EntraUnreachableError)
        assert str(failure) in str(excinfo.value)
        assert type(failure).__name__ in str(excinfo.value)


def test_long_failure_text_is_cut_to_one_bounded_line(tmp_path, monkeypatch):
    provider = _offline_provider(tmp_path)
    monkeypatch.setattr(
        provider, "_select_cached_account_offline", lambda: {"username": "alice@contoso.com"}
    )

    def _fail():
        raise ValueError("<html>\n" + "x" * 5000)

    monkeypatch.setattr(provider, "_ensure_app", _fail)
    with pytest.raises(AuthenticationError) as excinfo:
        provider.get_access_token_sync()
    text = str(excinfo.value)
    assert "\n" not in text
    assert "<html> " + "x" * 293 + "..." in text  # 300 characters, then the mark
    assert "x" * 294 not in text


def test_a_token_answer_without_a_token_does_not_put_the_whole_answer_in_the_error(tmp_path):
    provider = _offline_provider(tmp_path)
    with pytest.raises(AuthenticationError) as excinfo:
        provider._record_result({"refresh_token": "rt-secret-value", "id_token": "id-secret-value"})
    assert "rt-secret-value" not in str(excinfo.value)
    assert "id-secret-value" not in str(excinfo.value)


def test_entra_error_descriptions_are_one_bounded_line(tmp_path):
    provider = _offline_provider(tmp_path)
    description = "AADSTS70011: bad scope.\r\nTrace ID: abc\r\nCorrelation ID: def\r\n" + "y" * 1000
    with pytest.raises(AuthenticationError) as excinfo:
        provider._record_result({"error": "invalid_scope", "error_description": description})
    text = str(excinfo.value)
    assert "invalid_scope" in text
    assert "AADSTS70011: bad scope. Trace ID: abc Correlation ID: def" in text
    assert "\n" not in text and "\r" not in text
    assert len(text) < 450


def test_a_failed_device_code_start_does_not_print_its_codes(tmp_path, monkeypatch):
    cfg = AzureADConfig(
        tenant_id="tid",
        client_id="cid",
        scopes=("api://gw/.default",),
        authority="https://login.microsoftonline.com/tid",
        token_cache_path=tmp_path / "token_cache.bin",
        auth_mode="device_code",
    )
    provider = EntraTokenProvider(cfg)

    class _App:
        def initiate_device_flow(self, scopes):
            return {"device_code": "dc-secret-value", "interval": 5}

    monkeypatch.setattr(provider, "_ensure_app", lambda: _App())
    with pytest.raises(AuthenticationError) as excinfo:
        provider.login_interactive_sync(force_prompt=True)
    assert "dc-secret-value" not in str(excinfo.value)
    assert "device_code" in str(excinfo.value)  # the key name, not its value


def test_the_proxy_hint_is_only_given_where_it_can_apply(tmp_path, monkeypatch):
    provider = _offline_provider(tmp_path)
    monkeypatch.setattr(
        provider, "_select_cached_account_offline", lambda: {"username": "alice@contoso.com"}
    )
    for failure, hinted in (
        (ValueError("Unable to get authority configuration"), True),
        (PermissionError("token cache is locked"), False),
        (RuntimeError("sign-in window timed out"), False),
    ):
        def _fail(failure=failure):
            raise failure

        monkeypatch.setattr(provider, "_ensure_app", _fail)
        with pytest.raises(AuthenticationError) as excinfo:
            provider.get_access_token_sync()
        assert ("check for a proxy" in str(excinfo.value)) is hinted, failure


def _signed_in_elsewhere(provider: EntraTokenProvider, username: str) -> None:
    """What `entragate login` in another process leaves behind: a saved, signed-in cache."""
    claims = {"sub": f"sub-{username}", "upn": username, "aud": "cid", "iss": "https://idp.test/adfs"}
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    provider._cache.add(
        {
            "client_id": "cid",
            "scope": ["api://gw/.default"],
            "token_endpoint": "https://idp.test/adfs/oauth2/token",
            "response": {
                "access_token": f"at-{username}",
                "refresh_token": f"rt-{username}",
                "expires_in": 3600,
                "id_token": f"eyJhbGciOiJub25lIn0.{payload}.",
            },
        }
    )
    provider._store.save_from(provider._cache)


class _SilentApp:
    """Stands in for MSAL: hands out the cached access token of the selected account."""

    def __init__(self, provider: EntraTokenProvider) -> None:
        self._provider = provider

    def get_accounts(self, username=None):
        account = self._provider._select_cached_account_offline()
        return [account] if account else []

    def acquire_token_silent(self, scopes, account, force_refresh=False):
        return {"access_token": "at-" + account["username"], "expires_in": 3600}


def test_a_running_proxy_takes_over_a_sign_in_saved_by_another_process(tmp_path, monkeypatch):
    running = _offline_provider(tmp_path)  # the proxy, started while nobody was signed in
    monkeypatch.setattr(running, "_ensure_app", lambda: _SilentApp(running))
    with pytest.raises(AuthenticationError):
        running.get_access_token_sync()

    _signed_in_elsewhere(_offline_provider(tmp_path), "alice@idp.test")  # entragate login

    assert running.get_status().authenticated is True
    assert running.get_status().username == "alice@idp.test"
    assert running.get_access_token_sync() == "at-alice@idp.test"


def test_a_running_proxy_takes_over_a_sign_out_or_account_switch_from_another_process(
    tmp_path, monkeypatch
):
    _signed_in_elsewhere(_offline_provider(tmp_path), "alice@idp.test")
    running = _offline_provider(tmp_path)
    monkeypatch.setattr(running, "_ensure_app", lambda: _SilentApp(running))
    assert running.get_access_token_sync() == "at-alice@idp.test"

    other = _offline_provider(tmp_path)  # Sign-In.cmd with another account
    other._cache.deserialize(None)
    _signed_in_elsewhere(other, "bob@idp.test")
    assert running.get_access_token_sync() == "at-bob@idp.test"

    _offline_provider(tmp_path).logout()  # entragate logout
    assert running.get_status().authenticated is False
    with pytest.raises(AuthenticationError) as excinfo:
        running.get_access_token_sync()
    assert "entragate login" in str(excinfo.value)


def test_an_unchanged_cache_file_is_not_read_again(tmp_path, monkeypatch):
    _signed_in_elsewhere(_offline_provider(tmp_path), "alice@idp.test")
    running = _offline_provider(tmp_path)
    monkeypatch.setattr(running, "_ensure_app", lambda: _SilentApp(running))
    reads = []
    original = running._store.load_into
    monkeypatch.setattr(running._store, "load_into", lambda cache: reads.append(1) or original(cache))
    for _ in range(3):
        running.get_access_token_sync()
        running.get_status()
    assert reads == []


def test_a_cache_file_that_cannot_be_read_yet_is_retried_not_an_error(tmp_path, monkeypatch):
    provider = _provider(tmp_path)
    cache_file = provider._store.cache_path
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache_file.write_bytes(b"changed by another process")
    calls = []

    def _locked(cache):
        calls.append(1)
        raise PermissionError("being replaced")

    monkeypatch.setattr(provider._store, "load_into", _locked)
    status = provider.get_status()  # must answer, not raise
    assert status.authenticated is False
    assert provider._loaded_signature != provider._store.signature()  # not taken over yet
    monkeypatch.undo()
    provider.get_status()
    assert provider._loaded_signature == provider._store.signature()  # taken over on retry
    assert calls == [1]
