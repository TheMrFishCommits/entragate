"""EntraTokenProvider.get_status() must never wait on the token lock."""

from __future__ import annotations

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
    assert len(str(excinfo.value)) < 600
    assert "\n" not in str(excinfo.value)


def test_a_token_answer_without_a_token_does_not_put_the_whole_answer_in_the_error(tmp_path):
    provider = _offline_provider(tmp_path)
    with pytest.raises(AuthenticationError) as excinfo:
        provider._record_result({"refresh_token": "rt-secret-value", "id_token": "id-secret-value"})
    assert "rt-secret-value" not in str(excinfo.value)
    assert "id-secret-value" not in str(excinfo.value)
