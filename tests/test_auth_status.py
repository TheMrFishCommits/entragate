"""EntraTokenProvider.get_status() must never wait on the token lock."""

from __future__ import annotations

import threading

from entragate.auth import EntraTokenProvider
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
