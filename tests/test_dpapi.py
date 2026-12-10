"""Real Windows DPAPI encryption/decryption round-trip tests."""

from __future__ import annotations

import sys

import pytest

from entragate.dpapi import DPAPIError, protect_bytes, unprotect_bytes

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI only")


def test_dpapi_round_trip():
    secret = b'{"RefreshToken": {"id": "super-secret-token"}}'
    entropy = b"entragate:tenant:client"
    encrypted = protect_bytes(secret, entropy=entropy)
    assert encrypted != secret
    assert b"super-secret-token" not in encrypted

    decrypted = unprotect_bytes(encrypted, entropy=entropy)
    assert decrypted == secret


def test_dpapi_wrong_entropy_fails():
    encrypted = protect_bytes(b"hello", entropy=b"entropy-a")
    with pytest.raises(DPAPIError):
        unprotect_bytes(encrypted, entropy=b"entropy-b")


def test_dpapi_corrupted_ciphertext_fails():
    encrypted = protect_bytes(b"hello", entropy=b"e")
    tampered = bytes([encrypted[0] ^ 0xFF]) + encrypted[1:]
    with pytest.raises(DPAPIError):
        unprotect_bytes(tampered, entropy=b"e")
