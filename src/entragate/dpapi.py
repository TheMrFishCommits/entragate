"""Windows DPAPI encryption/decryption using ctypes (per-user scope, no extra dependencies)."""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class DPAPIError(OSError):
    """Raised when Windows DPAPI encryption or decryption fails."""


def _is_windows() -> bool:
    return sys.platform == "win32"


if _is_windows():
    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),  # pDataIn
        wintypes.LPCWSTR,            # szDataDescr
        ctypes.POINTER(_DATA_BLOB),  # pOptionalEntropy
        ctypes.c_void_p,             # pvReserved
        ctypes.c_void_p,             # pPromptStruct
        wintypes.DWORD,              # dwFlags
        ctypes.POINTER(_DATA_BLOB),  # pDataOut
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),  # pDataIn
        ctypes.POINTER(wintypes.LPWSTR),  # ppszDataDescr
        ctypes.POINTER(_DATA_BLOB),  # pOptionalEntropy
        ctypes.c_void_p,             # pvReserved
        ctypes.c_void_p,             # pPromptStruct
        wintypes.DWORD,              # dwFlags
        ctypes.POINTER(_DATA_BLOB),  # pDataOut
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def _make_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array]:
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    blob = _DATA_BLOB(len(data), buf)
    return blob, buf


def protect_bytes(plaintext: bytes, *, entropy: bytes | None = None, description: str = "entragate") -> bytes:
    """Encrypt bytes bound to the current Windows user account via DPAPI."""
    if not _is_windows():
        raise DPAPIError("Windows DPAPI is only available on Windows")

    in_blob, _in_buf = _make_blob(plaintext)
    out_blob = _DATA_BLOB()

    entropy_ptr = None
    _entropy_buf = None
    if entropy:
        ent_blob, _entropy_buf = _make_blob(entropy)
        entropy_ptr = ctypes.byref(ent_blob)

    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        description,
        entropy_ptr,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise DPAPIError(err, f"CryptProtectData failed (WinError {err})")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)


def unprotect_bytes(ciphertext: bytes, *, entropy: bytes | None = None) -> bytes:
    """Decrypt DPAPI bytes previously encrypted by the current Windows user."""
    if not _is_windows():
        raise DPAPIError("Windows DPAPI is only available on Windows")

    if not ciphertext:
        raise DPAPIError("Ciphertext is empty")

    in_blob, _in_buf = _make_blob(ciphertext)
    out_blob = _DATA_BLOB()
    descr_ptr = wintypes.LPWSTR()

    entropy_ptr = None
    _entropy_buf = None
    if entropy:
        ent_blob, _entropy_buf = _make_blob(entropy)
        entropy_ptr = ctypes.byref(ent_blob)

    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        ctypes.byref(descr_ptr),
        entropy_ptr,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise DPAPIError(err, f"CryptUnprotectData failed (WinError {err})")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)
        if descr_ptr:
            _kernel32.LocalFree(descr_ptr)
