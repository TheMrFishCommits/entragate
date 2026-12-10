"""NTFS ownership and DACL inspection for deciding whether a machine-wide file can be trusted.

A machine-wide config (``C:\\ProgramData\\entragate\\config.toml``) decides where every
user's Entra ID token and gateway API key are sent. Standard users can create folders and
files under ``C:\\ProgramData`` by default, so the file is only honoured when Windows itself
says that nobody but SYSTEM / Administrators / TrustedInstaller can modify or replace it.

Posture: fail closed. Anything that cannot be inspected is reported as a problem.
"""

from __future__ import annotations

import ctypes
import os
import stat
import sys
from ctypes import wintypes
from pathlib import Path

SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
ERROR_SUCCESS = 0

ACCESS_ALLOWED_ACE_TYPE = 0x00
ACCESS_ALLOWED_CALLBACK_ACE_TYPE = 0x09
# ACE types that never grant access (deny / audit / alarm / mandatory label variants)
NON_GRANTING_ACE_TYPES = frozenset({0x01, 0x02, 0x03, 0x06, 0x07, 0x08, 0x0A, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11})
INHERIT_ONLY_ACE = 0x08

FILE_WRITE_DATA = 0x00000002  # FILE_ADD_FILE on a directory
FILE_APPEND_DATA = 0x00000004  # FILE_ADD_SUBDIRECTORY on a directory
FILE_DELETE_CHILD = 0x00000040
DELETE = 0x00010000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000

# Rights that let a principal change the contents of, replace, or re-permission a file.
FILE_TAMPER_MASK = (
    FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL
)
# Rights on the containing directory that let a principal delete/replace an existing child
# or re-permission the directory. (Adding *new* files is harmless: a file created by a
# standard user is owned by that user and is rejected by the owner check.)
DIR_TAMPER_MASK = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL

SID_LOCAL_SYSTEM = "S-1-5-18"
SID_BUILTIN_ADMINISTRATORS = "S-1-5-32-544"
SID_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
TRUSTED_SIDS = frozenset({SID_LOCAL_SYSTEM, SID_BUILTIN_ADMINISTRATORS, SID_TRUSTED_INSTALLER})


class _ACL(ctypes.Structure):
    _fields_ = [
        ("AclRevision", ctypes.c_ubyte),
        ("Sbz1", ctypes.c_ubyte),
        ("AclSize", wintypes.WORD),
        ("AceCount", wintypes.WORD),
        ("Sbz2", wintypes.WORD),
    ]


class _ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", wintypes.WORD),
    ]


class _ACCESS_ALLOWED_ACE(ctypes.Structure):
    _fields_ = [
        ("Header", _ACE_HEADER),
        ("Mask", wintypes.DWORD),
        ("SidStart", wintypes.DWORD),
    ]


class _Win32Acl:
    """Lazily bound advapi32/kernel32 calls (kept off the import path on non-Windows)."""

    def __init__(self) -> None:
        self.advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        self.advapi32.GetNamedSecurityInfoW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.c_int,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD

        self.advapi32.GetAce.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.advapi32.GetAce.restype = wintypes.BOOL

        self.advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

        self.kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        self.kernel32.LocalFree.restype = ctypes.c_void_p

    def sid_to_string(self, sid_ptr: int | None) -> str | None:
        if not sid_ptr:
            return None
        out = ctypes.c_void_p()
        if not self.advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(out)):
            return None
        try:
            return ctypes.wstring_at(out.value) if out.value else None
        finally:
            self.kernel32.LocalFree(out)


_win32: _Win32Acl | None = None


def _api() -> _Win32Acl:
    global _win32
    if _win32 is None:
        _win32 = _Win32Acl()
    return _win32


def _object_tamper_problem(path: Path, tamper_mask: int) -> str | None:
    """Return why ``path`` could be tampered with by a non-administrator, or None if it cannot."""
    api = _api()
    owner_ptr = ctypes.c_void_p()
    dacl_ptr = ctypes.c_void_p()
    sd_ptr = ctypes.c_void_p()
    rc = api.advapi32.GetNamedSecurityInfoW(
        str(path),
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        ctypes.byref(owner_ptr),
        None,
        ctypes.byref(dacl_ptr),
        None,
        ctypes.byref(sd_ptr),
    )
    if rc != ERROR_SUCCESS:
        return f"cannot read its security descriptor (WinError {rc})"

    try:
        owner = api.sid_to_string(owner_ptr.value)
        if owner is None:
            return "cannot resolve its owner"
        if owner not in TRUSTED_SIDS:
            return f"it is owned by {owner}, not by SYSTEM or Administrators"

        if not dacl_ptr.value:
            return "it has no DACL (everyone has full control)"

        acl = _ACL.from_address(dacl_ptr.value)
        for index in range(int(acl.AceCount)):
            ace_ptr = ctypes.c_void_p()
            if not api.advapi32.GetAce(dacl_ptr.value, index, ctypes.byref(ace_ptr)) or not ace_ptr.value:
                return "cannot read its access control list"

            header = _ACE_HEADER.from_address(ace_ptr.value)
            ace_type = int(header.AceType)
            if ace_type in NON_GRANTING_ACE_TYPES:
                continue
            if ace_type not in (ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE):
                return f"it has an access-granting ACE of unsupported type {ace_type:#x}"
            if int(header.AceFlags) & INHERIT_ONLY_ACE:
                continue  # applies only to children, not to this object

            ace = _ACCESS_ALLOWED_ACE.from_address(ace_ptr.value)
            if not int(ace.Mask) & tamper_mask:
                continue

            sid_offset = _ACCESS_ALLOWED_ACE.SidStart.offset
            trustee = api.sid_to_string(ace_ptr.value + sid_offset)
            if trustee is None:
                return "cannot resolve a trustee in its access control list"
            if trustee not in TRUSTED_SIDS:
                return f"{trustee} is allowed to modify it"
        return None
    finally:
        api.kernel32.LocalFree(sd_ptr)


def _is_reparse_point(path: Path) -> bool:
    attrs = getattr(os.lstat(path), "st_file_attributes", 0)
    return bool(attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def admin_control_problem(path: Path) -> str | None:
    """Return None when only SYSTEM / Administrators / TrustedInstaller can modify or replace
    the file at ``path``; otherwise return a human-readable reason.

    Checks the file and its containing directory: neither may be a symlink or junction,
    both must be owned by a trusted principal, and neither DACL may grant tamper rights
    to anyone else.
    """
    if sys.platform != "win32":
        return "machine-wide configuration is only supported on Windows"

    try:
        directory = path.parent
        for target, kind in ((directory, "folder"), (path, "file")):
            if _is_reparse_point(target):
                return f"the {kind} {target} is a symbolic link or junction"

        # A hard link would let a second name (in a folder with weaker permissions, or one
        # created by someone else) refer to the same trusted-owner file.
        if os.stat(path).st_nlink > 1:
            return f"file {path}: it has more than one hard link"

        problem = _object_tamper_problem(directory, DIR_TAMPER_MASK)
        if problem:
            return f"folder {directory}: {problem}"
        problem = _object_tamper_problem(path, FILE_TAMPER_MASK)
        if problem:
            return f"file {path}: {problem}"
    except OSError as exc:
        return f"cannot inspect it ({exc})"
    return None
