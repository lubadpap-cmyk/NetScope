"""Read local files with WinVerifyTrust (embedded Authenticode) and optional SHA-256."""
from __future__ import annotations

import ctypes as ct
from ctypes import wintypes as wt
from dataclasses import dataclass
import hashlib
import msvcrt
import os
import re
import stat
from uuid import UUID

from .model import visible


@dataclass(frozen=True, slots=True)
class FileInfo:
    status: str
    publisher: str = ""
    sha256: str = ""
    flag: str = ""
    detail: str = ""


class _TrustFile(ct.Structure):
    _fields_ = [
        ("size", wt.DWORD), ("path", wt.LPCWSTR), ("file", wt.HANDLE),
        ("known_subject", wt.LPVOID),
    ]


class _TrustData(ct.Structure):
    _fields_ = [
        ("size", wt.DWORD), ("policy", wt.LPVOID), ("sip", wt.LPVOID),
        ("ui", wt.DWORD), ("revocation", wt.DWORD), ("choice", wt.DWORD),
        ("input", ct.POINTER(_TrustFile)), ("action", wt.DWORD),
        ("state", wt.HANDLE), ("url", wt.LPCWSTR), ("flags", wt.DWORD),
        ("context", wt.DWORD), ("settings", wt.LPVOID),
    ]


class _CertPrefix(ct.Structure):
    # Read only the prefix of CRYPT_PROVIDER_CERT. Windows owns its lifetime.
    _fields_ = [("size", wt.DWORD), ("context", wt.LPVOID)]


def _bind(function, result, *args):
    function.restype = result
    function.argtypes = args
    return function


_SYSTEM32 = 0x800
_kernel = ct.WinDLL("kernel32.dll", winmode=_SYSTEM32, use_last_error=True)
_trust = ct.WinDLL("wintrust.dll", winmode=_SYSTEM32)
_crypt = ct.WinDLL("crypt32.dll", winmode=_SYSTEM32)
_drive_type = _bind(_kernel.GetDriveTypeW, wt.UINT, wt.LPCWSTR)
_attributes = _bind(_kernel.GetFileAttributesW, wt.DWORD, wt.LPCWSTR)
_create = _bind(_kernel.CreateFileW, wt.HANDLE, wt.LPCWSTR, wt.DWORD, wt.DWORD,
                wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE)
_close = _bind(_kernel.CloseHandle, wt.BOOL, wt.HANDLE)
_verify = _bind(_trust.WinVerifyTrust, wt.LONG, wt.HWND, wt.LPVOID, ct.POINTER(_TrustData))
_provider = _bind(_trust.WTHelperProvDataFromStateData, wt.LPVOID, wt.HANDLE)
_signer = _bind(_trust.WTHelperGetProvSignerFromChain, wt.LPVOID, wt.LPVOID, wt.DWORD,
                wt.BOOL, wt.DWORD)
_cert = _bind(_trust.WTHelperGetProvCertFromChain, ct.POINTER(_CertPrefix), wt.LPVOID, wt.DWORD)
_name = _bind(_crypt.CertGetNameStringW, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD,
              wt.LPVOID, wt.LPWSTR, wt.DWORD)
_GENERIC_VERIFY_V2 = UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le
_DEVICE = re.compile(r"(?i)(?:AUX|NUL|PRN|CON(?:IN\$|OUT\$)?|(?:COM|LPT)[0-9¹²³]) *(\.|$)")
# Device, reparse point, offline file, recall-on-open and recall-on-data-access.
_SKIP = 0x40 | 0x400 | 0x1000 | 0x40000 | 0x400000


def is_local_file(path: str) -> bool:
    """Reject UNC, alternate streams, device paths, junctions and cloud placeholders."""
    if not path or not re.fullmatch(r'[A-Za-z]:\\[^"\x00-\x1f:*?<>|/]+', path):
        return False
    if _drive_type(path[:3]) != 3:  # DRIVE_FIXED
        return False
    current = path[:2]
    parts = path[3:].split("\\")
    for index, part in enumerate(parts):
        if not part or part.endswith((".", " ")) or _DEVICE.match(part):
            return False
        current += "\\" + part
        attrs = _attributes(current)
        if attrs == 0xFFFFFFFF or attrs & _SKIP:
            return False
        if bool(attrs & stat.FILE_ATTRIBUTE_DIRECTORY) != (index < len(parts) - 1):
            return False
    return True


def _open(path: str):
    # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, OPEN_REPARSE_POINT | OPEN_NO_RECALL.
    handle = _create(path, 0x80000000, 1, None, 3, 0x00200000 | 0x00100000, None)
    if handle == wt.HANDLE(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        _close(handle)
        raise
    return os.fdopen(fd, "rb")


def _publisher(state) -> str:
    data = _provider(state) if state else None
    signer = _signer(data, 0, False, 0) if data else None
    cert = _cert(signer, 0) if signer else None
    if not cert or cert.contents.size < ct.sizeof(_CertPrefix) or not cert.contents.context:
        return ""
    text = ct.create_unicode_buffer(1024)
    # CERT_NAME_SIMPLE_DISPLAY_TYPE
    if _name(cert.contents.context, 4, 0, None, text, len(text)) <= 1:
        return ""
    return visible(" ".join(text.value.split()))


def _signature(path, handle):
    file = _TrustFile(ct.sizeof(_TrustFile), path, handle, None)
    data = _TrustData()
    data.size = ct.sizeof(data)
    data.ui = 2  # WTD_UI_NONE
    data.choice = 1  # WTD_CHOICE_FILE
    data.input = ct.pointer(file)
    data.action = 1  # WTD_STATEACTION_VERIFY
    data.flags = 0x1000 | 0x10  # WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
    action = ct.create_string_buffer(_GENERIC_VERIFY_V2)
    try:
        code = _verify(-1, action, ct.byref(data)) & 0xFFFFFFFF
        return code, _publisher(data.state) if code == 0 else ""
    finally:
        data.action = 2  # WTD_STATEACTION_CLOSE, including the failure case
        _verify(-1, action, ct.byref(data))


def inspect_file(path: str, digest: bool = False) -> FileInfo:
    """Inspect the file currently at the given path, never a live process's memory."""
    try:
        if not is_local_file(path):
            return FileInfo("Недоступно", detail="Нужен доступный локальный файл без ссылок и перенаправлений.")
        with _open(path) as stream:
            attrs = os.fstat(stream.fileno())
            if not stat.S_ISREG(attrs.st_mode) or attrs.st_file_attributes & _SKIP:
                return FileInfo("Недоступно", detail="Проверка доступна только для обычных локальных файлов.")
            code, publisher = _signature(path, msvcrt.get_osfhandle(stream.fileno()))
            sha = ""
            if digest:
                stream.seek(0)
                sha = hashlib.file_digest(stream, "sha256").hexdigest()
    except (OSError, ValueError, OverflowError):
        return FileInfo("Недоступно", detail="Не удалось прочитать файл. Он мог быть перемещён или занят.")
    if code == 0:
        return FileInfo("Подпись верна", publisher, sha,
                        detail="Windows подтвердила встроенную подпись локально. Отзыв сертификата не проверялся.")
    if code == 0x800B0100:  # TRUST_E_NOSIGNATURE
        return FileInfo("Нет встроенной подписи", sha256=sha,
                        detail="Подписи в каталогах Windows не проверяются. Файл может быть подписан через каталог.")
    if code == 0x80096010:  # TRUST_E_BAD_DIGEST
        return FileInfo("Подпись повреждена", sha256=sha, flag="нарушена целостность встроенной подписи",
                        detail="Данные файла не соответствуют встроенной подписи.")
    return FileInfo("Не подтверждена", sha256=sha,
                    detail=f"Windows не подтвердила встроенную подпись без доступа к сети (0x{code:08X}).")
