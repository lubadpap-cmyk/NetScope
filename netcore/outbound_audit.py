"""On-demand, read-only access to Windows Security event 5156."""

import ctypes as ct
from ctypes import wintypes as w
from datetime import datetime, timezone
from ipaddress import ip_address
import ntpath
import string
import xml.etree.ElementTree as ET

from .model import Connection

_LIMIT = 1000
_QUERY = (
    "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing']"
    " and EventID=5156 and TimeCreated[timediff(@SystemTime) <= 3600000]]]"
)
_SYSTEM32 = 0x800  # LOAD_LIBRARY_SEARCH_SYSTEM32


def _device_map() -> dict[str, str]:
    """Obtain DOS mappings from Windows without opening any logged file."""
    query = ct.WinDLL("kernel32.dll", winmode=_SYSTEM32).QueryDosDeviceW
    query.argtypes = (w.LPCWSTR, w.LPWSTR, w.DWORD)
    query.restype = w.DWORD
    buffer = ct.create_unicode_buffer(1024)
    drives = {}
    for letter in string.ascii_uppercase:
        drive = letter + ":"
        if query(drive, buffer, len(buffer)):
            target = buffer.value  # First part of the multistring is the current target.
            if target.casefold().startswith("\\device\\harddiskvolume"):
                drives[target] = drive
    return drives


def _parse(xml: str, drives: dict[str, str]) -> Connection | None:
    """Select fields by name so extra fields in newer event versions are harmless."""
    root = ET.fromstring(xml)
    if root.findtext("{*}System/{*}EventID") != "5156":
        return None
    fields = {
        item.get("Name"): item.text or ""
        for item in root.findall("{*}EventData/{*}Data")
    }
    # Windows Security resource %%14593 means outbound. %%14592 is inbound.
    protocol = {"6": "TCP", "17": "UDP"}.get(fields.get("Protocol"))
    if fields.get("Direction") != "%%14593" or not protocol:
        return None

    created = root.find("{*}System/{*}TimeCreated")
    if created is None:
        return None
    when = datetime.fromisoformat(created.attrib["SystemTime"])
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    lport, rport = int(fields["SourcePort"]), int(fields["DestPort"])
    if not (0 <= lport <= 65535 and 0 <= rport <= 65535):
        return None
    raw_pid = fields.get("ProcessID") or "0"
    pid = int(raw_pid, 16 if raw_pid.lower().startswith("0x") else 10)

    # A historical PID may have been reused. Use only the recorded image name.
    path = fields.get("Application", "")
    if path == "-":
        path = ""
    for nt_device, drive in drives.items():
        if path.casefold().startswith(nt_device.casefold() + "\\"):
            path = drive + path[len(nt_device):]
            break
    return Connection(
        name=ntpath.basename(path) or "Неизвестно",
        path=path if "\\" in path else "",
        pid=pid,
        local=str(ip_address(fields["SourceAddress"])),
        lport=lport,
        remote=str(ip_address(fields["DestAddress"])),
        rport=rport,
        state="ALLOWED",
        protocol=protocol,
        timestamp=when.timestamp(),
        event_id=int(root.findtext("{*}System/{*}EventRecordID") or "0"),
    )


def _event_api():
    api = ct.WinDLL("wevtapi.dll", use_last_error=True, winmode=_SYSTEM32)
    api.EvtQuery.argtypes = (w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.DWORD)
    api.EvtQuery.restype = w.HANDLE
    api.EvtNext.argtypes = (
        w.HANDLE, w.DWORD, ct.POINTER(w.HANDLE), w.DWORD, w.DWORD, w.LPDWORD
    )
    api.EvtNext.restype = w.BOOL
    api.EvtRender.argtypes = (
        w.HANDLE, w.HANDLE, w.DWORD, w.DWORD, ct.c_void_p, w.LPDWORD, w.LPDWORD
    )
    api.EvtRender.restype = w.BOOL
    api.EvtClose.argtypes = (w.HANDLE,)
    api.EvtClose.restype = w.BOOL
    return api


def _render(api, event) -> str:
    used, count = w.DWORD(), w.DWORD()
    buf = ct.create_unicode_buffer(4096)
    # EvtRenderEventXml = 1. Buffer sizes are bytes, not wchar_t counts.
    while not api.EvtRender(None, event, 1, ct.sizeof(buf), buf, ct.byref(used), ct.byref(count)):
        error = ct.get_last_error()
        if error != 122 or used.value <= ct.sizeof(buf):  # ERROR_INSUFFICIENT_BUFFER
            raise ct.WinError(error)
        buf = ct.create_unicode_buffer(used.value // ct.sizeof(ct.c_wchar) + 1)
    return buf.value


def read() -> tuple[list[Connection], str]:
    """Newest permitted outbound connections, not proof of data transfer."""
    rows = []
    skipped = False
    try:
        api = _event_api()
        # EvtQueryChannelPath | EvtQueryReverseDirection. Always use the local session.
        query = api.EvtQuery(None, "Security", _QUERY, 0x001 | 0x200)
        if not query:
            raise ct.WinError(ct.get_last_error())
        try:
            drives = _device_map()
            batch, size = (w.HANDLE * 32)(), w.DWORD()
            while len(rows) < _LIMIT:
                if not api.EvtNext(query, len(batch), batch, 5000, 0, ct.byref(size)):
                    error = ct.get_last_error()
                    if error == 259:  # ERROR_NO_MORE_ITEMS
                        break
                    raise ct.WinError(error)
                if not size.value:
                    break
                try:
                    for event in batch[:size.value]:
                        try:
                            row = _parse(_render(api, event), drives)
                        except (ET.ParseError, KeyError, ValueError, OverflowError):
                            skipped = True
                            continue
                        if row is not None:
                            rows.append(row)
                            if len(rows) == _LIMIT:
                                break
                finally:
                    for event in batch[:size.value]:
                        api.EvtClose(event)
        finally:
            api.EvtClose(query)
    except OSError as exc:
        if exc.winerror in (5, 1314):
            return rows, "Нет прав на чтение журнала «Безопасность» Windows."
        if exc.winerror == 1460:
            return rows, "Истекло время чтения журнала Windows. Попробуйте ещё раз."
        return rows, f"Не удалось прочитать журнал Windows (код {exc.winerror})."

    if skipped:
        return rows, "Часть записей Windows не удалось разобрать."
    if not rows:
        return rows, "За час нет исходящих событий 5156. Возможно, аудит подключений выключен."
    if len(rows) == _LIMIT:
        return rows, "Показаны последние 1 000 исходящих событий за час."
    return rows, ""
