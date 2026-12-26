"""Read-only Windows TCP snapshots. No name resolution or packet capture."""

import ctypes as ct
from ctypes import wintypes as wt
from ntpath import basename
import socket
from struct import Struct
from time import time_ns

from .model import Connection


_SYSTEM32 = 0x800  # LOAD_LIBRARY_SEARCH_SYSTEM32
_iphlp = ct.WinDLL("iphlpapi.dll", winmode=_SYSTEM32)
_kernel = ct.WinDLL("kernel32.dll", winmode=_SYSTEM32, use_last_error=True)


def _bind(function, result, *args):
    function.restype = result
    function.argtypes = args
    return function


_get_table = _bind(_iphlp.GetExtendedTcpTable, wt.DWORD, wt.LPVOID, wt.LPDWORD,
                   wt.BOOL, wt.DWORD, ct.c_int, wt.DWORD)
_open = _bind(_kernel.OpenProcess, wt.HANDLE, wt.DWORD, wt.BOOL, wt.DWORD)
_close = _bind(_kernel.CloseHandle, wt.BOOL, wt.HANDLE)
_image = _bind(_kernel.QueryFullProcessImageNameW, wt.BOOL, wt.HANDLE,
               wt.DWORD, wt.LPWSTR, wt.LPDWORD)
_times = _bind(_kernel.GetProcessTimes, wt.BOOL, wt.HANDLE,
               wt.LPFILETIME, wt.LPFILETIME, wt.LPFILETIME, wt.LPFILETIME)


class _ProcessEntry(ct.Structure):
    """PROCESSENTRY32W. The heap identifier is pointer-sized even on x64."""

    _fields_ = [
        ("size", wt.DWORD), ("usage", wt.DWORD), ("pid", wt.DWORD),
        ("heap", ct.c_size_t), ("module", wt.DWORD), ("threads", wt.DWORD),
        ("parent", wt.DWORD), ("priority", wt.LONG), ("flags", wt.DWORD),
        ("filename", wt.WCHAR * wt.MAX_PATH),
    ]


_snapshot = _bind(_kernel.CreateToolhelp32Snapshot, wt.HANDLE, wt.DWORD, wt.DWORD)
_first = _bind(_kernel.Process32FirstW, wt.BOOL, wt.HANDLE, ct.POINTER(_ProcessEntry))
_next = _bind(_kernel.Process32NextW, wt.BOOL, wt.HANDLE, ct.POINTER(_ProcessEntry))
_INSUFFICIENT_BUFFER = 122
_UNKNOWN = "Неизвестно"


def _fallback_names() -> dict[int, str]:
    """Some protected processes expose a name but no path."""
    handle = _snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if not handle or handle == wt.HANDLE(-1).value:
        return {}
    try:
        names = {}
        entry = _ProcessEntry()
        entry.size = ct.sizeof(entry)
        valid = _first(handle, ct.byref(entry))
        while valid:
            if entry.pid and entry.filename:
                names[entry.pid] = entry.filename
            valid = _next(handle, ct.byref(entry))
        return names
    finally:
        _close(handle)


def _process(pid: int) -> tuple[str, int]:
    handle = _open(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return "", 0
    try:
        created, exited, kernel, user = (wt.FILETIME() for _ in range(4))
        started = 0
        if _times(handle, ct.byref(created), ct.byref(exited), ct.byref(kernel), ct.byref(user)):
            started = (created.dwHighDateTime << 32) | created.dwLowDateTime
        for capacity in (512, 32768):
            buf = ct.create_unicode_buffer(capacity)
            size = wt.DWORD(capacity)
            if _image(handle, 0, buf, ct.byref(size)):
                return buf.value, started
            if ct.get_last_error() != _INSUFFICIENT_BUFFER:
                break
        return "", started
    finally:
        _close(handle)


# MIB_TCPROW_OWNER_PID / MIB_TCP6ROW_OWNER_PID. Addresses, scope IDs and
# the first two bytes of each port DWORD are in network order.
_V4 = Struct("<I4s2s2x4s2s2xI")
_V6 = Struct("<16s4s2s2x16s4s2s2xII")
_COUNT = Struct("<I")
_STATES = ("", "", "", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1",
           "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT")


def _address(family: int, raw: bytes, zone: bytes) -> str:
    addr = socket.inet_ntop(family, raw)
    scope = int.from_bytes(zone, "big")
    return f"{addr}%{scope}" if scope else addr


def _read_table(family: int):
    row = _V6 if family == socket.AF_INET6 else _V4
    size = wt.DWORD(8192)
    for _ in range(5):
        buf = ct.create_string_buffer(size.value)
        # TCP_TABLE_OWNER_PID_CONNECTIONS excludes listening sockets.
        error = _get_table(buf, ct.byref(size), False, family, 4, 0)
        if error == _INSUFFICIENT_BUFFER:
            size.value += 4096  # New connections may appear between calls.
            continue
        if error:
            raise OSError(f"ошибка Windows {error}")
        break
    else:
        raise OSError("таблица меняется слишком быстро")

    captured = time_ns() // 100 + 116444736000000000  # Windows FILETIME
    count, = _COUNT.unpack_from(buf)
    if count > (len(buf) - _COUNT.size) // row.size:
        raise OSError("неполная таблица соединений")
    for i in range(count):
        fields = row.unpack_from(buf, _COUNT.size + i * row.size)
        if row is _V6:
            local, lzone, lp, remote, rzone, rp, state, pid = fields
        else:
            state, local, lp, remote, rp, pid = fields
            lzone = rzone = b""
        rport = int.from_bytes(rp, "big")
        if not rport or not 3 <= state < len(_STATES):
            continue
        yield captured, pid, _address(family, local, lzone), int.from_bytes(lp, "big"), \
            _address(family, remote, rzone), rport, _STATES[state]


def capture() -> tuple[list[Connection], str]:
    """Return available rows, keeping one family usable if the other fails."""
    raw = []
    warnings = []
    for family, label in ((socket.AF_INET, "IPv4"), (socket.AF_INET6, "IPv6")):
        try:
            raw.extend(_read_table(family))
        except OSError as error:
            warnings.append(f"{label} недоступен ({error})")

    # Resolve once per snapshot. PID 0 (e.g. TIME_WAIT) has no known owner.
    owners = {pid: _process(pid) for pid in {r[1] for r in raw} if pid}
    names = _fallback_names() if any(not path for path, _ in owners.values()) else {}
    result = []
    for captured, pid, local, lport, remote, rport, state in raw:
        path, started = owners.get(pid, ("", 0))
        if started > captured:  # PID was reused after the table was read.
            path, started, name = "", 0, _UNKNOWN
        else:
            name = basename(path) if path else names.get(pid, _UNKNOWN)
        result.append(Connection(
            name=name, path=path, pid=pid, local=local, lport=lport,
            remote=remote, rport=rport, state=state, started=started,
        ))
    return result, " · ".join(warnings)
