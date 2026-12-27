"""Map live service hosts to running Windows services without opening their processes."""
import ctypes as ct
from ctypes import wintypes as wt

from .tcp_monitor import _bind, _SYSTEM32


class _Service(ct.Structure):
    # ENUM_SERVICE_STATUS_PROCESSW embeds SERVICE_STATUS_PROCESS (nine DWORDs).
    _fields_ = [("name", wt.LPWSTR), ("display", wt.LPWSTR),
                ("kind", wt.DWORD), ("state", wt.DWORD), ("controls", wt.DWORD),
                ("exit_code", wt.DWORD), ("service_code", wt.DWORD),
                ("checkpoint", wt.DWORD), ("wait_hint", wt.DWORD),
                ("pid", wt.DWORD), ("flags", wt.DWORD)]


_api = ct.WinDLL("advapi32.dll", winmode=_SYSTEM32, use_last_error=True)
_open = _bind(_api.OpenSCManagerW, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD)
_close = _bind(_api.CloseServiceHandle, wt.BOOL, wt.HANDLE)
_enum = _bind(_api.EnumServicesStatusExW, wt.BOOL, wt.HANDLE, wt.DWORD, wt.DWORD,
              wt.DWORD, wt.LPVOID, wt.DWORD, wt.LPDWORD, wt.LPDWORD, wt.LPDWORD, wt.LPCWSTR)


def running(pids):
    manager = _open(None, None, 0x0004)  # SC_MANAGER_ENUMERATE_SERVICE
    if not manager:
        return {}
    groups = {}
    try:
        buf = ct.create_string_buffer(256 * 1024)
        needed, count, resume = wt.DWORD(), wt.DWORD(), wt.DWORD()
        while True:
            previous = resume.value
            ok = _enum(manager, 0, 0x30, 1, buf, len(buf), ct.byref(needed),
                       ct.byref(count), ct.byref(resume), None)
            if not ok and (ct.get_last_error() != 234 or resume.value == previous):
                return {}  # Don't present a partial list as complete.
            for row in (_Service * count.value).from_buffer(buf):
                if row.pid in pids and row.state in (4, 7) and row.name:
                    groups.setdefault(row.pid, []).append((row.name, row.display or row.name))
            if ok:
                return {pid: tuple(sorted(values)) for pid, values in groups.items()}
    finally:
        _close(manager)


def attach(records):
    hosts = [c for c in records if c.pid and c.name.casefold() == "svchost.exe"
             and c.state not in ("TIME_WAIT", "ALLOWED") and not c.event_id]
    if hosts:
        by_pid = running({c.pid for c in hosts})
        for c in hosts:
            c.services = by_pid.get(c.pid, ())
