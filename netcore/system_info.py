"""Local process ancestry and common Windows startup locations. Read only."""

import ctypes as ct
from ctypes import wintypes as wt
from dataclasses import dataclass
import ntpath
import os
import re
import stat
from typing import Iterable
import winreg

from . import tcp_monitor as tcp
from .model import Connection, visible


def _snapshot() -> dict[int, tuple[int, str]]:
    handle = tcp._snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if not handle or handle == wt.HANDLE(-1).value:
        return {}
    try:
        records = {}
        entry = tcp._ProcessEntry()
        entry.size = ct.sizeof(entry)
        more = tcp._first(handle, ct.byref(entry))
        while more:
            records[entry.pid] = entry.parent, entry.filename
            more = tcp._next(handle, ct.byref(entry))
        return records
    finally:
        tcp._close(handle)


def parents(connections: Iterable[Connection]) -> dict[tuple[int, int], str]:
    """Show only verified live parents. No guessing for historical PIDs."""
    keys = {(c.pid, c.started) for c in connections if c.pid and c.started}
    if not keys:
        return {}
    records = _snapshot()
    creation = {}

    def created(pid):
        if pid not in creation:
            creation[pid] = tcp._process(pid)[1]
        return creation[pid]

    result = {}
    for pid, started in keys:
        ppid, _ = records.get(pid, (0, ""))
        if not ppid or ppid == pid or ppid not in records:
            continue
        # A recycled parent PID could now identify an unrelated process.
        if created(pid) != started or not 0 < created(ppid) <= started:
            continue
        name = records[ppid][1]
        if name:
            result[pid, started] = f"{visible(name)} (PID {ppid})"
    return result


@dataclass(frozen=True, slots=True)
class Startup:
    name: str
    source: str
    command: str
    path: str
    hidden: bool = False
    task: bool = False
    enabled: bool | None = None
    trigger: tuple[int, ...] = ()
    hidden_file: bool = False

    @property
    def concealed(self):
        return self.hidden or self.hidden_file


def hidden_file(path):
    if not path:
        return False
    from .file_info import is_local_file
    try:
        return is_local_file(path) and bool(os.lstat(path).st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN)
    except (ValueError, OSError):
        return False


_drive_type = tcp._bind(tcp._kernel.GetDriveTypeW, wt.UINT, wt.LPCWSTR)


def _local(path: str) -> bool:
    if not re.fullmatch(r'[A-Za-z]:\\[^"\x00-\x1f:*?<>|/]+', path):
        return False
    if any(part in ("", ".", "..") for part in path[3:].split("\\")):
        return False
    return _drive_type(path[:3]) == 3  # DRIVE_FIXED


def _command_path(command: str) -> str:
    """Only a direct, absolute target. Do not resolve arguments or run commands."""
    match = re.match(r'\s*(?:"([^"]+)"|([^\s"]+))(?=\s|$)', command)
    if not match:
        return ""
    path = match[1] or match[2]
    if ntpath.splitext(path)[1].casefold() not in {".exe", ".com", ".lnk"}:
        return ""
    return path if _local(path) else ""


def _registry(hive, key, view, source):
    with winreg.OpenKey(hive, key, 0, winreg.KEY_QUERY_VALUE | view) as handle:
        for index in range(winreg.QueryInfoKey(handle)[1]):
            name, command, kind = winreg.EnumValue(handle, index)
            if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) or not command:
                continue
            target = winreg.ExpandEnvironmentStrings(command) if kind == winreg.REG_EXPAND_SZ else command
            path = _command_path(target)
            yield Startup(name or "(без имени)", source, command, path, hidden_file=hidden_file(path))


def _folder(csidl: int) -> str:
    # Read the configured path without creating or verifying the directory.
    shell = ct.WinDLL("shell32.dll", winmode=tcp._SYSTEM32)
    get_path = tcp._bind(shell.SHGetFolderPathW, wt.LONG, wt.HWND, ct.c_int,
                         wt.HANDLE, wt.DWORD, wt.LPWSTR)
    buf = ct.create_unicode_buffer(wt.MAX_PATH)
    if get_path(None, csidl | 0x4000, None, 0, buf) != 0:  # CSIDL_FLAG_DONT_VERIFY
        raise OSError("Startup folder unavailable")
    return buf.value


def _folder_entries(csidl, source):
    path = _folder(csidl)
    if not _local(path):
        raise OSError("Non-local startup folder")
    # Avoid following directory junctions or shortcuts, including redirected folders.
    prefix = path[:3]
    for part in path[3:].split("\\"):
        prefix = ntpath.join(prefix, part)
        if os.lstat(prefix).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError("Redirected startup folder")
    with os.scandir(path) as files:
        for item in files:
            if item.name.casefold() == "desktop.ini" or item.is_dir(follow_symlinks=False):
                continue
            attrs = item.stat(follow_symlinks=False).st_file_attributes
            if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                continue
            yield Startup(item.name, source, item.path, item.path,
                          hidden_file=bool(attrs & stat.FILE_ATTRIBUTE_HIDDEN))


def startup_entries() -> tuple[list[Startup], str]:
    """Registered entries, not an assertion that Windows currently enables each one."""
    rows = []
    seen = set()
    skipped = False
    for hive, label in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for subkey in ("Run", "RunOnce", r"Policies\Explorer\Run"):
            key = rf"Software\Microsoft\Windows\CurrentVersion\{subkey}"
            for view, suffix in ((winreg.KEY_WOW64_64KEY, ""), (winreg.KEY_WOW64_32KEY, " (x86)")):
                try:
                    for entry in _registry(hive, key, view, f"{label} · {subkey}{suffix}"):
                        identity = (label, subkey, entry.name.casefold(), entry.command)
                        if identity not in seen:
                            rows.append(entry)
                            seen.add(identity)
                except FileNotFoundError:
                    pass
                except OSError:
                    skipped = True
    for csidl, source in ((7, "Папка пользователя"), (24, "Общая папка")):
        try:
            rows.extend(_folder_entries(csidl, source))
        except FileNotFoundError:
            pass
        except OSError:
            skipped = True
    rows.sort(key=lambda item: item.name.casefold())
    warning = "Часть разделов или папок автозагрузки недоступна." if skipped else ""
    return rows, warning
