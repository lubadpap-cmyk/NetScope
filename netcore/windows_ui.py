"""Small Win32 adapters for RDP session metadata and Explorer file drops."""
import ctypes as ct
from ctypes import wintypes as w
from collections import deque
from pathlib import Path
import subprocess
import sys

from .tcp_monitor import _bind


def is_admin():
    return bool(ct.windll.shell32.IsUserAnAdmin())


def request_admin_check(hwnd, lang):
    """Ask Windows to launch only the report window. No caller-supplied commands."""
    script = Path(__file__).resolve().parent.parent / "AdminCheck.pyw"
    python = Path(sys.executable).with_name("pythonw.exe")
    if not python.is_file() or not script.is_file():
        raise FileNotFoundError("pythonw.exe / AdminCheck.pyw")
    execute = _bind(ct.WinDLL("shell32.dll",winmode=0x800).ShellExecuteW,
                    ct.c_ssize_t,w.HWND,w.LPCWSTR,w.LPCWSTR,w.LPCWSTR,w.LPCWSTR,ct.c_int)
    args = subprocess.list2cmdline(["-I","-S","-B",str(script),"en" if lang=="en" else "ru"])
    return execute(hwnd,"runas",str(python),args,str(python.parent),1) > 32


class _Session(ct.Structure):
    _fields_ = [("id",w.DWORD), ("station",w.LPWSTR), ("state",ct.c_int)]


def rdp_sessions():
    """Return active RDP session ids and a completeness flag. No usernames."""
    api = ct.WinDLL("wtsapi32.dll", winmode=0x800)
    p = ct.POINTER(_Session)
    enum = _bind(api.WTSEnumerateSessionsW, w.BOOL, w.HANDLE, w.DWORD, w.DWORD, ct.POINTER(p), w.LPDWORD)
    query = _bind(api.WTSQuerySessionInformationW, w.BOOL, w.HANDLE, w.DWORD, ct.c_int,
                  ct.POINTER(w.LPVOID), w.LPDWORD)
    free = _bind(api.WTSFreeMemory, None, w.LPVOID)
    rows, count = p(), w.DWORD()
    if not enum(None, 0, 1, ct.byref(rows), ct.byref(count)):
        return [], False
    ids, complete = [], True
    try:
        for i in range(count.value):
            if rows[i].state != 0:  # WTSActive
                continue
            buf, size = w.LPVOID(), w.DWORD()
            if not query(None,rows[i].id,16,ct.byref(buf),ct.byref(size)):
                complete = False
                continue
            try:
                if not buf or size.value < 2:
                    complete = False
                elif ct.cast(buf,ct.POINTER(w.WORD))[0] == 2:  # WTSClientProtocolType
                    ids.append(rows[i].id)
            finally:
                free(buf)
    finally:
        free(rows)
    return ids, complete


class DropTarget:
    """Queue local file names on the GUI thread. Never run Tk inside a native hook."""
    def __init__(self, root):
        self.paths = deque(maxlen=1)
        shell = ct.WinDLL("shell32.dll", winmode=0x800)
        controls = ct.WinDLL("comctl32.dll", winmode=0x800)
        user = ct.WinDLL("user32.dll", winmode=0x800)
        ancestor = _bind(user.GetAncestor,w.HWND,w.HWND,w.UINT)
        handle = ancestor(root.winfo_id(),2)
        args = (w.HWND,w.UINT,w.WPARAM,w.LPARAM)
        callback = ct.WINFUNCTYPE(ct.c_ssize_t,*args,ct.c_size_t,ct.c_size_t)
        attach = _bind(controls.SetWindowSubclass,w.BOOL,w.HWND,callback,ct.c_size_t,ct.c_size_t)
        forward = _bind(controls.DefSubclassProc,ct.c_ssize_t,*args)
        accept = _bind(shell.DragAcceptFiles,None,w.HWND,w.BOOL)
        read = _bind(shell.DragQueryFileW,w.UINT,w.HANDLE,w.UINT,w.LPWSTR,w.UINT)
        release = _bind(shell.DragFinish,None,w.HANDLE)

        @callback
        def dispatch(hwnd, msg, wp, lp, ident, data):
            if msg != 0x233:  # WM_DROPFILES
                return forward(hwnd,msg,wp,lp)
            try:
                if read(wp,0xffffffff,None,0) == 1:
                    buf = ct.create_unicode_buffer(32768)
                    if read(wp,0,buf,len(buf)):
                        self.paths.append(buf.value)
                else:
                    self.paths.append("")
            finally:
                release(wp)
            return 0

        self.callback = dispatch  # keep alive until Windows destroys the wrapper
        self.enabled = bool(handle and attach(handle,dispatch,1,0))
        if self.enabled:
            accept(handle,True)
