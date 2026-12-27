"""Windows notification area integration. Call on the Tk thread only."""

import ctypes as ct
from ctypes import wintypes as w
import struct
import time


_user = ct.WinDLL("user32.dll", winmode=0x800)
_shell = ct.WinDLL("shell32.dll", winmode=0x800)
_kernel = ct.WinDLL("kernel32.dll", winmode=0x800)
_Proc = ct.WINFUNCTYPE(ct.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)


class _Class(ct.Structure):
    _fields_ = [
        ("style", w.UINT), ("proc", _Proc), ("extra_class", ct.c_int),
        ("extra_window", ct.c_int), ("instance", w.HINSTANCE), ("icon", w.HICON),
        ("cursor", w.HANDLE), ("background", w.HBRUSH), ("menu", w.LPCWSTR),
        ("name", w.LPCWSTR),
    ]


class _Data(ct.Structure):
    """NOTIFYICONDATAW, identified by window handle and icon number."""
    _fields_ = [
        ("size", w.DWORD), ("window", w.HWND), ("id", w.UINT), ("flags", w.UINT),
        ("callback", w.UINT), ("icon", w.HICON), ("tip", w.WCHAR * 128),
        ("state", w.DWORD), ("state_mask", w.DWORD), ("info", w.WCHAR * 256),
        ("version", w.UINT), ("title", w.WCHAR * 64), ("info_flags", w.DWORD),
        ("guid", w.DWORD * 4), ("balloon_icon", w.HICON),
    ]


def _bind(fn, result, *args):
    fn.argtypes, fn.restype = args, result
    return fn


_module = _bind(_kernel.GetModuleHandleW, w.HMODULE, w.LPCWSTR)
_register = _bind(_user.RegisterClassW, w.ATOM, ct.POINTER(_Class))
_unregister = _bind(_user.UnregisterClassW, w.BOOL, w.LPCWSTR, w.HINSTANCE)
_window = _bind(_user.CreateWindowExW, w.HWND, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD,
                ct.c_int, ct.c_int, ct.c_int, ct.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)
_destroy = _bind(_user.DestroyWindow, w.BOOL, w.HWND)
_default = _bind(_user.DefWindowProcW, ct.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
_register_msg = _bind(_user.RegisterWindowMessageW, w.UINT, w.LPCWSTR)
_post = _bind(_user.PostMessageW, w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
_create_icon = _bind(_user.CreateIconFromResourceEx, w.HICON, w.LPVOID, w.DWORD, w.BOOL,
                     w.DWORD, ct.c_int, ct.c_int, w.UINT)
_destroy_icon = _bind(_user.DestroyIcon, w.BOOL, w.HICON)
_notify = _bind(_shell.Shell_NotifyIconW, w.BOOL, w.DWORD, ct.POINTER(_Data))
_menu = _bind(_user.CreatePopupMenu, w.HMENU)
_append = _bind(_user.AppendMenuW, w.BOOL, w.HMENU, w.UINT, ct.c_size_t, w.LPCWSTR)
_destroy_menu = _bind(_user.DestroyMenu, w.BOOL, w.HMENU)
_cursor = _bind(_user.GetCursorPos, w.BOOL, ct.POINTER(w.POINT))
_foreground = _bind(_user.SetForegroundWindow, w.BOOL, w.HWND)
_track = _bind(_user.TrackPopupMenu, w.UINT, w.HMENU, w.UINT, ct.c_int, ct.c_int,
               ct.c_int, w.HWND, w.LPVOID)

_ADD, _MODIFY, _DELETE, _FOCUS, _VERSION = range(5)
_CALLBACK = 0x8001  # WM_APP + 1
_SELECT, _KEYSELECT, _CLICK = 0x400, 0x401, 0x405
_LABELS = {
    "ru": ("Открыть NetScope", "События риска", "Выход"),
    "en": ("Open NetScope", "Risk events", "Exit"),
}


def _make_icon():
    # A 32-bit bottom-up icon DIB contains the pixels and a 1-bit AND mask.
    dib = bytearray(struct.pack("<IiiHHIIiiII", 40, 32, 64, 1, 32, 0, 4096, 0, 0, 0, 0))
    masks = bytearray()
    bars = ((5, 6), (10, 14), (15, 23), (20, 12), (25, 6))
    for y in reversed(range(32)):
        margin = (5, 3, 2, 1, 1)[min(y, 31-y)] if min(y, 31-y) < 5 else 0
        mask = 0
        for x in range(32):
            if x < margin or x >= 32-margin:
                dib.extend(bytes(4))
                mask |= 1 << (31-x)
            elif any(left <= x < left+3 and 16-h//2 <= y < 16-h//2+h for left, h in bars):
                dib.extend(b"\x29\x1a\x10\xff")
            else:
                dib.extend(b"\xcc\xf0\x6d\xff")
        masks.extend(mask.to_bytes(4, "big"))
    raw = ct.create_string_buffer(bytes(dib + masks))
    return _create_icon(raw, len(raw)-1, True, 0x30000, 32, 32, 0)


def _short(text, limit):
    # Windows counts UTF-16 units, so a non-BMP character occupies two slots.
    return str(text).replace("\0", "").encode("utf-16-le", "replace")[:limit*2].decode(
        "utf-16-le", "ignore")


class Tray:
    """A hidden top-level window receives Shell callbacks through the Tk pump."""

    def __init__(self):
        self.available = False
        self._v4 = False
        self._pending = []
        self._lang = "ru"
        self._handle = self._registered = self._icon = None
        self._retry = 0
        self._instance = _module(None)
        self._name = f"NetScope.Tray.{id(self)}"
        self._proc = _Proc(self._receive)
        self._restart = _register_msg("TaskbarCreated")
        self._icon = _make_icon()
        if self._icon and self._restart:
            cls = _Class(proc=self._proc, instance=self._instance, name=self._name)
            self._registered = _register(ct.byref(cls))
        if self._registered:
            # WS_EX_TOOLWINDOW, WS_POPUP, no WS_VISIBLE. Message-only windows
            # would not receive Explorer's TaskbarCreated broadcast.
            self._handle = _window(0x80, self._name, "", 0x80000000, 0, 0, 0, 0,
                                   None, None, self._instance, None)
        if self._handle:
            self._install()
        else:
            self.close()

    def _data(self, flags=0):
        return _Data(size=ct.sizeof(_Data), window=self._handle, id=1, flags=flags)

    def _install(self):
        # NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP
        item = self._data(0x87)
        item.callback, item.icon, item.tip = _CALLBACK, self._icon, _LABELS[self._lang][0]
        had_icon = self.available
        self.available = bool(_notify(_ADD, item) or _notify(_MODIFY, item))
        if self.available:
            item.version = 4
            self._v4 = bool(_notify(_VERSION, item))
        else:
            self._retry = time.monotonic() + 5
            if had_icon:
                self._pending.append("show")

    def set_language(self, lang):
        self._lang = "en" if lang == "en" else "ru"
        if self.available:
            item = self._data(0x84)
            item.tip = _LABELS[self._lang][0]
            if not _notify(_MODIFY, item):
                self._install()

    def notify(self, title, body):
        """Return whether Shell accepted the request. Windows may mute alerts."""
        if not self.available or not body:
            return False
        item = self._data(0x10)  # NIF_INFO
        item.title, item.info = _short(title, 63), _short(body, 255)
        item.info_flags = 0x81  # NIIF_INFO | NIIF_RESPECT_QUIET_TIME
        return bool(_notify(_MODIFY, item))

    def events(self):
        if self._handle and not self.available and time.monotonic() >= self._retry:
            self._install()
        events, self._pending = self._pending, []
        return events

    def _popup(self, window):
        where = w.POINT()
        if not _cursor(ct.byref(where)):
            return
        menu = _menu()
        if not menu:
            return
        try:
            for number, label in enumerate(_LABELS[self._lang], start=1):
                _append(menu, 0, number, label)
            _foreground(window)
            # TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON
            selected = _track(menu, 0x182, where.x, where.y, 0, window, None)
            _post(window, 0, 0, 0)
            if 1 <= selected <= 3:
                self._pending.append(("show", "review", "exit")[selected-1])
            else:
                _notify(_FOCUS, self._data())
        finally:
            _destroy_menu(menu)

    def _receive(self, window, message, wp, lp):
        if message == self._restart and self._handle:
            self._install()
            return 0
        if message == _CALLBACK and self.available:
            event = lp & 0xffff
            if event in (_SELECT, _KEYSELECT, 0x202):  # Includes WM_LBUTTONUP
                if "show" not in self._pending:
                    self._pending.append("show")
            elif event == _CLICK:
                self._pending.append("review")
            elif event == (0x7b if self._v4 else 0x205):  # WM_CONTEXTMENU / WM_RBUTTONUP
                self._popup(window)
            return 0
        if message == 0x10:  # WM_CLOSE
            self._pending.append("exit")
            return 0
        return _default(window, message, wp, lp)

    def close(self):
        if self._handle:
            _notify(_DELETE, self._data())
            self.available = False
            _destroy(self._handle)
            self._handle = None
        if self._registered:
            _unregister(self._name, self._instance)
            self._registered = None
        if self._icon:
            _destroy_icon(self._icon)
            self._icon = None
