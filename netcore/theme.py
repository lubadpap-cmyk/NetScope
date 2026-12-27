"""Shared Windows-aware NetScope palette and drawing helpers."""
import ctypes
import tkinter as tk
import winreg
from functools import lru_cache

DARK = dict(PAPER="#0b101a", NAVY="#101723", CARD="#131d2b", SOFT="#1c293a",
            LINE="#243246", INK="#eef4ff", MUTED="#a3b3c9", MINT="#5ee7c0",
            BLUE="#84b6ff", LILAC="#ba9eff", AMBER="#ffcb72", RED="#ff8e9c",
            HERO="#10332f", ON_MINT="#08251f")
LIGHT = dict(PAPER="#f0f4f8", NAVY="#fafcfe", CARD="#ffffff", SOFT="#e8eef5",
             LINE="#dce4ec", INK="#162538", MUTED="#53667c", MINT="#007960",
             BLUE="#2060b8", LILAC="#7853ca", AMBER="#935804", RED="#b33242",
             HERO="#dcf7ee", ON_MINT="#ffffff")


@lru_cache(maxsize=512)
def blend(a, b, weight):
    return "#" + "".join(f"{round(int(a[i:i+2],16)*(1-weight)+int(b[i:i+2],16)*weight):02x}"
                         for i in (1,3,5))


def system_mode():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
            return "light" if winreg.QueryValueEx(key,"AppsUseLightTheme")[0] else "dark"
    except OSError:
        return "dark"


def apply(mode):
    global current, TEAL, PALE, HOVER, ACTIVE, SELECT, COLORS
    current = system_mode() if mode == "system" else mode
    globals().update(LIGHT if current == "light" else DARK)
    TEAL = MINT
    PALE = blend(CARD,AMBER,.11)
    HOVER = blend(SOFT,INK,.08)
    ACTIVE = blend(CARD,MINT,.13)
    SELECT = blend(CARD,BLUE,.20 if current=="dark" else .13)
    COLORS = {key:(color,blend(CARD,color,.075)) for key,color in
              (("review",AMBER),("high",RED),("normal",MINT),("unknown",MUTED))}


apply("dark")


def titlebar(window):
    """Use the chosen app theme for the native caption when supported."""
    try:
        user = ctypes.windll.user32
        fn = user.GetAncestor
        fn.argtypes = [ctypes.c_void_p,ctypes.c_uint]
        fn.restype = ctypes.c_void_p
        handle = fn(window.winfo_id(),2)
        dark = ctypes.c_int(current=="dark")
        ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(handle),20,
                                                  ctypes.byref(dark),ctypes.sizeof(dark))
    except (AttributeError,OSError,tk.TclError):
        pass


def rounded(c, x, y, right, bottom, radius, fill, outline="", **kw):
    r = min(radius,(right-x)/2,(bottom-y)/2)
    return c.create_polygon(x+r,y, right-r,y, right,y, right,y+r, right,bottom-r, right,bottom,
                            right-r,bottom, x+r,bottom, x,bottom, x,bottom-r, x,y+r, x,y,
                            smooth=True,splinesteps=20,fill=fill,outline=outline,**kw)


def surface(parent, app, pad=12):
    """Pack the returned canvas. Place child controls in its inset frame."""
    c = tk.Canvas(parent,width=1,height=1,bg=parent["bg"],bd=0,highlightthickness=0)
    body = tk.Frame(c,bg=CARD)
    body.pack(fill="both",expand=True,padx=app.p(pad),pady=app.p(pad))
    def draw(event):
        c.delete("surface")
        rounded(c,1,1,event.width-2,event.height-2,app.p(15),CARD,LINE,tags="surface")
    c.bind("<Configure>",draw)
    return c,body
