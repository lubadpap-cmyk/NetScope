"""Standalone computer report. Elevation is requested only by the main UI."""
import ctypes
from pathlib import Path
import sys
import tkinter as tk
from tkinter import messagebox

# The launcher uses Python isolated mode. Keep standard library imports first.
sys.path.append(str(Path(__file__).resolve().parent))
from netcore import check_view, windows_ui, preferences, theme
from netcore.risk import Watch
from netcore.views import Layout, logo


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    root.withdraw()
    app = Layout()
    app.root = root
    app.lang = "en" if sys.argv[1:] == ["en"] else "ru"
    if not windows_ui.is_admin():
        messagebox.showinfo("NetScope", app.t(
            "Откройте проверку в NetScope и нажмите «Проверить от администратора».",
            "Open the computer check in NetScope and click Check as administrator."),parent=root)
        root.destroy()
        return
    app.scale = max(1, root.winfo_fpixels("1i") / 96)
    theme.apply(preferences.load()["theme"])
    app.watch = Watch()
    app.icon = logo()
    root.iconphoto(True, app.icon)
    app.table_style()
    check_view.ComputerCheck(app, standalone=True)
    root.mainloop()


if __name__ == "__main__":
    main()
