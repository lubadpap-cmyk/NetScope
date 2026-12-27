"""Only user-selected UI options are persisted. Never store monitoring data."""
from . import theme as ui
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import tkinter as tk

INTERVALS = (0.1, 0.5, 1, 2, 5, 10)
DEFAULTS = {"language": "ru", "interval": 1, "notifications": True, "minimize": True, "theme":"dark"}


def location():
    return Path(os.environ["LOCALAPPDATA"]) / "NetScope" / "settings.json"


def load():
    prefs = DEFAULTS.copy()
    try:
        data = json.loads(location().read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return prefs
        if data.get("theme") in ("light","dark","system"):
            prefs["theme"] = data["theme"]
        if data.get("language") in ("ru", "en"):
            prefs["language"] = data["language"]
        if type(data.get("interval")) in (int, float) and data["interval"] in INTERVALS:
            prefs["interval"] = data["interval"]
        for name in ("notifications", "minimize"):
            if type(data.get(name)) is bool:
                prefs[name] = data[name]
    except (OSError, KeyError, ValueError, RecursionError):
        pass
    return prefs


def save(lang, interval, alerts, minimize, theme="dark"):
    data = dict(language=lang, interval=interval, notifications=alerts, minimize=minimize, theme=theme)
    tmp = None
    try:
        path = location()
        path.parent.mkdir(exist_ok=True, parents=True)
        with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            json.dump(data, f, indent=2)
        tmp.replace(path)
        return True
    except (OSError, KeyError):
        if tmp:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
        return False


def settings_page(parent, app):
    t, p = app.t, app.p
    page = tk.Frame(parent, bg=ui.PAPER)
    page.columnconfigure(0, weight=1)

    def option(i, label, note):
        surface,panel = ui.surface(page,app,12)
        surface.grid(row=i, column=0, sticky="ew", pady=(0, p(9)))
        panel.config(padx=p(6))
        panel.columnconfigure(0, weight=1)
        app.label(panel, label, 16, ui.INK, True).grid(row=0, column=0, sticky="w")
        subtitle = app.label(panel, note, 13, ui.MUTED, justify="left", anchor="w", width=1)
        subtitle.grid(row=1, column=0, sticky="ew", pady=(p(4),0))
        subtitle.bind("<Configure>", lambda e: subtitle.config(wraplength=max(120,e.width-6)))
        controls = tk.Frame(panel, bg=ui.CARD)
        controls.grid(row=0, column=1, rowspan=2, sticky="e", padx=(p(10),0))
        return controls

    def choices(box, entries, selected, callback):
        buttons = {}
        def highlight(value):
            for key, btn in buttons.items():
                btn.config(bg=ui.MINT if key == value else ui.SOFT, fg=ui.ON_MINT if key == value else ui.INK)
        def pick(value):
            highlight(value)
            callback(value)
        for key, title in entries:
            btn = tk.Button(box, text=title, cursor="hand2", relief="flat", bd=0,
                            highlightthickness=0, padx=p(12), pady=p(7), font=app.font(13, True),
                            activebackground=ui.TEAL, activeforeground=ui.PAPER, command=lambda k=key: pick(k))
            buttons[key] = btn
            btn.pack(side="left", padx=(p(3),0))
        highlight(selected)

    language = option(1, t("Язык интерфейса", "Display language"),
                      t("Переключается без перезапуска и потери истории.", "Switch languages without losing session history."))
    choices(language, [("ru", "Русский"), ("en", "English")], app.lang, app.language)
    seconds = option(2, t("Интервал обновления TCP", "TCP refresh interval"),
                     t("При большом интервале проще пропустить короткое соединение.",
                       "Longer intervals may miss short connections."))
    entries = [(v, f"{v:g} s" if app.lang == "en" else f"{v:g} с".replace(".", ",")) for v in INTERVALS]
    choices(seconds, entries, app.interval, app.set_interval)
    alerts = option(3, t("Уведомления Windows", "Windows notifications"),
                    t("Предупреждения о рисках без имён файлов и IP-адресов.",
                      "Risk alerts without file names or IP addresses."))
    app.check(alerts, t("Включить", "Enable"), app.alerts, app.toggle_alerts).pack(side="left")
    app.test_btn = app.button(alerts, t("Проверить", "Send test"), app.test_notification)
    app.test_btn.pack(side="left", padx=(p(9),0))
    tray = option(4, t("Сворачивать в трей", "Minimize to tray"),
                  t("Нажмите «−», чтобы скрыть окно. Щелчок по значку возвращает его. Крестик завершает работу.",
                    "Minimize to hide the window. Click the tray icon to restore it. The close button exits the app."))
    app.min_check = app.check(tray, t("Включить", "Enable"), app.minimize, app.save_options)
    app.min_check.pack(side="left")
    theme = option(0,t("Оформление","Appearance"),
                   t("Цвета интерфейса NetScope.","Choose the colors of NetScope."))
    choices(theme,[("system", t("Как в системе","System")),("light",t("Светлое","Light")),
                   ("dark",t("Тёмное","Dark"))],app.theme,app.set_theme)
    app.feedback = app.label(page, "", 13, ui.MUTED, anchor="w", width=1)
    app.feedback.grid(row=5, column=0, sticky="ew", pady=p(4))
    return page
