"""NetScope 3.3 — Windows network connection monitor."""
import sys
sys.dont_write_bytecode = True

from netcore import theme as ui
from collections import deque
import ctypes
import os
import queue
import re
import subprocess
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox

from netcore import domains, file_info, outbound_audit, preferences, system_info, tcp_monitor
from netcore.tray import Tray
from netcore.model import (Observation, Session, STATES, compact, endpoint, export_csv,
                           local_time, scope, visible)
from netcore.views import Layout, HINTS, EN_HINTS

from netcore.guard import Guard
from netcore import services, scheduled, check_view, windows_ui
from netcore.risk import ORDER
from netcore.threats import level_name

LIVE, HISTORY, AUDIT, REVIEW, STARTUP, HOME, SETTINGS, THREATS = range(8)


def folder_available(path):
    if not re.fullmatch(r'[a-zA-Z]:\\[^"\x00-\x1f:*?<>|/]+', path):
        return False
    if any(x in (".", "..", "") for x in path[3:].split("\\")):
        return False
    return ctypes.windll.kernel32.GetDriveTypeW(path[:3]) == 3


def snapshot():
    records, warning = tcp_monitor.capture()
    services.attach(records)
    try:
        parents = system_info.parents(records)
    except OSError:
        parents = {}
    for c in records:
        c.parent = parents.get((c.pid, c.started), "")
    return records, warning


class Monitor(Layout, Guard):
    def __init__(self, root):
        self.root = root
        root.configure(bg=ui.PAPER)
        self.scale = max(1, root.winfo_fpixels("1i") / 96)
        w, h = root.winfo_screenwidth(), root.winfo_screenheight()
        root.geometry(f"{min(self.p(1430),w-40)}x{min(self.p(845),h-95)}")
        root.minsize(min(self.p(1050),w-40), min(self.p(640),h-95))
        self.session = Session()
        self.init_watch()
        self.results = queue.SimpleQueue()
        self.audit, self.startup, self.dns = [], [], {}
        self.ptr = {}
        self.mode = HOME
        self.active = set()
        self.paused = False
        self.last = self.due = self.dns_due = self.last_sample = 0
        self.warning = self.audit_warning = self.dns_warning = self.startup_warning = ""
        self.query = tk.StringVar()
        self.full_startup = tk.BooleanVar(value=False)
        self.tasks_only, self.hidden_only, self.disabled_only, self.risky_only = (tk.BooleanVar() for _ in range(4))
        self.startup_view = {}
        self.public, self.marked, self.closed = (tk.BooleanVar() for _ in range(3))
        self.grouped = tk.BooleanVar(value=True)
        prefs = preferences.load()
        self.theme = prefs["theme"]
        ui.apply(self.theme)
        self.theme_due = time.monotonic()+5
        self.period = 60
        self.activity = deque(maxlen=36010)
        self.events = deque(maxlen=200)
        self.last_report = None
        self.events.append((time.time(), "start", ""))
        self.lang = prefs["language"]
        self.interval = prefs["interval"]
        self.alerts = tk.BooleanVar(value=prefs["notifications"])
        self.minimize = tk.BooleanVar(value=prefs["minimize"])
        self.tray = Tray()
        self.tray.set_language(self.lang)
        self.hidden = self.closing = False
        self.was_zoomed = False
        self.tray_ready = None
        self.rows, self.rendered, self.groups = {}, {}, {}
        self.current = None
        self.notice_timer = self.banner_timer = None
        try:
            self.build()
        except Exception:
            self.tray.close()
            raise
        self.query.trace_add("write", lambda *_: self.render())
        root.bind("<Control-f>", lambda e: self.focus_search())
        root.bind("<Escape>", lambda e: (self.threats.find if self.mode == THREATS else self.query).set(""))
        root.bind("<F5>", lambda e: self.refresh())
        root.bind("<Control-s>", lambda e: self.export())
        root.bind("<Unmap>", self.on_unmap)
        root.bind("<Configure>", self.on_configure)
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self.sync_tray()
        self.switch(HOME)
        self.drop = None
        root.after_idle(self.accept_files)
        self.poll()

    def accept_files(self):
        try:
            self.drop = windows_ui.DropTarget(self.root)
        except (OSError,AttributeError):
            self.drop = None
        self.status()

    def on_configure(self, event):
        if event.widget == self.root and not self.hidden:
            state = self.root.state()
            if state in ("normal", "zoomed"):
                self.was_zoomed = state == "zoomed"

    def on_unmap(self, event):
        if event.widget == self.root and not self.hidden and not self.closing:
            self.root.after(60, self.on_minimize)

    def on_minimize(self):
        if self.minimize.get() and not self.closing and self.root.state() == "iconic":
            self.hide()

    def hide(self):
        if self.tray.available and not self.hidden:
            self.hidden = True
            self.root.withdraw()

    def restore(self):
        if self.hidden or self.root.state() in ("withdrawn", "iconic"):
            self.root.state("zoomed" if self.was_zoomed else "normal")
            self.hidden = False
        self.root.lift()
        self.root.focus_force()
        self.render()

    def quit(self):
        self.closing = True
        self.tray.close()
        # Cancel pending poll and file-card callbacks before destroying their widgets.
        for timer in self.root.tk.splitlist(self.root.tk.call("after", "info")):
            self.root.tk.call("after", "cancel", timer)
        self.root.destroy()

    def sync_tray(self):
        previous = self.tray_ready
        self.tray_ready = self.tray.available
        state = "normal" if self.tray_ready else "disabled"
        self.tray_btn.config(state=state)
        self.min_check.config(state=state)
        self.test_btn.config(state=state if self.alerts.get() else "disabled")
        if not self.tray_ready:
            self.feedback.config(text=self.t("Трей Windows недоступен. Окно останется на панели задач.",
                                            "Windows tray unavailable. The window will stay on the taskbar."), fg=ui.AMBER)
        elif previous is False:
            self.feedback.config(text=self.t("Значок трея восстановлен.", "Tray icon restored."), fg=ui.MINT)

    def save_options(self):
        ok = preferences.save(self.lang, self.interval, self.alerts.get(), self.minimize.get(), self.theme)
        message = self.t("Сохранено", "Saved") if ok else self.t(
            "Не удалось сохранить. Изменения действуют до выхода.", "Could not save. Changes apply until exit.")
        self.feedback.config(text=message, fg=ui.MINT if ok else ui.AMBER)
        self.sync_tray()

    def language(self, lang):
        if lang == self.lang:
            return
        self.lang = lang
        self.tray.set_language(lang)
        self.rebuild_ui()

    def set_theme(self, mode):
        if self.theme == mode and (mode!="system" or ui.system_mode()==ui.current):
            return
        changed = self.theme != mode
        self.theme = mode
        ui.apply(mode)
        self.rebuild_ui(save=changed)

    def rebuild_ui(self, save=True):
        self.clear_hover()
        check_window = getattr(self,"check_window",None)
        view, level, search = self.threats.view, self.threats.filter, self.threats.find.get()
        for timer in (self.notice_timer, self.banner_timer):
            if timer:
                self.root.after_cancel(timer)
        self.notice_timer = self.banner_timer = None
        for widget in self.root.winfo_children():
            if not isinstance(widget, tk.Toplevel):
                widget.destroy()
        self.rows.clear()
        self.rendered.clear()
        self.groups.clear()
        self.current = None
        self.build()
        self.threats.view, self.threats.filter = view, level
        if search:
            self.threats.find.set(search)
        self.sync_tray()
        self.configure_page()
        self.render()
        self.update_badge()
        self.watch_dirty = True
        if check_window and check_window.winfo_exists():
            check_window.refresh_style()
        if save:
            self.save_options()

    def set_interval(self, value):
        if value == self.interval:
            return
        self.interval = value
        self.due = self.last_sample = 0
        self.save_options()
        self.render()

    def test_notification(self):
        sent = self.tray.notify("NetScope", self.t("Проверка уведомлений. Монитор работает.",
                                                   "Test notification. The monitor is running."))
        self.feedback.config(text=self.t("Запрос отправлен. Показ зависит от настроек Windows.",
                                         "Sent to Windows. Display depends on your notification settings.") if sent else
                             self.t("Windows не приняла уведомление.", "Windows did not accept this notification."),
                             fg=ui.MINT if sent else ui.AMBER)

    def focus_search(self):
        if self.mode == THREATS:
            self.threats.search.focus_set()
            return
        if self.mode in (HOME, SETTINGS):
            self.switch(LIVE)
        self.search.focus_set()

    def navigate(self, mode, query="", public=False):
        self.marked.set(False)
        self.closed.set(False)
        self.public.set(public)
        self.switch(mode)
        self.query.set(query)

    @property
    def reading(self):
        return "audit" in self.active

    def switch(self, mode):
        if self.rows:
            self.table.delete(*self.rows)
        self.rows.clear()
        self.rendered.clear()
        self.groups.clear()
        self.current = None
        self.mode = mode
        self.order = "risk" if mode == STARTUP else "first"
        self.reverse = mode != STARTUP
        self.configure_page()
        if mode == THREATS:
            self.banner.pack_forget()
        if mode == REVIEW:
            self.banner.pack_forget()
            self.public.set(False)
            self.query.set("")
        if mode in (STARTUP, AUDIT):
            self.refresh()
        self.render()

    def toggle_startup_view(self):
        self.order, self.reverse = "risk", False
        if not self.full_startup.get():
            for flag in (self.tasks_only, self.hidden_only, self.disabled_only):
                flag.set(False)
        self.rendered.clear()
        self.configure_page()
        self.render()

    def pause_text(self):
        return self.t("Продолжить","Resume") if self.paused else self.t("Пауза","Pause")

    def pause(self):
        self.paused = not self.paused
        self.events.append((time.time(),"pause" if self.paused else "start",""))
        self.pause_btn.config(text=self.pause_text())
        self.last_sample = 0
        if not self.paused:
            self.due = self.dns_due = 0
        self.render()

    def refresh(self):
        if self.mode == THREATS:
            self.schedule_watch(force=True)
        elif self.mode == AUDIT:
            self.start("audit", outbound_audit.read)
        elif self.mode == STARTUP:
            self.start("startup", system_info.startup_entries)
            self.watch.next_check["tasks"] = time.monotonic()+60
            self.start("tasks", scheduled.read)
        else:
            self.start("tcp", snapshot)
            self.start("dns", domains.cached_domains)
        self.status()

    def start(self, kind, task):
        if kind in self.active:
            return
        self.active.add(kind)
        if kind == "tcp":
            self.due = time.monotonic() + self.interval
        elif kind == "dns":
            self.dns_due = time.monotonic() + 15

        def worker():
            try:
                data, warning = task()
            except Exception as exc:
                data = {} if kind == "dns" else []
                warning = f"Ошибка чтения данных Windows ({type(exc).__name__})."
            self.results.put((kind, data, warning))

        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        if self.theme == "system" and time.monotonic() >= self.theme_due:
            self.theme_due = time.monotonic()+5
            self.set_theme("system")
        if self.drop and self.drop.paths:
            check_view.inspect_path(self,self.drop.paths.popleft())
        for event in self.tray.events():
            if event == "exit":
                self.quit()
                return
            if event in ("show", "review"):
                self.restore()
                if event == "review":
                    self.open_events()
        if self.tray_ready != self.tray.available:
            self.sync_tray()
            if self.hidden and not self.tray.available:
                self.restore()
        redraw = False
        try:
            while True:
                kind, data, warning = self.results.get_nowait()
                self.active.discard(kind)
                if kind == "audit":
                    self.audit_warning = warning
                    self.audit = [Observation(c) for c in data]
                    for item in self.audit:
                        self.watch.rate(item)
                    redraw |= self.mode == AUDIT
                elif kind in ("startup", "tasks", "processes", "protection", "files"):
                    redraw |= self.watch_result(kind, data, warning)
                elif kind == "dns":
                    self.dns, self.dns_warning = data, warning
                    if warning:
                        self.dns_due = time.monotonic()+60
                    redraw |= self.mode != STARTUP
                else:
                    self.warning = warning
                    now = time.monotonic()
                    if data or not warning:
                        self.last = time.time()
                        self.session.update(data, contiguous=bool(self.last_sample and
                                            now-self.last_sample < min(2.2, self.interval+0.7)))
                        self.activity.append((self.last,self.session.samples[-1]))
                        while self.activity and self.activity[0][0] < self.last-3600:
                            self.activity.popleft()
                        self.last_sample = now if not self.paused else 0
                        self.tick_chart()
                        self.observe_network()
                        self.update_badge()
                    else:
                        self.last_sample = 0
                    redraw |= self.mode in (LIVE, HISTORY, REVIEW, HOME)
                if kind in ("dns", "tcp", "audit"):
                    for item in (*self.session.live.values(), *self.audit):
                        if not item.remembered or not item.domains:
                            item.domains = self.names_for(item.c.remote)
        except queue.Empty:
            pass
        self.watch_notices()
        if redraw and not self.hidden:
            self.render()
        elif self.mode in (AUDIT, STARTUP, SETTINGS) and not self.hidden:
            self.status()
        if not self.paused:
            self.schedule_watch()
            if time.monotonic() >= self.due:
                self.start("tcp", snapshot)
            if time.monotonic() >= self.dns_due:
                self.start("dns", domains.cached_domains)
        self.root.after(100, self.poll)

    def tick_chart(self):
        if self.hidden or self.mode == HOME:
            return
        self.draw_chart(0)
        for i in range(1, 7):
            self.root.after(i*28, lambda step=i: self.draw_chart(step/6))

    def toggle_alerts(self):
        self.save_options()
        if not self.alerts.get():
            self.banner.pack_forget()

    def update_badge(self):
        count = len({x.c.app() for x in (*self.session.live.values(), *self.session.past) if x.reason})
        self.tabs[REVIEW][-1].config(text=str(count) if count else "")

    def sort(self, key):
        self.reverse = not self.reverse if key == self.order else key == "first"
        self.order = key
        self.render()

    def first_time(self, item):
        if self.mode == REVIEW:
            return self.session.first_seen.get(item.c.app(), item.first)
        return item.first

    def external(self, item):
        return sum(scope(x.c.remote) == "Публичный" for x in self.groups[item])

    def sort_value(self, item):
        k = self.order
        if self.mode == STARTUP:
            level, values, _ = self.startup_view[item]
            if k == "risk":
                return ORDER.index(level), not item.concealed, values[1].casefold()
            index = next(i for i,col in enumerate(self.columns) if col[0] == k)
            return self.values(item)[index].casefold()
        if k == "first":
            return self.first_time(item)
        if k == "count":
            return len(self.groups[item])
        if k == "external":
            return self.external(item)
        if k == "state":
            return self.tr(STATES.get(item.status, item.status))
        if k == "domain":
            return item.domains
        if k == "reason":
            return self.tr(item.reason).casefold()
        if k == "name":
            return self.display_name(item.c).casefold()
        value = getattr(item.c, k)
        return value.casefold() if isinstance(value, str) else value

    def filtered(self, query):
        if self.mode == STARTUP:
            tasks, hidden, disabled, risky = (v.get() for v in (
                self.tasks_only,self.hidden_only,self.disabled_only,self.risky_only))
            self.startup_view = {}
            full = self.full_startup.get()
            for x in (*self.startup, *self.tasks):
                if full and ((tasks and not x.task) or (hidden and not x.concealed) or (disabled and x.enabled is not False)):
                    continue
                level, values, why = scheduled.describe(self,x)
                if not full and not scheduled.in_short_list(x, level):
                    continue
                if risky and level not in ("high","review"):
                    continue
                if not query or query in " ".join((*values, x.path, why, *scheduled.short_values(self,x,values))).casefold():
                    self.startup_view[x] = level, values, why
            return list(self.startup_view)
        if self.mode == AUDIT:
            source = self.audit
        else:
            source = list(self.session.live.values())
            if self.mode in (HISTORY, REVIEW):
                source.extend(self.session.past)
            elif not self.closed.get():
                source = [x for x in source if x.c.state != "TIME_WAIT"]
        public = self.public.get()
        if self.mode == REVIEW:
            apps = {}
            for item in source:
                if item.reason:
                    apps.setdefault(item.c.display_group(), []).append(item)
            self.groups = {}
            for group in apps.values():
                matches = [x for x in group if x.matches(query, public, True)]
                if matches:
                    newest = max(matches, key=lambda x: (not x.gone, x.c.state != "TIME_WAIT", x.first))
                    self.groups[newest] = group
        else:
            marked = self.marked.get()
            items = [x for x in source if x.matches(query, public, marked)]
            self.groups = compact(items) if self.grouped.get() and self.mode != AUDIT else {x:[x] for x in items}
        return list(self.groups)

    def display_name(self, c):
        if not c.path and c.name == "Неизвестно":
            return self.tr(c.name)
        return visible(c.label(self.lang))

    def values(self, item):
        if self.mode == STARTUP:
            values = self.startup_view[item][1]
            return values if self.full_startup.get() else scheduled.short_values(self,item,values)
        c = item.c
        name = ("!   " if item.reason else "") + self.display_name(c)
        path = visible(c.path) or self.t("Недоступен", "Unavailable")
        count = len(self.groups[item])
        if self.mode == REVIEW:
            return (name, self.tr(item.reason), count, self.external(item), local_time(self.first_time(item)), path)
        dns = (visible(item.domains[0]) + (f"  +{len(item.domains)-1}" if len(item.domains)>1 else "")
               if item.domains else "—")
        return (name, c.pid or "—", c.remote, c.rport, dns, c.protocol, self.tr(STATES.get(item.status, item.status)),
                local_time(item.first), count, path)

    def render(self):
        if self.mode == THREATS:
            self.status()
            self.threats.refresh()
            return
        if self.mode in (HOME, SETTINGS):
            self.status()
            if self.mode == HOME:
                self.dashboard.refresh()
            return
        self.hint()
        former = self.current
        previous_group = self.groups.get(former, ()) if self.mode != STARTUP else ()
        query = self.query.get().strip().casefold()
        items = self.filtered(query)
        items.sort(key=self.sort_value, reverse=self.reverse)
        if self.mode == STARTUP and not self.full_startup.get():
            flagged = sum(self.startup_view[x][0] in ("high","review") for x in items)
            caption = self.t(f"Показано: {len(items)}    •    Требуют внимания: {flagged}",
                             f"Showing: {len(items)}    •    Need attention: {flagged}")
        elif self.mode == STARTUP:
            tasks = sum(x.task for x in items)
            hidden = sum(x.concealed for x in items)
            caption = self.t(f"Автозагрузка: {len(items)-tasks}    •    Действия планировщика: {tasks}    •    Скрытые: {hidden}",
                             f"Startup: {len(items)-tasks}    •    Scheduled actions: {tasks}    •    Hidden: {hidden}")
        elif self.mode == REVIEW:
            caption = self.t(f"Программ: {len(items)}    /    Отметки за текущий сеанс", f"Apps: {len(items)}    /    Flagged this session")
        else:
            count = sum(map(len,self.groups.values()))
            marked = len({x.c.app() for x in items if x.reason})
            caption = self.t(f"Строк: {len(items)}     •     Соединений: {count}     •     Программ с отметкой: {marked}", f"Rows: {len(items)}     •     Connections: {count}     •     Flagged apps: {marked}")
        self.counter.config(text=caption)
        for key, title, *_ in self.columns:
            arrow = ("  ▼" if self.reverse else "  ▲") if key == self.order else ""
            self.table.heading(key, text=title + arrow)
        rows = {str(id(x)): x for x in items}
        removed = self.rows.keys() - rows.keys()
        if removed:
            self.table.delete(*removed)
            for iid in removed:
                self.rendered.pop(iid, None)
        for index, (iid, item) in enumerate(rows.items()):
            marked = self.mode != STARTUP and item.reason
            tag = item.risk if self.mode != STARTUP else self.startup_view[item][0]
            cache = (tag,) if self.mode == STARTUP else (item.status, tag, item.domains, len(self.groups[item]), item.reason, item.c.services)
            if self.mode == REVIEW:
                cache += (self.external(item),)
            if self.rendered.get(iid) == cache:
                continue
            self.rendered[iid] = cache
            tags = (tag,"faded") if self.mode != STARTUP and item.gone and not marked else (tag,)
            if iid in self.rows:
                self.table.item(iid, values=self.values(item), tags=tags)
            else:
                self.table.insert("", "end", iid=iid, values=self.values(item), tags=tags)
        if list(rows) != list(self.rows):
            self.table.set_children("", *rows)
            if self._hover_cell:
                x, y = self.table.winfo_pointerxy()
                under_pointer = (self.table.identify_row(y-self.table.winfo_rooty()),
                                 self.table.identify_column(x-self.table.winfo_rootx()))
                if under_pointer != self._hover_cell:
                    self.clear_hover()
        self.rows = rows
        if rows:
            self.empty.place_forget()
            if not self.table.selection():
                first = next(iter(rows))
                if previous_group:
                    same = next((x for x in items if x.c.display_group() == former.c.display_group()
                                 and (self.mode == REVIEW or
                                      (x.c.pid,x.c.started,x.c.remote,x.c.rport,x.c.local) ==
                                      (former.c.pid,former.c.started,former.c.remote,former.c.rport,former.c.local))), None)
                    if same:
                        first = str(id(same))
                self.table.selection_set(first)
                self.table.focus(first)
        else:
            self.empty.config(text=self.empty_message(query))
            self.empty.place(relx=0.5, rely=0.52, anchor="center")
        self.export_btn.config(state="normal" if rows and self.mode != STARTUP else "disabled")
        self.inspect()
        self.status()

    def empty_message(self, query):
        if self.mode == AUDIT and not self.audit:
            return (self.t("Читаю журнал Windows…", "Reading Windows log…") if self.reading else
                    (self.tr(self.audit_warning) or self.t("За последний час нет записей.", "No records in the last hour.")) +
                    self.t("\nТекущие соединения доступны в разделе «Соединения».", "\nOpen Connections to see the live TCP table."))
        if self.mode == STARTUP:
            if {"startup","tasks"} & self.active:
                return self.t("Читаю автозагрузку и планировщик…", "Reading startup and scheduled tasks…")
            if not self.full_startup.get():
                return self.t("Здесь нет подходящих записей. Попробуйте «Полный список».",
                              "No matching entries here. Try the full list.")
            return self.t("Нет записей. Проверьте поиск и фильтры.", "No entries. Check search and filters.")
        if self.mode not in (AUDIT, STARTUP) and self.warning:
            return self.tr(self.warning)
        if query or self.mode != STARTUP and (self.public.get() or self.mode != REVIEW and self.marked.get()):
            return self.t("Нет совпадений. Измените поиск или снимите фильтры.", "No results. Try another search or clear your filters.")
        if self.mode == REVIEW:
            return self.t("Пока нет программ с отметками.\nЭто не гарантирует безопасность компьютера.", "No flagged apps yet.\nThis does not guarantee that the computer is safe.")
        return self.t("Получаю таблицу соединений…", "Reading connections…") if not self.last else self.t("Соединений TCP пока нет.", "No TCP connections yet.")

    def status(self):
        warning = (self.audit_warning if self.mode == AUDIT else self.startup_warning
                   if self.mode == STARTUP else self.warning)
        caption = self.t("Пауза", "Paused") if self.paused else self.t("Ошибка TCP", "TCP error") if self.warning else "TCP"
        if self.last:
            caption += "   " + local_time(self.last)
        self.pulse.config(text="●   " + caption, fg=ui.AMBER if self.warning or self.paused else ui.MINT)
        self.monitor_status.config(text="●   " + (caption if self.warning or self.paused else
                                   self.t("Мониторинг активен","Monitoring active")),
                                   fg=ui.AMBER if self.warning or self.paused else ui.MINT)
        loading = (self.mode == AUDIT and self.reading or self.mode == STARTUP and {"startup","tasks"} & self.active)
        if self.mode == STARTUP:
            task_status = self.t("Читаю планировщик…","Reading tasks…") if "tasks" in self.active else (
                self.t("Часть заданий недоступна.","Some tasks are unavailable.") if self.task_warning=="partial" else
                self.t("Планировщик недоступен.","Task Scheduler unavailable.") if self.task_warning else "")
            warning = "  ".join(filter(None,(self.tr(warning),task_status)))
        self.refresh_btn.config(state="disabled" if loading else "normal")
        if self.mode == HOME:
            sub = self.t("Сводка за сеанс", "Session overview")
            self.counter.config(text=sub + "    •    TCP  /  " + self.seconds_text())
        elif self.mode == SETTINGS:
            self.counter.config(text=self.t("Интерфейс и фоновый мониторинг","Interface and background monitoring"))
        hint = self.t(HINTS, EN_HINTS)[self.mode]
        if self.mode == HOME and getattr(self,"drop",None) and self.drop.enabled:
            hint = self.t("Перетащите один файл в окно NetScope для проверки подписи и SHA-256 без запуска.",
                          "Drop one file into NetScope to check its signature and SHA-256 without running it.")
        if self.mode == STARTUP and not self.full_startup.get():
            hint = self.t("Здесь видны программы при входе и загрузке, а также все записи с риском. Остальные — в полном списке.",
                          "Showing startup and sign-in apps plus all flagged entries. Open the full list to see the rest.")
        self.footer.config(text=self.tr(warning) or hint, fg=ui.AMBER if warning else ui.MUTED)

    def selected_path(self):
        if not self.current:
            return ""
        return self.current.path if self.mode == STARTUP else self.current.c.path

    def dns_hint(self, item):
        return ", ".join(visible(x) for x in item.domains) or self.tr(self.dns_warning) or self.t("в кэше нет совпадений", "no cached matches")

    def names_for(self, ip):
        names = self.dns.get(ip.split("%")[0], ())
        return names + (self.ptr[ip],) if ip in self.ptr and self.ptr[ip] not in names else names

    def remember_host(self, ip, host):
        self.ptr[ip] = host
        for item in (*self.session.live.values(), *self.session.past, *self.audit):
            if item.c.remote == ip and host not in item.domains:
                item.domains += (host,)
        self.render()

    def inspect(self):
        if self.mode in (HOME, SETTINGS):
            return
        selection = self.table.selection()
        item = self.rows.get(selection[0]) if selection else None
        changed = self.current is not item
        self.current = item
        path = self.selected_path()
        if changed or not item:
            self.info_btn.config(state="normal" if item else "disabled")
            self.copy_btn.config(state="normal" if path else "disabled", text=self.t("Копировать путь", "Copy path"))
            self.reveal_btn.config(state="normal" if folder_available(path) else "disabled")
            self.path_text.set((visible(path) or self.t("Windows не предоставила путь к файлу.", "Windows did not provide the file path.")) if item else "")
        if not item:
            self.title.config(text=self.t("Выберите запись", "Select a row"))
            self.route_text.set(self.t("Двойной щелчок открывает карточку с дополнительными сведениями.", "Double-click a row to open file details."))
            self.meta_text.set("")
            self.reason.config(text=self.t("Проверка встроенной подписи и SHA-256 выполняется локально.", "Embedded signature and SHA-256 checks run locally."), fg=ui.MUTED)
            return
        if self.mode == STARTUP:
            level, values, why = self.startup_view[item]
            self.title.config(text=values[1])
            if self.full_startup.get():
                self.route_text.set(values[5])
                self.meta_text.set("   •   ".join(v for v in values[2:5] if v != "—"))
            else:
                self.route_text.set(self.t("Задание планировщика", "Scheduled task") if item.task
                                    else self.t("Программа автозагрузки", "Startup program"))
                self.meta_text.set(self.t("Дважды нажмите на запись, чтобы посмотреть команду запуска.",
                                          "Double-click the entry to see its command."))
            self.reason.config(text=values[0]+"   •   "+why, fg=ui.COLORS[level][0])
            return
        c = item.c
        count = len(self.groups[item])
        stamp = f"PID {c.pid or '—'}    /    {c.state}    /    {local_time(item.first)} — {local_time(c.timestamp)}"
        if item.remembered:
            stamp += self.t("    /    Владелец по предыдущему снимку", "    /    Owner from previous snapshot")
        if self.mode == REVIEW:
            stamp = self.t(f"Впервые в сеансе: {local_time(self.first_time(item))}    /    Внешних связей: {self.external(item)}", f"First seen: {local_time(self.first_time(item))}    /    External connections: {self.external(item)}")
        elif self.mode == AUDIT:
            stamp = self.t(f"PID {c.pid or '—'}    /    Событие 5156    /    {local_time(item.first)}", f"PID {c.pid or '—'}    /    Event 5156    /    {local_time(item.first)}")
        arrow = "→" if self.mode == AUDIT else "↔"
        route = f"{c.protocol}    {endpoint(c.local,c.lport)}   {arrow}   {endpoint(c.remote,c.rport)}    ·    {self.tr(scope(c.remote))}"
        self.title.config(text=f"{self.display_name(c)}    /    {stamp}")
        self.route_text.set((self.t(f"Одна из {count} связей   ·   ", f"One of {count} connections   ·   ") if count > 1 else "") + route)
        self.meta_text.set(self.t(f"Родитель: {c.parent or 'нет данных'}     •     DNS (возможно): {self.dns_hint(item)}", f"Parent: {c.parent or 'unknown'}     •     Possible DNS name: {self.dns_hint(item)}"))
        if c.services:
            self.meta_text.set(self.t("Службы процесса: ", "Hosted services: ") + visible(c.service_list()) + "   •   " + self.meta_text.get())
        note = self.tr(item.reason) or (self.t("Соединение закрылось до определения владельца. Восстановить его по одному IP нельзя.", "The connection closed before its owner was identified. An IP alone cannot identify the owner.")
                               if c.state == "TIME_WAIT" and not c.pid else
                               self.t("Путь недоступен. Windows могла ограничить доступ или процесс уже завершился.", "Path unavailable. Windows may have restricted access or the process has exited.")
                               if not c.path else self.t("Нет отметок по имени и пути. Это не гарантирует безопасность файла.", "No name or path flags. This does not guarantee file safety."))
        if item.risk == "normal":
            note = self.t("Подпись верна. Явных признаков риска не найдено.", "Valid signature. No obvious flags.")
        self.reason.config(text=level_name(self.t, item.risk) + "   •   " + note, fg=ui.COLORS[item.risk][0])

    def details(self):
        item = self.current
        if not item:
            return
        path = self.selected_path()
        if self.mode == STARTUP:
            _, values, why = self.startup_view[item]
            facts = [(col[1], value) for col,value in zip(self.startup_columns,values) if col[0] != "name" and value != "—"]
            self.show_card(values[1], path, facts, why, lambda result: self.card_result(path, result))
            return
        c = item.c
        arrow = "→" if self.mode == AUDIT else "↔"
        group = self.groups[item]
        facts = [
            (self.t("Процесс", "Process"), f"PID {c.pid or '—'}   /   {c.state}"),
            (self.t("Родитель", "Parent"), c.parent or self.t("Нет подтверждённых данных", "Not available")),
            (self.t("Соединение", "Connection"), f"{c.protocol}    {endpoint(c.local, c.lport)}   {arrow}   {endpoint(c.remote, c.rport)}"),
            (self.t("DNS (возможно)", "Possible DNS name"), self.dns_hint(item)),
        ]
        if c.services:
            facts.insert(1, (self.t("Службы процесса", "Hosted services"), c.service_list()))
            if len(c.services) > 1:
                facts.insert(2, (self.t("Общий процесс", "Shared process"),
                                 self.t("По PID нельзя определить, какая служба открыла соединение.",
                                        "The PID alone cannot identify the service that opened this connection.")))
        if self.mode == AUDIT:
            facts.append((self.t("Журнал Windows", "Windows log"), self.t(f"5156, запись {c.event_id}   /   {local_time(c.timestamp, True)}", f"5156, record {c.event_id}   /   {local_time(c.timestamp, True)}")))
        else:
            if item.remembered:
                facts.append((self.t("Владелец", "Owner"), self.t("По совпадению адресов и портов в предыдущем снимке.", "Inferred from matching endpoints in the previous snapshot.")))
            facts.append((self.t("Впервые в сеансе", "First seen this session"), local_time(self.session.first_seen.get(c.app(),item.first), True)))
        if len(group) > 1:
            addresses = list(dict.fromkeys(endpoint(x.c.remote,x.c.rport) for x in group))
            facts.append((self.t("Связей в группе", "Connections in group"), self.t(f"{len(group)}, из них внешних: {self.external(item)}", f"{len(group)}, external: {self.external(item)}")))
            facts.append((self.t("Адреса группы", "Group endpoints"), ", ".join(addresses[:8]) +
                          (self.t(f" и ещё {len(addresses)-8}", f" and {len(addresses)-8} more") if len(addresses)>8 else "")))

        def finished(result):
            self.card_result(path, result)

        self.show_card(self.display_name(c), path, facts, self.tr(item.reason), finished,
                       c.remote if scope(c.remote) == "Публичный" else "", self.remember_host)

    def copy(self):
        path = self.selected_path()
        if not path:
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(path)
        except tk.TclError:
            messagebox.showwarning("NetScope", self.t("Буфер обмена занят. Повторите попытку.", "Clipboard busy. Please try again."))
            return
        self.copy_btn.config(text=self.t("Скопировано", "Copied"))
        if self.notice_timer:
            self.root.after_cancel(self.notice_timer)
        self.notice_timer = self.root.after(1600, lambda: self.copy_btn.config(text=self.t("Копировать путь", "Copy path")))

    def reveal(self):
        self.reveal_file(self.selected_path())

    def reveal_file(self, path):
        if not file_info.is_local_file(path):
            messagebox.showinfo("NetScope", self.t("Нужен доступный файл на локальном диске без перенаправлений.", "Select a local file without links or redirects in its path."))
            return
        try:
            explorer = os.path.join(os.environ["SystemRoot"], "explorer.exe")
            subprocess.Popen(f'"{explorer}" /select,"{path}"', executable=explorer)
        except OSError:
            messagebox.showwarning("NetScope", self.t("Не удалось открыть папку. Скопируйте путь к файлу.", "Could not open the folder. Try copying the path."))

    def export(self):
        if not self.rows or self.mode == STARTUP:
            return
        entries = [item for row in self.rows.values() for item in self.groups[row]]
        filename = filedialog.asksaveasfilename(
            title=self.t("Экспорт соединений с раскрытием групп", "Export connections with groups expanded"), defaultextension=".csv",
            initialfile=time.strftime("NetScope_%Y-%m-%d_%H-%M-%S.csv"),
            filetypes=[(self.t("Таблица CSV", "CSV table"), "*.csv")])
        if filename:
            try:
                with open(filename, "w", encoding="utf-8-sig", newline="") as output:
                    export_csv(output, entries, self.lang)
            except OSError as error:
                messagebox.showerror("NetScope", self.t(f"Не удалось сохранить таблицу.\n{error}", f"Could not save the table.\n{error}"))


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    root.withdraw()
    try:
        monitor = Monitor(root)
    except Exception as error:
        title = "Unable to start the monitor." if preferences.load()["language"] == "en" else "Не удалось открыть монитор."
        messagebox.showerror("NetScope", f"{title}\n{error}", parent=root)
        root.destroy()
        return
    root.deiconify()
    try:
        root.mainloop()
    finally:
        monitor.tray.close()


if __name__ == "__main__":
    main()
