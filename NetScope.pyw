"""NetScope 2.0 — локальный монитор сетевых соединений для Windows."""
import sys
sys.dont_write_bytecode = True

import ctypes
import os
import queue
import re
import subprocess
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox

from netcore import domains, file_info, outbound_audit, system_info, tcp_monitor
from netcore.model import (Observation, Session, STATES, compact, endpoint, export_csv,
                           local_time, scope, visible)
from netcore.views import Layout, AMBER, HINTS, MINT, MUTED

LIVE, HISTORY, AUDIT, REVIEW, STARTUP = range(5)


def folder_available(path):
    if not re.fullmatch(r'[a-zA-Z]:\\[^"\x00-\x1f:*?<>|/]+', path):
        return False
    if any(x in (".", "..", "") for x in path[3:].split("\\")):
        return False
    return ctypes.windll.kernel32.GetDriveTypeW(path[:3]) == 3


def snapshot():
    records, warning = tcp_monitor.capture()
    try:
        parents = system_info.parents(records)
    except OSError:
        parents = {}
    for c in records:
        c.parent = parents.get((c.pid, c.started), "")
    return records, warning


class Monitor(Layout):
    def __init__(self, root):
        self.root = root
        root.title("NetScope 2.0   •   Монитор соединений")
        root.configure(bg="#0e1623")
        self.scale = max(1, root.winfo_fpixels("1i") / 96)
        w, h = root.winfo_screenwidth(), root.winfo_screenheight()
        root.geometry(f"{min(self.p(1430),w-40)}x{min(self.p(845),h-95)}")
        root.minsize(min(self.p(1050),w-40), min(self.p(640),h-95))
        self.session = Session()
        self.results = queue.SimpleQueue()
        self.audit, self.startup, self.dns = [], [], {}
        self.ptr = {}
        self.mode = LIVE
        self.active = set()
        self.paused = False
        self.last = self.due = self.dns_due = self.last_sample = 0
        self.warning = self.audit_warning = self.dns_warning = self.startup_warning = ""
        self.query = tk.StringVar()
        self.public, self.marked, self.closed = (tk.BooleanVar() for _ in range(3))
        self.grouped = tk.BooleanVar(value=True)
        self.alerts = tk.BooleanVar(value=True)
        self.rows, self.rendered, self.groups = {}, {}, {}
        self.current = None
        self.notice_timer = self.banner_timer = None
        self.build()
        self.query.trace_add("write", lambda *_: self.render())
        root.bind("<Control-f>", lambda e: self.search.focus_set())
        root.bind("<Escape>", lambda e: self.query.set(""))
        root.bind("<F5>", lambda e: self.refresh())
        root.bind("<Control-s>", lambda e: self.export())
        self.switch(LIVE)
        self.poll()

    @property
    def reading(self):
        return "audit" in self.active

    def switch(self, mode):
        if self.rows:
            self.table.delete(*self.rows)
        self.rows.clear()
        self.rendered.clear()
        self.groups.clear()
        self.mode = mode
        self.order = "name" if mode == STARTUP else "first"
        self.reverse = mode != STARTUP
        self.configure_page()
        if mode == REVIEW:
            self.banner.pack_forget()
            self.public.set(False)
            self.query.set("")
        if mode in (STARTUP, AUDIT):
            self.refresh()
        self.render()

    def pause(self):
        self.paused = not self.paused
        self.pause_btn.config(text="Продолжить" if self.paused else "Пауза")
        self.last_sample = 0
        if not self.paused:
            self.due = self.dns_due = 0
        self.status()

    def refresh(self):
        if self.mode == AUDIT:
            self.start("audit", outbound_audit.read)
        elif self.mode == STARTUP:
            self.start("startup", system_info.startup_entries)
        else:
            self.start("tcp", snapshot)
            self.start("dns", domains.cached_domains)
        self.status()

    def start(self, kind, task):
        if kind in self.active:
            return
        self.active.add(kind)
        if kind == "tcp":
            self.due = time.monotonic() + 1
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
        redraw = False
        try:
            while True:
                kind, data, warning = self.results.get_nowait()
                self.active.discard(kind)
                if kind == "audit":
                    self.audit_warning = warning
                    self.audit = [Observation(c) for c in data]
                    redraw |= self.mode == AUDIT
                elif kind == "startup":
                    self.startup, self.startup_warning = data, warning
                    redraw |= self.mode == STARTUP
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
                        self.session.update(data, contiguous=bool(self.last_sample and now-self.last_sample < 2.2))
                        self.last_sample = now if not self.paused else 0
                        self.tick_chart()
                        self.notify()
                        self.update_badge()
                    else:
                        self.last_sample = 0
                    redraw |= self.mode in (LIVE, HISTORY, REVIEW)
                if kind in ("dns", "tcp", "audit"):
                    for item in (*self.session.live.values(), *self.audit):
                        if not item.remembered or not item.domains:
                            item.domains = self.names_for(item.c.remote)
        except queue.Empty:
            pass
        if redraw:
            self.render()
        elif self.mode in (AUDIT, STARTUP):
            self.status()
        if not self.paused:
            if time.monotonic() >= self.due:
                self.start("tcp", snapshot)
            if time.monotonic() >= self.dns_due:
                self.start("dns", domains.cached_domains)
        self.root.after(100, self.poll)

    def tick_chart(self):
        self.draw_chart(0)
        for i in range(1, 7):
            self.root.after(i*28, lambda step=i: self.draw_chart(step/6))

    def toggle_alerts(self):
        if not self.alerts.get():
            self.banner.pack_forget()

    def notify(self):
        signals = self.session.signals
        if not self.alerts.get() or not signals or self.mode == REVIEW:
            return
        label = visible(signals[0].c.name)[:52]
        if len(signals) > 1:
            label += f"   +{len(signals)-1}"
        self.banner.config(text=f"●   Внешнее соединение с отметкой   /   {label}      Открыть список  →")
        self.banner.pack(before=self.bar, fill="x", pady=(0,self.p(10)))
        if self.banner_timer:
            self.root.after_cancel(self.banner_timer)
        self.banner_timer = self.root.after(12000, self.banner.pack_forget)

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
            return getattr(item, k).casefold()
        if k == "first":
            return self.first_time(item)
        if k == "count":
            return len(self.groups[item])
        if k == "external":
            return self.external(item)
        if k == "state":
            return STATES.get(item.status, item.status)
        if k == "domain":
            return item.domains
        if k == "reason":
            return item.reason.casefold()
        value = getattr(item.c, k)
        return value.casefold() if isinstance(value, str) else value

    def filtered(self, query):
        if self.mode == STARTUP:
            return [x for x in self.startup if query in " ".join(
                (x.name, x.path, x.source, x.command)).casefold()]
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
                    apps.setdefault(item.c.app(), []).append(item)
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

    def values(self, item):
        if self.mode == STARTUP:
            return (visible(item.name), visible(item.source), visible(item.command))
        c = item.c
        name = ("!   " if item.reason else "") + visible(c.name)
        path = visible(c.path) or "Недоступен"
        count = len(self.groups[item])
        if self.mode == REVIEW:
            return (name, item.reason, count, self.external(item), local_time(self.first_time(item)), path)
        dns = (visible(item.domains[0]) + (f"  +{len(item.domains)-1}" if len(item.domains)>1 else "")
               if item.domains else "—")
        return (name, c.pid or "—", c.remote, c.rport, dns, c.protocol, STATES.get(item.status, item.status),
                local_time(item.first), count, path)

    def render(self):
        self.hint()
        former = self.current
        previous_group = self.groups.get(former, ()) if self.mode != STARTUP else ()
        query = self.query.get().strip().casefold()
        items = self.filtered(query)
        items.sort(key=self.sort_value, reverse=self.reverse)
        if self.mode == STARTUP:
            caption = f"Записей: {len(items)}    /    Только просмотр"
        elif self.mode == REVIEW:
            caption = f"Программ: {len(items)}    /    Отметки за текущий сеанс"
        else:
            count = sum(map(len,self.groups.values()))
            marked = len({x.c.app() for x in items if x.reason})
            caption = f"Строк: {len(items)}     •     Соединений: {count}     •     Программ с отметкой: {marked}"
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
            tag = "marked" if marked else ("stripe" if index % 2 else "plain")
            cache = (tag,) if self.mode == STARTUP else (item.status, tag, item.domains, len(self.groups[item]), item.reason)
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
        self.rows = rows
        if rows:
            self.empty.place_forget()
            if not self.table.selection():
                first = next(iter(rows))
                if previous_group:
                    same = next((x for x in items if x.c.app() == former.c.app()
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
            return ("Читаю журнал Windows…" if self.reading else
                    (self.audit_warning or "За последний час нет записей.") +
                    "\nТекущие соединения доступны в разделе «Соединения».")
        if self.mode == STARTUP and not self.startup:
            return "Читаю автозагрузку…" if "startup" in self.active else self.startup_warning or "Записей нет."
        if self.mode not in (AUDIT, STARTUP) and self.warning:
            return self.warning
        if query or self.mode != STARTUP and (self.public.get() or self.mode != REVIEW and self.marked.get()):
            return "Нет совпадений. Измените поиск или снимите фильтры."
        if self.mode == REVIEW:
            return "Пока нет программ с отметками.\nЭто не гарантирует безопасность компьютера."
        return "Получаю таблицу соединений…" if not self.last else "Соединений TCP пока нет."

    def status(self):
        warning = (self.audit_warning if self.mode == AUDIT else self.startup_warning
                   if self.mode == STARTUP else self.warning)
        caption = "Пауза" if self.paused else "Ошибка TCP" if self.warning else "TCP"
        if self.last:
            caption += "   " + local_time(self.last)
        self.pulse.config(text="●   " + caption, fg=AMBER if self.warning or self.paused else MINT)
        loading = (self.mode == AUDIT and self.reading or self.mode == STARTUP and "startup" in self.active)
        self.refresh_btn.config(state="disabled" if loading else "normal")
        self.footer.config(text=warning or HINTS[self.mode], fg=AMBER if warning else MUTED)

    def selected_path(self):
        if not self.current:
            return ""
        return self.current.path if self.mode == STARTUP else self.current.c.path

    def dns_hint(self, item):
        return ", ".join(visible(x) for x in item.domains) or self.dns_warning or "в кэше нет совпадений"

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
        selection = self.table.selection()
        item = self.rows.get(selection[0]) if selection else None
        changed = self.current is not item
        self.current = item
        path = self.selected_path()
        if changed or not item:
            self.info_btn.config(state="normal" if item else "disabled")
            self.copy_btn.config(state="normal" if path else "disabled", text="Копировать путь")
            self.reveal_btn.config(state="normal" if folder_available(path) else "disabled")
            self.path_text.set((visible(path) or "Windows не предоставила путь к файлу.") if item else "")
        if not item:
            self.title.config(text="Выберите запись")
            self.route_text.set("Двойной щелчок открывает карточку с дополнительными сведениями.")
            self.meta_text.set("")
            self.reason.config(text="Проверка встроенной подписи и SHA-256 выполняется локально.", fg=MUTED)
            return
        if self.mode == STARTUP:
            self.title.config(text=visible(item.name))
            self.route_text.set(visible(item.command))
            self.meta_text.set(item.source)
            self.reason.config(text="Записи показаны без запуска. Для ярлыков указан путь к самому ярлыку.", fg=MUTED)
            return
        c = item.c
        count = len(self.groups[item])
        stamp = f"PID {c.pid or '—'}    /    {c.state}    /    {local_time(item.first)} — {local_time(c.timestamp)}"
        if item.remembered:
            stamp += "    /    Владелец по предыдущему снимку"
        if self.mode == REVIEW:
            stamp = f"Впервые в сеансе: {local_time(self.first_time(item))}    /    Внешних связей: {self.external(item)}"
        elif self.mode == AUDIT:
            stamp = f"PID {c.pid or '—'}    /    Событие 5156    /    {local_time(item.first)}"
        arrow = "→" if self.mode == AUDIT else "↔"
        route = f"{c.protocol}    {endpoint(c.local,c.lport)}   {arrow}   {endpoint(c.remote,c.rport)}    ·    {scope(c.remote)}"
        self.title.config(text=f"{visible(c.name)}    /    {stamp}")
        self.route_text.set((f"Одна из {count} связей   ·   " if count > 1 else "") + route)
        self.meta_text.set(f"Родитель: {c.parent or 'нет данных'}     •     DNS (возможно): {self.dns_hint(item)}")
        note = item.reason or ("Соединение закрылось до определения владельца. Восстановить его по одному IP нельзя."
                               if c.state == "TIME_WAIT" and not c.pid else
                               "Путь недоступен. Windows могла ограничить доступ или процесс уже завершился."
                               if not c.path else "Нет отметок по имени и пути. Это не гарантирует безопасность файла.")
        self.reason.config(text=note[:1].upper()+note[1:], fg=AMBER if item.reason else MUTED)

    def details(self):
        item = self.current
        if not item:
            return
        path = self.selected_path()
        if self.mode == STARTUP:
            self.show_card(item.name, path, [("Источник", item.source), ("Команда", item.command)],
                           "", lambda result: None)
            return
        c = item.c
        arrow = "→" if self.mode == AUDIT else "↔"
        group = self.groups[item]
        facts = [
            ("Процесс", f"PID {c.pid or '—'}   /   {c.state}"),
            ("Родитель", c.parent or "Нет подтверждённых данных"),
            ("Соединение", f"{c.protocol}    {endpoint(c.local, c.lport)}   {arrow}   {endpoint(c.remote, c.rport)}"),
            ("DNS (возможно)", self.dns_hint(item)),
        ]
        if self.mode == AUDIT:
            facts.append(("Журнал Windows", f"5156, запись {c.event_id}   /   {local_time(c.timestamp, True)}"))
        else:
            if item.remembered:
                facts.append(("Владелец", "По совпадению адресов и портов в предыдущем снимке."))
            facts.append(("Впервые в сеансе", local_time(self.session.first_seen.get(c.app(),item.first), True)))
        if len(group) > 1:
            addresses = list(dict.fromkeys(endpoint(x.c.remote,x.c.rport) for x in group))
            facts.append(("Связей в группе", f"{len(group)}, из них внешних: {self.external(item)}"))
            facts.append(("Адреса группы", ", ".join(addresses[:8]) +
                          (f" и ещё {len(addresses)-8}" if len(addresses)>8 else "")))

        def finished(result):
            if result.sha256 and item.file_flag != result.flag:
                item.file_flag = result.flag
                self.update_badge()
                self.render()

        self.show_card(c.name, path, facts, item.reason, finished,
                       c.remote if scope(c.remote) == "Публичный" else "", self.remember_host)

    def copy(self):
        path = self.selected_path()
        if not path:
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(path)
        except tk.TclError:
            messagebox.showwarning("NetScope", "Буфер обмена занят. Повторите попытку.")
            return
        self.copy_btn.config(text="Скопировано")
        if self.notice_timer:
            self.root.after_cancel(self.notice_timer)
        self.notice_timer = self.root.after(1600, lambda: self.copy_btn.config(text="Копировать путь"))

    def reveal(self):
        path = self.selected_path()
        if not file_info.is_local_file(path):
            messagebox.showinfo("NetScope", "Нужен доступный файл на локальном диске без перенаправлений.")
            return
        try:
            explorer = os.path.join(os.environ["SystemRoot"], "explorer.exe")
            subprocess.Popen(f'"{explorer}" /select,"{path}"', executable=explorer)
        except OSError:
            messagebox.showwarning("NetScope", "Не удалось открыть папку. Скопируйте путь к файлу.")

    def export(self):
        if not self.rows or self.mode == STARTUP:
            return
        entries = [item for row in self.rows.values() for item in self.groups[row]]
        filename = filedialog.asksaveasfilename(
            title="Экспорт соединений с раскрытием групп", defaultextension=".csv",
            initialfile=time.strftime("NetScope_%Y-%m-%d_%H-%M-%S.csv"),
            filetypes=[("Таблица CSV", "*.csv")])
        if filename:
            try:
                with open(filename, "w", encoding="utf-8-sig", newline="") as output:
                    export_csv(output, entries)
            except OSError as error:
                messagebox.showerror("NetScope", f"Не удалось сохранить таблицу.\n{error}")


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    root.withdraw()
    try:
        Monitor(root)
    except Exception as error:
        messagebox.showerror("NetScope", f"Не удалось открыть монитор.\n{error}", parent=root)
        root.destroy()
        return
    root.deiconify()
    root.mainloop()


if __name__ == "__main__":
    main()
