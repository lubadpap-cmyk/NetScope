"""Threat triage and explicit, user-initiated file checks."""
from . import theme as ui
import queue
import ntpath
import threading
import tkinter as tk
from tkinter import messagebox, ttk
import webbrowser

from . import security_sources
from .model import visible, local_time
from .risk import Entry, ORDER, CONNECTED, RECONNECTED, CORRELATED



def tags(table):
    for level, (fg, bg) in ui.COLORS.items():
        table.tag_configure(level, foreground=fg, background=bg)


def level_name(t, level):
    return {"high":t("Высокий риск", "High risk"), "review":t("Подозрительно", "Suspicious"),
            "normal":t("Норма", "Normal"), "unknown":t("Нет данных", "Unknown")}[level]


def lookup(app, win, digest):
    if messagebox.askyesno("VirusTotal", app.t(
            "Открыть отчёт в браузере? VirusTotal получит SHA-256 и ваш IP. Сам файл не отправляется.",
            "Open the report in your browser? VirusTotal will receive the SHA-256 and your IP. No file upload."),
            parent=win):
        webbrowser.open("https://www.virustotal.com/gui/file/" + digest)


def scan(app, win, path, button):
    t = app.t
    if not messagebox.askyesno("Microsoft Defender", t(
            "Проверить текущий файл на диске без автоматического исправления? Действуют настройки облачной защиты Windows.",
            "Scan the current file without automatic remediation? Windows cloud protection settings apply.")
            + "\n\n" + visible(path), parent=win):
        return
    button.config(state="disabled", text=t("Проверяю…", "Scanning…"))
    out = queue.SimpleQueue()
    threading.Thread(target=lambda:out.put(security_sources.scan(path)), daemon=True).start()

    def finish():
        if out.empty():
            win.after(250, finish)
            return
        code, detail = out.get()
        button.config(state="normal", text=t("Проверить Defender", "Scan with Defender"))
        if isinstance(win, ThreatPage):
            win.describe()
        if code is None:
            msg = t("Проверка недоступна. Проверьте путь, права и состояние Defender.",
                    "Scan unavailable. Check the file, permissions and Defender status.")
        elif code == 0:
            msg = t("Проверка завершена. Код 0.", "Scan finished. Exit code 0.")
        else:
            msg = t(f"Код {code}. Возможна угроза или ошибка проверки. Проверьте права и отчёт Defender.",
                    f"Code {code}. Possible threat or scan error. Check permissions and Defender report.")
        messagebox.showinfo("Microsoft Defender", msg + ("\n\n" + visible(detail) if code is not None else ""), parent=win)
        app.watch.next_check["protection"] = 0
    win.after(250, finish)


def timeline(app, path, parent):
    """Live view bound to one path even if the selection changes underneath."""
    t, p, watch = app.t, app.p, app.watch
    name = ntpath.basename(path)
    win = tk.Toplevel(parent, bg=ui.PAPER)
    win.title(t("NetScope   •   Хронология", "NetScope   •   Timeline"))
    win.transient(parent.winfo_toplevel())
    win.after_idle(ui.titlebar,win)
    win.geometry(f"{min(p(880),win.winfo_screenwidth()-50)}x{min(p(575),win.winfo_screenheight()-90)}")
    win.bind("<Escape>", lambda e:win.destroy())
    panel = tk.Frame(win, bg=ui.PAPER, padx=p(20), pady=p(18))
    panel.pack(fill="both", expand=True)
    title = app.label(panel, "", 20, bold=True, anchor="w")
    title.pack(fill="x")
    app.label(panel, visible(path), 13, ui.MUTED, anchor="w").pack(fill="x", pady=(p(4),p(12)))
    actions = tk.Frame(panel, bg=ui.PAPER)
    actions.pack(side="bottom", fill="x", pady=(p(12),0))
    check = app.button(actions, t("Проверить Defender", "Scan with Defender"),
                       lambda:scan(app,win,path,check), True)
    check.pack(side="left")
    app.button(actions, t("Закрыть", "Close"), win.destroy).pack(side="right")
    note = app.label(panel, t("Для запусков указано время старта, если оно доступно. Остальные события отмечены при обнаружении.",
                              "Launch times are shown when available. Other times indicate when NetScope observed the event."),
                     12, ui.MUTED, anchor="w", justify="left")
    note.pack(side="bottom", fill="x")
    advice = app.label(panel, "", 14, bold=True, anchor="w", justify="left")
    advice.pack(side="bottom", fill="x", pady=(p(10),p(6)))
    summary = app.label(panel, "", 13, anchor="w", justify="left")
    summary.pack(fill="x", pady=(0,p(8)))
    for label in (note, advice, summary):
        label.bind("<Configure>", lambda e:e.widget.config(wraplength=max(120,e.width-8)))
    box = tk.Frame(panel, bg=ui.CARD)
    box.pack(fill="both", expand=True)
    log = tk.Text(box, bg=ui.CARD, fg=ui.INK, font=app.font(14), bd=0, highlightthickness=0,
                  wrap="word", cursor="arrow", padx=p(14), pady=p(10), spacing1=p(6),
                  spacing3=p(4), width=1, height=3, tabs=(p(100),))
    scroll = ttk.Scrollbar(box, command=log.yview)
    scroll.pack(side="right", fill="y")
    log.config(yscrollcommand=scroll.set, state="disabled")
    log.pack(fill="both", expand=True)
    log.tag_configure("stamp", foreground=ui.MUTED, font=("Consolas",-p(14)))
    log.tag_configure("detail", foreground=ui.MUTED, font=app.font(12), lmargin1=p(100), lmargin2=p(100))
    for kind,(fg,_) in ui.COLORS.items():
        log.tag_configure(kind, foreground=fg if kind != "unknown" else ui.INK, lmargin2=p(100))
    last = None

    def refresh():
        nonlocal last
        events = watch.timeline(path)
        network = any(x.reason in (CONNECTED, RECONNECTED) for x in events)
        level, why = watch.assess(name,path,network=network)
        if (events,level,why) != last:
            first = last is None
            last = events,level,why
            color = ui.COLORS[level][0]
            title.config(text=f"●  {level_name(t,level).upper()} — {visible(name)}", fg=color)
            summary.config(text=app.tr(CORRELATED if CORRELATED in why else why) or
                           t("События за сеанс", "Session events"), fg=color)
            if level in ("review","high"):
                message = t("Рекомендация — проверить файл через Defender.", "Recommendation — scan the file with Defender.")
            else:
                message = t("Отсутствие отметок не гарантирует безопасность.", "No flags does not guarantee safety.")
            advice.config(text=message, fg=color)
            top, end = log.yview()
            log.config(state="normal")
            log.delete("1.0","end")
            if not events:
                log.insert("end", t("Пока нет событий для этого пути.", "No events for this path yet."))
            day = ""
            for event in events:
                date = local_time(event.at,True).split()[0]
                if day != date:
                    log.insert("end", date+"\n", "stamp")
                    day = date
                text = app.tr(event.reason)
                log.insert("end", local_time(event.at)+"\t", "stamp")
                log.insert("end", text[:1].upper()+text[1:]+"\n",event.level)
                if event.detail:
                    log.insert("end",visible(event.detail)+"\n","detail")
            log.config(state="disabled")
            log.yview_moveto(0 if first else 1 if end >= .999 else top)
        win.after(1000, refresh)

    refresh()
    return win


class ThreatPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=ui.PAPER)
        self.app = app
        self.view = 0
        self.filter = None
        self.rows = {}
        t, p = app.t, app.p
        self.health = app.label(self, "", 13, ui.MUTED, anchor="w", justify="left")
        self.health.pack(fill="x", pady=(0,p(10)))
        summary = tk.Frame(self, bg=ui.PAPER)
        summary.pack(fill="x")
        self.chips = {}
        for i, level in enumerate(ORDER):
            fg, bg = ui.COLORS[level]
            chip = tk.Button(summary, anchor="w", bd=0, padx=p(12), pady=p(11), width=1,
                             font=app.font(14, True), fg=fg, bg=bg, cursor="hand2",
                             activeforeground=fg, activebackground=ui.CARD, relief="flat",
                             command=lambda l=level:self.choose(0, l))
            chip.grid(row=0, column=i, sticky="ew", padx=(0,p(5)))
            summary.columnconfigure(i, weight=1)
            self.chips[level] = chip
        controls = tk.Frame(self, bg=ui.PAPER)
        controls.pack(fill="x", pady=p(10))
        self.buttons = []
        for i, label in enumerate((t("Программы TCP", "TCP apps"), t("События риска", "Risk events"),
                                   t("Запуски", "Process starts"))):
            b = app.button(controls, label, lambda v=i:self.choose(v))
            b.pack(side="left", padx=(0,p(5)))
            self.buttons.append(b)
        self.find = tk.StringVar()
        self.search = tk.Entry(controls, textvariable=self.find, bg=ui.CARD, fg=ui.INK, bd=0,
                               insertbackground=ui.INK, font=app.font(), width=19)
        self.search.pack(side="right", ipady=p(5))
        app.label(controls, t("Поиск", "Search"), 13, ui.MUTED).pack(side="right", padx=p(8))
        self.find.trace_add("write", lambda *_: self.refresh())
        actions = tk.Frame(self, bg=ui.PAPER)
        actions.pack(side="bottom", fill="x", pady=(p(6),0))
        self.details = app.button(actions, t("Подробнее", "Details"), self.open, True)
        self.folder = app.button(actions, t("Открыть папку", "Open folder"), lambda:app.reveal_file(self.selected().path))
        self.scan = app.button(actions, t("Проверить Defender", "Scan with Defender"),
                               lambda:scan(app,self,self.selected().path,self.scan))
        self.timeline = app.button(actions, t("Хронология", "Timeline"),
                                   lambda:timeline(app,self.selected().path,self))
        for b in (self.details, self.timeline, self.folder, self.scan):
            b.pack(side="left", padx=(0,p(8)))
        self.note = app.label(self, "", 13, ui.MUTED, anchor="w", justify="left", height=3, width=1)
        self.note.pack(side="bottom", fill="x", pady=(p(6),0))
        self.note.bind("<Configure>", lambda e:self.note.config(wraplength=max(100,e.width-4)))
        shell, panel = ui.surface(self, app, 10)
        shell.pack(fill="both", expand=True)
        tree = self.tree = ttk.Treeview(panel, columns=("risk","time","name","why"),
                                        show="headings", selectmode="browse", height=3)
        tags(tree)
        for key, title, width in zip(tree["columns"], (t("Оценка", "Risk"), t("Время", "Time"),
                                      t("Источник", "Source"), t("Причина / сведения", "Reason / details")),
                                      (148,85,195,310)):
            tree.heading(key, text=title, anchor="w")
            tree.column(key, width=p(width), stretch=key in ("name","why"), minwidth=p(60))
        scroll = ttk.Scrollbar(panel, command=tree.yview)
        scroll.pack(side="right", fill="y")
        tree.config(yscrollcommand=scroll.set)
        tree.pack(fill="both", expand=True)
        tree.bind("<<TreeviewSelect>>", self.describe)
        tree.bind("<Double-1>", lambda e:self.open() if tree.identify_row(e.y) else None)
        tree.bind("<Return>", lambda e:self.open())
        self.empty = app.label(panel, "", 14, ui.MUTED)

    def choose(self, view, level=None):
        self.filter = None if self.filter == level else level
        self.view = view
        self.refresh()
        self.tree.yview_moveto(0)

    def selected(self):
        return self.rows.get(next(iter(self.tree.selection()), ""))

    def describe(self, event=None):
        e = self.selected()
        self.details.config(state="normal" if e else "disabled")
        self.folder.config(state="normal" if e and e.path else "disabled")
        self.timeline.config(state="normal" if e and e.path else "disabled")
        if str(self.scan["text"]) not in ("Проверяю…", "Scanning…"):
            self.scan.config(state="normal" if e and e.path else "disabled")
        self.note.config(text=visible("   •   ".join(filter(None,(self.app.tr(e.reason), e.detail, e.path)))) if e
                         else self.app.t("Выберите запись, чтобы увидеть подробности.", "Select a row for details."))

    def open(self):
        e = self.selected()
        if e:
            a = self.app
            facts = [(a.t("Оценка", "Risk"),level_name(a.t,e.level)),
                     (a.t("Время", "Time"),local_time(e.at,True)), (a.t("Сведения", "Details"), e.detail or "—")]
            a.show_card(e.name,e.path,facts,a.tr(e.reason),lambda info:a.card_result(e.path,info))

    def refresh(self):
        a = self.app
        t, w = a.t, a.watch
        d = w.state or {}
        unavailable = t("нет данных", "unknown")
        protection = {True:t("вкл.", "on"), False:t("выкл.", "off")}.get(d.get("realtime"),unavailable)
        firewall = unavailable if "off" not in d else (", ".join(d["off"]) + t(" выкл.", " off")
                                                       if d["off"] else t("вкл.", "on"))
        events = t("нет доступа", "unavailable") if "events" not in d else (
            t("нет событий", "no events") if not d["events"] else "500+" if len(d["events"])>500 else "OK")
        status = (f"Defender  {protection}    •    " + t("Брандмауэр  ", "Firewall  ") + firewall
                  + f"    •    4688  {events}    •    " + t("Отправка  ", "Upload  ") +
                  ("OK" if d.get("sent") else unavailable))
        if w.state is None:
            status = t("Проверяю состояние защиты Windows…", "Reading Windows protection status…")
        else:
            status += "\n" + t("Активные угрозы Defender  ", "Active Defender threats  ") + (
                str(len(d["threats"])) if "threats" in d else unavailable)
            status += f"    •    SHA-256  {len(w.blocklist)}" + (" (!)" if w.hash_error else "")
            if a.startup_warning:
                status += "    •    " + a.tr(a.startup_warning)
        self.health.config(text=status)
        apps = {}
        for x in (*a.session.live.values(), *a.session.past):
            c = x.c
            if not c.pid:
                continue
            key = c.display_group()
            prev = apps.get(key)
            if prev and (ORDER.index(prev.level),-prev.at) <= (ORDER.index(x.risk),-x.first):
                continue
            info = w.files.get(c.app(),(None,None))[1]
            host = ""
            if c.services:
                host = f"PID {c.pid}   •   {c.service_list()}"
                if len(c.services) > 1:
                    host += t(" (общий процесс, точная служба неизвестна)",
                              " (shared process, exact service unknown)")
            detail = "   •   ".join(filter(None, (w.periodic.get(c.app()) or c.remote, host,
                         c.parent + " → " + c.name if c.parent else "", a.tr(info.status) if info else "")))
            apps[key] = Entry(x.risk, c.label(a.lang), x.reason, x.first, c.path, detail)
        for level,b in self.chips.items():
            count = sum(e.level == level for e in apps.values())
            b.config(text=f"{'●  ' if self.filter == level else ''}{level_name(t,level)}    {count}")
        for i,b in enumerate(self.buttons):
            b.config(fg=ui.MINT if i==self.view else ui.INK)
        if self.view == 0:
            entries = sorted(apps.items(), key=lambda pair:(ORDER.index(pair[1].level),pair[1].name.casefold()))
        else:
            source = w.history if self.view == 1 else w.launches
            entries = [(id(e),e) for e in sorted(source, key=lambda e:-e.at)]
        query = self.find.get().strip().casefold()
        rows = {}
        for key,e in entries:
            if self.filter and e.level != self.filter:
                continue
            why = a.tr(e.reason) or e.detail or e.path or "—"
            if query not in " ".join((e.name,e.path,why,e.detail)).casefold():
                continue
            iid = str(self.view)+"-"+str(key)
            rows[iid] = e
            if e == self.rows.get(iid):
                continue
            values = (level_name(t,e.level),local_time(e.at),visible(e.name),visible(why))
            if iid in self.rows:
                self.tree.item(iid,values=values,tags=(e.level,))
            else:
                self.tree.insert("","end",iid=iid,values=values,tags=(e.level,))
        removed = self.rows.keys()-rows.keys()
        if removed:
            self.tree.delete(*removed)
        if list(rows)!=list(self.rows):
            self.tree.set_children("",*rows)
        self.rows = rows
        self.empty.place_forget()
        if not rows:
            self.empty.config(text=t("Нет записей для показа", "No matching records"))
            self.empty.place(relx=.5,rely=.55,anchor="center")
        a.counter.config(text=t(f"За сеанс   •   В списке {len(rows)}   •   Цвета по программам TCP",
                                f"This session   •   Showing {len(rows)}   •   Colors count TCP apps"))
        self.describe()
