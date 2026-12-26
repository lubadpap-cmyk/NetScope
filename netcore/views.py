"""Tk presentation and small chart for the local NetScope monitor."""
import tkinter as tk
from tkinter import messagebox, ttk
import queue
import threading
from .file_info import inspect_file
from .domains import reverse_lookup
from .model import visible
from .messages import translated
from .preferences import settings_page

INK, MUTED, LINE = "#eaf1fa", "#a3b2c7", "#2a374b"
CARD, PAPER, SOFT = "#151f2e", "#0e1623", "#213045"
TEAL, MINT, NAVY = "#55dabd", "#6df0cc", "#101a29"
AMBER, PALE = "#ffd08a", "#34291f"
TABS = ("Соединения", "История", "Исходящие", "На проверку", "Автозагрузка", "Главная", "Настройки")
EN_TABS = ("Connections", "History", "Outbound", "Review", "Startup", "Overview", "Settings")
HINTS = (
    "Адрес другой стороны не указывает, кто открыл соединение.",
    "Текущие и до 5 000 исчезнувших соединений. История хранится в памяти до закрытия окна.",
    "События Windows 5156 за час. Разрешение на подключение не подтверждает передачу данных.",
    "Одна строка на программу из истории TCP. Отметка сама по себе не доказывает заражение.",
    "Разделы Run и RunOnce и папки автозагрузки. Запись может быть отключена в Windows.",
    "Выберите показатель, чтобы перейти к соответствующим записям.",
    "Настройки сохраняются на этом компьютере. История остаётся в памяти до выхода.",
)
EN_HINTS = (
    "The remote address does not identify which side initiated the connection.",
    "Current and up to 5,000 past connections. Session history is cleared on exit.",
    "Windows event 5156, last hour. Permission to connect does not prove data was sent.",
    "One row per application in TCP history. A flag does not prove infection.",
    "Run and RunOnce registry keys and startup folders. Entries may be disabled in Windows.",
    "Select a metric to view the matching records.",
    "Preferences are stored on this PC. Session history stays in memory until exit.",
)
EN_COLUMNS = dict(name="Process",pid="PID",remote="Remote IP",rport="Port",domain="DNS name",
                  protocol="Type",state="State",first="First seen",count="Count",path="File path",
                  reason="Reason for review",external="External",source="Source",command="Command")
NETWORK = (
    ("name", "Процесс", 175, 137), ("pid", "PID", 69, 63),
    ("remote", "Удалённый IP", 155, 132), ("rport", "Порт", 66, 60),
    ("domain", "Домен из DNS", 185, 126), ("protocol", "Тип", 58, 52),
    ("state", "Состояние", 120, 110), ("first", "Замечено", 101, 94),
    ("count", "Кол-во", 76, 65), ("path", "Файл на диске", 250, 160),
)
REVIEW = (
    ("name", "Программа", 185, 142), ("reason", "Причина проверки", 360, 212),
    ("count", "Связей", 86, 75), ("external", "Внешних", 100, 86),
    ("first", "Впервые", 104, 96), ("path", "Файл на диске", 300, 193),
)
STARTUP = (("name", "Название", 218, 160), ("source", "Источник", 195, 162),
           ("command", "Команда запуска", 630, 310))


def logo():
    image = tk.PhotoImage(width=32, height=32)
    for y in range(32):
        inset = (5, 3, 2, 1, 1)[y] if y < 5 else (1, 1, 2, 3, 5)[y-27] if y >= 27 else 0
        image.put(MINT, to=(inset, y, 32-inset, y+1))
    for x, height in zip((5, 10, 15, 20, 25), (6, 14, 23, 12, 6)):
        image.put(NAVY, to=(x, 16-height//2, x+3, 16-height//2+height))
    return image


class Layout:
    def t(self, ru, en):
        return en if self.lang == "en" else ru

    def tr(self, value):
        return translated(value, self.lang)

    def tabs_title(self, mode):
        return self.t(TABS, EN_TABS)[mode]

    def seconds_text(self):
        return self.t(f"{self.interval:g} с".replace(".", ","), f"{self.interval:g} s")

    def p(self, px):
        return int(round(px * self.scale))

    def font(self, size=14, bold=False):
        return ("Segoe UI Semibold" if bold else "Segoe UI", -self.p(size))

    def label(self, parent, text, size=14, fg=INK, bold=False, **opts):
        return tk.Label(parent, text=text, fg=fg, bg=parent["bg"], font=self.font(size, bold),
                        bd=0, padx=0, pady=0, **opts)

    def button(self, parent, text, action, accent=False):
        bg, fg, hover = (MINT, "#082524", "#95f6da") if accent else (SOFT, INK, "#304159")
        btn = tk.Button(parent, text=text, command=action, bg=bg, fg=fg, cursor="hand2",
                        activebackground=hover, activeforeground=fg, relief="flat", bd=0,
                        highlightthickness=0, font=self.font(13, True), padx=self.p(12),
                        pady=self.p(6), disabledforeground="#8194a3")
        btn.bind("<Enter>", lambda e: btn.config(bg=hover) if btn["state"] != "disabled" else None)
        btn.bind("<Leave>", lambda e: btn.config(bg=bg))
        return btn

    def check(self, parent, label, var, command):
        return tk.Checkbutton(parent, text=label, variable=var, command=command,
                              font=self.font(13), fg=INK, bg=parent["bg"], selectcolor=SOFT,
                              activeforeground=MINT, activebackground=parent["bg"], bd=0,
                              highlightthickness=0, cursor="hand2")

    def build(self):
        from .dashboard import Dashboard
        p = self.p
        self.root.title("NetScope 3.0   •   " + self.t("Монитор соединений", "Connection monitor"))
        self.icon = logo()
        self.root.iconphoto(True, self.icon)
        nav = tk.Frame(self.root, bg=NAVY, width=p(206))
        nav.pack(side="left", fill="y")
        nav.pack_propagate(False)
        tk.Frame(self.root, width=1, bg=LINE).pack(side="left", fill="y")
        brand = tk.Frame(nav, bg=NAVY)
        brand.pack(fill="x", padx=p(18), pady=(p(20),p(22)))
        self.label(brand, "", image=self.icon).pack(side="left")
        self.label(brand, "NetScope", 21, INK, True).pack(side="left", padx=p(8))
        self.label(brand, "3.0", 12, MINT, True).pack(side="left")
        self.tabs = {}
        for group, pages in ((self.t("СЕТЬ","NETWORK"), ((5, "\ue80f"), (0, "\ue968"), (1, "\ue81c"), (2, "\ue898"))),
                             (self.t("СИСТЕМА","SYSTEM"), ((3, "\ue72e"), (4, "\ue7e8"), (6, "\ue713")))):
            self.label(nav, group, 11, MUTED, True).pack(anchor="w", padx=p(20), pady=(0,p(8)))
            for i, symbol in pages:
                cell = tk.Frame(nav, bg=NAVY, cursor="hand2")
                cell.pack(fill="x", padx=p(10), pady=p(2))
                line = tk.Frame(cell, width=p(3), bg=NAVY)
                line.pack(side="left", fill="y")
                icon = self.label(cell, symbol)
                icon.config(font=("Segoe MDL2 Assets", -p(16)))
                icon.pack(side="left", padx=(p(12),p(9)))
                title = self.label(cell, self.tabs_title(i), 14, INK, True)
                title.pack(side="left", pady=p(9))
                badge = self.label(cell, "", 12, AMBER, True)
                badge.pack(side="right", padx=p(9))
                self.tabs[i] = cell, line, icon, title, badge
                for widget in self.tabs[i]:
                    widget.bind("<Button-1>", lambda e, page=i: self.switch(page))
            tk.Frame(nav, bg=NAVY, height=p(17)).pack()
        footer = tk.Frame(nav, bg=NAVY)
        footer.pack(side="bottom", fill="x", padx=p(18), pady=p(14))
        self.pulse = self.label(footer, "", 13, MINT, True)
        self.pulse.pack(anchor="w", side="bottom")
        tk.Frame(footer, height=1, bg=LINE).pack(fill="x", side="bottom", pady=p(10))
        self.mini = mini = tk.Frame(footer, bg=NAVY)
        self.label(mini, self.t("Активность TCP","TCP activity"), 13, MUTED, True).pack(anchor="w")
        self.sample_label = self.label(mini, "—", 21, INK, True)
        self.sample_label.pack(anchor="w", pady=(p(2),0))
        self.chart = tk.Canvas(mini, bg=NAVY, width=p(165), height=p(52), highlightthickness=0)
        self.chart.pack(fill="x", pady=(p(6),0))
        self.chart.bind("<Configure>", lambda e: self.draw_chart())
        self.label(mini, self.t("Последние 60 снимков","Last 60 samples"), 12, MUTED).pack(anchor="w")
        nav.bind("<Configure>", lambda e: self.resize_chart(e.height))
        self.main = tk.Frame(self.root, bg=PAPER, padx=p(22))
        self.main.pack(fill="both", expand=True)
        head = tk.Frame(self.main, bg=PAPER)
        head.pack(fill="x", pady=(p(17),p(12)))
        self.tray_btn = self.button(head, self.t("В трей","Hide to tray"), self.hide)
        self.tray_btn.pack(side="right")
        self.export_btn = self.button(head, self.t("Экспорт CSV","Export CSV"), self.export, True)
        self.pause_btn = self.button(head, self.pause_text(), self.pause)
        self.pause_btn.pack(side="right", padx=p(9))
        self.refresh_btn = self.button(head, self.t("Обновить","Refresh"), self.refresh)
        self.refresh_btn.pack(side="right")
        self.heading = self.label(head, "", 24, INK, True)
        self.heading.pack(anchor="w")
        self.counter = self.label(head, "", 13, MUTED, anchor="w", width=1)
        self.counter.pack(fill="x", pady=(p(3),0))
        self.banner = self.button(self.main, "", lambda: self.switch(3))
        self.banner.config(bg=PALE, fg=AMBER, anchor="w", width=1)
        self.footer = self.label(self.main, "", 12, MUTED, anchor="w", width=1)
        self.footer.pack(side="bottom", fill="x", pady=p(9))
        self.content = tk.Frame(self.main, bg=PAPER)
        self.content.pack(fill="both", expand=True)
        self.listing = tk.Frame(self.content, bg=PAPER)
        self.dashboard = Dashboard(self.content, self)
        self.settings = settings_page(self.content, self)
        self.build_filters()
        self.build_details()
        self.build_table()

    def resize_chart(self, height):
        if self.mode != 5 and height >= self.p(612):
            self.mini.pack(fill="x")
        else:
            self.mini.pack_forget()

    def draw_chart(self, fraction=1.0):
        chart = self.chart
        chart.delete("all")
        w, h = chart.winfo_width()-6, chart.winfo_height()-7
        if w < 5 or h < 5:
            return
        points = list(self.session.samples)
        for i in range(3):
            y = 3 + i * h / 2
            chart.create_line(2,y,w+3,y,fill=LINE,dash=(3,3))
        if not points:
            return
        self.sample_label.config(text=str(points[-1]) + self.t("   сейчас", "   now"))
        maximum = max(1, max(points))
        if len(points) > 1:
            points[-1] = points[-2] + (points[-1]-points[-2])*fraction
        coords = [(3+w*(60-len(points)+i)/59, 3+h*(1-n/maximum)) for i,n in enumerate(points)]
        x, y = coords[-1]
        if len(coords) > 1:
            chart.create_polygon((coords[0][0],h+3), *coords, (x,h+3), fill="#143937")
            chart.create_line(*coords, fill=TEAL, width=self.p(2))
        chart.create_oval(x-3,y-3,x+3,y+3,fill=MINT,outline="")

    def build_filters(self):
        p = self.p
        self.bar = bar = tk.Frame(self.listing, bg=PAPER)
        bar.pack(fill="x", pady=(0,p(13)))
        box = tk.Frame(bar, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        box.pack(side="left", fill="x", expand=True)
        lens = tk.Canvas(box, width=p(30), height=p(34), highlightthickness=0, bg=CARD)
        lens.pack(side="left")
        lens.create_oval(p(10),p(10),p(21),p(21),outline=MUTED,width=p(2))
        lens.create_line(p(19),p(19),p(25),p(25),fill=MUTED,width=p(2))
        self.search = tk.Entry(box, textvariable=self.query, font=self.font(), bg=CARD,
                               fg=INK, insertbackground=TEAL, width=10, bd=0, relief="flat")
        self.search.pack(side="left", fill="x", expand=True, padx=p(4))
        self.placeholder = self.label(self.search, "", 13, MUTED)
        self.placeholder.bind("<Button-1>", lambda e: self.search.focus_set())
        self.search.bind("<FocusIn>", lambda e: self.placeholder.place_forget())
        self.search.bind("<FocusOut>", lambda e: self.hint())
        tk.Button(box, text="×", bg=CARD, fg=MUTED, bd=0, activebackground=CARD, cursor="hand2",
                  font=self.font(17), command=lambda: self.query.set("")).pack(side="right")
        self.filters = [(self.check(bar, title, var, self.render), modes)
                        for title, var, modes in ((self.t("Публичные IP","Public IPs"), self.public, (0,1,2,3)),
                                                 (self.t("С отметкой","Flagged"), self.marked, (0,1,2)),
                                                 (self.t("Без повторов","Group similar"), self.grouped, (0,1)),
                                                 (self.t("Завершённые","Include closed"), self.closed, (0,)))]

    def hint(self):
        if not self.query.get() and self.root.focus_get() != self.search:
            self.placeholder.place(x=0, rely=0.5, anchor="w")
        else:
            self.placeholder.place_forget()

    def build_table(self):
        p = self.p
        panel = tk.Frame(self.listing, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        panel.pack(fill="both", expand=True)
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", font=self.font(14), background=CARD, fieldbackground=CARD,
                        rowheight=p(34), foreground=INK, borderwidth=0, relief="flat",
                        lightcolor=CARD, darkcolor=CARD, bordercolor=CARD)
        style.configure("Treeview.Heading", font=self.font(13, True), foreground="#bdcce0",
                        background=SOFT, padding=(p(5),p(9)), relief="flat", borderwidth=0)
        style.map("Treeview.Heading", background=[("active", "#354862")])
        style.map("Treeview", background=[("selected", "#19433f")], foreground=[("selected", "#adffec")])
        style.configure("TScrollbar", background="#354660", troughcolor=CARD, arrowcolor=MUTED,
                        bordercolor=CARD, lightcolor=SOFT, darkcolor=CARD, arrowsize=p(13))
        style.map("TScrollbar", background=[("active","#49617b")])
        table = self.table = ttk.Treeview(panel, show="headings", selectmode="browse", height=4)
        table.tag_configure("stripe", background="#192537")
        table.tag_configure("marked", background=PALE, foreground=AMBER)
        table.tag_configure("faded", foreground="#90a1b8")
        vertical = ttk.Scrollbar(panel, orient="vertical", command=table.yview)
        horizontal = ttk.Scrollbar(panel, orient="horizontal", command=table.xview)
        table.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        panel.rowconfigure(0, weight=1)
        panel.columnconfigure(0, weight=1)
        table.grid(row=0,column=0,sticky="nsew")
        vertical.grid(row=0,column=1,sticky="ns")
        horizontal.grid(row=1,column=0,sticky="ew")
        self.empty = self.label(panel, "", 15, MUTED, justify="center", wraplength=p(660))
        self._table_width = 0
        self._hover_cell = self._hover_timer = None
        self._full_value = tk.Label(panel, bg=SOFT, fg=INK, font=self.font(14), justify="left",
                                   highlightthickness=1, highlightbackground=TEAL, padx=p(9), pady=p(6))
        table.bind("<Configure>", self.fit_columns)
        table.bind("<Motion>", self.hover_cell)
        for event in ("<Leave>", "<ButtonPress>", "<MouseWheel>", "<KeyPress>", "<Unmap>"):
            table.bind(event, self.clear_hover)
        table.bind("<<TreeviewSelect>>", lambda e: self.inspect())
        table.bind("<Control-c>", lambda e: self.copy())
        table.bind("<Double-1>", lambda e: self.details() if table.identify_region(e.x,e.y) == "cell" else None)
        table.bind("<Return>", lambda e: self.details())

    def fit_columns(self, event=None):
        """Reflow on both page changes and resize, even when Tk keeps the same viewport."""
        if self.mode >= 5:
            return
        width = self.table.winfo_width()
        if width <= 4 or width == self._table_width:
            return
        self._table_width = width
        self.clear_hover()
        # The clam Treeview layout has a two-pixel inset on each side.
        available = width - 4
        sizes = {k: self.p(base) for k, _, base, _ in self.columns}
        minima = {k: self.p(low) for k, _, _, low in self.columns}
        extra = available - sum(sizes.values())
        if extra < 0:
            capacity = sum(sizes.values()) - sum(minima.values())
            shrink = min(-extra, capacity)
            for key, size in sizes.items():
                room = size - minima[key]
                if room:
                    cut = round(shrink * room / capacity)
                    sizes[key] -= cut
                    shrink -= cut
                    capacity -= room
        else:
            # Keep short fields compact. The trailing path or command gets the rest.
            for key, weight, cap in (("name", .10, 80), ("remote", .07, 85),
                                     ("domain", .10, 115), ("reason", .22, 240),
                                     ("source", .08, 90)):
                if key in sizes:
                    sizes[key] += min(round(extra * weight), self.p(cap))
            sizes[self.columns[-1][0]] += available - sum(sizes.values())
        for key, size in sizes.items():
            self.table.column(key, width=size)

    def clear_hover(self, event=None):
        if self._hover_timer is not None:
            self.table.after_cancel(self._hover_timer)
        self._hover_cell = self._hover_timer = None
        self._full_value.place_forget()

    def hover_cell(self, event):
        table = self.table
        row, col = table.identify_row(event.y), table.identify_column(event.x)
        if (row, col) == self._hover_cell:
            return
        self.clear_hover()
        if not row or not col or col == "#0" or table.identify_region(event.x, event.y) != "cell":
            return
        self._hover_cell = (row, col)

        def show():
            self._hover_timer = None
            if not table.exists(row) or not table.winfo_ismapped():
                return
            box = table.bbox(row, col)
            if not box:
                return
            x, y, width, height = box
            text = table.set(row, col)
            measured = int(table.tk.call("font", "measure", self.font(14), text))
            if measured + self.p(12) <= width and x >= 0 and x + width <= table.winfo_width():
                return
            tip = self._full_value
            tip.config(text=text, wraplength=max(80, table.winfo_width()-self.p(42)))
            tip.update_idletasks()
            left = max(3, min(x, table.winfo_width()-tip.winfo_reqwidth()-4))
            top = y + height + 1
            if top + tip.winfo_reqheight() > table.winfo_height():
                top = max(1, y-tip.winfo_reqheight()-1)
            tip.place(x=left, y=top)
            tip.lift()

        self._hover_timer = table.after(320, show)

    def configure_page(self):
        mode = self.mode
        self.clear_hover()
        self.heading.config(text=self.tabs_title(mode))
        self.resize_chart(self.root.winfo_height())
        self.export_btn.pack_forget()
        if mode < 4:
            self.export_btn.pack(side="right", before=self.pause_btn, padx=(self.p(9),0))
        for page in (self.listing, self.dashboard, self.settings):
            page.pack_forget()
        page = self.dashboard if mode == 5 else self.settings if mode == 6 else self.listing
        page.pack(fill="both", expand=True)
        for i, (cell, line, icon, title, badge) in self.tabs.items():
            bg, fg = ("#173635", MINT) if i == mode else (NAVY, MUTED)
            for widget in (cell, icon, title, badge):
                widget.config(bg=bg)
            for widget in (icon, title):
                widget.config(fg=fg)
            line.config(bg=TEAL if i == mode else NAVY)
        if mode >= 5:
            return
        self.placeholder.config(text=self.t("Название, команда или путь","Name, command or path") if mode == 4
                                else self.t("Процесс, IP, домен или путь","Process, IP, domain or path"))
        for widget, modes in self.filters:
            widget.pack_forget()
            if mode in modes:
                widget.pack(side="left", padx=(self.p(11),0))
        self.columns = STARTUP if mode == 4 else REVIEW if mode == 3 else NETWORK
        if self.lang == "en":
            self.columns = [(key, "Application" if key == "name" and mode in (3,4) else EN_COLUMNS[key],
                             width, minimum) for key, _, width, minimum in self.columns]
        self.table.configure(columns=[x[0] for x in self.columns])
        for k, title, width, minimum in self.columns:
            self.table.column(k, width=self.p(width), minwidth=self.p(minimum), anchor="w", stretch=False)
            self.table.heading(k, text=title, anchor="w", command=lambda key=k: self.sort(key))
        self._table_width = 0
        self.fit_columns()
        self.table.xview_moveto(0)
        self.table.yview_moveto(0)

    def build_details(self):
        p = self.p
        detail = tk.Frame(self.listing, bg=CARD, padx=p(16), pady=p(11),
                          highlightbackground=LINE, highlightthickness=1)
        detail.pack(fill="x", side="bottom", pady=(p(11),0))
        tools = tk.Frame(detail, bg=CARD)
        tools.pack(side="right", padx=(p(16),0))
        self.info_btn = self.button(tools, self.t("Карточка файла", "File details"), self.details, True)
        self.info_btn.pack(fill="x")
        self.reveal_btn = self.button(tools, self.t("Показать в папке", "Show in folder"), self.reveal)
        self.reveal_btn.pack(fill="x", pady=p(5))
        self.copy_btn = self.button(tools, self.t("Копировать путь", "Copy path"), self.copy)
        self.copy_btn.pack(fill="x")
        body = tk.Frame(detail, bg=CARD)
        body.pack(fill="x", expand=True)
        self.title = self.label(body, "", 16, INK, True, anchor="w", width=1)
        self.title.pack(fill="x")
        self.path_text, self.route_text, self.meta_text = (tk.StringVar() for _ in range(3))
        for var, color in ((self.path_text, TEAL), (self.route_text, INK), (self.meta_text, MUTED)):
            field = tk.Entry(body, textvariable=var, readonlybackground=CARD, state="readonly",
                             bd=0, fg=color, font=self.font(13), width=1, relief="flat")
            field.pack(fill="x", pady=(p(4),0))
        self.reason = self.label(body, "", 13, MUTED, anchor="w", width=1)
        self.reason.pack(fill="x", pady=(p(4),0))

    def show_card(self, name, path, facts, note, on_result, ip="", on_hostname=None):
        """Inspect the selected path independently of subsequent table updates."""
        p = self.p
        win = tk.Toplevel(self.root, bg=PAPER)
        win.title(self.t("NetScope   •   Карточка файла", "NetScope   •   File details"))
        win.transient(self.root)
        win.minsize(min(p(680), win.winfo_screenwidth()-60), p(440))
        width = min(p(805), win.winfo_screenwidth()-60)
        win.geometry(f"{width}x{min(p(606),win.winfo_screenheight()-85)}")
        frame = tk.Frame(win, bg=PAPER, padx=p(22), pady=p(18))
        frame.pack(fill="both", expand=True)
        self.label(frame, visible(name), 20, INK, True, width=1, anchor="w").pack(fill="x")
        tools = tk.Frame(frame, bg=PAPER)
        tools.pack(side="bottom", fill="x", pady=(p(12),0))
        self.button(tools, self.t("Закрыть", "Close"), win.destroy).pack(side="right")
        win.bind("<Escape>", lambda e: win.destroy())
        canvas = tk.Canvas(frame, bg=PAPER, highlightthickness=0)
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        scrollbar.pack(side="right", fill="y", pady=(p(12),0))
        canvas.config(yscrollcommand=scrollbar.set)
        canvas.pack(fill="both", expand=True, pady=(p(12),0))
        body = tk.Frame(canvas, bg=CARD, padx=p(14), pady=p(11))
        pane = canvas.create_window(0, 0, anchor="nw", window=body)
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(pane, width=e.width))
        body.bind("<Configure>", lambda e: canvas.config(scrollregion=canvas.bbox("all")))
        win.bind("<MouseWheel>", lambda e: canvas.yview_scroll(-1 if e.delta > 0 else 1, "units"))
        body.columnconfigure(1, weight=1)

        def row(key, value, color=INK):
            idx = body.grid_size()[1]
            self.label(body, key, 13, MUTED, True).grid(row=idx, column=0, sticky="nw", padx=(0,p(18)), pady=p(6))
            label = self.label(body, visible(value), 14, color, justify="left", wraplength=width-p(255))
            label.grid(row=idx, column=1, sticky="nw", pady=p(6))
            return label

        row(self.t("Расположение", "Location"), path or self.t("Путь недоступен", "Path unavailable"), TEAL)
        for k, v in facts:
            row(k, v)
        if ip:
            target = row(self.t("Обратный DNS", "Reverse DNS"), self.t("Имя узла может отличаться от сайта.", "The hostname may differ from the website."))
            lookup = queue.SimpleQueue()

            def poll_lookup():
                if lookup.empty():
                    win.after(100, poll_lookup)
                    return
                host = lookup.get()
                target.config(text=host or self.t("Не удалось получить имя узла.", "Hostname lookup failed."))
                if host:
                    on_hostname(ip, host)
                ask.config(state="normal")

            def request():
                if not messagebox.askyesno(self.t("Запросить имя узла?", "Look up hostname?"),
                        self.t(f"Системный DNS получит запрос для IP {ip}. Имя узла может отличаться от сайта.",
                               f"Your system DNS resolver will receive a query for {ip}. The hostname may differ from the website."), parent=win):
                    return
                ask.config(state="disabled")
                target.config(text=self.t("Запрашиваю имя узла…", "Looking up hostname…"))
                threading.Thread(target=lambda: lookup.put(reverse_lookup(ip)), daemon=True).start()
                win.after(100, poll_lookup)

            ask = self.button(tools, self.t("Запросить имя по IP", "Look up hostname"), request)
            ask.pack(side="left", padx=(0,p(10)))
        if note:
            row(self.t("Что проверить", "Review"), note, AMBER)
        signature = row(self.t("Подпись", "Signature"), self.t("Проверяю файл на диске…", "Checking file on disk…") if path else self.t("Путь недоступен", "Path unavailable"))
        publisher = row(self.t("Издатель", "Publisher"), "—")
        digest = row("SHA-256", "—")
        explanation = row(self.t("О проверке", "About this check"), self.t("Проверяется текущий файл на диске. Файл не запускается.", "Checks the current file on disk without running it."), MUTED)
        if not path:
            return
        out = queue.SimpleQueue()

        def work():
            try:
                out.put(inspect_file(path, digest=True))
            except Exception:
                out.put(None)

        def done():
            if out.empty():
                win.after(100, done)
                return
            result = out.get()
            if result is None:
                signature.config(text=self.t("Ошибка чтения файла", "Error reading file"))
                return
            signature.config(text=self.tr(result.status), fg=AMBER if result.flag else INK)
            publisher.config(text=result.publisher or "—")
            digest.config(text=result.sha256 or "—")
            explanation.config(text=self.tr(result.detail) + self.t(" Проверяется файл на диске в момент открытия карточки.", " The check applies to the file on disk when this window opened."))
            if result.sha256:
                def copy_hash():
                    win.clipboard_clear()
                    win.clipboard_append(result.sha256)
                    copy.config(text=self.t("Скопировано", "Copied"))
                copy = self.button(tools, self.t("Копировать SHA-256", "Copy SHA-256"), copy_hash, True)
                copy.pack(side="left")
            on_result(result)

        threading.Thread(target=work, daemon=True).start()
        win.after(100, done)
