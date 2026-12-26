"""Session overview drawn from the same observations as the connection table."""
from collections import Counter
from itertools import chain
import tkinter as tk

from .model import scope, visible
from .views import AMBER, CARD, INK, LINE, MINT, MUTED, PAPER, SOFT, TEAL


BLUE = "#81b6ff"
LILAC = "#b4a1ff"


class Dashboard(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=PAPER)
        self.app = app
        self.p = p = app.p
        self.ru = app.lang == "ru"
        self.samples = ()
        self.totals = (0, 0, 0)
        self.leaders = []
        self.rows = []
        self.hover = None
        self.chart_hover = None
        self.metrics = []
        tr = self.tr
        for col in range(4):
            self.columnconfigure(col, weight=1, uniform="cards")
        for row, weight in enumerate((2, 5, 5)):
            self.rowconfigure(row, weight=weight, uniform="bands")

        specs = (
            (tr("Соединения TCP", "TCP connections"), MINT, lambda: app.navigate(0)),
            (tr("С публичным IP", "To public IPs"), BLUE, lambda: app.navigate(0, public=True)),
            (tr("Программы сейчас", "Active apps"), LILAC, lambda: app.navigate(0)),
            (tr("На проверку за сеанс", "Flagged this session"), AMBER, lambda: app.navigate(3)),
        )
        for col, (title, color, action) in enumerate(specs):
            canvas = self.panel(0, col)
            self.metrics.append((canvas, title, color))
            self.clickable(canvas, action)
            canvas.bind("<Configure>", lambda e, i=col: self.draw_metric(i))
        self.plot = self.panel(1, 0, 2)
        self.mix = self.panel(1, 2, 2)
        self.top = self.panel(2, 0, 4)
        self.clickable(self.plot, lambda: app.navigate(1))
        self.plot.bind("<Motion>", self.hover_chart)
        self.plot.bind("<Leave>", self.leave_chart, add="+")
        self.plot.bind("<Configure>", lambda e: self.draw_chart())
        self.mix.bind("<Configure>", lambda e: self.draw_mix())
        self.top.bind("<Configure>", lambda e: self.draw_leaders())
        self.top.bind("<Motion>", lambda e: self.highlight(e.y))
        self.top.bind("<Leave>", lambda e: self.highlight(-1))
        self.top.bind("<Button-1>", self.select_row)
        self.values = (None,)*4
        self.refresh()

    def tr(self, ru, en):
        return ru if self.ru else en

    def panel(self, row, col, span=1):
        c = tk.Canvas(self, bg=CARD, width=1, height=1, bd=0, highlightthickness=1,
                      highlightbackground=LINE, highlightcolor=MINT)
        gap = self.p(6)
        c.grid(row=row, column=col, columnspan=span, sticky="nsew",
               padx=(gap if col else 0, gap if col+span<4 else 0),
               pady=(gap if row else 0, gap if row<2 else 0))
        return c

    @staticmethod
    def clickable(panel, action):
        panel.config(takefocus=True, cursor="hand2")
        for event in ("<Button-1>", "<Return>", "<space>"):
            panel.bind(event, lambda e: action())
        panel.bind("<Enter>", lambda e: panel.config(highlightbackground=TEAL))
        panel.bind("<Leave>", lambda e: panel.config(highlightbackground=LINE))

    def text(self, canvas, x, y, value, size=13, color=INK, bold=False, anchor="w"):
        return canvas.create_text(x, y, text=value, font=self.app.font(size, bold),
                                  fill=color, anchor=anchor)

    def refresh(self):
        session = self.app.session
        active = [x.c for x in session.live.values() if x.c.state != "TIME_WAIT"]
        types = Counter(scope(c.remote) for c in active)
        public = types["Публичный"] + types["Public"]
        own = types["Этот ПК"] + types["This PC"]
        self.totals = public, len(active)-public-own, own
        self.samples = tuple(session.samples)[-60:]
        grouped = Counter(c.app() for c in active if c.pid)
        names = {c.app(): (c.name, c.path) for c in active if c.pid}
        self.leaders = [(names[key], n) for key, n in sorted(
            grouped.items(), key=lambda pair: (-pair[1], names[pair[0]][0].casefold()))[:6]]
        marked = {x.c.app() for x in chain(session.live.values(), session.past) if x.reason}
        self.values = ((len(active), public, len(grouped), len(marked))
                       if self.samples else (None,)*4)
        for i in range(4):
            self.draw_metric(i)
        self.draw_chart()
        self.draw_mix()
        self.draw_leaders()

    def draw_metric(self, index):
        c, title, color = self.metrics[index]
        w, h = c.winfo_width(), c.winfo_height()
        c.delete("all")
        if min(w, h) < 10:
            return
        p = self.p
        value = self.values[index]
        c.create_rectangle(1, 1, p(3), h-1, fill=color, outline="")
        self.text(c, p(14), h*.27, title, 12 if w<p(207) else 14, MUTED, True)
        self.text(c, p(14), h*.67, "—" if value is None else str(value),
                  24 if h<p(83) else 31, color, True)
        self.text(c, w-p(14), h*.67, "↗", 18, MUTED, anchor="e")

    def hover_chart(self, event):
        fraction = (event.x-self.p(45))/max(1, self.plot.winfo_width()-self.p(65))
        index = round(fraction*59) - (60-len(self.samples))
        selected = index if 0 <= index < len(self.samples) else None
        if selected != self.chart_hover:
            self.chart_hover = selected
            self.draw_chart()

    def leave_chart(self, event):
        self.chart_hover = None
        self.draw_chart()

    def draw_chart(self):
        c, p, tr = self.plot, self.p, self.tr
        w, h = c.winfo_width(), c.winfo_height()
        c.delete("all")
        if w < p(150) or h < p(92):
            return
        self.text(c, p(15), p(22), tr("Активность TCP", "TCP activity"), 15, INK, True)
        samples = self.samples
        if not samples:
            self.text(c, w/2, h/2, self.empty_message(), 13, MUTED, anchor="center")
            return
        hovered = self.chart_hover is not None and self.chart_hover < len(samples)
        i = self.chart_hover if hovered else len(samples)-1
        summary = (tr("Снимок", "Sample") + f" {i+1}   ·   {samples[i]}" if hovered
                   else tr("Пик", "Peak") + f"  {max(samples)}")
        self.text(c, w-p(16), p(22), summary, 13, MINT, True, "e")
        left, top, right, bottom = p(45), p(49), w-p(20), h-p(33)
        divisions = 2 if h < p(200) else 4
        step = max(1, (max(samples)+divisions-1)//divisions)
        for k in range(divisions+1):
            y = bottom - k*(bottom-top)/divisions
            c.create_line(left, y, right, y, fill=LINE, dash=(3,3))
            self.text(c, left-p(8), y, k*step, 11, MUTED, anchor="e")
        coords = [(right-(len(samples)-1-j)*(right-left)/59,
                   bottom-n*(bottom-top)/(step*divisions)) for j, n in enumerate(samples)]
        if len(coords) > 1:
            c.create_polygon((coords[0][0],bottom), *coords, (right,bottom),
                             fill="#16383a", outline="")
            c.create_line(*coords, fill=TEAL, width=p(2), joinstyle="round")
        x,y = coords[i]
        if hovered:
            c.create_line(x,top,x,bottom,fill=MUTED,dash=(2,3))
        r = p(4)
        c.create_oval(x-r,y-r,x+r,y+r,fill=MINT,outline=CARD)
        self.text(c, p(15), h-p(14), tr("До 60 снимков", "Up to 60 samples"), 12, MUTED)
        interval = f"{self.app.interval:g}"
        suffix = interval.replace(".", ",") + " с" if self.ru else interval+" s"
        current = (tr("Пауза", "Paused") if self.app.paused else
                   tr("Интервал ", "Interval ") + suffix)
        self.text(c, w-p(16), h-p(14), current, 12, MUTED, anchor="e")

    def draw_mix(self):
        c, p, tr = self.mix, self.p, self.tr
        w,h = c.winfo_width(), c.winfo_height()
        c.delete("all")
        if w < p(250) or h < p(100):
            return
        self.text(c, p(15), p(22), tr("Адреса соединений", "Connection endpoints"), 15, INK, True)
        names = (tr("Публичные", "Public"), tr("Другие адреса", "Other addresses"),
                 tr("Этот компьютер", "This computer"))
        colors = (BLUE, LILAC, TEAL)
        total = sum(self.totals)
        radius = min(w*.168, (h-p(60))/2, p(83))
        x,y = radius+p(19), (h+p(26))/2
        bounds = x-radius,y-radius,x+radius,y+radius
        c.create_oval(*bounds, fill=SOFT, outline="")
        start = 90
        for i, (n, name, color) in enumerate(zip(self.totals,names,colors)):
            if n:
                angle = 360*n/total
                if n == total:
                    c.create_oval(*bounds, fill=color, outline="")
                else:
                    c.create_arc(*bounds, fill=color, outline="", start=start, extent=-angle)
                start -= angle
            row_y = y+(i-1)*min(p(39), (h-p(50))/3)
            dot = x+radius+p(23)
            r = p(4)
            c.create_oval(dot-r,row_y-r,dot+r,row_y+r,fill=color,outline="")
            self.text(c, dot+p(12), row_y, name, 13, MUTED)
            self.text(c, w-p(18), row_y, n if self.samples else "—", 14, INK, True, "e")
        r = radius*.76
        c.create_oval(x-r,y-r,x+r,y+r,fill=CARD,outline="")
        self.text(c,x,y,total if self.samples else "—",17 if radius < p(60) else 24,INK,True,"center")

    def empty_message(self):
        if self.app.warning:
            return self.tr("Данные недоступны", "Data unavailable")
        return self.tr("Получаю данные…", "Waiting for data…")

    def draw_leaders(self):
        c, p, tr = self.top, self.p, self.tr
        w,h = c.winfo_width(), c.winfo_height()
        c.delete("all")
        self.rows = []
        if w < p(280) or h < p(72):
            return
        self.text(c, p(15), p(22), tr("Программы с наибольшим числом связей",
                  "Apps with the most connections"), 15, INK, True)
        self.text(c, w-p(18), p(22), tr("Соединения TCP", "TCP connections"), 12, MUTED, True, "e")
        if not self.leaders:
            msg = (self.tr("Нет активных соединений с известным процессом", "No active connections with a known process")
                   if self.samples else self.empty_message())
            self.text(c, w/2, h/2+p(15), msg, 14, MUTED, anchor="center")
            return
        capacity = min(6,max(1,int((h-p(52))/p(29))))
        line = min(p(42), (h-p(52))/capacity)
        peak = self.leaders[0][1]
        for i, ((name, path), n) in enumerate(self.leaders[:capacity]):
            y = p(44)+(i+.5)*line
            self.rows.append((y-line/2,y+line/2,path or name))
            if self.hover == i:
                c.create_rectangle(p(4),y-line/2,w-p(4),y+line/2,fill=SOFT,outline="")
            self.text(c, p(16), y, f"{i+1:02d}", 12, MUTED, True)
            display = visible(name) if name != "Неизвестно" else tr("Неизвестно","Unknown")
            start = w*.39
            label = self.text(c, p(53), y, display, 14, INK, True)
            while c.bbox(label)[2] > start-p(14) and len(display)>2:
                display = display[:-2]
                c.itemconfigure(label, text=display+"…")
            end = w-p(96)
            c.create_line(start,y,end,y,fill=LINE,width=p(6),capstyle="round")
            c.create_line(start,y,start+(end-start)*n/peak,y,fill=TEAL,width=p(6),capstyle="round")
            self.text(c,w-p(18),y,n,14,MINT,True,"e")

    def highlight(self, y):
        index = next((i for i,(a,b,_) in enumerate(self.rows) if a<=y<b), None)
        if index != self.hover:
            self.hover = index
            self.top.config(cursor="hand2" if index is not None else "")
            self.draw_leaders()

    def select_row(self, event):
        for a,b,query in self.rows:
            if a <= event.y < b:
                self.app.navigate(0, query=query)
                return
