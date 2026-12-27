"""Local session overview. All counters, curves and alerts use real observations."""
from collections import Counter
from datetime import datetime
from itertools import chain
from math import cos, sin, pi
import time
import tkinter as tk

from . import check_view, theme as ui
from .model import scope, visible, local_time


def history_points(samples, end, seconds, limit=220):
    """Keep the peak in each time bucket, and the actual last measurement."""
    start = end-seconds
    buckets = {}
    for stamp,count in reversed(samples):
        if stamp < start:
            break
        bucket = int((stamp-start)*limit/seconds)
        if bucket not in buckets or buckets[bucket][1]<count:
            buckets[bucket] = stamp,count
    result = list(reversed(buckets.values()))
    if result and result[-1] != samples[-1]:
        result.append(samples[-1])
    return result


class Dashboard(tk.Frame):
    def __init__(self,parent,app):
        super().__init__(parent,bg=ui.PAPER)
        self.app,self.p,self.t = app,app.p,app.t
        p,t = self.p,self.t
        self.columnconfigure(0,weight=3,uniform="wide")
        self.columnconfigure(1,weight=2,uniform="wide")
        for i,weight in enumerate((31,40,29)):
            self.rowconfigure(i,weight=weight,uniform="sections")
        self.hero = self.panel(0,0,2,self.draw_hero)
        self.plot = self.panel(1,0,1,self.draw_chart)
        self.top = self.panel(1,1,1,self.draw_leaders)
        self.recent = self.panel(2,0,2,self.draw_events)
        self.leaders,self.recent_rows,self.points = [],[],[]
        self.hover = None
        self.counts = (0,0,0,0)
        self.last_key = None
        self.report_key = self.event_key = None
        self.last_draw = 0
        app.check_btn = app.button(self.hero,t("Проверить компьютер","Check computer"),
                                   lambda:check_view.open_check(app),True)
        app.file_btn = app.button(self.hero,t("Проверить файл","Check file"),
                                  lambda:check_view.inspect_path(app))
        self.periods = []
        for n,label in ((60,t("1 мин","1 min")),(300,t("5 мин","5 min")),(3600,t("1 ч","1 h"))):
            button = app.button(self.plot,label,lambda period=n:self.choose_period(period))
            button.config(padx=p(8),pady=p(3),font=app.font(12,True))
            self.periods.append((n,button))
        self.choose_period(app.period)
        self.plot.bind("<Motion>",self.chart_motion)
        self.plot.bind("<Leave>",lambda e:self.chart_motion(None))
        self.plot.bind("<Button-1>",lambda e:app.navigate(0))
        self.plot.config(cursor="hand2")
        self.top.bind("<Button-1>",self.leader_click)
        self.recent.bind("<Button-1>",self.event_click)
        for panel in (self.top,self.recent):
            panel.config(cursor="hand2")
        self.refresh()

    def panel(self,row,col,span,draw):
        c = tk.Canvas(self,bg=ui.PAPER,width=1,height=1,highlightthickness=0,bd=0)
        gap = self.p(7)
        c.grid(row=row,column=col,columnspan=span,sticky="nsew",
               padx=(gap if col else 0,gap if not col and span==1 else 0),
               pady=(gap if row else 0,gap if row<2 else 0))
        c.bind("<Configure>",lambda e:draw())
        return c

    def base(self,c):
        w,h = c.winfo_width(),c.winfo_height()
        c.delete("all")
        if w>10 and h>10:
            ui.rounded(c,1,1,w-2,h-2,self.p(16),ui.CARD,ui.LINE)
        return w,h

    def text(self,c,x,y,string,size=14,color=None,bold=False,anchor="w",limit=None,icon=False):
        font = ("Segoe MDL2 Assets",-self.p(size)) if icon else self.app.font(size,bold)
        string = str(string)
        if limit and int(c.tk.call("font","measure",font,string))>limit:
            lo,hi = 0,len(string)
            while lo<hi:
                mid = (lo+hi+1)//2
                if int(c.tk.call("font","measure",font,string[:mid]+"…"))<=limit:
                    lo = mid
                else:
                    hi = mid-1
            string = string[:lo]+"…"
        return c.create_text(x,y,text=string,fill=color or ui.INK,font=font,anchor=anchor)

    def refresh(self):
        app = self.app
        live = [i.c for i in app.session.live.values() if i.c.state!="TIME_WAIT"]
        groups = Counter(c.display_group() for c in live if c.pid)
        labels = {c.display_group():(c.label(app.lang),c.services[0][0] if c.services else c.path or c.name)
                  for c in live if c.pid}
        leaders = [(labels[k],n) for k,n in groups.most_common(6)]
        counts = len(live),sum(scope(c.remote)=="Публичный" for c in live),len(groups),len({
            item.c.app() for item in chain(app.session.live.values(),app.session.past) if item.reason})
        key = (leaders,counts,bool(app.warning))
        self.counts = counts
        if self.last_key!=key:
            self.last_key = key
            self.leaders = leaders
            self.draw_leaders()
        if time.monotonic()-self.last_draw>.22 or app.paused:
            self.draw_chart()
        self.update_events()

    def update_events(self):
        app = self.app
        running = getattr(getattr(app,"check_window",None),"running",False)
        key = (app.last_report,running)
        if self.report_key!=key:
            self.report_key = key
            self.draw_hero()
        key = (len(app.events),app.events[-1],app.watch.history[0] if app.watch.history else None)
        if self.event_key!=key:
            self.event_key = key
            self.draw_events()

    def draw_hero(self):
        c,p,t = self.hero,self.p,self.t
        w,h = self.base(c)
        if w<p(300) or h<p(75):
            return
        report = self.app.last_report
        color = ui.MINT
        title = t("Проверьте компьютер","Check your computer")
        note = t("Защита Windows, автозагрузка, драйверы и сеть","Windows protection, startup, drivers and network")
        label = t("Локальная проверка","Local check")
        symbol = "scan"
        if report:
            stamp,high,review,partial,unknown = report
            label = t("Проверка  ·  ","Checked  ·  ")+local_time(stamp,True)
            if high or review:
                color = ui.RED if high else ui.AMBER
                title = t(f"Высокий риск: {high}    На проверку: {review}",
                          f"High risk: {high}    Review: {review}")
                symbol = "alert"
            elif unknown+partial>=10:
                title = t("Недостаточно данных","Insufficient data")
                color,symbol = ui.BLUE,"scan"
            else:
                title = t("Высоких рисков не выявлено","No high risks detected")
                symbol = "check"
            note = t(f"Проверено частично: {partial}    •    Нет данных: {unknown}",
                     f"Partially checked: {partial}    •    No data: {unknown}")
        running = getattr(getattr(self.app,"check_window",None),"running",False)
        if running:
            title,note = t("Идёт проверка…","Checking…"),t("Анализируем доступные данные Windows","Reading available Windows data")
            symbol,color = "scan",ui.BLUE
        end = ui.blend(ui.CARD,color,.12)
        # Keep the rounded corners clear of the gradient.
        for i in range(50):
            x = w*(.30+i*.013)
            c.create_rectangle(x,2,x+w*.013+1,h-3,fill=ui.blend(ui.CARD,end,i/49),outline="")
        ui.rounded(c,w*.85,2,w-3,h-3,p(14),end)
        x = p(23)
        compact = h<p(155)
        short = h<p(143)
        if not short:
            self.text(c,x,h*.16,label,12,color,True)
        self.text(c,x,h*(.20 if short else .39),title,21 if compact or w<p(900) else 26,ui.INK,True,limit=w*.65)
        self.text(c,x,h*(.45 if short else .58),note,12 if compact else 14,ui.MUTED,limit=w*.64)
        self.app.check_btn.config(text=t("Открыть отчёт","Open report") if report or running else
                                  t("Проверить компьютер","Check computer"))
        self.app.check_btn.place(x=x,y=h-p(10 if compact else 17),anchor="sw")
        self.app.file_btn.place(x=x+self.app.check_btn.winfo_reqwidth()+p(10),y=h-p(10 if compact else 17),anchor="sw")
        self.shield(w*.815,h*.5,min(h*.46,w*.128),color,end,symbol)

    def shield(self,x,y,r,color,bg,symbol):
        c,p = self.hero,self.p
        for factor,weight in ((1,.2),(.81,.36),(.62,.42)):
            a = r*factor
            c.create_oval(x-a,y-a,x+a,y+a,outline=ui.blend(bg,color,weight),
                          dash=(2,5) if factor==.81 else ())
        for angle,factor in ((pi,1),(-.23,.81),(1.95,.81),(-2.18,.81),(.62,1)):
            a,b = x+cos(angle)*r*factor,y+sin(angle)*r*factor
            s = p(3)
            c.create_oval(a-s,b-s,a+s,b+s,fill=color,outline="")
        for size,shade in ((1,.29),(.81,.15)):
            a = r*size
            points = [(x+u*a,y+v*a) for u,v in
                      ((0,-.49),(.406,-.33),(.39,.06),(.32,.22),(.2,.36),(0,.49),
                       (-.2,.36),(-.32,.22),(-.39,.06),(-.406,-.33))]
            c.create_polygon(*points,fill=ui.blend(bg,color,shade),outline=color if size==1 else ui.blend(bg,color,.55),
                             width=p(2) if size==1 else 1)
        if symbol=="check":
            c.create_line(x-r*.18,y,x-r*.05,y+r*.13,x+r*.19,y-r*.15,width=p(4),fill=color,
                          joinstyle="round",capstyle="round")
        elif symbol=="alert":
            self.text(c,x,y,"!",int(.44*r/self.app.scale),color,True,"center")
        else:
            c.create_line(x-r*.25,y,x-r*.13,y,x-r*.06,y-r*.14,x+r*.04,y+r*.14,
                          x+r*.12,y,x+r*.25,y,width=p(3),fill=color,joinstyle="round")

    def choose_period(self,period):
        self.app.period = period
        for n,b in self.periods:
            b.config(bg=ui.ACTIVE if n==period else ui.SOFT, fg=ui.MINT if n==period else ui.MUTED)
        self.draw_chart()

    def chart_motion(self,event):
        self.hover = event.x if event else None
        self.draw_chart()

    def draw_chart(self):
        c,p,t = self.plot,self.p,self.t
        w,h = self.base(c)
        if w<p(260) or h<p(110):
            return
        self.last_draw = time.monotonic()
        self.text(c,p(19),p(25),t("Активность TCP","TCP activity"),16,bold=True)
        right = w-p(17)
        for n,b in reversed(self.periods):
            b.place(x=right,y=p(25),anchor="e")
            right -= b.winfo_reqwidth()+p(4)
        live,public,_,_ = self.counts
        self.text(c,p(19),p(61),str(live) if self.app.last else "—",26,bold=True)
        self.text(c,p(96),p(63),t(f"Всего   •   Внешних: {public}",f"Total   •   Public: {public}"),12,ui.MUTED)
        a,b,top,bottom = p(19),w-p(20),p(88),h-p(33)
        if bottom<=top:
            return
        for j in range(4):
            y = top+(bottom-top)*j/3
            c.create_line(a,y,b,y,fill=ui.LINE,dash=(3,4))
        end = self.app.last or time.time()
        span = self.app.period
        points = history_points(self.app.activity,end,span)
        limit = max(1,max((n for stamp,n in points),default=1))
        coords = [(b-(end-stamp)/span*(b-a),bottom-(bottom-top)*n/limit) for stamp,n in points]
        for j in range(5):
            when = end-span*(1-j/4)
            self.text(c,a+(b-a)*j/4,h-p(16),datetime.fromtimestamp(when).strftime("%H:%M:%S" if span<=300 else "%H:%M"),
                      11,ui.MUTED,anchor="w" if j==0 else "e" if j==4 else "center")
        if len(coords)>1:
            c.create_polygon((coords[0][0],bottom),*coords,(coords[-1][0],bottom),fill=ui.ACTIVE,outline="")
            c.create_line(*coords,fill=ui.MINT,width=p(2),joinstyle="round")
        if coords:
            i = min(range(len(coords)),key=lambda j:abs(coords[j][0]-self.hover)) if self.hover is not None else -1
            x,y = coords[i]
            if self.hover is not None:
                c.create_line(x,top,x,bottom,fill=ui.MUTED,dash=(2,3))
                self.text(c,b,p(62),f"{local_time(points[i][0])}  ·  {points[i][1]}",12,ui.MINT,True,"e")
            s = p(4)
            c.create_oval(x-s,y-s,x+s,y+s,fill=ui.MINT,outline=ui.CARD)

    def draw_leaders(self):
        c,p,t = self.top,self.p,self.t
        w,h = self.base(c)
        self.targets = []
        if w<p(160) or h<p(82):
            return
        self.text(c,p(18),p(25),t("Программы","Applications")+f"  ·  {self.counts[2]}",16,bold=True)
        self.text(c,w-p(17),p(25),t("Связи","TCP"),12,ui.MUTED,anchor="e")
        if not self.leaders:
            self.text(c,w/2,h*.56,t("Нет активных связей","No active connections"),13,ui.MUTED,anchor="center")
            return
        cap = max(1,min(4,int((h-p(45))/p(35))))
        line = (h-p(54))/cap
        for i,((name,query),n) in enumerate(self.leaders[:cap]):
            y = p(44)+(i+.5)*line
            color = (ui.BLUE,ui.MINT,ui.LILAC,ui.AMBER)[i]
            self.targets.append((y-line/2,y+line/2,query))
            ui.rounded(c,p(16),y-p(14),p(44),y+p(14),p(8),ui.blend(ui.CARD,color,.14))
            self.text(c,p(30),y,visible(name)[:1].upper(),14,color,True,"center")
            self.text(c,p(55),y-p(6),visible(self.app.tr(name)),13,bold=True,limit=w-p(110))
            self.text(c,w-p(17),y,n,13,bold=True,anchor="e")
            start,end = p(57),w-p(58)
            for length,shade in ((1,ui.SOFT),(n/self.leaders[0][1],color)):
                c.create_line(start,y+p(9),start+(end-start)*length,y+p(9),fill=shade,width=p(5),capstyle="round")

    def leader_click(self,event):
        for a,b,query in self.targets:
            if a<=event.y<b:
                self.app.navigate(0,query=query)
                return
        self.app.navigate(0)

    def event_list(self):
        t = self.t
        events = []
        titles = {"start": t("Мониторинг запущен","Monitoring started"),
                  "pause": t("Мониторинг приостановлен","Monitoring paused"),
                  "report": t("Проверка компьютера завершена","Computer check completed")}
        for stamp,key,value in self.app.events:
            if key=="report":
                value = t("Охват ","Coverage ")+value
            events.append((stamp,titles[key],value or "NetScope",key,ui.BLUE if key=="report" else ui.MUTED))
        for entry in self.app.watch.history:
            events.append((entry.at,self.app.tr(entry.reason),visible(entry.name),"risk",ui.COLORS[entry.level][0]))
        return sorted(events,key=lambda e:-e[0])

    def draw_events(self):
        c,p,t = self.recent,self.p,self.t
        w,h = self.base(c)
        if w<p(200) or h<p(60):
            return
        self.text(c,p(20),p(23),t("Последние события","Recent events"),16,bold=True)
        self.text(c,w-p(19),p(23),t("Все события  →","All events  →"),13,ui.MINT,True,anchor="e")
        self.recent_rows = []
        cap = min(3,max(1,int((h-p(45))/p(41))))
        line = (h-p(49))/cap
        for i,(stamp,title,value,key,color) in enumerate(self.event_list()[:cap]):
            y = p(43)+(i+.5)*line
            self.recent_rows.append((y-line/2,y+line/2,key,stamp))
            c.create_line(p(20),y-line/2,w-p(20),y-line/2,fill=ui.LINE)
            ui.rounded(c,p(20),y-p(14),p(49),y+p(14),p(9),ui.blend(ui.CARD,color,.13))
            icon = {"report":"\ue73e","start":"\ue768","pause":"\ue769","risk":"\ue7ba"}[key]
            self.text(c,p(34),y,icon,15,color,anchor="center",icon=True)
            self.text(c,p(61),y,title[:1].upper()+title[1:],13,ui.INK,True,limit=w-p(393))
            self.text(c,w-p(148),y,value,12,color,anchor="e",limit=p(173))
            self.text(c,w-p(48),y,local_time(stamp),12,ui.MUTED,anchor="e")
            self.text(c,w-p(20),y,"›",20,ui.MUTED,anchor="e")

    def event_click(self,event):
        for a,b,key,stamp in self.recent_rows:
            if a<=event.y<b and key=="risk":
                self.app.open_events()
                return
            if a<=event.y<b and key=="report" and self.app.last_report and stamp==self.app.last_report[0]:
                check_view.open_check(self.app)
                return
        self.show_events()

    def show_events(self):
        app,t,p = self.app,self.t,self.p
        win = tk.Toplevel(app.root,bg=ui.PAPER)
        win.title(t("События сеанса","Session events"))
        win.transient(app.root)
        win.after_idle(ui.titlebar,win)
        win.geometry(f"{min(p(750),win.winfo_screenwidth()-60)}x{min(p(525),win.winfo_screenheight()-85)}")
        win.bind("<Escape>",lambda e:win.destroy())
        app.label(win,t("События сеанса","Session events"),20,bold=True).pack(anchor="w",padx=p(18),pady=p(14))
        log = tk.Text(win,bg=ui.CARD,fg=ui.INK,bd=0,highlightthickness=0,wrap="word",font=app.font(14),
                      padx=p(14),pady=p(12),spacing3=p(10))
        scroll = tk.Scrollbar(win,command=log.yview)
        scroll.pack(side="right",fill="y")
        log.config(yscrollcommand=scroll.set)
        log.pack(fill="both",expand=True,padx=p(14),pady=(0,p(14)))
        for stamp,title,value,key,color in self.event_list():
            log.tag_configure(color,foreground=color)
            log.insert("end",local_time(stamp,True)+"    ",color)
            log.insert("end",title+"   ·   "+value+"\n")
        log.config(state="disabled")
