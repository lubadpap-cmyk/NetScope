"""Local checks and a read-only process tree."""
from . import theme as ui
from collections import Counter
import os
from pathlib import Path
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import checkup, file_info, windows_ui
from .model import visible
from .threats import level_name



def inspect_path(app, path=None):
    t = app.t
    if path is None:
        path = filedialog.askopenfilename(parent=app.root, title=t("Выберите файл", "Choose a file"))
        if not path:
            return
    if not file_info.is_local_file(path):
        messagebox.showinfo("NetScope", t("Выберите один локальный файл без ссылок и перенаправлений.",
                                         "Choose one local file without links or redirects."), parent=app.root)
        return
    app.show_card(os.path.basename(path), path, [], "",
                  lambda result:app.card_result(path,result))


def open_check(app):
    existing = getattr(app,"check_window",None)
    if existing and existing.winfo_exists():
        existing.deiconify()
        existing.lift()
        return
    app.check_window = ComputerCheck(app)
    app.dashboard.update_events()


class ComputerCheck(tk.Toplevel):
    def __init__(self, app, standalone=False):
        super().__init__(app.root,bg=ui.PAPER)
        self.after_idle(ui.titlebar,self)
        self.running = False
        self.style_pending = False
        self.app = app
        self.standalone = standalone
        self.admin = windows_ui.is_admin()
        if not standalone:
            self.transient(app.root)
        close = app.root.destroy if standalone else self.withdraw
        self.protocol("WM_DELETE_WINDOW",close)
        self.bind("<Escape>",lambda e:close())
        self.t = t = app.t
        p = app.p
        self.title("NetScope   •   "+t("Проверка компьютера","Computer check")+
                   (t("   •   Администратор","   •   Administrator") if self.admin else ""))
        self.geometry(f"{min(p(960),self.winfo_screenwidth()-50)}x{min(p(760),self.winfo_screenheight()-80)}")
        self.minsize(min(p(755),self.winfo_screenwidth()-50),min(p(515),self.winfo_screenheight()-80))
        self.labels = {key:level_name(t,key) for key in ui.COLORS}
        self.labels["info"] = t("Сведения","Info")
        self.labels["partial"] = t("Проверено частично","Partially checked")
        box = tk.Frame(self,bg=ui.PAPER,padx=p(20),pady=p(16))
        box.pack(fill="both",expand=True)
        head = tk.Frame(box,bg=ui.PAPER)
        head.pack(fill="x")
        self.again = app.button(head,t("Проверить снова","Check again"),self.run_check,True)
        self.again.pack(side="right")
        self.elevate = app.button(head,t("Проверить от администратора","Check as administrator"),self.check_as_admin)
        if not self.admin and not standalone:
            self.elevate.pack(side="right",padx=p(8))
        app.label(head,t("Проверка компьютера","Computer check"),22,bold=True).pack(side="left")
        summary,body = ui.surface(box,app,10)
        summary.pack(fill="x",pady=p(10))
        self.dial = tk.Canvas(body,width=p(74),height=p(74),bg=ui.CARD,bd=0,highlightthickness=0)
        self.dial.pack(side="left",padx=(0,p(14)))
        self.status = app.label(body,"",15,ui.INK,True,anchor="w",width=1)
        self.status.pack(fill="x",pady=(p(2),p(6)))
        self.coverage = app.label(body,"",13,ui.MUTED,anchor="w",width=1)
        self.coverage.pack(fill="x")
        self.stamp = app.label(body,"",12,ui.MUTED,anchor="w",width=1)
        self.stamp.pack(fill="x",pady=(p(4),0))
        bar = tk.Frame(box,bg=ui.PAPER)
        bar.pack(fill="x",pady=(0,p(9)))
        self.filters = []
        for i,label in enumerate((t("Все","All"),t("С риском","Flagged"),t("Неполные","Incomplete"),t("Норма","Normal"))):
            button = app.button(bar,label,lambda n=i:self.show_rows(n))
            button.pack(side="left",padx=(0,p(6)))
            self.filters.append((button,label))
        self.progress = ttk.Progressbar(box,mode="indeterminate")
        self.actions = actions = tk.Frame(box,bg=ui.PAPER)
        actions.pack(side="bottom",fill="x",pady=(p(10),0))
        self.tree_btn = app.button(actions,t("Дерево процессов","Process tree"),self.process_tree)
        self.save_btn = app.button(actions,t("Сохранить отчёт","Save report"),self.save)
        self.baseline_btn = app.button(actions,t("Запомнить","Remember"),self.remember)
        for btn in (self.tree_btn,self.save_btn,self.baseline_btn):
            btn.pack(side="left",padx=(0,p(8)))
        app.button(actions,t("Закрыть","Close"),close).pack(side="right")
        app.label(box,t("Сводка доступных данных Windows. Полное антивирусное сканирование не выполняется.",
                        "Summary of accessible Windows data. No full antivirus scan is run."),
                  12,ui.MUTED,anchor="w").pack(side="bottom",fill="x",pady=(p(8),0))
        wrap,lower = ui.surface(box,app,8)
        wrap.pack(side="bottom",fill="x",pady=(p(10),0))
        self.detail = tk.Text(lower,height=5,bg=ui.CARD,fg=ui.INK,font=app.font(13),bd=0,wrap="word",
                              cursor="arrow",highlightthickness=0,padx=p(12),pady=p(8),state="disabled")
        scroll = ttk.Scrollbar(lower,command=self.detail.yview)
        scroll.pack(side="right",fill="y")
        self.detail.configure(yscrollcommand=scroll.set)
        self.detail.pack(fill="x",expand=True)
        self.panel,panel = ui.surface(box,app,9)
        self.panel.pack(fill="both",expand=True)
        self.table = table = ttk.Treeview(panel,columns=("risk","title","result"),show="headings",
                                          selectmode="browse",height=5)
        for key,label,width in (("risk",t("Оценка","Status"),176),("title",t("Проверка","Check"),212),
                                ("result",t("Результат","Result"),350)):
            table.heading(key,text=label,anchor="w")
            table.column(key,width=p(width),stretch=key=="result",minwidth=p(100))
        for level,(fg,bg) in ui.COLORS.items():
            table.tag_configure(level,foreground=fg,background=bg)
        table.tag_configure("partial",foreground=ui.BLUE,background=ui.blend(ui.CARD,ui.BLUE,.1))
        scroll = ttk.Scrollbar(panel,command=table.yview)
        scroll.pack(side="right",fill="y")
        table.config(yscrollcommand=scroll.set)
        table.pack(fill="both",expand=True)
        table.bind("<<TreeviewSelect>>",self.selected)
        snapshot = getattr(app,"report_snapshot",None)
        if snapshot:
            self.display(*snapshot)
        else:
            self.run_check()

    def check_as_admin(self):
        t = self.t
        try:
            started = windows_ui.request_admin_check(self.winfo_id(),self.app.lang)
        except OSError:
            started = False
        if started:
            self.description(t("Отдельная проверка запущена. Новый отчёт появится в окне администратора.",
                               "The new report will open in a separate administrator window."))
        else:
            self.description(t("Запуск отменён или недоступен. Текущий отчёт сохранён в этом окне.",
                               "Launch cancelled or unavailable. The current report is still here."))

    def description(self,text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0","end")
        self.detail.insert("1.0",visible(text))
        self.detail.configure(state="disabled")

    def refresh_style(self):
        # Preserve the worker and its queue until the check has finished.
        if self.running:
            self.style_pending = True
            return
        if not getattr(self.app,"report_snapshot",None):
            return
        visible = self.state() != "withdrawn"
        geometry = self.geometry()
        self.destroy()
        self.app.check_window = None
        if visible:
            open_check(self.app)
            self.app.check_window.geometry(geometry)

    def run_check(self):
        self.running = True
        if not self.standalone:
            self.app.dashboard.update_events()
        self.stamp.config(text="")
        self.dial.delete("all")
        for button,label in self.filters:
            button.config(state="disabled")
        for button in (self.again,self.elevate,self.tree_btn,self.save_btn,self.baseline_btn):
            button.config(state="disabled")
        self.coverage.config(text="")
        self.table.delete(*self.table.get_children())
        self.description(self.t("Проверка ничего не отключает и не удаляет. Можно закрыть это окно.",
                                "Nothing will be disabled or removed. You can close this window."))
        self.progress.pack(before=self.panel,fill="x",pady=(0,self.app.p(8)))
        self.progress.start(14)
        self.stages = (self.t("Читаю настройки защиты и сети…","Reading protection and network settings…"),
                       self.t("Читаю автозагрузку и список процессов…","Reading startup and running processes…"),
                       self.t("Проверяю локальные файлы и подписи…","Checking local files and signatures…"))
        self.status.config(text=self.stages[0])
        results = queue.SimpleQueue()
        cached = self.app.watch.files.copy()
        context = {key:getattr(self.app.watch,key).copy() for key in
                   ("blocklist","new_startup","periodic","changed","correlated")}
        def collect():
            try:
                results.put(checkup.collect(results.put,cached,context))
            except Exception as error:
                results.put(type(error).__name__)
        threading.Thread(target=collect,daemon=True).start()
        self.after(100,self.receive,results)

    def receive(self,results):
        if results.empty():
            self.after(100,self.receive,results)
            return
        data = results.get()
        if isinstance(data,int):
            self.status.config(text=self.stages[data])
            self.after(100,self.receive,results)
            return
        self.progress.stop()
        self.running = False
        self.progress.pack_forget()
        self.again.config(state="normal")
        self.elevate.config(state="normal")
        t = self.t
        if isinstance(data,str):
            self.status.config(text=t("Ошибка проверки","Check failed")+" — "+data)
            self.description(t("Часть источников не ответила. Повторите проверку.",
                               "Some sources did not respond. Try the check again."))
            if not self.standalone:
                if getattr(self.app,"report_snapshot",None):
                    self.display(*self.app.report_snapshot)
                    self.description(t("Повторная проверка не завершена. Показан предыдущий отчёт.",
                                       "Unable to finish the check. Showing the previous report."))
                self.app.dashboard.update_events()
            return
        baseline = checkup.load_baseline()
        if baseline is None:
            baseline = getattr(self.app,"session_comparison",None)
        self.display(data,baseline,time.time(),True)
        if self.style_pending:
            self.refresh_style()

    def display(self,data,baseline,stamp,fresh=False):
        t,p = self.t,self.app.p
        self.date = time.strftime("%d.%m.%Y %H:%M:%S",time.localtime(stamp))
        self.data = data
        self.rows, self.groups = checkup.build_report(data,t,self.app.tr,baseline)
        if baseline is None:
            self.app.session_comparison = {"date":self.date,"groups":{k:list(v) for k,v in self.groups.items()}}
        counts = Counter(r.level for r in self.rows)
        high, review, unknown = (counts[k] for k in ("high","review","unknown"))
        partial = sum(r.level=="partial" or (r.incomplete and r.level!="unknown") for r in self.rows)
        self.status.config(text=t(f"Высокий риск: {high}     На проверку: {review}     Частично: {partial}     Нет данных: {unknown}",
                                  f"High risk: {high}     Review: {review}     Partial: {partial}     No data: {unknown}"),
                           fg=ui.RED if high else ui.AMBER if review else ui.INK)
        self.coverage.config(text=checkup.coverage_summary(self.rows,t))
        self.stamp.config(text=self.date+"   ·   "+t("Охват оценки записей","Entry coverage"))
        done,total = sum(r.evaluated for r in self.rows),sum(r.total for r in self.rows)
        c = self.dial
        c.delete("all")
        c.create_oval(p(6),p(6),p(68),p(68),width=p(6),outline=ui.SOFT)
        if done:
            c.create_arc(p(6),p(6),p(68),p(68),width=p(6),outline=ui.BLUE,style="arc",
                         start=90,extent=-359.99*done/total)
        value = checkup.coverage(done,total,t).split(" · ")[0] if total else "—"
        c.create_text(p(37),p(37),text=value,fill=ui.INK,font=self.app.font(17,True))
        if not self.standalone and fresh:
            self.app.report_snapshot = data,baseline,stamp
            self.app.last_report = stamp,high,review,partial,unknown
            self.app.events.append((stamp,"report",value))
            self.app.dashboard.update_events()
        self.show_rows(0)
        self.save_btn.config(state="normal")
        self.baseline_btn.config(state="normal" if self.groups else "disabled")
        self.tree_btn.config(state="normal" if data["processes"] else "disabled")

    def show_rows(self,index):
        self.table.delete(*self.table.get_children())
        subsets = [[],[],[],[]]
        for i,row in enumerate(self.rows):
            subsets[0].append(i)
            if row.level in ("review","high"):
                subsets[1].append(i)
            if row.level in ("partial","unknown") or row.incomplete:
                subsets[2].append(i)
            if row.level=="normal":
                subsets[3].append(i)
        for n,(button,label) in enumerate(self.filters):
            button.config(text=f"{label}  {len(subsets[n])}",state="normal" if subsets[n] else "disabled",
                          fg=ui.MINT if index==n else ui.INK,bg=ui.ACTIVE if index==n else ui.SOFT)
        for i in subsets[index]:
            r = self.rows[i]
            self.table.insert("","end",iid=str(i),values=(self.labels[r.level],r.title,r.summary),tags=(r.level,))
        if subsets[index]:
            first = str(subsets[index][0])
            self.table.selection_set(first)
            self.table.see(first)
            self.selected()

    def selected(self,event=None):
        selection = self.table.selection()
        if selection:
            row = self.rows[int(selection[0])]
            self.description("\n".join([row.title+"  •  "+row.summary,*row.details]))

    def remember(self):
        t = self.t
        if not messagebox.askyesno("NetScope",t(
                "Сохранить отпечатки доступных настроек, драйверов и автозагрузки для следующих проверок? Предыдущий снимок будет заменён. Имена и пути в снимок не записываются.",
                "Save fingerprints of available settings, drivers and startup items for future checks? The previous snapshot will be replaced. No names or paths are saved."),parent=self):
            return
        try:
            checkup.save_baseline(self.groups,self.date)
            self.description(t("Снимок сохранён. Следующая проверка сравнит данные с ним.",
                               "Snapshot saved. The next check will compare against it."))
        except OSError as e:
            messagebox.showerror("NetScope",str(e),parent=self)

    def save(self):
        filename = filedialog.asksaveasfilename(parent=self,defaultextension=".txt",
                initialfile=time.strftime("NetScope_%Y-%m-%d_%H-%M.txt"),
                title=self.t("Отчёт содержит локальные пути и сетевые настройки","Report includes local paths and network settings"),
                filetypes=[("Text","*.txt")])
        if filename:
            try:
                Path(filename).write_text(checkup.report_text(self.rows,self.date,self.labels,self.t),encoding="utf-8-sig")
            except OSError as e:
                messagebox.showerror("NetScope",str(e),parent=self)

    def process_tree(self):
        app,t,p = self.app,self.t,self.app.p
        win = tk.Toplevel(self,bg=ui.PAPER)
        win.after_idle(ui.titlebar,win)
        win.transient(self)
        win.title(t("Дерево процессов","Process tree")+"   •   "+self.date)
        win.geometry(f"{min(p(850),win.winfo_screenwidth()-50)}x{min(p(600),win.winfo_screenheight()-80)}")
        win.bind("<Escape>",lambda e:win.destroy())
        app.label(win,t("Снимок процессов. Если родитель не подтверждён, процесс показан отдельно.",
                        "Process snapshot. Unverified parent links are omitted."),13,ui.MUTED).pack(anchor="w",padx=p(14),pady=p(12))
        tree = ttk.Treeview(win,columns=("pid","risk","reason"),selectmode="browse")
        for k,title,width in (("#0",t("Процесс","Process"),300),("pid","PID",70),
                              ("risk",t("Оценка","Risk"),150),("reason",t("Причина или путь","Reason or path"),280)):
            tree.heading(k,text=title,anchor="w")
            tree.column(k,width=p(width),minwidth=p(65),stretch=k in ("#0","reason"))
        for level,(fg,bg) in ui.COLORS.items():
            tree.tag_configure(level,foreground=fg,background=bg)
        bar = ttk.Scrollbar(win,command=tree.yview)
        bar.pack(side="right",fill="y")
        tree.configure(yscrollcommand=bar.set)
        tree.pack(fill="both",expand=True)
        rows,links = self.data["processes"],self.data["links"]
        children = {}
        for pid in rows:
            children.setdefault(links.get(pid),[]).append(pid)
        pending = list(children.get(None,[]))
        while pending:
            pid = pending.pop()
            name,path,_,_ = rows[pid]
            level, why = self.data["levels"][pid]
            tree.insert(str(links[pid]) if pid in links else "","end",iid=str(pid),open=True,
                        text=visible(name),values=(pid,self.labels[level],visible(app.tr(why) or path or "—")),
                        tags=(level,))
            pending.extend(children.get(pid,[]))
        def open_file(event):
            iid = tree.identify_row(event.y)
            if iid and rows[int(iid)][1] and "indicator" not in tree.identify_element(event.x,event.y):
                inspect_path(app,rows[int(iid)][1])
                return "break"
        if not self.standalone:
            tree.bind("<Double-1>",open_file)
