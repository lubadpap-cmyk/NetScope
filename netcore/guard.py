"""Coordinate background sources without blocking Tk or modifying Windows settings."""
from . import theme as ui
import itertools
import time

from . import security_sources as sources, system_info, scheduled
from .risk import Watch, Entry, ORDER, MASK, OFFICE, HASH, DEFENDER, CORRELATED


class Guard:
    def open_events(self):
        self.switch(7)
        self.threats.find.set("")
        self.threats.choose(1)

    def init_watch(self):
        self.watch = Watch()
        self.tasks = []
        self.task_warning = ""
        self.event_since = self.watch.since
        self.next_notice = 0
        self.notice_queue = []
        self.watch_dirty = True
        self.last_paint = 0

    def schedule_watch(self, force=False):
        now = time.monotonic()
        w = self.watch

        def due(kind, seconds):
            if kind in self.active or not force and now < w.next_check.get(kind, 0):
                return False
            w.next_check[kind] = now + seconds
            return True

        if due("processes", 1):
            self.start("processes", sources.processes)
        if due("startup", 15):
            self.start("startup", system_info.startup_entries)
        if self.mode == 4 and due("tasks", 60):
            self.start("tasks", scheduled.read)
        if due("protection", 30):
            since = max(w.since, self.event_since)
            self.event_since = time.time()-2
            self.start("protection", lambda: sources.protection(since))
        if due("files", 2):
            paths = list(dict.fromkeys(p for p in itertools.chain(
                (x.c.path for x in self.session.live.values()),
                (x.path for x in self.startup),
                (x.path for x in itertools.islice(w.launches, 100)),
                (x.c.path for x in itertools.islice(reversed(self.session.past), 150)),
                (x.path for x in self.tasks)
            ) if p))
            if paths:
                start = w.cursor % len(paths)
                batch = (paths[start:] + paths[:start])[:12]
                w.cursor = start + len(batch)
                stamps = {p.casefold():w.files[p.casefold()][0] for p in batch if p.casefold() in w.files}
                self.start("files", lambda: sources.inspect_batch(batch, stamps))

    def update_ratings(self):
        w = self.watch
        for item in itertools.chain(self.session.live.values(), self.session.past, self.audit):
            w.rate(item)
        self.watch_dirty = True
        self.update_badge()

    def card_result(self, path, result):
        if result.sha256:
            self.watch.files_seen({path.casefold():(None, result)})
            self.update_ratings()
            self.render()

    def watch_result(self, kind, data, warning):
        w = self.watch
        if kind == "startup":
            if data == self.startup:
                data = self.startup
            self.startup, self.startup_warning = data, warning
            w.startup_seen(data, bool(warning))
        elif kind == "tasks":
            self.task_warning = warning
            if data != self.tasks:
                self.tasks = data
            return self.mode == 4
        elif kind == "protection":
            w.protection_seen(data or {})
        elif kind == "processes":
            w.processes_seen(data)
            self.watch_dirty = True
            return False
        elif kind == "files":
            if not data:
                return False
            w.files_seen(data)
        self.update_ratings()
        return True

    def observe_network(self):
        w = self.watch
        live = self.session.live.values()
        w.observe(live)
        signals = set(self.session.signals)
        for item in live:
            w.rate(item)
            c = item.c
            if item.remembered or not c.pid or not item.reason or c.state == "TIME_WAIT":
                continue
            if CORRELATED in item.reason:
                continue  # Correlation already generated a single timestamped incident.
            if item.risk == "high" or MASK in item.reason or OFFICE in item.reason:
                w.record(Entry(item.risk, c.name, item.reason, item.first, c.path, c.parent),
                         (c.app(), item.risk, item.reason))
            elif item in signals:
                w.record(Entry("review", c.name, item.reason, item.first, c.path, c.remote),
                         (c.app(), "tcp"))
        self.watch_dirty = True

    def watch_notices(self):
        w = self.watch
        if w.pending:
            self.watch_dirty = True
            self.notice_queue.extend(w.pending)
            w.pending.clear()
        if not self.alerts.get():
            self.notice_queue.clear()
        now = time.monotonic()
        if self.notice_queue and now >= self.next_notice:
            entry = min(self.notice_queue, key=lambda e: ORDER.index(e.level))
            self.next_notice = now + 10
            self.notice_queue.clear()
            title = self.t("Высокий риск", "High risk") if entry.level == "high" else self.t("Проверить", "Review")
            reason = next((r for r in (DEFENDER, HASH, CORRELATED, MASK, OFFICE) if r in entry.reason),
                          entry.reason.split(" · ")[0])
            why = self.tr(reason)
            self.tray.notify("NetScope • " + title, why)
            if self.mode != 7:
                self.banner.config(text=f"●   {title}   /   {why}    →",
                                   fg=ui.RED if entry.level == "high" else ui.AMBER)
                self.banner.pack(before=self.content, fill="x", pady=(0,self.p(10)))
                if self.banner_timer:
                    self.root.after_cancel(self.banner_timer)
                self.banner_timer = self.root.after(12000, self.banner.pack_forget)
        if self.watch_dirty and now >= self.last_paint + 1:
            self.last_paint = now
            self.watch_dirty = False
            flagged = {x.c.app() for x in self.session.live.values() if x.reason}
            flagged.update(e.path.casefold() or e.name for e in w.history)
            self.tabs[7][-1].config(text=str(len(flagged)) if flagged else "")
            if self.mode == 7 and not self.hidden:
                self.threats.refresh()
            elif self.mode == 5 and not self.hidden:
                self.dashboard.update_events()
