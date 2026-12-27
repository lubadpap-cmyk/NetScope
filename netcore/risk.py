"""Session-only triage. Never treat absence of evidence as a clean verdict."""
from collections import deque, OrderedDict
from dataclasses import dataclass
import ntpath
import os
from pathlib import Path
import re
import statistics
import time

from .model import flags, scope, endpoint, INTERPRETERS

MASK = "системное имя вне штатной папки"
OFFICE = "офисное приложение запустило интерпретатор"
CHANGED = "изменился SHA-256 файла"
HASH = "совпадение с локальным списком SHA-256"
DEFENDER = "активное обнаружение Defender по пути"
PERIODIC = "повторные TCP-соединения с равным интервалом"
START = "новая или изменённая запись автозагрузки"
REALTIME = "отключена защита в реальном времени"
FIREWALL = "отключён профиль брандмауэра"
SPIKE = "всплеск исходящего трафика адаптера"
ACTIVE = "активная угроза Defender"
BROAD = "широкое исключение Defender"
NEW_EXCLUSION = "новое исключение Defender"
CORRELATED = "повреждённая подпись, изменение автозагрузки и внешнее соединение за 10 минут"
CONNECTED = "установлено внешнее соединение"
RECONNECTED = "повторное соединение с тем же адресом и портом"
LAUNCH = "запуск процесса"
TEMP = "запуск из временной папки"
SYSTEM = {"svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "csrss.exe", "smss.exe"}
OFFICE_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
ORDER = ("high", "review", "normal", "unknown")


def exclusions(data):
    items = data.get("exclusions")
    if not isinstance(items, list):
        return None
    result = set()
    for item in items:
        value = item.get("value","").strip()
        if not value or value.lower().startswith(("n/a", "н/д", "н/п")):
            return None
        result.add((item["kind"],value))
    return sorted(result)


def broad_exclusion(kind, value):
    path = ntpath.expandvars(value.strip('"')).casefold().replace("/", "\\")
    if path in ("*", "*.*"):
        return True
    if kind=="ExclusionExtension":
        return path.lstrip("*.") in ("exe","dll","ps1","bat","cmd","vbs","js","scr")
    if kind!="ExclusionPath":
        return False
    target = path.rstrip("\\*")
    return bool(re.fullmatch(r"[a-z]:",target)) or target in {
        os.environ.get(k,"?").casefold() for k in
        ("SystemRoot","ProgramData","USERPROFILE","LOCALAPPDATA","APPDATA","TEMP","TMP","ProgramFiles")
    } or bool(re.fullmatch(r"[a-z]:\\users", target))


def unusual(name, path, parent):
    name = name.casefold()
    root = os.environ.get("SystemRoot", r"C:\Windows").casefold()
    if path and name in SYSTEM and ntpath.dirname(path.casefold()) not in (
            root + r"\system32", root + r"\syswow64"):
        return MASK
    caller = ntpath.basename(parent.split(" (PID ")[0]).casefold()
    if caller in OFFICE_APPS and name in INTERPRETERS:
        return OFFICE
    return ""


@dataclass(frozen=True)
class Entry:
    level: str
    name: str
    reason: str
    at: float
    path: str = ""
    detail: str = ""


class Watch:
    def __init__(self):
        self.since = time.time()
        self.next_check = {}
        self.files = {}
        self.digests = {}
        self.changed, self.new_startup, self.detected = set(), set(), set()
        self.startup = self.processes = None
        self.launches = deque(maxlen=500)
        self.history = deque(maxlen=300)
        self.timelines = OrderedDict()
        self.correlated = set()
        self.intervals = OrderedDict()
        self.periodic = {}
        self.state = None
        self.known_exclusions = None
        self.previous_sent = {}
        self.events = deque(maxlen=2000)
        self.alerted = set()
        self.pending = []
        self.cursor = 0
        self.blocklist = set()
        self.hash_error = False
        try:
            path = Path(os.environ["LOCALAPPDATA"]) / "NetScope/blocked-sha256.txt"
            with path.open(encoding="utf-8-sig") as f:
                for line in f:
                    value = line.strip().lower()
                    if re.fullmatch("[a-f0-9]{64}", value):
                        self.blocklist.add(value)
                    elif value and not value.startswith("#"):
                        self.hash_error = True
        except FileNotFoundError:
            pass
        except (ValueError, OSError, KeyError):
            self.hash_error = True

    def trace(self, path, at, reason, detail="", level="unknown"):
        if not path:
            return
        key = path.casefold()
        if key not in self.timelines:
            if len(self.timelines) >= 512:
                self.timelines.popitem(last=False)
            # Busy sockets should not evict launch or signature evidence.
            self.timelines[key] = (deque(maxlen=40), deque(maxlen=40))
        self.timelines.move_to_end(key)
        network = reason in (CONNECTED, RECONNECTED)
        bucket = self.timelines[key][int(network)]
        bucket.append(Entry(level, ntpath.basename(path), reason, at, path, detail))

    def timeline(self, path):
        groups = self.timelines.get(path.casefold(), ())
        return sorted((e for group in groups for e in group), key=lambda e:e.at)

    def correlate(self, path):
        key = path.casefold()
        if key in self.correlated or key not in self.new_startup:
            return
        info = self.files.get(key, (None, None))[1]
        if not info or not info.flag or key not in self.timelines:
            return
        evidence, network = self.timelines[key]
        if not network:
            return
        times = [next((e.at for e in reversed(evidence) if e.reason == r), None)
                 for r in (START, info.flag)]
        times.append(network[-1].at)
        if None not in times and max(times)-min(times) <= 600:
            self.correlated.add(key)
            self.record(Entry("high", ntpath.basename(path), CORRELATED, max(times), path))

    def record(self, entry, key=None, silent=False):
        if key is not None:
            if key in self.alerted:
                return
            self.alerted.add(key)
        self.history.appendleft(entry)
        if entry.reason in (CHANGED, PERIODIC, MASK):
            self.trace(entry.path, entry.at, entry.reason, entry.detail, entry.level)
        if not silent:
            self.pending.append(entry)

    def assess(self, name, path, parent="", network=False):
        key = path.casefold()
        reasons = []
        if network:
            reasons.append(flags(name, path))
        else:
            reasons.append(flags("", path))
        extra = unusual(name, path, parent)
        reasons.append(extra)
        info = self.files.get(key, (None, None))[1]
        if info:
            reasons.append(info.flag)
            if info.sha256 in self.blocklist:
                reasons.append(HASH)
        if key in self.detected:
            reasons.append(DEFENDER)
        if key in self.changed:
            reasons.append(CHANGED)
        if key in self.new_startup:
            reasons.append(START)
        if key in self.periodic:
            reasons.append(PERIODIC)
        if key in self.correlated:
            reasons.append(CORRELATED)
        reason = " · ".join(filter(None, reasons))
        if CORRELATED in reasons or HASH in reasons or DEFENDER in reasons or (
                extra == MASK and (START in reasons or (info and info.flag))):
            return "high", reason
        if reason:
            return "review", reason
        if info and info.status == "Подпись верна" and (not self.blocklist or info.sha256):
            return "normal", ""
        return "unknown", ""

    def observe(self, items):
        for item in items:
            if item.sampled or item.remembered or not item.c.path or item.c.state != "ESTABLISHED":
                continue
            item.sampled = True
            c = item.c
            if scope(c.remote) != "Публичный":
                continue
            key = (c.app(), c.remote, c.rport)
            at = c.timestamp
            detail = f"{endpoint(c.remote, c.rport)}   •   PID {c.pid}"
            if c.services:
                detail += "   •   " + c.service_list()
            self.trace(c.path, at, RECONNECTED if key in self.intervals else CONNECTED, detail)
            self.correlate(c.path)
            times = self.intervals.setdefault(key, deque(maxlen=6))
            self.intervals.move_to_end(key)
            if len(self.intervals) > 4096:
                self.intervals.popitem(last=False)
            if times and at - times[-1] < 1:
                continue
            times.append(at)
            if len(times) == 6:
                gaps = [b-a for a, b in zip(times, list(times)[1:])]
                mid = statistics.median(gaps)
                if 3 <= mid <= 600 and all(abs(g-mid) <= max(0.5, mid*.12) for g in gaps):
                    self.periodic[c.app()] = f"{c.remote}  /  {c.rport}  /  ~{mid:g} s"
                    self.record(Entry("review", c.name, PERIODIC, at, c.path,
                                      self.periodic[c.app()]), (c.app(), PERIODIC))

    def rate(self, item):
        c = item.c
        item.risk, reason = self.assess(c.name, c.path, c.parent, True)
        item.file_flag = reason.removeprefix(item.base_reason).removeprefix(" · ")
        if item.remembered and item.risk == "normal":
            item.risk = "unknown"

    def files_seen(self, updates):
        for key, (stamp, info) in updates.items():
            previous = self.digests.get(key)
            if info and info.sha256:
                self.digests[key] = info.sha256
            if info and previous and info.sha256 and info.sha256 != previous:
                self.changed.add(key)
                self.record(Entry("review", ntpath.basename(key), CHANGED, time.time(), key,
                                  previous + " → " + info.sha256))
            old = self.files.get(key, (None, None))[1]
            self.files[key] = (stamp, info)
            if info and info != old:
                if info.flag:
                    self.trace(key, time.time(), info.flag, level="review")
                    self.correlate(key)
                if info.sha256 in self.blocklist:
                    self.trace(key, time.time(), HASH, info.sha256, "high")
            if info and (info.flag or info.sha256 in self.blocklist):
                level, why = self.assess(ntpath.basename(key), key)
                self.record(Entry(level, ntpath.basename(key), why, time.time(), key),
                            (key, info.sha256, info.flag))

    def startup_seen(self, rows, partial):
        current = {(x.source, x.name, x.command) for x in rows}
        if self.startup is not None:
            for x in rows:
                if (x.source, x.name, x.command) not in self.startup:
                    if x.path:
                        self.new_startup.add(x.path.casefold())
                        self.trace(x.path, time.time(), START, x.source, "review")
                        self.correlate(x.path)
                    level, why = self.assess(ntpath.basename(x.path), x.path)
                    self.record(Entry(level if x.path else "review", x.name, why or START,
                                      time.time(), x.path, x.source + " • " + x.command))
        self.startup = current | (self.startup or set()) if partial else current

    def launch(self, pid, name, path, parent, at, source):
        level, why = self.assess(name, path, parent)
        detail = f"{source}  •  PID {pid}  •  {parent or '?'} → {name}"
        entry = Entry(level, name, why, at, path, detail)
        label = TEMP if TEMP in flags(name, path) else LAUNCH
        self.trace(path, at, label, detail, "review" if label == TEMP else "unknown")
        extra = unusual(name, path, parent)
        if extra:
            self.trace(path, at, extra, level="review")
        self.launches.appendleft(entry)
        if why:
            self.record(entry, ("launch", path or name, why))

    def processes_seen(self, rows):
        if not rows:
            return
        if self.processes is None:
            for pid, (name, path, created, _) in rows.items():
                if path and created:
                    at = created/10**7 - 11644473600
                    temp = TEMP in flags(name, path)
                    self.trace(path, at, TEMP if temp else LAUNCH, f"PID {pid}",
                               "review" if temp else "unknown")
                if unusual(name, path, "") == MASK:
                    self.record(Entry("review", name, MASK, time.time(), path), ("mask", path))
        if self.processes is not None:
            for pid, (name, path, created, ppid) in rows.items():
                if self.processes.get(pid) == (name, created):
                    continue
                caller = rows.get(ppid)
                parent = caller[0] if caller and 0 < caller[2] <= created else ""
                at = created/10**7 - 11644473600 if created else time.time()
                self.launch(pid, name, path, parent, at, "PID")
        self.processes = {pid:(row[0], row[2]) for pid, row in rows.items()}

    def protection_seen(self, data):
        self.state = data
        now = time.time()
        items = exclusions(data)
        if items is not None:
            for kind, value in items:
                if self.known_exclusions is not None and (kind,value) in self.known_exclusions:
                    continue
                if broad_exclusion(kind,value):
                    self.record(Entry("high","Defender",BROAD,now,detail=value))
                elif self.known_exclusions is not None:
                    self.record(Entry("review","Defender",NEW_EXCLUSION,now,detail=value))
            self.known_exclusions = set(items)
        previous_detections = self.detected.copy()
        self.detected.clear()
        if data.get("realtime") is False:
            self.record(Entry("review", "Defender", REALTIME, now), REALTIME)
        for profile in data.get("off", []):
            self.record(Entry("review", profile, FIREWALL, now), (FIREWALL, profile))
        if data.get("realtime"):
            self.alerted.discard(REALTIME)
        if "off" in data:
            for profile in {"Domain", "Private", "Public"} - set(data["off"]):
                self.alerted.discard((FIREWALL, profile))
        for threat in data.get("threats", []):
            name = threat.get("ThreatName") or "Defender"
            resources = threat.get("Resources") or []
            if isinstance(resources, str):
                resources = [resources]
            resources = [r for r in resources if isinstance(r, str)]
            paths = [r[6:] for r in resources if r.lower().startswith("file:_")]
            self.detected.update(p.casefold() for p in paths)
            for path in paths:
                if path.casefold() not in previous_detections:
                    self.trace(path, now, DEFENDER, name, "high")
            self.record(Entry("high", name, ACTIVE, now, paths[0] if paths else "",
                              " • ".join(resources)[:1500]), (ACTIVE, name, tuple(paths)))
        for event in reversed(data.get("events", [])):
            try:
                num, stamp, path, parent, pid = event.split("|")
                at = int(stamp)/1000
                pid = int(pid, 0)
            except (ValueError, AttributeError):
                continue
            if num in self.events or at < self.since:
                continue
            self.events.append(num)
            if not any(f"PID {pid} " in x.detail and x.path.casefold() == path.casefold()
                       and abs(x.at-at) < 1 for x in self.launches):
                self.launch(pid, ntpath.basename(path), path, parent, at, "4688")
        for adapter, total in data.get("sent", {}).items():
            at = data["at"]
            before, old, rates = self.previous_sent.get(adapter, (at, total, deque(maxlen=12)))
            seconds = at-before
            if 5 <= seconds <= 90 and total >= old:
                mb = (total-old)/1024**2
                rate = mb/seconds
                if mb >= 100 and (len(rates) < 3 or rate > 4*max(.1, statistics.median(rates))):
                    self.record(Entry("review", adapter, SPIKE, now, detail=f"↑ {mb:.1f} MiB / {seconds:.0f} s"),
                                (SPIKE, adapter, int(now//300)))
                rates.append(rate)
            self.previous_sent[adapter] = at, total, rates
