"""Local observations, filters and CSV export."""
from __future__ import annotations

import csv
import ipaddress
import re
import time
from collections import Counter, deque
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import lru_cache
from pathlib import PureWindowsPath


STATES = {
    "ESTABLISHED": "Установлено", "SYN_SENT": "Запрос", "SYN_RCVD": "Ответ",
    "FIN_WAIT1": "Закрытие", "FIN_WAIT2": "Закрытие", "CLOSE_WAIT": "Закрытие",
    "CLOSING": "Закрытие", "LAST_ACK": "Закрытие", "TIME_WAIT": "Завершено",
    "DELETE_TCB": "Удаление", "ALLOWED": "Разрешено", "GONE": "Исчезло",
}
BIDI = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
INTERPRETERS = {
    "wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe",
}


def visible(s: str) -> str:
    """Do not let direction controls in filenames reorder displayed extensions."""
    return BIDI.sub(lambda m: f"[U+{ord(m[0]):04X}]", s)


def endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


@lru_cache(maxsize=8192)
def scope(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return "Неизвестно"
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.is_loopback:
        return "Этот ПК"
    if addr.is_multicast:
        return "Групповой"
    return "Публичный" if addr.is_global else "Локальный / служебный"


@lru_cache(maxsize=4096)
def flags(name: str, path: str) -> str:
    reasons = []
    if BIDI.search(path + name):
        reasons.append("в имени есть символы смены направления текста")
    parts = {part.casefold() for part in PureWindowsPath(path).parts}
    if parts & {"temp", "tmp"}:
        reasons.append("запуск из временной папки")
    if parts & {"downloads", "загрузки"}:
        reasons.append("запуск из папки загрузок")
    if name.casefold() in INTERPRETERS:
        reasons.append("сетевое подключение системной утилиты или интерпретатора")
    return " · ".join(reasons)


SERVICE_TITLES = {
    "wpnservice": ("Уведомления Windows", "Windows notifications"),
    "wlidsvc": ("Вход в аккаунт Microsoft", "Microsoft account sign-in"),
    "wuauserv": ("Центр обновления Windows", "Windows Update"),
    "bits": ("Фоновая передача данных", "Background transfer"),
    "dosvc": ("Оптимизация доставки", "Delivery Optimization"),
    "dnscache": ("DNS-клиент", "DNS Client"),
    "dhcp": ("DHCP-клиент", "DHCP Client"),
    "w32time": ("Служба времени Windows", "Windows Time"),
    "usosvc": ("Оркестратор обновлений", "Update Orchestrator"),
}


@dataclass(slots=True)
class Connection:
    name: str
    path: str
    pid: int
    local: str
    lport: int
    remote: str
    rport: int
    state: str
    started: int = 0
    protocol: str = "TCP"
    timestamp: float = field(default_factory=time.time)
    event_id: int = 0
    parent: str = ""
    services: tuple[tuple[str, str], ...] = ()

    def service_list(self):
        return ", ".join(f"{display} ({key})" if display != key else key
                         for key, display in self.services)

    def label(self, lang):
        if not self.services:
            return self.name
        if len(self.services) == 1:
            key, display = self.services[0]
            title = SERVICE_TITLES.get(key.casefold(), (display, display))[int(lang == "en")]
        else:
            title = ("Services" if lang == "en" else "Службы") + f" ({len(self.services)})"
        return f"{title} · {self.name}"

    def display_group(self):
        if self.name.casefold() == "svchost.exe":
            return (self.app(), self.pid, self.started, self.services)
        return self.app()

    def endpoints(self):
        return (self.protocol, self.local, self.lport, self.remote, self.rport)

    def app(self):
        # Use the executable path across process restarts, never the PID alone.
        return self.path.casefold() if self.path else (self.pid, self.started, self.name)

    def identity(self):
        return (self.pid, self.started, self.name, self.path, self.local, self.lport,
                self.remote, self.rport, self.protocol)


@dataclass(slots=True, eq=False)
class Observation:
    c: Connection
    first: float = field(init=False)
    base_reason: str = field(init=False)
    search: str = field(init=False)
    gone: bool = False
    remembered: bool = False
    domains: tuple[str, ...] = ()
    file_flag: str = ""
    risk: str = "unknown"
    sampled: bool = False

    def __post_init__(self):
        c = self.c
        self.first = c.timestamp
        self.base_reason = flags(c.name, c.path)
        self.search = " ".join([c.name, str(c.pid), c.path, endpoint(c.local, c.lport),
                                endpoint(c.remote, c.rport), c.protocol, self.reason]).casefold()

    @property
    def status(self):
        return "GONE" if self.gone else self.c.state

    @property
    def reason(self):
        return " · ".join(x for x in (self.base_reason, self.file_flag) if x)

    def matches(self, query, public, marked):
        return (not marked or self.reason) and (not public or scope(self.c.remote) == "Публичный") and (
            not query or query in self.search or query in self.status.casefold()
            or query in self.c.parent.casefold() or query in self.file_flag.casefold()
            or bool(self.c.services) and any(query in text.casefold() for text in (
                self.c.service_list(), self.c.label("ru"), self.c.label("en")))
            or any(query in name.casefold() for name in self.domains))


class Session:
    """Keep all live sockets plus a bounded number of observations no longer visible."""
    def __init__(self, limit=5000):
        self.live = {}
        self.past = deque(maxlen=limit)
        self.first_seen = {}
        self.samples = deque(maxlen=60)
        self.notified = set()
        self.initialized = False
        self.signals = []

    def update(self, snapshot, contiguous=True):
        # An ownerless TIME_WAIT row can be linked only to a unique tuple on
        # consecutive samples. Never infer from a matching remote IP or PID.
        previous, current = self.live, {}
        by_pair = {}
        if contiguous:
            for old in previous.values():
                key = old.c.endpoints()
                by_pair[key] = old if key not in by_pair else None
        counts = Counter(c.endpoints() for c in snapshot)
        self.signals = []
        for c in snapshot:
            remembered = False
            if not c.pid and c.state == "TIME_WAIT" and counts[c.endpoints()] == 1:
                old = by_pair.get(c.endpoints())
                if old and old.c.pid:
                    c = replace(c, name=old.c.name, path=old.c.path, pid=old.c.pid,
                                started=old.c.started, parent=old.c.parent, services=old.c.services)
                    remembered = True
            key = c.identity()
            if key in current:
                continue
            item = previous.pop(key, None)
            if item is None:
                item = Observation(c)
            else:
                if not c.parent:
                    c.parent = item.c.parent
                item.c = c
            item.remembered = remembered
            current[key] = item
            if c.pid and c.state != "TIME_WAIT":
                app = c.app()
                self.first_seen.setdefault(app, item.first)
                if item.reason and app not in self.notified and scope(c.remote) == "Публичный":
                    if self.initialized:
                        self.signals.append(item)
                    self.notified.add(app)
        for item in previous.values():
            item.gone = True
            self.past.append(item)
        self.live = current
        self.samples.append(sum(x.c.state != "TIME_WAIT" for x in current.values()))
        self.initialized = True


def compact(items):
    """Keep the newest row per destination, retaining underlying rows for export."""
    groups = {}
    for item in items:
        c = item.c
        key = (c.pid, c.started, c.app(), c.local, c.remote, c.rport, c.protocol, item.status)
        groups.setdefault(key, []).append(item)
    return {max(group, key=lambda x: x.first): group for group in groups.values()}


def local_time(t, full=False):
    return datetime.fromtimestamp(t).strftime("%d.%m.%Y %H:%M:%S" if full else "%H:%M:%S")


def safe_cell(value):
    if isinstance(value, str):
        value = visible(value)
        if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
            return "'" + value
    return value


def export_csv(file, items, lang="ru"):
    from .messages import translated

    def tr(value):
        return translated(value, lang)

    writer = csv.writer(file, delimiter=";", quoting=csv.QUOTE_ALL)
    writer.writerow(map(tr, ["Источник", "Первое наблюдение", "Последнее наблюдение", "Процесс", "PID",
                     "Путь", "Протокол", "Локальный IP", "Локальный порт", "Удалённый IP",
                     "Удалённый порт", "Тип адреса", "Состояние", "Отметка", "Номер события",
                     "Домен по DNS (возможно)", "Родитель", "Владелец по предыдущему снимку", "Службы процесса"]))
    for item in items:
        c = item.c
        writer.writerow(map(safe_cell, [
            tr("Windows 5156, исходящее" if c.state == "ALLOWED" else "Таблица TCP"),
            local_time(item.first, True), local_time(c.timestamp, True),
            tr(c.name) if not c.path and c.name == "Неизвестно" else c.name, c.pid, c.path,
            c.protocol, c.local, c.lport, c.remote, c.rport, tr(scope(c.remote)), item.status,
            tr(item.reason), c.event_id or "", ", ".join(item.domains), c.parent,
            tr("Да" if item.remembered else "Нет"), c.service_list(),
        ]))
