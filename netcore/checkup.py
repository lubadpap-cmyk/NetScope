"""On-demand, local computer check. Tk and Windows data collection are separate."""
from dataclasses import dataclass
from collections import defaultdict
import hashlib
import json
import ntpath
import os
from pathlib import Path
import tempfile

from . import scheduled, security_sources as sources, system_info, windows_ui
from .model import visible
from .risk import Watch, ORDER


@dataclass(frozen=True)
class Finding:
    level: str
    title: str
    summary: str
    details: tuple = ()
    evaluated: int = 0
    total: int = 0
    incomplete: bool = False


def coverage(done, total, t):
    if not total:
        return t("Нет записей","No entries")
    # Never round incomplete results to 100%.
    percentage = min(99,round(100*done/total)) if done < total else 100
    if done and not percentage:
        return t(f"<1% · {done} из {total}",f"<1% · {done} of {total}")
    return t(f"{percentage}% · {done} из {total}", f"{percentage}% · {done} of {total}")


def coverage_summary(rows, t):
    done = sum(r.evaluated for r in rows)
    total = sum(r.total for r in rows)
    if not total:
        return t("Нет записей для подсчёта охвата","No entries to measure coverage")
    return t("Оценено среди найденных драйверов, записей автозагрузки, заданий и процессов",
             "Rated among listed drivers, startup items, tasks and processes") + "   " + coverage(done,total,t)


def missing_reason(watch, path, startup, t):
    if not path:
        if startup:
            return t("В записи нет прямого пути к локальному файлу","No direct local file path in the entry")
        return t("Windows не сообщила путь. Процесс может быть защищён или уже завершён",
                 "No path from Windows. The process may be protected or already closed")
    if path.casefold().endswith(".lnk"):
        return t("Цели ярлыков не проверяются","Shortcut targets are not checked")
    info = watch.files.get(path.casefold(), (None,None))[1]
    if not info or info.status=="Недоступно":
        return t("Файл недоступен для безопасного локального чтения","File unavailable for safe local reading")
    if info.status=="Нет встроенной подписи":
        return t("Нет встроенной подписи. Подписи из каталогов Windows не проверяются",
                 "No embedded signature. Windows catalog signatures are not checked")
    if info.status!="Подпись верна":
        return t("Windows не смогла подтвердить подпись без доступа к сети",
                 "Windows could not verify the signature offline")
    if startup and scheduled.is_interpreter(path):
        return t("Подпись интерпретатора не подтверждает безопасность команды",
                 "The interpreter signature does not verify the command")
    return t("Не получен SHA-256 для сверки с локальным списком",
             "SHA-256 unavailable for local blocklist matching")


def fingerprint(s):
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


def baseline_file():
    return Path(os.environ["LOCALAPPDATA"]) / "NetScope" / "comparison.json"


def save_baseline(groups, date):
    path = baseline_file()
    path.parent.mkdir(exist_ok=True, parents=True)
    content = {"date":date, "groups":{k:sorted(set(rows)) for k,rows in groups.items()}}
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w",dir=path.parent,delete=False,encoding="utf-8") as f:
            tmp = Path(f.name)
            json.dump(content, f)
        tmp.replace(path)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)


def load_baseline():
    try:
        data = json.loads(baseline_file().read_text(encoding="utf-8"))
        if not isinstance(data["date"],str) or not isinstance(data["groups"],dict):
            raise ValueError
        if any(not isinstance(v,list) or any(not isinstance(x,str) for x in v)
               for v in data["groups"].values()):
            raise ValueError
        return data
    except FileNotFoundError:
        return None
    except (ValueError,TypeError,KeyError,OSError,RecursionError):
        return {}


def compare(groups, baseline, titles, t):
    title = t("Изменения системы","System changes")
    if baseline is None:
        return Finding("info",title,t("Первый снимок","First snapshot"),
                       (t("Нажмите «Запомнить», чтобы сравнить настройки после перезапуска.",
                          "Choose Remember for comparisons after restarting."),))
    if not baseline:
        return Finding("unknown",title,t("Не удалось прочитать снимок","Cannot read snapshot"))
    old = baseline["groups"]
    changes, missed = [], []
    for key,label in titles.items():
        if key not in old or key not in groups:
            missed.append(label)
            continue
        added = groups[key].keys() - set(old[key])
        removed = set(old[key]) - groups[key].keys()
        if added or removed:
            changes.append(f"{label}   +{len(added)}   −{len(removed)}")
            changes.extend("  + " + s for s in sorted(groups[key][x] for x in added))
    prefix = [t("Сравнение со снимком от ","Compared to snapshot from ")+baseline["date"]]
    if missed:
        prefix.append(t("Вне сравнения — ","Not compared — ")+", ".join(missed))
    compared = len(titles)-len(missed)
    level = "review" if changes else "unknown" if not compared else "partial" if missed else "normal"
    summary = t("Есть изменения","Changes found") if changes else (
        t("Сравнение неполное","Incomplete comparison") if missed else t("Без изменений","No changes"))
    return Finding(level,title,summary,tuple(prefix+changes),incomplete=bool(missed))


def parents(rows):
    """Do not attach children to recycled PIDs or create cycles."""
    links = {}
    for pid, (_, _, created, parent) in rows.items():
        if parent in rows and parent != pid and 0 < rows[parent][2] <= created:
            links[pid] = parent
    for pid in list(links):
        seen = set()
        node = pid
        while node in links:
            if node in seen:
                links.pop(node)
                break
            seen.add(node)
            node = links[node]
    return links


def collect(progress, cached, context):
    progress(0)
    data, _ = sources.check_settings()
    try:
        data["rdp"] = windows_ui.rdp_sessions()
    except OSError:
        data["rdp"] = ([], False)
    progress(1)
    startup, warning = system_info.startup_entries()
    tasks, task_error = scheduled.read()
    processes, _ = sources.processes()
    progress(2)
    paths = {x.path for x in startup+tasks if x.path}
    paths.update(p for _,p,_,_ in processes.values() if p)
    stamps = {key:s for key,(s,info) in cached.items() if info and s is not None}
    updates, _ = sources.inspect_batch(sorted(paths), stamps)
    watch = Watch()
    watch.files = {**cached, **updates}
    for key,value in context.items():
        setattr(watch,key,value)
    watch.protection_seen(data.copy())
    data.update(items=startup+tasks, startup_partial=bool(warning or task_error),
                startup_skipped=bool(warning), task_error=task_error,
                processes=processes, watch=watch, links=parents(processes))
    return data


def build_report(data, t, tr, baseline):
    from .risk import exclusions, broad_exclusion
    rows = []
    groups = {}
    titles = { "dns":"DNS", "proxy":t("Прокси","Proxy"), "drivers":t("Драйверы","Drivers"),
               "startup":t("Автозагрузка и задания","Startup and tasks"),
               "exclusions":t("Исключения Defender","Defender exclusions") }
    unavailable = t("Нет доступа или данных","Unavailable")
    def add(level,title,summary,details=(),evaluated=0,total=0,incomplete=False):
        if level=="unknown" and not details:
            details = [t("Windows не вернула данные. Проверьте доступность службы и права чтения.",
                         "No data from Windows. Check service availability and read permissions.")]
        rows.append(Finding(level,title,summary,tuple(details),evaluated,total,
                            incomplete or evaluated < total))

    state = data.get("realtime")
    add({True:"normal",False:"review"}.get(state,"unknown"), t("Защита Defender","Defender protection"),
        {True:t("Защита в реальном времени включена","Real-time protection enabled"),
         False:t("Защита в реальном времени выключена","Real-time protection disabled")}.get(state,unavailable))
    threats = data.get("threats")
    add("unknown" if threats is None else "high" if threats else "normal",
        t("Активные угрозы Defender","Active Defender threats"),
        unavailable if threats is None else t(f"Обнаружено: {len(threats)}",f"Detections: {len(threats)}"),
        [v.get("ThreatName") or "Defender" for v in threats or []])
    off = data.get("off")
    add("unknown" if off is None else "review" if off else "normal",t("Брандмауэр Windows","Windows Firewall"),
        unavailable if off is None else t("Отключены профили","Disabled profiles") if off else
        t("Все профили включены","All profiles enabled"), off or ())

    exc = exclusions(data)
    if exc is None:
        add("unknown",titles["exclusions"],t("Windows не показала список","List unavailable"),
            [t("Список не получен. Доступ могут ограничивать права пользователя или политика Windows. Это не означает, что исключений нет.",
               "User permissions or Windows policy may limit access. A missing list does not mean there are no exclusions.")])
    else:
        labels = {"ExclusionPath":t("Путь","Path"),"ExclusionProcess":t("Процесс","Process"),
                  "ExclusionExtension":t("Расширение","Extension"),"ExclusionIpAddress":"IP"}
        broad = [x for x in exc if broad_exclusion(*x)]
        desc = {fingerprint(k+"|"+v):labels.get(k,k)+" — "+v for k,v in exc}
        groups["exclusions"] = desc
        add("high" if broad else "review" if exc else "normal",titles["exclusions"],
            t(f"Широких исключений: {len(broad)}",f"Broad exclusions: {len(broad)}") if broad else
            t(f"Видимых исключений: {len(exc)}",f"Visible exclusions: {len(exc)}"),
            [("!  " if (k,v) in broad else "") + desc[fingerprint(k+"|"+v)] for k,v in exc])

    ids, complete = data["rdp"]
    add("review" if ids else "normal" if complete else "unknown",t("Удалённый рабочий стол","Remote Desktop"),
        t(f"Активных сеансов RDP: {len(ids)}",f"Active RDP sessions: {len(ids)}") if complete or ids else unavailable,
        [f"ID {n}" for n in ids]+([t("Windows не предоставила сведения обо всех сеансах.",
                                      "Windows did not return complete session data.")] if not complete else [])+
        [t("Только RDP. Другие средства удалённого доступа не проверяются.",
           "RDP only. Other remote access software is not checked.")],incomplete=not complete)
    for key in ("dns","proxy"):
        values = data.get(key)
        if values is None:
            add("unknown",titles[key],unavailable)
            continue
        groups[key] = {fingerprint(v):v for v in values}
        if key=="dns":
            text = t(f"Адресов на интерфейсах: {len(values)}",f"Interface addresses: {len(values)}")
        else:
            text = t("Настроен прокси или PAC","Proxy or PAC configured") if values else t(
                "Ручной прокси и PAC не заданы","No manual proxy or PAC")
        add("info",titles[key],text,values)

    drivers = data.get("drivers") or []
    if drivers:
        names = [(d.get("DeviceName") or "—")+"  "+(d.get("DriverVersion") or "") for d in drivers]
        unsigned = [s.rstrip() for s,d in zip(names,drivers) if d.get("IsSigned") is False]
        missing = [s.rstrip() for s,d in zip(names,drivers) if not isinstance(d.get("IsSigned"),bool)]
        checked = len(names)-len(missing)
        groups["drivers"] = {fingerprint(n+"|"+str(d.get("IsSigned"))):n for n,d in zip(names,drivers)}
        notes = [t("Статус подписи из сведений Windows об устройствах Plug and Play.",
                   "Signature status from Windows Plug and Play metadata.")]
        if unsigned:
            notes.extend([t("Без подписи","Unsigned"),*unsigned])
        if missing:
            notes.extend([t(f"Windows не указала статус подписи для {len(missing)} записей.",
                            f"Windows provided no signature status for {len(missing)} entries."),*missing])
        level = "review" if unsigned else "unknown" if not checked else "partial" if missing else "normal"
        summary = coverage(checked,len(names),t)
        if checked:
            summary += t(f"   •   Без подписи: {len(unsigned)}", f"   •   Unsigned: {len(unsigned)}")
        add(level,titles["drivers"],summary,notes,checked,len(names))
    else:
        add("unknown",titles["drivers"],unavailable)

    watch = data["watch"]
    processes = data["processes"]
    levels = {}
    for pid,(name,path,_,_) in processes.items():
        parent = processes[data["links"][pid]][0] if pid in data["links"] else ""
        levels[pid] = watch.assess(name,path,parent)
    data["levels"] = levels
    for key,title in (("startup",titles["startup"]),("processes",t("Запущенные программы","Running programs"))):
        if key=="startup":
            partial = data["startup_partial"]
            entries = []
            for x in data["items"]:
                level, why = watch.assess(ntpath.basename(x.path),x.path)
                if level=="normal" and scheduled.is_interpreter(x.path):
                    level = "unknown"
                entries.append((x.name,x.path,(level,why)))
            if not partial:
                groups[key] = {fingerprint(repr((x.source,x.name,x.command,x.enabled,x.trigger,x.concealed))):
                               x.name+"  •  "+x.source for x in data["items"]}
        else:
            partial = not processes
            entries = [(f"{r[0]} (PID {pid})",r[1],levels[pid]) for pid,r in processes.items()]
        alerts = sorted({(ORDER.index(level),f"{name} — {tr(why)}   {path}")
                         for name,path,(level,why) in entries if level in ("high","review")})
        missing = defaultdict(list)
        for name,path,(level,_) in entries:
            if level=="unknown":
                missing[missing_reason(watch,path,key=="startup",t)].append(name)
        checked = len(entries)-sum(map(len,missing.values()))
        status = ORDER[alerts[0][0]] if alerts else (
            "unknown" if not checked and (entries or partial) else "partial" if partial or missing else "normal")
        details = [line for _,line in alerts]
        if partial and key=="processes":
            details.append(t("Windows не вернула список процессов.","Windows did not return a process list."))
        if key=="startup" and data.get("startup_skipped"):
            details.append(t("Часть папок или разделов реестра недоступна.",
                             "Some startup folders or registry keys were unavailable."))
        if key=="startup" and data.get("task_error"):
            details.append(t("Планировщик не вернул полный список заданий.",
                             "Task Scheduler did not return the complete task list."))
        for reason,names in sorted(missing.items(),key=lambda pair:-len(pair[1])):
            details.append(f"{len(names)}  •  {reason}")
        for reason,names in missing.items():
            details.extend(["",reason,*("  "+n for n in sorted(names))])
        details.append(t("Оценка файлов не охватывает аргументы команд и содержимое скриптов.",
                         "File checks do not cover command arguments or script contents."))
        summary = coverage(checked,len(entries),t) if entries or not partial else unavailable
        if checked:
            summary += t(f"   •   Отметок: {len(alerts)}",f"   •   Flags: {len(alerts)}")
        add(status,title,summary,details,checked,len(entries),partial)

    rows.append(compare(groups,baseline,titles,t))
    rows.sort(key=lambda r:("high","review","partial","unknown","normal","info").index(r.level))
    return rows, groups


def report_text(rows, date, labels, t=None):
    lines = ["NetScope 3.3   •   "+date]
    if t:
        lines.append(coverage_summary(rows,t))
    for r in rows:
        lines.extend(["",f"[{labels.get(r.level,r.level)}] {r.title} — {r.summary}", *r.details])
    return visible("\n".join(lines))
