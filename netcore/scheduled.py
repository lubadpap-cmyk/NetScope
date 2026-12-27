"""Read Task Scheduler registrations, including hidden tasks. Never run actions."""
import json
import ntpath
import os
from pathlib import Path
import subprocess
from uuid import UUID
import winreg

from .system_info import Startup, _local, hidden_file
from .model import INTERPRETERS, visible

_QUERY = r"""
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$svc = New-Object -ComObject Schedule.Service
$svc.Connect()
$folders = New-Object System.Collections.Stack
$folders.Push($svc.GetFolder('\'))
$rows = New-Object System.Collections.ArrayList
$partial = $false
while ($folders.Count -gt 0) {
    $folder = $folders.Pop()
    try {
        foreach ($child in $folder.GetFolders(0)) { $folders.Push($child) }
    } catch { $partial = $true }
    try {
        foreach ($task in $folder.GetTasks(1)) {
            try {
                $def = $task.Definition
                $triggers = @(foreach ($trigger in $def.Triggers) { [int]$trigger.Type })
                $actions = @(foreach ($action in $def.Actions) {
                    if ($action.Type -eq 0) {
                        @{exe=[string]$action.Path; args=[string]$action.Arguments}
                    } elseif ($action.Type -eq 5) {
                        @{other=('COM ' + $action.ClassId)}
                    } else { @{other=('Action ' + $action.Type)} }
                })
                [void]$rows.Add(@{name=$task.Name; folder=$folder.Path; enabled=[bool]$task.Enabled;
                    hidden=[bool]$def.Settings.Hidden; triggers=$triggers; actions=$actions})
            } catch { $partial = $true }
        }
    } catch { $partial = $true }
}
ConvertTo-Json -InputObject @{partial=$partial; rows=$rows} -Depth 6 -Compress
"""

TRIGGERS = {
    0:("Событие","Event"), 1:("По времени","Time"), 2:("Ежедневно","Daily"),
    3:("Еженедельно","Weekly"), 4:("Ежемесячно","Monthly"), 5:("День месяца","Monthly weekday"),
    6:("Простой","Idle"), 7:("Регистрация","Registration"), 8:("При загрузке","Boot"),
    9:("При входе","Logon"), 11:("Сеанс","Session change"), 12:("Другой","Custom")
}


def triggers(row, lang):
    if not row.task:
        return ""
    i = int(lang == "en")
    return ", ".join(TRIGGERS.get(n,("Другой","Other"))[i] for n in row.trigger) or (
        "По запросу" if not i else "On demand")


def in_short_list(row, level):
    """Presentation filter only. Every row is assessed before this decision."""
    if level in ("high", "review"):
        return True
    if row.task:
        if row.enabled is False or not any(code in (8, 9) for code in row.trigger):
            return False
        folder = row.source.casefold().rstrip("\\")
        if folder == r"\microsoft\windows" or folder.startswith("\\microsoft\\windows\\"):
            return False
    if row.path:
        root = ntpath.normcase(ntpath.normpath(os.environ.get("SystemRoot", r"C:\Windows")))
        path = ntpath.normcase(ntpath.normpath(row.path))
        if any(path.startswith(ntpath.join(root, part) + "\\")
               for part in ("system32", "syswow64", "systemapps")):
            return False
    return True


def short_values(app, row, values):
    risk, name, _, _, trigger, _ = values
    if row.concealed:
        name += app.t("  ·  скрыто", "  ·  hidden")
    if row.enabled is False:
        trigger = app.t("Отключено", "Disabled")
    elif not row.task:
        trigger = (app.t("При следующем входе", "Next sign-in") if "RunOnce" in row.source
                   else app.t("При входе", "At sign-in"))
    return name, trigger, risk


def is_interpreter(path):
    return ntpath.basename(path).casefold() in INTERPRETERS | {"cmd.exe","python.exe","pythonw.exe"}


def describe(app, row):
    from .threats import level_name
    t = app.t
    source = t("Планировщик", "Scheduler") + " " + row.source if row.task else app.tr(row.source)
    labels = []
    if row.hidden:
        labels.append(t("Скрыто", "Hidden"))
    if row.hidden_file:
        labels.append(t("Скрытый файл", "Hidden file"))
    if row.task:
        labels.append(t("Включено","Enabled") if row.enabled else t("Отключено","Disabled"))
    name = ntpath.basename(row.path)
    level, why = app.watch.assess(name, row.path)
    why = app.tr(why)
    if level == "normal" and is_interpreter(row.path):
        level = "unknown"
        why = t("Подпись относится к интерпретатору. Проверьте аргументы команды.",
                "Only the interpreter is signed. Check command arguments.")
    if not why:
        if level == "normal":
            why = t("Подпись файла верна. Аргументы не проверены.", "Valid file signature. Arguments not verified.")
        elif row.path.lower().endswith(".lnk"):
            why = t("Указан путь к ярлыку. Его цель не проверена.", "Shortcut path only. Target not checked.")
        elif not row.path:
            why = t("Нет прямого пути к локальному файлу.", "No direct local file path.")
        else:
            info = app.watch.files.get(row.path.casefold(),(None,None))[1]
            why = app.tr(info.status) if info else t("Проверка файла ещё не завершена или недоступна.",
                                                    "File check pending or unavailable.")
    if row.task and row.command.startswith("COM ") and row.path:
        why = t("По регистрации COM на компьютере. ", "Based on machine COM registration. ") + why
    values = (level_name(t,level), app.tr(row.name) if row.name == "(без имени)" else row.name,
              source, " · ".join(labels) or "—", triggers(row,app.lang) or "—", row.command)
    return level, tuple(map(visible, values)), why


def handler_path(clsid):
    """Inspect the machine registration only. Do not instantiate a COM server."""
    try:
        ident = "{" + str(UUID(clsid)) + "}"
        key = rf"SOFTWARE\Classes\CLSID\{ident}\InprocServer32"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0,
                            winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY) as handle:
            value, kind = winreg.QueryValueEx(handle, "")
        if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
            return winreg.ExpandEnvironmentStrings(value.strip().strip('"'))
    except (OSError, ValueError):
        pass
    return ""


def parse(data):
    entries = []
    for task in data["rows"]:
        actions = task["actions"] or [{"other":"—"}]
        for i, action in enumerate(actions, 1):
            raw = action.get("exe","").strip().strip('"')
            command = action.get("other") or (f'"{raw}" ' + action.get("args","")).strip()
            path = winreg.ExpandEnvironmentStrings(raw) if raw else ""
            if command.startswith("COM "):
                path = handler_path(command[4:])
            if not _local(path):
                path = ""
            name = task["name"] + (f" [{i}/{len(actions)}]" if len(actions)>1 else "")
            entries.append(Startup(name,task["folder"],command,path,hidden=task["hidden"],
                                   task=True,enabled=task["enabled"],trigger=tuple(task["triggers"]),
                                   hidden_file=hidden_file(path)))
    return entries


def read():
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    try:
        result = subprocess.run([exe,"-NoProfile","-NonInteractive","-Command",_QUERY],
                                timeout=30,capture_output=True,check=True,creationflags=subprocess.CREATE_NO_WINDOW)
        data = json.loads(result.stdout.decode("utf-8-sig"))
        return parse(data), "partial" if data["partial"] else ""
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        return [], "unavailable"
