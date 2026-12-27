"""Read-only Windows telemetry. All calls run outside the Tk thread."""
import json
import os
from pathlib import Path
import subprocess

from . import file_info, system_info, tcp_monitor

# Fixed script. Never interpolate executable names, registry contents or user text.
_STATUS = r"""
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$result = @{}
try {
    $status = Get-MpComputerStatus
    if ($null -ne $status.RealTimeProtectionEnabled) {
        $result.realtime = [bool]$status.RealTimeProtectionEnabled
    }
} catch {}
try {
    $result.threats = @(Get-MpThreat | Where-Object IsActive |
        Select-Object -First 50 ThreatName,Resources)
} catch {}
try {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -eq 3 -and @($profiles | Where-Object { $null -eq $_.Enabled -or [int]$_.Enabled -notin 0,1 }).Count -eq 0) {
        $result.off = @($profiles | Where-Object { [int]$_.Enabled -eq 0 } |
            ForEach-Object { $_.Name })
    }
} catch {}
try {
    $pref = Get-MpPreference
    $items = @()
    foreach ($field in 'ExclusionPath','ExclusionExtension','ExclusionProcess','ExclusionIpAddress') {
        foreach ($val in $pref.$field) {
            if ($val) { $items += @{kind=$field; value=[string]$val} }
        }
    }
    if ($null -ne $pref -and $pref.PSObject.Properties['ExclusionPath']) {
        $result.exclusions = $items
    }
} catch {}
"""

_QUERY = _STATUS + r"""
try {
    $result.sent = @{}
    Get-NetAdapterStatistics | ForEach-Object {
        $result.sent[$_.Name] = [long]$_.SentBytes
    }
    $result.at = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000
} catch { $result.Remove('sent') }
try {
    $from = [DateTimeOffset]::FromUnixTimeMilliseconds(START_MS).LocalDateTime
    $result.events = @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688;StartTime=$from} -MaxEvents 501 |
        ForEach-Object {
            $fields = @{}
            foreach ($node in ([xml]$_.ToXml()).Event.EventData.Data) {
                $fields[$node.Name] = $node.InnerText
            }
            @($_.RecordId, ([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds(),
              $fields.NewProcessName, $fields.ParentProcessName, $fields.NewProcessId) -join '|'
        })
} catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $result.events = @() }
}
ConvertTo-Json -InputObject $result -Depth 5 -Compress
"""


def read_windows(script, timeout=22):
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    try:
        proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script],
                              capture_output=True, timeout=timeout, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
        result = json.loads(proc.stdout.decode("utf-8-sig"))
        return (result, "") if isinstance(result, dict) else ({}, "Windows")
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}, "Windows"


def protection(since):
    return read_windows(_QUERY.replace("START_MS", str(int(since * 1000))))


def check_settings():
    return read_windows(_STATUS + r"""
try {
    $result.dns = @(Get-DnsClientServerAddress | ForEach-Object {
        foreach ($ip in $_.ServerAddresses) { if ($ip) { "$($_.InterfaceAlias)  $ip" } }
    })
} catch {}
try {
    $proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $result.proxy = @(
        if ($proxy.ProxyEnable) { "Proxy  $($proxy.ProxyServer)" }
        if ($proxy.AutoConfigURL) { "PAC  $($proxy.AutoConfigURL)" }
    )
} catch {}
try {
    $result.drivers = @(Get-CimInstance Win32_PnPSignedDriver |
        Select-Object DeviceName,DriverVersion,IsSigned)
} catch {}
ConvertTo-Json -InputObject $result -Depth 5 -Compress
""", timeout=45)


def processes():
    records = system_info._snapshot()
    rows = {}
    for pid, (ppid, name) in records.items():
        if not pid:
            continue
        path, created = tcp_monitor._process(pid)
        rows[pid] = (name, path, created, ppid)
    return rows, "" if rows else "Windows"


def inspect_batch(paths, previous):
    updates = {}
    for path in paths:
        key = path.casefold()
        try:
            if not file_info.is_local_file(path):
                updates[key] = (None, None)
                continue
            stat = os.stat(path)
            stamp = stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns
            if stamp == previous.get(key):
                continue
            result = file_info.inspect_file(path, digest=stat.st_size <= 256 * 1024**2)
            updates[key] = stamp, result
        except (ValueError, OSError):
            updates[key] = None, None
    return updates, ""


def scan(path):
    """No shell, no auto-remediation. Never interpret a generic failure as malware."""
    if not file_info.is_local_file(path):
        return None, "file"
    exe = Path(os.environ.get("ProgramW6432", os.environ["ProgramFiles"])) / "Windows Defender/MpCmdRun.exe"
    try:
        run = subprocess.run([exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"],
                             capture_output=True, timeout=180, creationflags=subprocess.CREATE_NO_WINDOW)
        return run.returncode, run.stdout.decode("oem", errors="replace")[-1800:]
    except (OSError, subprocess.TimeoutExpired):
        return None, "Defender"
