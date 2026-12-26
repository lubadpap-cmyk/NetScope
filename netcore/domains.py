"""Passive hints from the Windows resolver cache and separate opt-in PTR lookup."""
import ctypes
from ipaddress import ip_address
import os
import re
import socket
import subprocess


def _name(text):
    text = text.rstrip(".").casefold()
    if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", text) or len(text) > 253:
        return ""
    try:
        ip_address(text)
    except ValueError:
        return text
    return ""


def _parse(text):
    # The names of the fields are localized. Parse each resource record
    # separately using the record type, length, and literal value as guards.
    fields = []
    result = {}
    for line in text.splitlines():
        parts = re.split(r"\s*:\s+", line.strip(), maxsplit=1)
        if len(parts) != 2:
            fields.clear()
            continue
        fields.append(parts[1].strip())
        if len(fields) < 6:
            continue
        name, kind, ttl, length, _, data = fields[-6:]
        if (kind, length) not in (("1", "4"), ("28", "16")) or not ttl.isdecimal():
            continue
        try:
            address = ip_address(data)
        except ValueError:
            continue
        host = _name(name)
        if not host or address.version != (4 if kind == "1" else 6):
            continue
        key = str(getattr(address, "ipv4_mapped", None) or address)
        hosts = result.setdefault(key, [])
        if len(hosts) < 12 and host not in hosts:
            hosts.append(host)
    return {key: tuple(names) for key, names in result.items()}


def cached_domains():
    exe = os.path.join(os.environ["SystemRoot"], "System32", "ipconfig.exe")
    try:
        proc = subprocess.run([exe, "/displaydns"], capture_output=True, timeout=8,
                              creationflags=subprocess.CREATE_NO_WINDOW)
        if proc.returncode:
            return {}, "кэш DNS недоступен"
        text = proc.stdout.decode("cp" + str(ctypes.windll.kernel32.GetOEMCP()), errors="replace")
        entries = _parse(text)
        return entries, "" if entries else "нет адресных записей в кэше"
    except (OSError, subprocess.TimeoutExpired, LookupError):
        return {}, "не удалось прочитать кэш DNS"


def reverse_lookup(ip):
    """Only called after an explicit request for a selected public address."""
    try:
        address = ip_address(ip.split("%")[0])
        address = getattr(address, "ipv4_mapped", None) or address
        if not address.is_global or address.is_multicast:
            return ""
        return _name(socket.gethostbyaddr(str(address))[0])
    except (UnicodeError, OSError, ValueError):
        return ""
