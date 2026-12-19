"""Parser for the documented sample auth/access log format.

Line format (one event per line)::

    2026-01-05T10:14:00Z 203.0.113.10 AUTH_FAIL user=alice port=22 path=/login status=401

Fields: ISO-8601 UTC timestamp, source IP, event type, then key=value pairs.
Recognised events: AUTH_FAIL, AUTH_SUCCESS, HTTP, PORT_CONNECT.
Malformed lines are skipped and counted, never raised on.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

EVENTS = {"AUTH_FAIL", "AUTH_SUCCESS", "HTTP", "PORT_CONNECT"}
_LINE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<ip>\S+)\s+(?P<event>[A-Z_]+)(?P<rest>(?:\s+\w+=\S+)*)\s*$"
)


@dataclass(frozen=True)
class LogEvent:
    timestamp: datetime
    ip: str
    event: str
    user: str = ""
    port: int | None = None
    path: str = ""
    status: int | None = None
    raw: str = field(default="", compare=False)


@dataclass
class ParseResult:
    events: list[LogEvent]
    skipped: int = 0  # malformed / unrecognised lines (blank lines excluded)


def _parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_line(line: str) -> LogEvent | None:
    """Parse one line; return None if malformed. Never raises."""
    m = _LINE.match(line.strip())
    if not m or m.group("event") not in EVENTS:
        return None
    try:
        ipaddress.ip_address(m.group("ip"))
        ts = _parse_ts(m.group("ts"))
    except ValueError:
        return None
    kv = dict(p.split("=", 1) for p in m.group("rest").split() if "=" in p)
    port = status = None
    try:
        if "port" in kv:
            port = int(kv["port"])
            if not 1 <= port <= 65535:
                return None
        if "status" in kv:
            status = int(kv["status"])
            if not 100 <= status <= 599:
                return None
    except ValueError:
        return None
    return LogEvent(timestamp=ts, ip=m.group("ip"), event=m.group("event"),
                    user=kv.get("user", ""), port=port, path=kv.get("path", ""),
                    status=status, raw=line.rstrip("\n"))


def parse_lines(lines) -> ParseResult:
    events, skipped = [], 0
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ev = parse_line(line)
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    events.sort(key=lambda e: e.timestamp)
    return ParseResult(events=events, skipped=skipped)


def parse_file(path: str | Path) -> ParseResult:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return parse_lines(fh)


def load_allowlist(path: str | Path) -> list:
    """Load IPs/CIDRs (one per line, '#' comments). Raises ValueError on bad entries."""
    nets = []
    for lineno, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as exc:
            raise ValueError(f"allowlist line {lineno}: invalid IP/CIDR {entry!r}") from exc
    return nets


def is_allowlisted(ip: str, allowlist) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in allowlist)
