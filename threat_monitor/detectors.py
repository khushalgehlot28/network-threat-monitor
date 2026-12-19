"""Defensive detectors over parsed log events.

Detectors only *analyse logs you already have* — they make no network
connections and take no action against any host.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .parser import LogEvent, is_allowlisted


@dataclass(frozen=True)
class DetectorConfig:
    brute_force_threshold: int = 5      # AUTH_FAIL per IP …
    brute_force_window_min: int = 10    # … within this many minutes
    port_scan_threshold: int = 8        # distinct ports per IP …
    port_scan_window_min: int = 5
    not_found_threshold: int = 6        # HTTP 404 per IP …
    not_found_window_min: int = 10
    off_hours_start: int = 0            # UTC hours [start, end) = off-hours
    off_hours_end: int = 6

    def __post_init__(self):
        for name in ("brute_force_threshold", "port_scan_threshold", "not_found_threshold"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")
        if not (0 <= self.off_hours_start < self.off_hours_end <= 24):
            raise ValueError("off-hours must satisfy 0 <= start < end <= 24")


@dataclass
class Incident:
    kind: str            # brute_force | port_scan | off_hours | not_found_probing
    ip: str
    count: int           # events (or distinct ports) in the triggering window
    first_seen: str
    last_seen: str
    severity: int        # 0-100
    detail: str
    evidence: list = field(default_factory=list)

    @property
    def level(self) -> str:
        return severity_level(self.severity)


_BASE = {"brute_force": 60, "port_scan": 55, "not_found_probing": 40, "off_hours": 30}


def severity_score(kind: str, count: int, threshold: int) -> int:
    """Base score per detector + up to +40 for how far past threshold it went."""
    if kind not in _BASE:
        raise ValueError(f"unknown incident kind: {kind}")
    excess = max(0, count - threshold)
    return min(100, _BASE[kind] + min(40, excess * 4))


def severity_level(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 45:
        return "medium"
    return "low"


def _best_window(events: list[LogEvent], window_min: int, key=None):
    """Sliding window: return (count, window_events) for the densest window.
    With `key`, count = number of distinct key values in the window."""
    window = timedelta(minutes=window_min)
    best_count, best = 0, []
    left = 0
    for right, ev in enumerate(events):
        while ev.timestamp - events[left].timestamp > window:
            left += 1
        current = events[left:right + 1]
        count = len({key(e) for e in current}) if key else len(current)
        if count > best_count:
            best_count, best = count, list(current)
    return best_count, best


def _incident(kind, ip, count, threshold, window_events, detail):
    return Incident(
        kind=kind, ip=ip, count=count,
        first_seen=window_events[0].timestamp.isoformat(),
        last_seen=window_events[-1].timestamp.isoformat(),
        severity=severity_score(kind, count, threshold),
        detail=detail,
        evidence=[e.raw for e in window_events[:10]],
    )


def detect(events, config: DetectorConfig | None = None, allowlist=None) -> list[Incident]:
    """Run all detectors. Allowlisted IPs are skipped. One incident per
    (detector, IP), based on that IP's densest window."""
    cfg = config or DetectorConfig()
    allowlist = allowlist or []
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if not is_allowlisted(ev.ip, allowlist):
            by_ip[ev.ip].append(ev)

    incidents: list[Incident] = []
    for ip, evs in sorted(by_ip.items()):
        evs.sort(key=lambda e: e.timestamp)

        fails = [e for e in evs if e.event == "AUTH_FAIL"]
        count, win = _best_window(fails, cfg.brute_force_window_min)
        if count >= cfg.brute_force_threshold:
            incidents.append(_incident(
                "brute_force", ip, count, cfg.brute_force_threshold, win,
                f"{count} failed logins within {cfg.brute_force_window_min} min "
                f"(users: {', '.join(sorted({e.user for e in win if e.user})) or 'unknown'})"))

        connects = [e for e in evs if e.port is not None]
        count, win = _best_window(connects, cfg.port_scan_window_min, key=lambda e: e.port)
        if count >= cfg.port_scan_threshold:
            ports = sorted({e.port for e in win})
            incidents.append(_incident(
                "port_scan", ip, count, cfg.port_scan_threshold, win,
                f"{count} distinct ports touched within {cfg.port_scan_window_min} min: {ports}"))

        not_found = [e for e in evs if e.event == "HTTP" and e.status == 404]
        count, win = _best_window(not_found, cfg.not_found_window_min)
        if count >= cfg.not_found_threshold:
            incidents.append(_incident(
                "not_found_probing", ip, count, cfg.not_found_threshold, win,
                f"{count} HTTP 404 responses within {cfg.not_found_window_min} min "
                f"(paths: {', '.join(sorted({e.path for e in win if e.path})[:5])})"))

        off = [e for e in evs if e.event == "AUTH_SUCCESS"
               and cfg.off_hours_start <= e.timestamp.hour < cfg.off_hours_end]
        if off:
            incidents.append(_incident(
                "off_hours", ip, len(off), 1, off,
                f"{len(off)} successful login(s) during off-hours "
                f"({cfg.off_hours_start:02d}:00-{cfg.off_hours_end:02d}:00 UTC, "
                f"users: {', '.join(sorted({e.user for e in off if e.user})) or 'unknown'})"))

    return sorted(incidents, key=lambda i: (-i.severity, i.ip, i.kind))
