"""Text and HTML incident reports. All log-derived values are HTML-escaped."""
from __future__ import annotations

import html
from collections import Counter


def summarise(incidents, total_events: int, skipped: int) -> str:
    lines = [
        "Network Threat Monitor — incident summary (defensive log analysis)",
        f"Events parsed: {total_events}   Malformed lines skipped: {skipped}",
        f"Incidents: {len(incidents)}",
    ]
    if incidents:
        levels = Counter(i.level for i in incidents)
        lines.append("By severity: " + ", ".join(
            f"{lvl}={levels[lvl]}" for lvl in ("critical", "high", "medium", "low") if levels[lvl]))
        lines.append("")
        for inc in incidents:
            lines.append(f"[{inc.level.upper():8s} {inc.severity:3d}] {inc.kind} from {inc.ip} "
                         f"— {inc.detail} (first {inc.first_seen}, last {inc.last_seen})")
    else:
        lines.append("No incidents detected at the configured thresholds.")
    return "\n".join(lines)


def render_html(incidents, total_events: int, skipped: int, source: str = "") -> str:
    esc = html.escape
    rows = "\n".join(
        f"<tr><td><span class='sev {esc(i.level)}'>{esc(i.level)}</span></td>"
        f"<td>{i.severity}</td><td>{esc(i.kind)}</td><td>{esc(i.ip)}</td>"
        f"<td>{i.count}</td><td>{esc(i.first_seen)}</td><td>{esc(i.detail)}</td></tr>"
        for i in incidents
    ) or "<tr><td colspan='7'>No incidents detected at the configured thresholds.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Network Threat Monitor — Incident Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}}
main{{max-width:1100px;margin:0 auto;padding:1.5rem}}
h1{{font-size:1.5rem}} .muted{{color:#94a3b8}}
.table-wrap{{overflow-x:auto;background:#1e293b;border-radius:12px;padding:1rem}}
table{{width:100%;border-collapse:collapse;min-width:760px}}
th,td{{text-align:left;padding:.55rem;border-bottom:1px solid #334155;font-size:.92rem}}
.sev{{padding:.15rem .55rem;border-radius:999px;font-weight:700;font-size:.78rem;text-transform:uppercase}}
.critical{{background:#dc2626;color:#fff}} .high{{background:#ea580c;color:#fff}}
.medium{{background:#f59e0b;color:#1c1917}} .low{{background:#38bdf8;color:#082f49}}
@media(max-width:640px){{main{{padding:.9rem}} h1{{font-size:1.2rem}}}}
</style></head><body><main>
<h1>Network Threat Monitor — Incident Report</h1>
<p class="muted">Defensive log analysis only. Source: {esc(source) or 'log file'} ·
Events parsed: {total_events} · Malformed lines skipped: {skipped} · Incidents: {len(incidents)}</p>
<div class="table-wrap"><table>
<thead><tr><th>Severity</th><th>Score</th><th>Type</th><th>Source IP</th><th>Count</th><th>First seen (UTC)</th><th>Detail</th></tr></thead>
<tbody>
{rows}
</tbody></table></div>
<p class="muted">Generated locally by network-threat-monitor. Review each incident before acting; allowlist known-good IPs to reduce noise.</p>
</main></body></html>
"""
