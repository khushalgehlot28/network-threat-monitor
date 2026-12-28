# Network Threat Monitor

*Defensive, read-only log analysis in pure Python — rule-based detectors on fictional sample logs; makes no network connections*

**Live demo:** https://network-threat-monitor-khushalkggehlot-8720.vercel.app/ · **Tests:** 16 passing

![Homepage](https://image.thum.io/get/width/1200/crop/800/noanimate/https://network-threat-monitor-khushalkggehlot-8720.vercel.app/)

A **defensive** log-analysis tool in pure Python (standard library only). It
parses authentication/access logs you already have, detects suspicious
patterns, scores their severity, and produces a CLI summary plus an optional
HTML incident report. It makes **no network connections** and takes no action
against any host — it only reads a log file.

> **Demo note:** Run it against the bundled fictional sample log (below) — that
> is the runnable demo. Sample IPs are from the RFC 5737 documentation ranges
> (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and all users/events are
> invented.

## Problem statement

Small servers and apps generate auth/access logs, but nobody reads thousands of
lines looking for the handful that matter: password-guessing bursts, port
scans, probing for exposed files, or a successful login at 2 a.m. This tool
surfaces exactly those patterns, per source IP, with a severity score so the
worst incidents get reviewed first.

## Key features

- **Brute-force detection** — ≥ 5 `AUTH_FAIL` from one IP within 10 minutes
  (sliding window, so slow-drip attempts below the rate don't false-positive)
- **Port-scan detection** — ≥ 8 *distinct* ports touched by one IP within 5 minutes
- **Repeated-404 probing** — ≥ 6 HTTP 404s from one IP within 10 minutes
- **Off-hours access** — successful login between 00:00–06:00 UTC
- **Severity scoring** — 0–100 per incident (base score per detector + bonus
  for exceeding the threshold), labelled low / medium / high / critical
- **Allowlist support** — IPs and CIDRs to ignore (office NAT, monitoring hosts)
- **Reports** — CLI summary and a standalone, responsive HTML report
  (all log-derived values HTML-escaped)
- **Robust parser** — malformed lines are skipped and counted, never crash the run
- Configurable thresholds via CLI flags; one incident per detector per IP

## Tech stack

- Python 3.10+ standard library only (`argparse`, `dataclasses`, `ipaddress`, `re`)
- Tests with `unittest` — zero installs

## Installation & setup

```bash
# No dependencies to install (requirements.txt is intentionally empty of packages).
python3 --version        # 3.10+

# Analyse the fictional sample log
python3 -m threat_monitor data/sample.log

# With an allowlist and an HTML report
python3 -m threat_monitor data/sample.log --allowlist data/allowlist.txt --html report.html

# Tune thresholds
python3 -m threat_monitor data/sample.log --brute-force-threshold 3

# Run the tests
python3 -m unittest discover -s tests -v
```

Exit code is `0` on a completed analysis (incidents or not) and `2` for usage
errors such as a missing log file or an invalid allowlist entry.

## Folder structure

```
network-threat-monitor/
├── threat_monitor/
│   ├── parser.py     # log-line parser + allowlist loading
│   ├── detectors.py  # 4 detectors, sliding windows, severity scoring
│   ├── report.py     # text summary + HTML report rendering
│   └── cli.py        # argparse CLI (python3 -m threat_monitor)
├── data/
│   ├── sample.log    # fictional sample log (triggers all 4 detectors)
│   └── allowlist.txt # example allowlist
├── tests/
│   ├── test_parser_detectors.py
│   └── test_report_cli.py
└── requirements.txt  # no third-party dependencies
```

## Log format (input schema)

One event per line; `#` lines and blank lines are ignored:

```
2026-01-05T11:00:00Z 203.0.113.66 AUTH_FAIL user=root port=22 path=/login status=401
```

| Field | Values |
|---|---|
| Timestamp | ISO-8601, UTC (`Z` suffix) |
| Source IP | IPv4/IPv6 address |
| Event | `AUTH_FAIL`, `AUTH_SUCCESS`, `HTTP`, `PORT_CONNECT` |
| `user=` | optional username |
| `port=` | optional destination port (1–65535) |
| `path=` | optional URL path |
| `status=` | optional HTTP status (100–599) |

There is no database and no external API; adapting the parser to a real log
format (e.g. sshd or nginx) means changing `parser.py` only — detectors work
on the parsed `LogEvent` records.

## Future improvements

- Parsers for common real formats (OpenSSH `auth.log`, nginx combined log)
- JSON output mode for piping into other tools / SIEM ingestion
- Per-user (not just per-IP) brute-force detection and geo-velocity checks
- Baseline learning: alert only when an IP deviates from its own history

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 Khushal Gehlot.
