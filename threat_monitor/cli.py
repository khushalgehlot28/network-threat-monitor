"""CLI: analyse a log file, print incidents, optionally write an HTML report.

Usage:
    python3 -m threat_monitor data/sample.log
    python3 -m threat_monitor data/sample.log --allowlist data/allowlist.txt --html report.html
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .detectors import DetectorConfig, detect
from .parser import load_allowlist, parse_file
from .report import render_html, summarise


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="threat-monitor",
                                description="Defensive auth/access log analyser (no network activity).")
    p.add_argument("logfile", help="path to the log file to analyse")
    p.add_argument("--allowlist", help="file of IPs/CIDRs to ignore (one per line)")
    p.add_argument("--html", metavar="PATH", help="also write an HTML report to PATH")
    p.add_argument("--brute-force-threshold", type=int, default=5)
    p.add_argument("--port-scan-threshold", type=int, default=8)
    p.add_argument("--not-found-threshold", type=int, default=6)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if not Path(args.logfile).is_file():
        print(f"error: log file not found: {args.logfile}", file=sys.stderr)
        return 2
    try:
        config = DetectorConfig(
            brute_force_threshold=args.brute_force_threshold,
            port_scan_threshold=args.port_scan_threshold,
            not_found_threshold=args.not_found_threshold)
        allowlist = load_allowlist(args.allowlist) if args.allowlist else []
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    result = parse_file(args.logfile)
    incidents = detect(result.events, config, allowlist)
    print(summarise(incidents, len(result.events), result.skipped))

    if args.html:
        try:
            Path(args.html).write_text(
                render_html(incidents, len(result.events), result.skipped, source=args.logfile),
                encoding="utf-8")
        except OSError as exc:
            print(f"error: could not write HTML report: {exc}", file=sys.stderr)
            return 2
        print(f"\nHTML report written to {args.html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
