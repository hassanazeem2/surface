"""Continuous monitoring — re-scan on interval and diff against previous (v2.2)."""

from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime

from surface.history import ScanHistory, diff_reports, render_diff
from surface.profiles import get_profile
from surface.report import Report
from surface.risk import RiskScore
from surface.scanners import run_scan
from surface.ui import banner, bold, dim, separator, teal, white


def _parse_interval(s: str) -> float:
    """Parse interval like '30m', '6h', '1d' into seconds."""
    m = re.match(r"^(\d+)(s|m|h|d)$", s.strip().lower())
    if not m:
        raise ValueError(f"Invalid interval '{s}' — use 30m, 6h, 1d, etc.")
    n, unit = int(m.group(1)), m.group(2)
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return n * mult


async def watch_target(
    target: str,
    mode: str,
    interval: str,
    profile_name: str,
    db_path: str | None,
    outdir: str,
    max_runs: int | None = None,
):
    history = ScanHistory(db_path)
    profile = get_profile(profile_name)
    seconds = _parse_interval(interval)
    run_count = 0

    banner()
    print(f"  {dim('Watching')}   {white(target)}")
    print(f"  {dim('Mode')}      {teal(mode.upper())}")
    print(f"  {dim('Interval')}  {white(interval)} ({int(seconds)}s)")
    print(f"  {dim('Profile')}   {white(profile.name)}")
    print(f"  {dim('Database')}  {white(str(history.db_path))}")
    separator()
    print(f"\n  {dim('Press Ctrl+C to stop.')}\n")

    while True:
        run_count += 1
        print(f"  {bold(f'[Run {run_count}]')} {dim(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
        separator()

        report = Report(target, mode, profile.name)
        risk = RiskScore()
        import time
        t0 = time.monotonic()

        try:
            await run_scan(mode, target, report, risk, profile)
        except KeyboardInterrupt:
            print(f"\n  {teal('Watch stopped.')}")
            return

        elapsed = time.monotonic() - t0
        report.set_risk(risk)
        report.set_elapsed(elapsed)

        prev = history.latest_for_target(target)
        if prev:
            old_data = json.loads(prev["report_json"])
            diff = diff_reports(old_data, report.data)
            report.set_diff(diff)
            render_diff(diff)

        risk.render()
        scan_id = history.save(report.data)
        jpath = report.save(outdir)
        print(f"  {teal('Saved')}  scan #{scan_id}  {dim(jpath)}\n")

        if max_runs and run_count >= max_runs:
            print(f"  {dim(f'Completed {max_runs} runs.')}")
            return

        print(f"  {dim(f'Next scan in {interval}...')}\n")
        try:
            await asyncio.sleep(seconds)
        except KeyboardInterrupt:
            print(f"\n  {teal('Watch stopped.')}")
            return
