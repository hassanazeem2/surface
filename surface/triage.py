"""Batch triage — scan multiple targets and rank by risk."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime

from surface.profiles import ScanProfile, get_profile
from surface.report import Report
from surface.risk import RiskScore
from surface.scanners import run_scan
from surface.targets import detect_target_type
from surface.ui import banner, bold, dim, orange, red, section, separator, teal, white, yellow


async def _scan_one(target: str, mode: str, profile: ScanProfile) -> dict:
    scan_mode = mode if mode != "auto" else detect_target_type(target)
    report = Report(target, scan_mode, profile.name)
    risk = RiskScore()
    t0 = time.monotonic()
    try:
        await run_scan(scan_mode, target, report, risk, profile)
    except Exception as exc:
        report.add("error", str(exc))
    report.set_risk(risk)
    report.set_elapsed(time.monotonic() - t0)
    return {
        "target": target,
        "mode": scan_mode,
        "risk_score": risk.score,
        "risk_grade": risk.grade()[0],
        "elapsed": report.data.get("elapsed_seconds", 0),
        "report": report,
    }


async def run_triage(
    targets: list[str],
    scan_mode: str,
    profile_name: str,
    parallel: int = 1,
    quiet: bool = False,
) -> list[dict]:
    profile = get_profile(profile_name)
    if not quiet:
        banner()
        print(f"  {dim('Triage')}     {white(str(len(targets)))} targets")
        print(f"  {dim('Profile')}   {white(profile.name)}")
        print(f"  {dim('Parallel')}  {white(str(parallel))}")
        separator()

    results: list[dict] = []
    sem = asyncio.Semaphore(max(1, parallel))

    async def bounded(t: str) -> dict:
        async with sem:
            if not quiet:
                print(f"  {dim('▸')} {white(t)}")
            return await _scan_one(t, scan_mode, profile)

    results = await asyncio.gather(*[bounded(t) for t in targets])
    results.sort(key=lambda r: r["risk_score"], reverse=True)

    if not quiet:
        _render_triage_table(results)
    return results


def _grade_color(grade: str, text: str) -> str:
    return {
        "CRITICAL": red(text),
        "HIGH": orange(text),
        "MEDIUM": yellow(text),
        "LOW": teal(text),
    }.get(grade, text)


def _render_triage_table(results: list[dict]) -> None:
    section("TRIAGE RANKING")
    print(f"\n  {bold('#'):<4} {'Target':<30} {'Mode':<10} {'Risk':<14} {'Time'}")
    print(f"  {dim('─' * 70)}")
    for i, r in enumerate(results, 1):
        risk_str = _grade_color(r["risk_grade"], f"{r['risk_grade']} ({r['risk_score']})")
        print(f"  {i:<4} {r['target'][:29]:<30} {r['mode']:<10} {risk_str:<24} {dim(str(r['elapsed']) + 's')}")
    print()
