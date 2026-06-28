"""CLI entry point — argparse, interactive menu, command dispatch."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from datetime import datetime
from pathlib import Path

from graph import build_graph, graph_summary
from report_html import save_html

from surface.history import ScanHistory, diff_reports, render_diff
from surface.profiles import PROFILES, get_profile
from surface.report import Report
from surface.risk import RiskScore
from surface.scanners import run_scan
from surface.targets import detect_target_type
from surface.ui import (
    banner,
    bold,
    dim,
    disable_colors,
    separator,
    teal,
    white,
)
from surface.watch import watch_target


def load_targets(path: str) -> list[str]:
    lines = Path(path).read_text().splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


async def scan_batch(file_path: str, scan_mode: str, outdir: str, quiet: bool, profile_name: str):
    targets = load_targets(file_path)
    if not targets:
        print(f"  No targets in {file_path}")
        sys.exit(1)
    profile = get_profile(profile_name)
    if not quiet:
        banner()
    print(f"  {dim('Batch file')}  {white(file_path)}")
    print(f"  {dim('Targets')}    {white(str(len(targets)))}")
    print(f"  {dim('Scan mode')}  {teal(scan_mode.upper())}")
    print(f"  {dim('Profile')}   {white(profile.name)}")
    separator()

    results = []
    for i, target in enumerate(targets, 1):
        mode = scan_mode if scan_mode != "auto" else detect_target_type(target)
        if not quiet:
            print(f"\n  {bold(f'[{i}/{len(targets)}]')} {white(target)} {dim(f'({mode})')}")
            separator()
        report = Report(target, mode, profile.name)
        risk = RiskScore()
        t0 = time.monotonic()
        try:
            await run_scan(mode, target, report, risk, profile)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            report.add("error", str(exc))
        elapsed = time.monotonic() - t0
        report.set_risk(risk)
        report.set_elapsed(elapsed)
        if not quiet:
            risk.render()
        Path(outdir).mkdir(parents=True, exist_ok=True)
        report.save(outdir)
        results.append(report.data)

    summary = Path(outdir) / f"surface_batch_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    summary.write_text(json.dumps(results, indent=2, default=str))
    if not quiet:
        print(f"\n  {dim('Batch summary')}  {white(str(summary))}\n")
    return results


def cmd_history(args):
    history = ScanHistory(args.db)
    rows = history.list_scans(target=args.target, limit=args.limit)
    if not rows:
        print(f"  {dim('No scans in history.')}")
        return
    banner()
    print(f"  {bold('ID'):<6} {'Target':<28} {'Mode':<10} {'Risk':<12} {'When'}")
    separator()
    for r in rows:
        risk_str = f"{r['risk_grade']} ({r['risk_score']})"
        print(f"  {r['id']:<6} {r['target'][:27]:<28} {r['mode']:<10} {risk_str:<12} {dim(r['created_at'][:19])}")
    print()


def cmd_diff(args):
    history = ScanHistory(args.db)
    old_row = history.get(args.scan_a)
    new_row = history.get(args.scan_b)
    if not old_row or not new_row:
        print("  Scan ID not found.")
        sys.exit(1)
    old_data = json.loads(old_row["report_json"])
    new_data = json.loads(new_row["report_json"])
    diff = diff_reports(old_data, new_data)
    banner()
    print(f"  {dim('Comparing')}  #{args.scan_a} → #{args.scan_b}")
    print(f"  {dim('Target')}     {white(new_data.get('target', '?'))}")
    separator()
    render_diff(diff)


MENU = """
  {teal}1){reset}  Domain recon
  {teal}2){reset}  Email audit
  {teal}3){reset}  Username trace
  {teal}4){reset}  IP lookup
  {teal}5){reset}  Phone lookup
  {teal}6){reset}  Full investigation
  {teal}7){reset}  Attack surface map
  {teal}8){reset}  Organization sweep
  {teal}9){reset}  Batch scan from file
  {teal}0){reset}  Exit
"""


def interactive_menu() -> tuple[str, str] | None:
    banner()
    print(MENU.format(teal="\033[38;2;0;200;180m", reset="\033[0m"))
    choice = input("  > ").strip()
    mapping = {
        "1": "domain", "2": "email", "3": "username", "4": "ip",
        "5": "phone", "6": "full", "7": "map", "8": "org",
    }
    if choice == "0":
        return None
    if choice == "9":
        path = input("  Targets file: ").strip()
        return ("batch", path) if path else interactive_menu()
    if choice not in mapping:
        return interactive_menu()
    target = input("  Target: ").strip()
    return (mapping[choice], target) if target else interactive_menu()


async def main():
    if len(sys.argv) == 1:
        picked = interactive_menu()
        if picked is None:
            return
        sys.argv.extend(list(picked))

    parser = argparse.ArgumentParser(
        prog="surface",
        description="SURFACE — Attack Surface Intelligence Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command")

    # ── scan subcommands share a parent ──────────────────────────────────
    scan_modes = ["domain", "email", "username", "ip", "phone", "full", "map", "org", "batch"]

    def add_scan_flags(p):
        p.add_argument("--profile", default="standard", choices=list(PROFILES.keys()),
                       help="Scan depth: quick, standard, deep (default: standard)")
        p.add_argument("--save", action="store_true")
        p.add_argument("--markdown", action="store_true")
        p.add_argument("--html", action="store_true", help="Interactive HTML report")
        p.add_argument("--graph", action="store_true", help="Build correlation graph")
        p.add_argument("--json", action="store_true", dest="json_out")
        p.add_argument("--outdir", default=".")
        p.add_argument("--quiet", action="store_true")
        p.add_argument("--no-color", action="store_true")
        p.add_argument("--db", default=None, help="SQLite history database path")
        p.add_argument("--no-history", action="store_true", help="Skip saving to scan history")

    for mode in scan_modes:
        p = sub.add_parser(mode, help=f"Run {mode} scan")
        if mode == "batch":
            p.add_argument("target", help="Path to targets file")
            p.add_argument("--scan", default="auto",
                           choices=["auto"] + [m for m in scan_modes if m not in ("batch",)])
        else:
            p.add_argument("target", help="Investigation target")
        add_scan_flags(p)

    # watch
    wp = sub.add_parser("watch", help="Continuous monitoring with diff alerts")
    wp.add_argument("target")
    wp.add_argument("--mode", default="domain", choices=[m for m in scan_modes if m != "batch"])
    wp.add_argument("--interval", default="6h", help="Re-scan interval: 30m, 6h, 1d")
    wp.add_argument("--profile", default="quick", choices=list(PROFILES.keys()))
    wp.add_argument("--runs", type=int, default=None, help="Stop after N runs")
    wp.add_argument("--outdir", default=".")
    wp.add_argument("--db", default=None)

    # history
    hp = sub.add_parser("history", help="List past scans from SQLite history")
    hp.add_argument("--target", default=None)
    hp.add_argument("--limit", type=int, default=20)
    hp.add_argument("--db", default=None)

    # diff
    dp = sub.add_parser("diff", help="Compare two historical scans by ID")
    dp.add_argument("scan_a", type=int)
    dp.add_argument("scan_b", type=int)
    dp.add_argument("--db", default=None)

    # Legacy positional interface: surface.py domain example.com
    parser.add_argument("mode", nargs="?", default=None, choices=scan_modes)
    parser.add_argument("target", nargs="?", default=None)
    add_scan_flags(parser)

    args = parser.parse_args()

    if args.no_color:
        disable_colors()

    # history / diff / watch
    if args.command == "history":
        cmd_history(args)
        return
    if args.command == "diff":
        cmd_diff(args)
        return
    if args.command == "watch":
        await watch_target(
            args.target, args.mode, args.interval, args.profile,
            args.db, args.outdir, args.runs,
        )
        return

    # Resolve mode + target from subcommand or legacy positional
    mode = args.command or args.mode
    target = getattr(args, "target", None)
    if not mode or not target:
        parser.print_help()
        return

    if mode == "batch":
        results = await scan_batch(
            target, args.scan, args.outdir,
            args.quiet or args.json_out, args.profile,
        )
        if args.json_out:
            print(json.dumps(results, indent=2, default=str))
        return

    profile = get_profile(args.profile)
    if not args.quiet and not args.json_out:
        banner()
        print(f"  {dim('Target')}   {white(target)}")
        print(f"  {dim('Mode')}     {teal(mode.upper())}")
        print(f"  {dim('Profile')}  {white(profile.name)} — {dim(profile.description)}")
        print(f"  {dim('Time')}     {dim(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
        separator()

    report = Report(target, mode, profile.name)
    risk = RiskScore()
    t_start = time.monotonic()

    try:
        await run_scan(mode, target, report, risk, profile)
    except KeyboardInterrupt:
        print("\n  Interrupted.")
        sys.exit(130)

    elapsed = time.monotonic() - t_start
    report.set_risk(risk)
    report.set_elapsed(elapsed)

    history = ScanHistory(args.db)
    prev = history.latest_for_target(target)
    if prev and not args.no_history:
        old_data = json.loads(prev["report_json"])
        diff = diff_reports(old_data, report.data)
        if diff.get("added") or diff.get("removed") or diff.get("risk_delta"):
            report.set_diff(diff)
            if not args.json_out:
                render_diff(diff)

    want_graph = args.graph or mode == "map" or profile.name == "deep"
    if want_graph and mode != "map":
        graph = build_graph(target, report.data["sections"])
        report.set_graph(graph.to_dict(), graph.to_mermaid())
        if not args.json_out:
            from surface.ui import section
            section("CORRELATION GRAPH")
            print(f"\n  {white(graph_summary(graph))}\n")

    if not args.json_out:
        risk.render()
        separator()
        print(f"\n  {dim('Scan completed in')} {white(f'{elapsed:.1f}s')}\n")

    want_html = args.html or mode == "map"
    if want_html:
        if not report.data.get("graph"):
            graph = build_graph(target, report.data["sections"])
            report.set_graph(graph.to_dict(), graph.to_mermaid())
        if not (args.save or args.markdown):
            args.save = True

    if args.save or args.markdown:
        Path(args.outdir).mkdir(parents=True, exist_ok=True)
        jpath = report.save(args.outdir)
        if not args.json_out:
            print(f"  {teal('JSON')}  {dim(jpath)}")
        if args.markdown:
            mpath = report.save_markdown(args.outdir)
            if not args.json_out:
                print(f"  {teal('MD')}    {dim(mpath)}")
        if want_html and report.data.get("graph"):
            hpath = save_html(report.data, report.data["graph"],
                              report.data.get("graph_mermaid", ""), args.outdir)
            if not args.json_out:
                print(f"  {teal('HTML')}  {dim(hpath)}")

    if not args.no_history:
        scan_id = history.save(report.data)
        if not args.json_out and (args.save or args.markdown):
            print(f"  {teal('History')}  scan #{scan_id} → {dim(str(history.db_path))}")

    if not args.json_out and (args.save or args.markdown):
        print()

    if args.json_out:
        print(report.to_json())
