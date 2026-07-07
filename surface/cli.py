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

from surface import __author__, __version__
from surface.config import apply_config_defaults, load_config
from surface.export import export_graph, export_history_csv, export_history_json
from surface.history import ScanHistory, diff_reports, render_diff
from surface.profiles import PROFILES, get_profile
from surface.report import Report
from surface.risk import RiskScore
from surface.scanners import run_scan
from surface.targets import detect_target_type
from surface.triage import run_triage
from surface.ui import banner, bold, dim, disable_colors, separator, teal, white
from surface.watch import watch_target


def load_targets(path: str) -> list[str]:
    lines = Path(path).read_text().splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


async def scan_batch(file_path: str, scan_mode: str, outdir: str, quiet: bool,
                     profile_name: str, parallel: int = 1):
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
    if parallel > 1:
        print(f"  {dim('Parallel')}  {white(str(parallel))}")
    separator()

    sem = asyncio.Semaphore(max(1, parallel))
    results = []

    async def one(target: str, idx: int):
        async with sem:
            mode = scan_mode if scan_mode != "auto" else detect_target_type(target)
            if not quiet:
                print(f"\n  {bold(f'[{idx}/{len(targets)}]')} {white(target)} {dim(f'({mode})')}")
                separator()
            report = Report(target, mode, profile.name)
            risk = RiskScore()
            t0 = time.monotonic()
            try:
                await run_scan(mode, target, report, risk, profile)
            except Exception as exc:
                report.add("error", str(exc))
            elapsed = time.monotonic() - t0
            report.set_risk(risk)
            report.set_elapsed(elapsed)
            if not quiet:
                risk.render()
            Path(outdir).mkdir(parents=True, exist_ok=True)
            report.save(outdir)
            return report.data

    results = await asyncio.gather(*[one(t, i) for i, t in enumerate(targets, 1)])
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
    print(f"  {bold('ID'):<6} {'Target':<24} {'Mode':<8} {'Profile':<10} {'Risk':<12} {'When'}")
    separator()
    for r in rows:
        risk_str = f"{r['risk_grade']} ({r['risk_score']})"
        print(
            f"  {r['id']:<6} {r['target'][:23]:<24} {r['mode']:<8} "
            f"{r.get('profile', 'std')[:9]:<10} {risk_str:<12} {dim(r['created_at'][:19])}"
        )
    print()


def cmd_diff(args):
    history = ScanHistory(args.db)
    old_row = history.get(args.scan_a)
    new_row = history.get(args.scan_b)
    if not old_row or not new_row:
        print("  Scan ID not found.")
        sys.exit(1)
    diff = diff_reports(json.loads(old_row["report_json"]), json.loads(new_row["report_json"]))
    banner()
    print(f"  {dim('Comparing')}  #{args.scan_a} → #{args.scan_b}")
    separator()
    render_diff(diff)


def cmd_export(args):
    history = ScanHistory(args.db)
    out = args.output or f"surface_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{args.format}"
    if args.format == "csv":
        path = export_history_csv(history, out, args.target)
    else:
        path = export_history_json(history, out, args.target)
    print(f"  {teal('Exported')}  {path}")


def cmd_version():
    banner()
    print(f"  {dim('Version')}  {white(__version__)}")
    print(f"  {dim('Author')}   {white(__author__)}")
    print(f"  {dim('Repo')}     {white('https://github.com/hassanazeem2/surface')}")
    try:
        import openosint
        print(f"  {dim('OpenOSINT')} {white(getattr(openosint, '__version__', 'installed'))}")
    except ImportError:
        print(f"  {dim('OpenOSINT')} {teal('not installed')}")
    print()


MENU = """
  1)  Domain recon          6)  Full investigation
  2)  Email audit           7)  Attack surface map
  3)  Username trace        8)  Organization sweep
  4)  IP lookup             9)  Batch scan
  5)  Phone lookup         10)  Triage ranking
  0)  Exit
"""


def interactive_menu() -> tuple[str, str] | None:
    banner()
    print(MENU)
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
    if choice == "10":
        path = input("  Targets file: ").strip()
        return ("triage", path) if path else interactive_menu()
    if choice not in mapping:
        return interactive_menu()
    target = input("  Target: ").strip()
    return (mapping[choice], target) if target else interactive_menu()


def add_scan_flags(p):
    p.add_argument("--profile", default="standard", choices=list(PROFILES.keys()))
    p.add_argument("--save", action="store_true")
    p.add_argument("--markdown", action="store_true")
    p.add_argument("--html", action="store_true")
    p.add_argument("--graph", action="store_true")
    p.add_argument("--export-graph", choices=["mermaid", "graphml", "json"], default=None,
                   help="Export correlation graph to separate file")
    p.add_argument("--json", action="store_true", dest="json_out")
    p.add_argument("--outdir", default=".")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--db", default=None)
    p.add_argument("--no-history", action="store_true")
    p.add_argument("--parallel", type=int, default=1, help="Parallel workers for batch/triage")


async def main():
    if len(sys.argv) == 1:
        picked = interactive_menu()
        if picked is None:
            return
        sys.argv.extend(list(picked))

    parser = argparse.ArgumentParser(prog="surface", description="SURFACE — Attack Surface Intelligence Tool")
    sub = parser.add_subparsers(dest="command")
    scan_modes = ["domain", "email", "username", "ip", "phone", "full", "map", "org", "batch", "triage"]

    for mode in scan_modes:
        p = sub.add_parser(mode, help=f"Run {mode} scan")
        if mode in ("batch", "triage"):
            p.add_argument("target", help="Path to targets file")
            p.add_argument("--scan", default="auto",
                           choices=["auto"] + [m for m in scan_modes if m not in ("batch", "triage")])
        else:
            p.add_argument("target", help="Investigation target")
        add_scan_flags(p)

    wp = sub.add_parser("watch", help="Continuous monitoring with diff alerts")
    wp.add_argument("target")
    wp.add_argument("--mode", default="domain")
    wp.add_argument("--interval", default="6h")
    wp.add_argument("--profile", default="quick", choices=list(PROFILES.keys()))
    wp.add_argument("--runs", type=int, default=None)
    wp.add_argument("--outdir", default=".")
    wp.add_argument("--db", default=None)

    hp = sub.add_parser("history", help="List scan history")
    hp.add_argument("--target", default=None)
    hp.add_argument("--limit", type=int, default=20)
    hp.add_argument("--db", default=None)

    dp = sub.add_parser("diff", help="Compare two scans")
    dp.add_argument("scan_a", type=int)
    dp.add_argument("scan_b", type=int)
    dp.add_argument("--db", default=None)

    ep = sub.add_parser("export", help="Export history to CSV or JSON")
    ep.add_argument("--format", choices=["csv", "json"], default="csv")
    ep.add_argument("--output", default=None)
    ep.add_argument("--target", default=None)
    ep.add_argument("--db", default=None)

    sub.add_parser("version", help="Show version info")

    parser.add_argument("mode", nargs="?", default=None, choices=scan_modes + ["watch", "history", "diff", "export", "version"])
    parser.add_argument("target", nargs="?", default=None)
    add_scan_flags(parser)

    args = parser.parse_args()

    cfg = load_config()
    apply_config_defaults(args, cfg)

    if args.no_color:
        disable_colors()

    if args.command == "version" or args.mode == "version":
        cmd_version()
        return
    if args.command == "history":
        cmd_history(args)
        return
    if args.command == "diff":
        cmd_diff(args)
        return
    if args.command == "export":
        cmd_export(args)
        return
    if args.command == "watch":
        await watch_target(args.target, args.mode, args.interval, args.profile, args.db, args.outdir, args.runs)
        return

    mode = args.command or args.mode
    target = getattr(args, "target", None)
    if not mode or not target:
        parser.print_help()
        return

    if mode == "batch":
        results = await scan_batch(target, args.scan, args.outdir, args.quiet or args.json_out,
                                   args.profile, getattr(args, "parallel", 1))
        if args.json_out:
            print(json.dumps(results, indent=2, default=str))
        return

    if mode == "triage":
        targets = load_targets(target)
        results = await run_triage(targets, args.scan, args.profile,
                                   getattr(args, "parallel", 1), args.quiet or args.json_out)
        if args.save or args.json_out:
            Path(args.outdir).mkdir(parents=True, exist_ok=True)
            out = Path(args.outdir) / f"surface_triage_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            payload = [{"target": r["target"], "mode": r["mode"], "risk_score": r["risk_score"],
                        "risk_grade": r["risk_grade"], "elapsed": r["elapsed"]} for r in results]
            out.write_text(json.dumps(payload, indent=2))
            if not args.json_out:
                print(f"  {teal('Triage JSON')}  {dim(str(out))}")
        if args.json_out:
            print(json.dumps([{"target": r["target"], "risk_score": r["risk_score"],
                               "risk_grade": r["risk_grade"]} for r in results], indent=2))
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

    report.set_risk(risk)
    report.set_elapsed(time.monotonic() - t_start)

    history = ScanHistory(args.db)
    prev = history.latest_for_target(target)
    if prev and not args.no_history:
        diff = diff_reports(json.loads(prev["report_json"]), report.data)
        if diff.get("added") or diff.get("removed") or diff.get("risk_delta"):
            report.set_diff(diff)
            if not args.json_out:
                render_diff(diff)

    want_graph = args.graph or mode == "map" or profile.name == "deep"
    graph_obj = None
    if want_graph and mode != "map":
        graph_obj = build_graph(target, report.data["sections"])
        report.set_graph(graph_obj.to_dict(), graph_obj.to_mermaid())
        if not args.json_out:
            from surface.ui import section
            section("CORRELATION GRAPH")
            print(f"\n  {white(graph_summary(graph_obj))}\n")

    if not args.json_out:
        risk.render()
        separator()
        print(f"\n  {dim('Scan completed in')} {white(str(report.data.get('elapsed_seconds', 0)) + 's')}\n")

    want_html = args.html or mode == "map"
    if want_html and not report.data.get("graph"):
        graph_obj = build_graph(target, report.data["sections"])
        report.set_graph(graph_obj.to_dict(), graph_obj.to_mermaid())

    if args.save or args.markdown or want_html:
        Path(args.outdir).mkdir(parents=True, exist_ok=True)
        if args.save or want_html:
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
        if getattr(args, "export_graph", None) and report.data.get("graph"):
            gpath = export_graph(report.data["graph"], args.export_graph, args.outdir, target)
            if not args.json_out:
                print(f"  {teal('Graph')}  {dim(gpath)} ({args.export_graph})")

    if not args.no_history:
        scan_id = history.save(report.data)
        if not args.json_out and (args.save or args.markdown or want_html):
            print(f"  {teal('History')}  scan #{scan_id} → {dim(str(history.db_path))}")

    if not args.json_out and (args.save or args.markdown or want_html):
        print()

    if args.json_out:
        print(report.to_json())
