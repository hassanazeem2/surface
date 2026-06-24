#!/usr/bin/env python3
"""
SURFACE — Attack Surface Intelligence Tool
Powered by OpenOSINT | Built by Hassan Azeem

Usage:
    python surface.py                          Interactive menu
    python surface.py domain <target>          Full domain recon
    python surface.py email <target>           Email exposure audit
    python surface.py username <target>      Username footprint trace
    python surface.py ip <target>              IP intelligence
    python surface.py phone <target>           Phone number lookup
    python surface.py full <target>            All-in-one investigation
    python surface.py map <target>             Full recon + correlation graph + HTML
    python surface.py batch <file>             Scan multiple targets
    python surface.py --help
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import socket
import sys
import time
from datetime import datetime
from pathlib import Path

# ── OpenOSINT tool imports ─────────────────────────────────────────────────
from openosint.tools.search_whois import run_whois_osint
from openosint.tools.search_domain import run_domain_osint
from openosint.tools.search_ip import run_ip_osint
from openosint.tools.search_dns import run_dns_osint
from openosint.tools.search_breach import run_breach_osint
from openosint.tools.search_email import run_email_osint
from openosint.tools.search_username import run_username_osint
from openosint.tools.search_paste import run_paste_osint
from openosint.tools.search_github import run_github_osint
from openosint.tools.search_phone import run_phone_osint
from openosint.tools.search_shodan import run_shodan_osint
from openosint.tools.search_abuseipdb import run_abuseipdb_osint
from openosint.tools.generate_dorks import run_dork_osint

from graph import build_graph, graph_summary
from report_html import save_html

VERSION = "2.0.0"
_EMAIL_FIND_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ── Terminal colors (no deps) ──────────────────────────────────────────────
class C:
    RED = "\033[38;2;220;60;60m"
    TEAL = "\033[38;2;0;200;180m"
    DIM = "\033[38;2;100;110;120m"
    WHITE = "\033[38;2;230;235;240m"
    YELLOW = "\033[38;2;220;180;60m"
    ORANGE = "\033[38;2;220;120;50m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def teal(s):
    return f"{C.TEAL}{s}{C.RESET}"


def red(s):
    return f"{C.RED}{s}{C.RESET}"


def dim(s):
    return f"{C.DIM}{s}{C.RESET}"


def white(s):
    return f"{C.WHITE}{s}{C.RESET}"


def yellow(s):
    return f"{C.YELLOW}{s}{C.RESET}"


def orange(s):
    return f"{C.ORANGE}{s}{C.RESET}"


def bold(s):
    return f"{C.BOLD}{s}{C.RESET}"


BANNER = f"""
{C.TEAL}
  ███████╗██╗   ██╗██████╗ ███████╗ █████╗  ██████╗███████╗
  ██╔════╝██║   ██║██╔══██╗██╔════╝██╔══██╗██╔════╝██╔════╝
  ███████╗██║   ██║██████╔╝█████╗  ███████║██║     █████╗
  ╚════██║██║   ██║██╔══██╗██╔══╝  ██╔══██║██║     ██╔══╝
  ███████║╚██████╔╝██║  ██║██║     ██║  ██║╚██████╗███████╗
  ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝ ╚═════╝╚══════╝
{C.RESET}{C.DIM}  Attack Surface Intelligence Tool  ·  github.com/hassanazeem2
  Powered by OpenOSINT  ·  v{VERSION}{C.RESET}
"""


# ── Output helpers ─────────────────────────────────────────────────────────
def banner():
    print(BANNER)


def section(title: str):
    width = 60
    print(f"\n{C.TEAL}┌{'─' * (width - 2)}┐{C.RESET}")
    pad = (width - 2 - len(title)) // 2
    print(
        f"{C.TEAL}│{' ' * pad}{C.BOLD}{title}{C.RESET}"
        f"{C.TEAL}{' ' * (width - 2 - pad - len(title))}│{C.RESET}"
    )
    print(f"{C.TEAL}└{'─' * (width - 2)}┘{C.RESET}")


def task(label: str):
    print(f"  {C.TEAL}▸{C.RESET} {C.DIM}{label}...{C.RESET}", end="", flush=True)


def done(elapsed: float):
    print(f"  {C.DIM}[{elapsed:.1f}s]{C.RESET} {teal('✓')}")


def fail(msg: str = ""):
    print(f"  {red('✗')} {dim(msg)}")


def skip_api(label: str, env_var: str, hint: str = ""):
    print(f"\n  {yellow('!')} {dim(f'{env_var} not set — skipping {label}')}")
    if hint:
        print(f"  {dim(f'  {hint}')}")


def result_block(text: str):
    if not text or "error" in text.lower()[:20]:
        print(f"  {dim(text.strip()[:200] if text else 'No results')}")
        return
    for line in text.strip().splitlines():
        if line.strip():
            if line.strip().startswith("[+]"):
                print(f"  {C.TEAL}{line}{C.RESET}")
            else:
                print(f"  {dim(line)}")


def separator():
    print(f"\n  {C.DIM}{'─' * 56}{C.RESET}")


async def run_timed(label: str, coro) -> str:
    task(label)
    t0 = time.monotonic()
    result = await coro
    done(time.monotonic() - t0)
    return result


# ── Risk scoring ───────────────────────────────────────────────────────────
class RiskScore:
    def __init__(self):
        self.score = 0
        self.findings: list[str] = []

    def add(self, points: int, reason: str):
        self.score += points
        self.findings.append(f"  +{points:>3}  {reason}")

    def grade(self) -> tuple[str, str, str]:
        if self.score >= 80:
            return "CRITICAL", "Severe public exposure detected", "critical"
        if self.score >= 50:
            return "HIGH", "Significant attack surface found", "high"
        if self.score >= 25:
            return "MEDIUM", "Moderate exposure — review recommended", "medium"
        return "LOW", "Minimal public exposure", "low"

    def render(self):
        grade, summary, _ = self.grade()
        styled = {
            "CRITICAL": red("CRITICAL"),
            "HIGH": orange("HIGH"),
            "MEDIUM": yellow("MEDIUM"),
            "LOW": teal("LOW"),
        }[grade]
        section("RISK SUMMARY")
        print(f"\n  {bold('Score')}  {self.score}/100+")
        print(f"  {bold('Grade')}  {styled}")
        print(f"  {bold('Note')}   {dim(summary)}\n")
        if self.findings:
            print(f"  {dim('Breakdown:')}")
            for f in self.findings:
                print(f"  {C.DIM}{f}{C.RESET}")

    def to_dict(self) -> dict:
        grade, summary, level = self.grade()
        return {
            "score": self.score,
            "grade": grade,
            "level": level,
            "summary": summary,
            "findings": [f.strip() for f in self.findings],
        }


# ── Report writer ──────────────────────────────────────────────────────────
class Report:
    def __init__(self, target: str, mode: str):
        self.target = target
        self.mode = mode
        self.ts = datetime.now().isoformat()
        self.elapsed: float | None = None
        self.data: dict = {
            "target": target,
            "mode": mode,
            "timestamp": self.ts,
            "version": VERSION,
            "sections": {},
            "risk": None,
            "graph": None,
        }

    def add(self, key: str, value: str):
        self.data["sections"][key] = value

    def set_risk(self, risk: RiskScore):
        self.data["risk"] = risk.to_dict()

    def set_elapsed(self, seconds: float):
        self.elapsed = seconds
        self.data["elapsed_seconds"] = round(seconds, 1)

    def set_graph(self, graph_dict: dict, mermaid: str = ""):
        self.data["graph"] = graph_dict
        self.data["graph_mermaid"] = mermaid

    def to_json(self) -> str:
        return json.dumps(self.data, indent=2, default=str)

    def save(self, outdir: str = ".") -> str:
        safe = self.target.replace("@", "_at_").replace(".", "_").replace("/", "_")
        fname = f"surface_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        fpath = Path(outdir) / fname
        with open(fpath, "w") as f:
            f.write(self.to_json())
        return str(fpath)

    def save_markdown(self, outdir: str = ".") -> str:
        safe = self.target.replace("@", "_at_").replace(".", "_").replace("/", "_")
        fname = f"surface_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        fpath = Path(outdir) / fname
        lines = [
            f"# SURFACE Report — `{self.target}`",
            f"**Mode:** {self.mode}  |  **Generated:** {self.ts}  |  **v{VERSION}**",
            "",
        ]
        if self.data.get("risk"):
            r = self.data["risk"]
            lines += [
                f"**Risk:** {r['grade']} ({r['score']}/100+) — {r['summary']}",
                "",
            ]
        for section_name, content in self.data["sections"].items():
            lines += [f"## {section_name}", "```", content.strip(), "```", ""]
        if self.data.get("graph_mermaid"):
            lines += ["## Entity Graph", "```mermaid", self.data["graph_mermaid"], "```", ""]
        with open(fpath, "w") as f:
            f.write("\n".join(lines))
        return str(fpath)


# ── Target detection ───────────────────────────────────────────────────────
def detect_target_type(target: str) -> str:
    t = target.strip()
    if _EMAIL_RE.match(t):
        return "email"
    if _IP_RE.match(t):
        return "ip"
    if t.startswith("+") or (t.replace("-", "").replace(" ", "").isdigit() and len(t) >= 7):
        return "phone"
    if any(c in t for c in [".", "/"]):
        return "domain"
    return "username"


async def enrich_ip(ip: str, report: Report, risk: RiskScore, prefix: str = ""):
    """Optional Shodan + AbuseIPDB when API keys are set."""
    key = f"{prefix}shodan" if prefix else "shodan"
    if os.environ.get("SHODAN_API_KEY"):
        shodan = await run_timed(f"Shodan host scan ({ip})", run_shodan_osint(ip))
        result_block(shodan)
        report.add(key, shodan)
        if "vulnerabilit" in shodan.lower() and "[+]" in shodan:
            risk.add(25, f"Shodan reports vulnerabilities on {ip}")
        port_count = shodan.lower().count("open ports")
        if "open ports" in shodan.lower() and len(shodan) > 200:
            risk.add(10, f"Multiple open ports exposed on {ip}")
    else:
        skip_api("Shodan scan", "SHODAN_API_KEY", "https://account.shodan.io/")

    abkey = f"{prefix}abuseipdb" if prefix else "abuseipdb"
    if os.environ.get("ABUSEIPDB_API_KEY"):
        abuse = await run_timed(f"AbuseIPDB reputation ({ip})", run_abuseipdb_osint(ip))
        result_block(abuse)
        report.add(abkey, abuse)
        if "confidence" in abuse.lower():
            for line in abuse.splitlines():
                if "confidence" in line.lower() and "[+]" in line:
                    nums = re.findall(r"\d+", line)
                    if nums and int(nums[0]) >= 50:
                        risk.add(20, f"High abuse confidence score on {ip}")
    else:
        skip_api("AbuseIPDB check", "ABUSEIPDB_API_KEY", "https://www.abuseipdb.com/account/api")


# ── Scan modules ───────────────────────────────────────────────────────────
async def scan_domain_surface(domain: str, report: Report, risk: RiskScore):
    section(f"DOMAIN RECON  ·  {domain}")

    whois = await run_timed("WHOIS registration lookup", run_whois_osint(domain))
    result_block(whois)
    report.add("whois", whois)

    dns = await run_timed("DNS records + email security (SPF/DMARC/DKIM)", run_dns_osint(domain))
    result_block(dns)
    report.add("dns", dns)

    if "misconfiguration" in dns.lower() or "missing" in dns.lower():
        risk.add(20, "DNS email security misconfiguration detected (SPF/DMARC/DKIM)")
    if "+all" in dns:
        risk.add(15, "Permissive SPF policy (+all) — any host can send as this domain")

    subs = await run_timed("Subdomain enumeration (Sublist3r)", run_domain_osint(domain))
    result_block(subs)
    report.add("subdomains", subs)

    sub_count = subs.count("[+]")
    if sub_count > 10:
        risk.add(15, f"Large subdomain footprint ({sub_count} found) — wider attack surface")
    elif sub_count > 3:
        risk.add(8, f"Multiple subdomains discovered ({sub_count})")

    try:
        ip = socket.gethostbyname(domain)
        ip_intel = await run_timed("Resolving apex IP + geolocation", run_ip_osint(ip))
        result_block(ip_intel)
        report.add("ip_intel", ip_intel)
        await enrich_ip(ip, report, risk)
    except OSError:
        fail("Could not resolve domain IP")

    dorks = await run_timed("Generating Google dork URLs", run_dork_osint(domain))
    result_block(dorks)
    report.add("dorks", dorks)


async def scan_email_surface(email: str, report: Report, risk: RiskScore):
    section(f"EMAIL AUDIT  ·  {email}")

    accounts = await run_timed(
        "Account enumeration across 50+ platforms (Holehe)", run_email_osint(email)
    )
    result_block(accounts)
    report.add("email_accounts", accounts)

    account_count = accounts.count("[+]")
    if account_count > 15:
        risk.add(20, f"High account footprint ({account_count} services linked to email)")
    elif account_count > 5:
        risk.add(10, f"Moderate account footprint ({account_count} services)")

    if os.environ.get("HIBP_API_KEY"):
        breaches = await run_timed("Data breach check (HaveIBeenPwned)", run_breach_osint(email))
        result_block(breaches)
        report.add("breaches", breaches)
        breach_count = breaches.count("[+]")
        if breach_count > 3:
            risk.add(30, f"Found in {breach_count} known data breaches")
        elif breach_count > 0:
            risk.add(15, f"Found in {breach_count} data breach(es)")
    else:
        skip_api("breach check", "HIBP_API_KEY", "https://haveibeenpwned.com/API/Key")

    pastes = await run_timed("Paste dump search (Pastebin / psbdmp.ws)", run_paste_osint(email))
    result_block(pastes)
    report.add("pastes", pastes)

    paste_count = pastes.count("[+]")
    if paste_count > 0:
        risk.add(20, f"Email appears in {paste_count} paste dump(s)")

    dorks = await run_timed("Generating Google dork URLs", run_dork_osint(email))
    result_block(dorks)
    report.add("dorks", dorks)


async def scan_username_surface(username: str, report: Report, risk: RiskScore):
    section(f"USERNAME TRACE  ·  {username}")

    platforms = await run_timed(
        "Platform scan across 300+ sites (Sherlock)", run_username_osint(username)
    )
    result_block(platforms)
    report.add("platforms", platforms)

    platform_count = platforms.count("[+]")
    if platform_count > 20:
        risk.add(20, f"Very high username footprint ({platform_count} platforms)")
    elif platform_count > 8:
        risk.add(10, f"Moderate username footprint ({platform_count} platforms)")

    gh = await run_timed("GitHub deep scan (repos, emails, activity)", run_github_osint(username))
    result_block(gh)
    report.add("github", gh)

    if "email" in gh.lower() and "[+]" in gh:
        risk.add(10, "GitHub activity exposes associated email address(es)")

    pastes = await run_timed("Paste dump search", run_paste_osint(username))
    result_block(pastes)
    report.add("pastes", pastes)

    paste_count = pastes.count("[+]")
    if paste_count > 0:
        risk.add(15, f"Username appears in {paste_count} paste dump(s)")

    dorks = await run_timed("Generating Google dork URLs", run_dork_osint(username))
    result_block(dorks)
    report.add("dorks", dorks)


async def scan_ip_surface(ip: str, report: Report, risk: RiskScore):
    section(f"IP INTEL  ·  {ip}")

    ip_intel = await run_timed("Geolocation + ASN lookup (ipinfo)", run_ip_osint(ip))
    result_block(ip_intel)
    report.add("ip_intel", ip_intel)

    await enrich_ip(ip, report, risk)

    dorks = await run_timed("Generating Google dork URLs", run_dork_osint(ip))
    result_block(dorks)
    report.add("dorks", dorks)


async def scan_phone_surface(phone: str, report: Report, risk: RiskScore):
    section(f"PHONE LOOKUP  ·  {phone}")

    intel = await run_timed("Phone intelligence (phoneinfoga)", run_phone_osint(phone))
    result_block(intel)
    report.add("phone", intel)

    if "carrier" in intel.lower() or "country" in intel.lower():
        risk.add(5, "Phone number resolves to public carrier/location data")

    dorks = await run_timed("Generating Google dork URLs", run_dork_osint(phone))
    result_block(dorks)
    report.add("dorks", dorks)


def _collect_emails(report: Report) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for content in report.data["sections"].values():
        for email in _EMAIL_FIND_RE.findall(content):
            low = email.lower()
            if low not in seen and "noreply" not in low:
                seen.add(low)
                ordered.append(email)
    return ordered


async def _pivot_emails(emails: list[str], report: Report, risk: RiskScore, limit: int = 3):
    pivoted = 0
    for email in emails:
        if pivoted >= limit:
            break
        prefix = f"pivot_{email.replace('@', '_at_')}_"
        if any(k.startswith(prefix) for k in report.data["sections"]):
            continue
        separator()
        print(f"\n  {teal('►')} {bold('Pivoting to email:')} {email}")
        section(f"EMAIL PIVOT  ·  {email}")
        accounts = await run_timed(
            f"Account enumeration ({email})", run_email_osint(email)
        )
        result_block(accounts)
        report.add(f"{prefix}accounts", accounts)
        if os.environ.get("HIBP_API_KEY"):
            breaches = await run_timed(f"Breach check ({email})", run_breach_osint(email))
            result_block(breaches)
            report.add(f"{prefix}breaches", breaches)
            breach_count = breaches.count("[+]")
            if breach_count > 0:
                risk.add(15, f"Pivot email {email} found in {breach_count} breach(es)")
        pivoted += 1


async def scan_full(target: str, report: Report, risk: RiskScore):
    kind = detect_target_type(target)
    if kind == "email":
        await scan_email_surface(target, report, risk)
    elif kind == "ip":
        await scan_ip_surface(target, report, risk)
    elif kind == "phone":
        await scan_phone_surface(target, report, risk)
    elif kind == "domain":
        await scan_domain_surface(target, report, risk)
        emails_found = _collect_emails(report)
        if emails_found:
            separator()
            print(f"\n  {teal('►')} {bold('Pivoting to WHOIS email:')} {emails_found[0]}")
            await scan_email_surface(emails_found[0], report, risk)
    else:
        await scan_username_surface(target, report, risk)


async def scan_map(target: str, report: Report, risk: RiskScore):
    """Full investigation with multi-email pivots, then build correlation graph."""
    section(f"ATTACK SURFACE MAP  ·  {target}")
    await scan_full(target, report, risk)

    all_emails = _collect_emails(report)
    already = {target.lower()} if "@" in target else set()
    extra = [e for e in all_emails if e.lower() not in already]
    if extra:
        await _pivot_emails(extra, report, risk, limit=2)

    graph = build_graph(target, report.data["sections"])
    report.set_graph(graph.to_dict(), graph.to_mermaid())

    section("CORRELATION GRAPH")
    print(f"\n  {white(graph_summary(graph))}")
    by_type: dict[str, int] = {}
    for node in graph.to_dict()["nodes"]:
        by_type[node["type"]] = by_type.get(node["type"], 0) + 1
    if by_type:
        print(f"  {dim('Entities:')} {dim(', '.join(f'{v} {k}' for k, v in sorted(by_type.items())))}")
    print(f"  {dim('Relationships:')} {white(str(len(graph.to_dict()['links'])))}\n")


SCAN_DISPATCH = {
    "domain": scan_domain_surface,
    "email": scan_email_surface,
    "username": scan_username_surface,
    "ip": scan_ip_surface,
    "phone": scan_phone_surface,
    "full": scan_full,
    "map": scan_map,
}


async def run_scan(mode: str, target: str, report: Report, risk: RiskScore):
    fn = SCAN_DISPATCH[mode]
    await fn(target, report, risk)


# ── Batch scanning ─────────────────────────────────────────────────────────
def load_targets(path: str) -> list[str]:
    lines = Path(path).read_text().splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


async def scan_batch(file_path: str, scan_mode: str, outdir: str, quiet: bool):
    targets = load_targets(file_path)
    if not targets:
        print(f"  {red('No targets found in')} {file_path}")
        sys.exit(1)

    if not quiet:
        banner()
    print(f"  {dim('Batch file')}  {white(file_path)}")
    print(f"  {dim('Targets')}    {white(str(len(targets)))}")
    print(f"  {dim('Scan mode')}  {teal(scan_mode.upper())}")
    separator()

    results = []
    for i, target in enumerate(targets, 1):
        mode = scan_mode if scan_mode != "auto" else detect_target_type(target)
        if not quiet:
            print(f"\n  {bold(f'[{i}/{len(targets)}]')} {white(target)} {dim(f'({mode})')}")
            separator()

        report = Report(target, mode)
        risk = RiskScore()
        t0 = time.monotonic()
        try:
            await run_scan(mode, target, report, risk)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            report.add("error", str(exc))
            if not quiet:
                fail(str(exc))

        elapsed = time.monotonic() - t0
        report.set_risk(risk)
        report.set_elapsed(elapsed)
        if not quiet:
            risk.render()
            print(f"\n  {dim('Done in')} {white(f'{elapsed:.1f}s')}")

        Path(outdir).mkdir(parents=True, exist_ok=True)
        jpath = report.save(outdir)
        if not quiet:
            print(f"  {teal('JSON')}  {dim(jpath)}")
        results.append(report.data)

    summary_path = Path(outdir) / f"surface_batch_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    summary_path.write_text(json.dumps(results, indent=2, default=str))
    if not quiet:
        separator()
        print(f"\n  {dim('Batch summary')}  {white(str(summary_path))}\n")
    return results


# ── Interactive menu ───────────────────────────────────────────────────────
MENU = """
  {teal}1){reset}  Domain recon
  {teal}2){reset}  Email audit
  {teal}3){reset}  Username trace
  {teal}4){reset}  IP lookup
  {teal}5){reset}  Phone lookup
  {teal}6){reset}  Full investigation (auto-detect)
  {teal}7){reset}  Attack surface map (graph + HTML)
  {teal}8){reset}  Batch scan from file
  {teal}0){reset}  Exit
"""


def interactive_menu() -> tuple[str, str] | None:
    banner()
    print(MENU.format(teal=C.TEAL, reset=C.RESET))
    choice = input(f"  {C.TEAL}>{C.RESET} ").strip()

    mapping = {
        "1": "domain",
        "2": "email",
        "3": "username",
        "4": "ip",
        "5": "phone",
        "6": "full",
        "7": "map",
    }
    if choice == "0":
        return None
    if choice == "8":
        path = input(f"  {dim('Targets file:')} ").strip()
        if not path:
            print(f"  {red('No file given.')}")
            return interactive_menu()
        return "batch", path
    if choice not in mapping:
        print(f"  {red('Invalid choice.')}")
        return interactive_menu()

    mode = mapping[choice]
    target = input(f"  {dim('Target:')} ").strip()
    if not target:
        print(f"  {red('No target given.')}")
        return interactive_menu()
    return mode, target


# ── Entry point ────────────────────────────────────────────────────────────
async def main():
    if len(sys.argv) == 1:
        picked = interactive_menu()
        if picked is None:
            return
        mode, target = picked
        sys.argv.extend([mode, target])

    parser = argparse.ArgumentParser(
        prog="surface",
        description="SURFACE — Attack Surface Intelligence Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modes:
  domain     WHOIS, DNS, subdomains, IP, optional Shodan/AbuseIPDB, dorks
  email      Holehe, HIBP, pastes, dorks
  username   Sherlock, GitHub, pastes, dorks
  ip         ipinfo, optional Shodan/AbuseIPDB, dorks
  phone      phoneinfoga, dorks
  full       Auto-detect target type + pivot on WHOIS emails
  map        Full recon + multi-email pivots + correlation graph + HTML
  batch      Scan every target in a file (one JSON report each)

Environment variables:
  HIBP_API_KEY        HaveIBeenPwned (breach checks)
  IPINFO_TOKEN        ipinfo.io (higher rate limits)
  GITHUB_TOKEN        GitHub API (higher rate limits)
  SHODAN_API_KEY      Shodan host intelligence
  ABUSEIPDB_API_KEY   IP abuse reputation

Examples:
  python surface.py
  python surface.py domain example.com
  python surface.py ip 8.8.8.8 --save
  python surface.py batch targets.txt --scan auto --outdir ./reports/
  python surface.py map company.com
  python surface.py full company.com --html --save
        """,
    )

    parser.add_argument(
        "mode",
        choices=["domain", "email", "username", "ip", "phone", "full", "map", "batch"],
        help="Scan mode (omit for interactive menu)",
    )
    parser.add_argument("target", help="Target to investigate, or file path for batch mode")
    parser.add_argument("--scan", default="auto",
                        choices=["auto", "domain", "email", "username", "ip", "phone", "full", "map"],
                        help="Per-target scan mode for batch (default: auto-detect)")
    parser.add_argument("--save", action="store_true", help="Save results to JSON report")
    parser.add_argument("--markdown", action="store_true", help="Also save Markdown (implies --save)")
    parser.add_argument("--html", action="store_true",
                        help="Save interactive HTML report with entity graph")
    parser.add_argument("--graph", action="store_true",
                        help="Build correlation graph (auto-enabled for map mode)")
    parser.add_argument("--json", action="store_true", dest="json_out",
                        help="Print structured JSON to stdout")
    parser.add_argument("--outdir", default=".", metavar="DIR", help="Report output directory")
    parser.add_argument("--quiet", action="store_true", help="Suppress banner and scan header")
    parser.add_argument("--no-color", action="store_true", help="Disable terminal colors")

    args = parser.parse_args()

    if args.no_color:
        for attr in dir(C):
            if not attr.startswith("_"):
                setattr(C, attr, "")

    if args.mode == "batch":
        results = await scan_batch(args.target, args.scan, args.outdir, args.quiet or args.json_out)
        if args.json_out:
            print(json.dumps(results, indent=2, default=str))
        return

    if not args.quiet and not args.json_out:
        banner()

    if not args.json_out:
        print(f"  {dim('Target')}  {white(args.target)}")
        print(f"  {dim('Mode')}    {teal(args.mode.upper())}")
        print(f"  {dim('Time')}    {dim(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
        separator()

    report = Report(args.target, args.mode)
    risk = RiskScore()
    t_start = time.monotonic()

    try:
        await run_scan(args.mode, args.target, report, risk)
    except KeyboardInterrupt:
        print(f"\n\n  {red('Interrupted.')} {dim('Partial results saved if --save was set.')}")
        sys.exit(130)

    elapsed = time.monotonic() - t_start
    report.set_risk(risk)
    report.set_elapsed(elapsed)

    want_graph = args.graph or args.mode == "map"
    if want_graph and args.mode != "map":
        graph = build_graph(args.target, report.data["sections"])
        report.set_graph(graph.to_dict(), graph.to_mermaid())
        if not args.json_out:
            section("CORRELATION GRAPH")
            print(f"\n  {white(graph_summary(graph))}\n")

    if not args.json_out:
        risk.render()
        separator()
        print(f"\n  {dim('Scan completed in')} {white(f'{elapsed:.1f}s')}\n")

    want_html = args.html or args.mode == "map"
    if want_html:
        if not report.data.get("graph"):
            graph = build_graph(args.target, report.data["sections"])
            report.set_graph(graph.to_dict(), graph.to_mermaid())
        Path(args.outdir).mkdir(parents=True, exist_ok=True)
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
            hpath = save_html(
                report.data,
                report.data["graph"],
                report.data.get("graph_mermaid", ""),
                args.outdir,
            )
            if not args.json_out:
                print(f"  {teal('HTML')}  {dim(hpath)}")
        if not args.json_out:
            print()

    if args.json_out:
        print(report.to_json())


if __name__ == "__main__":
    asyncio.run(main())
