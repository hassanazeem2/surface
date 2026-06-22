#!/usr/bin/env python3
"""
SURFACE — Attack Surface Intelligence Tool
Powered by OpenOSINT | Built by Hassan Azeem

Usage:
    python surface.py domain <target>     Full domain recon
    python surface.py email <target>      Email exposure audit
    python surface.py username <target>   Username footprint trace
    python surface.py full <target>       All-in-one investigation
    python surface.py --help
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

# ── OpenOSINT tool imports ─────────────────────────────────────────────────
from openosint.tools.search_whois   import run_whois_osint
from openosint.tools.search_domain  import run_domain_osint
from openosint.tools.search_ip      import run_ip_osint
from openosint.tools.search_dns     import run_dns_osint
from openosint.tools.search_breach  import run_breach_osint
from openosint.tools.search_email   import run_email_osint
from openosint.tools.search_username import run_username_osint
from openosint.tools.search_paste   import run_paste_osint
from openosint.tools.search_github  import run_github_osint
from openosint.tools.generate_dorks import run_dork_osint


# ── Terminal colors (no deps) ──────────────────────────────────────────────
class C:
    RED    = "\033[38;2;220;60;60m"
    TEAL   = "\033[38;2;0;200;180m"
    DIM    = "\033[38;2;100;110;120m"
    WHITE  = "\033[38;2;230;235;240m"
    YELLOW = "\033[38;2;220;180;60m"
    ORANGE = "\033[38;2;220;120;50m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

def teal(s):    return f"{C.TEAL}{s}{C.RESET}"
def red(s):     return f"{C.RED}{s}{C.RESET}"
def dim(s):     return f"{C.DIM}{s}{C.RESET}"
def white(s):   return f"{C.WHITE}{s}{C.RESET}"
def yellow(s):  return f"{C.YELLOW}{s}{C.RESET}"
def orange(s):  return f"{C.ORANGE}{s}{C.RESET}"
def bold(s):    return f"{C.BOLD}{s}{C.RESET}"


# ── ASCII Banner ───────────────────────────────────────────────────────────
BANNER = f"""
{C.TEAL}
  ███████╗██╗   ██╗██████╗ ███████╗ █████╗  ██████╗███████╗
  ██╔════╝██║   ██║██╔══██╗██╔════╝██╔══██╗██╔════╝██╔════╝
  ███████╗██║   ██║██████╔╝█████╗  ███████║██║     █████╗
  ╚════██║██║   ██║██╔══██╗██╔══╝  ██╔══██║██║     ██╔══╝
  ███████║╚██████╔╝██║  ██║██║     ██║  ██║╚██████╗███████╗
  ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝ ╚═════╝╚══════╝
{C.RESET}{C.DIM}  Attack Surface Intelligence Tool  ·  github.com/hassanazeem2
  Powered by OpenOSINT  ·  v1.0.0{C.RESET}
"""


# ── Output helpers ─────────────────────────────────────────────────────────
def banner():
    print(BANNER)

def section(title: str):
    width = 60
    print(f"\n{C.TEAL}┌{'─' * (width - 2)}┐{C.RESET}")
    pad = (width - 2 - len(title)) // 2
    print(f"{C.TEAL}│{' ' * pad}{C.BOLD}{title}{C.RESET}{C.TEAL}{' ' * (width - 2 - pad - len(title))}│{C.RESET}")
    print(f"{C.TEAL}└{'─' * (width - 2)}┘{C.RESET}")

def task(label: str):
    print(f"  {C.TEAL}▸{C.RESET} {C.DIM}{label}...{C.RESET}", end="", flush=True)

def done(elapsed: float):
    print(f"  {C.DIM}[{elapsed:.1f}s]{C.RESET} {teal('✓')}")

def fail(msg: str = ""):
    print(f"  {red('✗')} {dim(msg)}")

def result_block(text: str):
    """Print tool output indented and dimly."""
    if not text or "error" in text.lower()[:20]:
        print(f"  {dim(text.strip()[:200] if text else 'No results')}")
        return
    for line in text.strip().splitlines():
        if line.strip():
            # Highlight [+] lines in teal
            if line.strip().startswith("[+]"):
                print(f"  {C.TEAL}{line}{C.RESET}")
            else:
                print(f"  {dim(line)}")

def separator():
    print(f"\n  {C.DIM}{'─' * 56}{C.RESET}")

def info(label: str, value: str):
    print(f"  {C.TEAL}{label:<20}{C.RESET} {C.WHITE}{value}{C.RESET}")


# ── Risk scoring ───────────────────────────────────────────────────────────
class RiskScore:
    """
    Simple additive risk scorer.
    Weights are intentionally conservative — this is an exposure estimate,
    not a vulnerability assessment.
    """
    def __init__(self):
        self.score = 0
        self.findings: list[str] = []

    def add(self, points: int, reason: str):
        self.score += points
        self.findings.append(f"  +{points:>3}  {reason}")

    def grade(self) -> tuple[str, str]:
        if self.score >= 80:
            return red("CRITICAL"), "Severe public exposure detected"
        if self.score >= 50:
            return orange("HIGH"), "Significant attack surface found"
        if self.score >= 25:
            return yellow("MEDIUM"), "Moderate exposure — review recommended"
        return teal("LOW"), "Minimal public exposure"

    def render(self):
        grade, summary = self.grade()
        section("RISK SUMMARY")
        print(f"\n  {bold('Score')}  {self.score}/100+")
        print(f"  {bold('Grade')}  {grade}")
        print(f"  {bold('Note')}   {dim(summary)}\n")
        if self.findings:
            print(f"  {dim('Breakdown:')}")
            for f in self.findings:
                print(f"  {C.DIM}{f}{C.RESET}")


# ── Report writer ──────────────────────────────────────────────────────────
class Report:
    def __init__(self, target: str, mode: str):
        self.target = target
        self.mode   = mode
        self.ts     = datetime.now().isoformat()
        self.data: dict = {"target": target, "mode": mode, "timestamp": self.ts, "sections": {}}

    def add(self, key: str, value: str):
        self.data["sections"][key] = value

    def save(self, outdir: str = ".") -> str:
        safe   = self.target.replace("@", "_at_").replace(".", "_")
        fname  = f"surface_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        fpath  = Path(outdir) / fname
        with open(fpath, "w") as f:
            json.dump(self.data, f, indent=2, default=str)
        return str(fpath)

    def save_markdown(self, outdir: str = ".") -> str:
        safe  = self.target.replace("@", "_at_").replace(".", "_")
        fname = f"surface_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        fpath = Path(outdir) / fname
        lines = [
            f"# SURFACE Report — `{self.target}`",
            f"**Mode:** {self.mode}  |  **Generated:** {self.ts}",
            "",
        ]
        for section_name, content in self.data["sections"].items():
            lines += [f"## {section_name}", "```", content.strip(), "```", ""]
        with open(fpath, "w") as f:
            f.write("\n".join(lines))
        return str(fpath)


# ── Individual scan modules ────────────────────────────────────────────────
async def scan_domain_surface(domain: str, report: Report, risk: RiskScore):
    """
    Full domain recon:
      WHOIS → DNS → Subdomains → IP Intel → Google Dorks
    """
    section(f"DOMAIN RECON  ·  {domain}")

    # WHOIS
    task("WHOIS registration lookup")
    t0 = time.monotonic()
    whois = await run_whois_osint(domain)
    done(time.monotonic() - t0)
    result_block(whois)
    report.add("whois", whois)

    # DNS with SPF/DMARC/DKIM analysis
    task("DNS records + email security (SPF/DMARC/DKIM)")
    t0 = time.monotonic()
    dns = await run_dns_osint(domain)
    done(time.monotonic() - t0)
    result_block(dns)
    report.add("dns", dns)

    # Score DNS misconfigs
    if "misconfiguration" in dns.lower() or "missing" in dns.lower():
        risk.add(20, "DNS email security misconfiguration detected (SPF/DMARC/DKIM)")
    if "+all" in dns:
        risk.add(15, "Permissive SPF policy (+all) — any host can send as this domain")

    # Subdomains
    task("Subdomain enumeration (Sublist3r)")
    t0 = time.monotonic()
    subs = await run_domain_osint(domain)
    done(time.monotonic() - t0)
    result_block(subs)
    report.add("subdomains", subs)

    sub_count = subs.count("[+]")
    if sub_count > 10:
        risk.add(15, f"Large subdomain footprint ({sub_count} found) — wider attack surface")
    elif sub_count > 3:
        risk.add(8, f"Multiple subdomains discovered ({sub_count})")

    # IP intel on apex domain
    import socket
    try:
        task("Resolving apex IP + geolocation")
        t0 = time.monotonic()
        ip = socket.gethostbyname(domain)
        ip_intel = await run_ip_osint(ip)
        done(time.monotonic() - t0)
        result_block(ip_intel)
        report.add("ip_intel", ip_intel)
    except Exception:
        fail("Could not resolve domain IP")

    # Google dorks
    task("Generating Google dork URLs")
    t0 = time.monotonic()
    dorks = await run_dork_osint(domain)
    done(time.monotonic() - t0)
    result_block(dorks)
    report.add("dorks", dorks)


async def scan_email_surface(email: str, report: Report, risk: RiskScore):
    """
    Email exposure audit:
      Account enumeration (Holehe) → Breach check (HIBP) → Paste dumps → Dorks
    """
    section(f"EMAIL AUDIT  ·  {email}")

    # Account enumeration
    task("Account enumeration across 50+ platforms (Holehe)")
    t0 = time.monotonic()
    accounts = await run_email_osint(email)
    done(time.monotonic() - t0)
    result_block(accounts)
    report.add("email_accounts", accounts)

    account_count = accounts.count("[+]")
    if account_count > 15:
        risk.add(20, f"High account footprint ({account_count} services linked to email)")
    elif account_count > 5:
        risk.add(10, f"Moderate account footprint ({account_count} services)")

    # Breach check
    hibp_key = os.environ.get("HIBP_API_KEY")
    if hibp_key:
        task("Data breach check (HaveIBeenPwned)")
        t0 = time.monotonic()
        breaches = await run_breach_osint(email)
        done(time.monotonic() - t0)
        result_block(breaches)
        report.add("breaches", breaches)

        breach_count = breaches.count("[+]")
        if breach_count > 3:
            risk.add(30, f"Found in {breach_count} known data breaches")
        elif breach_count > 0:
            risk.add(15, f"Found in {breach_count} data breach(es)")
    else:
        print(f"\n  {yellow('!')} {dim('HIBP_API_KEY not set — skipping breach check')}")
        print(f"  {dim('  Get a key at https://haveibeenpwned.com/API/Key')}")

    # Paste dumps
    task("Paste dump search (Pastebin / psbdmp.ws)")
    t0 = time.monotonic()
    pastes = await run_paste_osint(email)
    done(time.monotonic() - t0)
    result_block(pastes)
    report.add("pastes", pastes)

    paste_count = pastes.count("[+]")
    if paste_count > 0:
        risk.add(20, f"Email appears in {paste_count} paste dump(s)")

    # Dorks
    task("Generating Google dork URLs")
    t0 = time.monotonic()
    dorks = await run_dork_osint(email)
    done(time.monotonic() - t0)
    result_block(dorks)
    report.add("dorks", dorks)


async def scan_username_surface(username: str, report: Report, risk: RiskScore):
    """
    Username footprint:
      300+ platform search (Sherlock) → GitHub deep scan → Paste dumps → Dorks
    """
    section(f"USERNAME TRACE  ·  {username}")

    # Sherlock
    task("Platform scan across 300+ sites (Sherlock)")
    t0 = time.monotonic()
    platforms = await run_username_osint(username)
    done(time.monotonic() - t0)
    result_block(platforms)
    report.add("platforms", platforms)

    platform_count = platforms.count("[+]")
    if platform_count > 20:
        risk.add(20, f"Very high username footprint ({platform_count} platforms)")
    elif platform_count > 8:
        risk.add(10, f"Moderate username footprint ({platform_count} platforms)")

    # GitHub deep scan (finds emails, repos, activity)
    task("GitHub deep scan (repos, emails, activity)")
    t0 = time.monotonic()
    gh = await run_github_osint(username)
    done(time.monotonic() - t0)
    result_block(gh)
    report.add("github", gh)

    if "email" in gh.lower() and "[+]" in gh:
        risk.add(10, "GitHub activity exposes associated email address(es)")

    # Paste dumps
    task("Paste dump search")
    t0 = time.monotonic()
    pastes = await run_paste_osint(username)
    done(time.monotonic() - t0)
    result_block(pastes)
    report.add("pastes", pastes)

    paste_count = pastes.count("[+]")
    if paste_count > 0:
        risk.add(15, f"Username appears in {paste_count} paste dump(s)")

    # Dorks
    task("Generating Google dork URLs")
    t0 = time.monotonic()
    dorks = await run_dork_osint(username)
    done(time.monotonic() - t0)
    result_block(dorks)
    report.add("dorks", dorks)


# ── Full investigation (chains everything) ─────────────────────────────────
async def scan_full(target: str, report: Report, risk: RiskScore):
    """
    Determines target type and runs all relevant modules.
    If a domain is given, also checks for common admin emails.
    """
    # Detect target type
    if "@" in target:
        await scan_email_surface(target, report, risk)
    elif any(c in target for c in [".", "/"]):
        await scan_domain_surface(target, report, risk)
        # Also trace any emails found in WHOIS
        whois_result = report.data["sections"].get("whois", "")
        import re
        emails_found = re.findall(r"[\w.+-]+@[\w.-]+\.\w+", whois_result)
        if emails_found:
            separator()
            print(f"\n  {teal('►')} {bold('Pivoting to WHOIS email:')} {emails_found[0]}")
            await scan_email_surface(emails_found[0], report, risk)
    else:
        await scan_username_surface(target, report, risk)


# ── Entry point ────────────────────────────────────────────────────────────
async def main():
    parser = argparse.ArgumentParser(
        prog="surface",
        description="SURFACE — Attack Surface Intelligence Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modes:
  domain    Full domain recon (WHOIS, DNS, subdomains, IP, dorks)
  email     Email exposure audit (accounts, breaches, pastes, dorks)
  username  Username footprint (300+ platforms, GitHub, pastes, dorks)
  full      Auto-detect type + run all relevant modules + pivot on findings

Environment variables:
  HIBP_API_KEY     HaveIBeenPwned API key (breach checks)
  IPINFO_TOKEN     ipinfo.io token (higher rate limits)
  GITHUB_TOKEN     GitHub API token (higher rate limits for GitHub scan)

Examples:
  python surface.py domain example.com
  python surface.py email admin@example.com --save
  python surface.py username johndoe --save --markdown
  python surface.py full example.com --save --markdown --quiet
        """,
    )

    parser.add_argument("mode", choices=["domain", "email", "username", "full"],
                        help="Scan mode")
    parser.add_argument("target", help="Target to investigate")
    parser.add_argument("--save", action="store_true",
                        help="Save results to JSON report")
    parser.add_argument("--markdown", action="store_true",
                        help="Also save a Markdown report (implies --save)")
    parser.add_argument("--outdir", default=".", metavar="DIR",
                        help="Output directory for saved reports (default: .)")
    parser.add_argument("--quiet", action="store_true",
                        help="Suppress banner")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable terminal colors")

    args = parser.parse_args()

    if args.no_color:
        for attr in dir(C):
            if not attr.startswith("_"):
                setattr(C, attr, "")

    if not args.quiet:
        banner()

    # Print scan metadata
    print(f"  {dim('Target')}  {white(args.target)}")
    print(f"  {dim('Mode')}    {teal(args.mode.upper())}")
    print(f"  {dim('Time')}    {dim(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
    separator()

    report = Report(args.target, args.mode)
    risk   = RiskScore()
    t_start = time.monotonic()

    try:
        if args.mode == "domain":
            await scan_domain_surface(args.target, report, risk)
        elif args.mode == "email":
            await scan_email_surface(args.target, report, risk)
        elif args.mode == "username":
            await scan_username_surface(args.target, report, risk)
        elif args.mode == "full":
            await scan_full(args.target, report, risk)
    except KeyboardInterrupt:
        print(f"\n\n  {red('Interrupted.')} {dim('Partial results saved if --save was set.')}")
        sys.exit(130)

    # Risk summary
    risk.render()

    # Timing
    elapsed = time.monotonic() - t_start
    separator()
    print(f"\n  {dim('Scan completed in')} {white(f'{elapsed:.1f}s')}\n")

    # Save reports
    if args.save or args.markdown:
        Path(args.outdir).mkdir(parents=True, exist_ok=True)
        jpath = report.save(args.outdir)
        print(f"  {teal('JSON')}  {dim(jpath)}")
        if args.markdown:
            mpath = report.save_markdown(args.outdir)
            print(f"  {teal('MD')}    {dim(mpath)}")
        print()


if __name__ == "__main__":
    asyncio.run(main())
