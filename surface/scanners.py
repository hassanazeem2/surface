"""All scan module implementations."""

from __future__ import annotations

import os
import socket
import time

from openosint.tools.search_abuseipdb import run_abuseipdb_osint
from openosint.tools.search_breach import run_breach_osint
from openosint.tools.search_dns import run_dns_osint
from openosint.tools.search_domain import run_domain_osint
from openosint.tools.search_email import run_email_osint
from openosint.tools.search_github import run_github_osint
from openosint.tools.generate_dorks import run_dork_osint
from openosint.tools.search_ip import run_ip_osint
from openosint.tools.search_paste import run_paste_osint
from openosint.tools.search_phone import run_phone_osint
from openosint.tools.search_shodan import run_shodan_osint
from openosint.tools.search_username import run_username_osint
from openosint.tools.search_whois import run_whois_osint

from graph import build_graph, graph_summary
from surface.profiles import ScanProfile, get_profile
from surface.report import Report
from surface.risk import RiskScore
from surface.targets import ORG_EMAIL_PREFIXES, collect_emails_from_sections, detect_target_type
from surface.ui import bold, done, fail, result_block, section, separator, skip_api, task, teal


async def run_timed(label: str, coro) -> str:
    task(label)
    t0 = time.monotonic()
    result = await coro
    done(time.monotonic() - t0)
    return result


async def enrich_ip(ip: str, report: Report, risk: RiskScore, profile: ScanProfile, prefix: str = ""):
    key = f"{prefix}shodan" if prefix else "shodan"
    if profile.shodan and os.environ.get("SHODAN_API_KEY"):
        shodan = await run_timed(f"Shodan host scan ({ip})", run_shodan_osint(ip))
        result_block(shodan)
        report.add(key, shodan)
        if "vulnerabilit" in shodan.lower() and "[+]" in shodan:
            risk.add(25, f"Shodan reports vulnerabilities on {ip}", "shodan")
        if "open ports" in shodan.lower() and len(shodan) > 200:
            risk.add(10, f"Multiple open ports exposed on {ip}", "shodan")
    elif profile.shodan:
        skip_api("Shodan scan", "SHODAN_API_KEY", "https://account.shodan.io/")

    abkey = f"{prefix}abuseipdb" if prefix else "abuseipdb"
    if profile.abuseipdb and os.environ.get("ABUSEIPDB_API_KEY"):
        abuse = await run_timed(f"AbuseIPDB reputation ({ip})", run_abuseipdb_osint(ip))
        result_block(abuse)
        report.add(abkey, abuse)
        if "confidence" in abuse.lower():
            for line in abuse.splitlines():
                if "confidence" in line.lower() and "[+]" in line:
                    import re
                    nums = re.findall(r"\d+", line)
                    if nums and int(nums[0]) >= 50:
                        risk.add(20, f"High abuse confidence score on {ip}", "abuse")
    elif profile.abuseipdb:
        skip_api("AbuseIPDB check", "ABUSEIPDB_API_KEY", "https://www.abuseipdb.com/account/api")


async def scan_domain_surface(domain: str, report: Report, risk: RiskScore, profile: ScanProfile | None = None):
    profile = profile or get_profile("standard")
    section(f"DOMAIN RECON  ·  {domain}")

    whois = await run_timed("WHOIS registration lookup", run_whois_osint(domain))
    result_block(whois)
    report.add("whois", whois)

    dns = await run_timed("DNS records + email security (SPF/DMARC/DKIM)", run_dns_osint(domain))
    result_block(dns)
    report.add("dns", dns)

    if "misconfiguration" in dns.lower() or "missing" in dns.lower():
        risk.add(20, "DNS email security misconfiguration detected (SPF/DMARC/DKIM)", "dmarc")
    if "+all" in dns or "~all" in dns:
        risk.add(15, "Permissive SPF policy detected", "spf")

    if profile.subdomains:
        subs = await run_timed("Subdomain enumeration (Sublist3r)", run_domain_osint(domain))
        result_block(subs)
        report.add("subdomains", subs)
        sub_count = subs.count("[+]")
        if sub_count > 10:
            risk.add(15, f"Large subdomain footprint ({sub_count} found)", "subdomain")
        elif sub_count > 3:
            risk.add(8, f"Multiple subdomains discovered ({sub_count})", "subdomain")

    try:
        ip = socket.gethostbyname(domain)
        ip_intel = await run_timed("Resolving apex IP + geolocation", run_ip_osint(ip))
        result_block(ip_intel)
        report.add("ip_intel", ip_intel)
        await enrich_ip(ip, report, risk, profile)
    except OSError:
        fail("Could not resolve domain IP")

    if profile.dorks:
        dorks = await run_timed("Generating Google dork URLs", run_dork_osint(domain))
        result_block(dorks)
        report.add("dorks", dorks)


async def scan_email_surface(email: str, report: Report, risk: RiskScore, profile: ScanProfile | None = None):
    profile = profile or get_profile("standard")
    section(f"EMAIL AUDIT  ·  {email}")

    if profile.holehe:
        accounts = await run_timed("Account enumeration (Holehe)", run_email_osint(email))
        result_block(accounts)
        report.add("email_accounts", accounts)
        account_count = accounts.count("[+]")
        if account_count > 15:
            risk.add(20, f"High account footprint ({account_count} services)", "holehe")
        elif account_count > 5:
            risk.add(10, f"Moderate account footprint ({account_count} services)", "holehe")

    if profile.hibp and os.environ.get("HIBP_API_KEY"):
        breaches = await run_timed("Data breach check (HaveIBeenPwned)", run_breach_osint(email))
        result_block(breaches)
        report.add("breaches", breaches)
        breach_count = breaches.count("[+]")
        if breach_count > 3:
            risk.add(30, f"Found in {breach_count} known data breaches", "breach")
        elif breach_count > 0:
            risk.add(15, f"Found in {breach_count} data breach(es)", "breach")
    elif profile.hibp:
        skip_api("breach check", "HIBP_API_KEY", "https://haveibeenpwned.com/API/Key")

    if profile.pastes:
        pastes = await run_timed("Paste dump search", run_paste_osint(email))
        result_block(pastes)
        report.add("pastes", pastes)
        if pastes.count("[+]") > 0:
            risk.add(20, f"Email appears in {pastes.count('[+]')} paste dump(s)", "paste")

    if profile.dorks:
        dorks = await run_timed("Generating Google dork URLs", run_dork_osint(email))
        result_block(dorks)
        report.add("dorks", dorks)


async def scan_username_surface(username: str, report: Report, risk: RiskScore, profile: ScanProfile | None = None):
    profile = profile or get_profile("standard")
    section(f"USERNAME TRACE  ·  {username}")

    if profile.sherlock:
        platforms = await run_timed("Platform scan (Sherlock)", run_username_osint(username))
        result_block(platforms)
        report.add("platforms", platforms)
        platform_count = platforms.count("[+]")
        if platform_count > 20:
            risk.add(20, f"Very high username footprint ({platform_count} platforms)")
        elif platform_count > 8:
            risk.add(10, f"Moderate username footprint ({platform_count} platforms)")

    if profile.github:
        gh = await run_timed("GitHub deep scan", run_github_osint(username))
        result_block(gh)
        report.add("github", gh)
        if "email" in gh.lower() and "[+]" in gh:
            risk.add(10, "GitHub exposes associated email address(es)", "github")

    if profile.pastes:
        pastes = await run_timed("Paste dump search", run_paste_osint(username))
        result_block(pastes)
        report.add("pastes", pastes)
        if pastes.count("[+]") > 0:
            risk.add(15, f"Username in {pastes.count('[+]')} paste dump(s)")

    if profile.dorks:
        dorks = await run_timed("Generating Google dork URLs", run_dork_osint(username))
        result_block(dorks)
        report.add("dorks", dorks)


async def scan_ip_surface(ip: str, report: Report, risk: RiskScore, profile: ScanProfile | None = None):
    profile = profile or get_profile("standard")
    section(f"IP INTEL  ·  {ip}")

    ip_intel = await run_timed("Geolocation + ASN lookup", run_ip_osint(ip))
    result_block(ip_intel)
    report.add("ip_intel", ip_intel)
    await enrich_ip(ip, report, risk, profile)

    if profile.dorks:
        dorks = await run_timed("Generating Google dork URLs", run_dork_osint(ip))
        result_block(dorks)
        report.add("dorks", dorks)


async def scan_phone_surface(phone: str, report: Report, risk: RiskScore, profile: ScanProfile | None = None):
    profile = profile or get_profile("standard")
    section(f"PHONE LOOKUP  ·  {phone}")

    intel = await run_timed("Phone intelligence (phoneinfoga)", run_phone_osint(phone))
    result_block(intel)
    report.add("phone", intel)
    if "carrier" in intel.lower():
        risk.add(5, "Phone resolves to public carrier data")

    if profile.dorks:
        dorks = await run_timed("Generating Google dork URLs", run_dork_osint(phone))
        result_block(dorks)
        report.add("dorks", dorks)


async def _pivot_emails(emails: list[str], report: Report, risk: RiskScore, profile: ScanProfile, limit: int):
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
        if profile.holehe:
            accounts = await run_timed(f"Account enumeration ({email})", run_email_osint(email))
            result_block(accounts)
            report.add(f"{prefix}accounts", accounts)
        if profile.hibp and os.environ.get("HIBP_API_KEY"):
            breaches = await run_timed(f"Breach check ({email})", run_breach_osint(email))
            result_block(breaches)
            report.add(f"{prefix}breaches", breaches)
            if breaches.count("[+]") > 0:
                risk.add(15, f"Pivot email {email} in breach database")
        pivoted += 1


async def scan_full(target: str, report: Report, risk: RiskScore, profile: ScanProfile | None = None):
    profile = profile or get_profile("standard")
    kind = detect_target_type(target)
    if kind == "email":
        await scan_email_surface(target, report, risk, profile)
    elif kind == "ip":
        await scan_ip_surface(target, report, risk, profile)
    elif kind == "phone":
        await scan_phone_surface(target, report, risk, profile)
    elif kind == "domain":
        await scan_domain_surface(target, report, risk, profile)
        emails = collect_emails_from_sections(report.data["sections"])
        if emails:
            separator()
            print(f"\n  {teal('►')} {bold('Pivoting to WHOIS email:')} {emails[0]}")
            await scan_email_surface(emails[0], report, risk, profile)
    else:
        await scan_username_surface(target, report, risk, profile)


async def scan_map(target: str, report: Report, risk: RiskScore, profile: ScanProfile | None = None):
    profile = profile or get_profile("deep")
    section(f"ATTACK SURFACE MAP  ·  {target}")
    await scan_full(target, report, risk, profile)

    all_emails = collect_emails_from_sections(report.data["sections"])
    already = {target.lower()} if "@" in target else set()
    extra = [e for e in all_emails if e.lower() not in already]
    if extra and profile.email_pivots > 0:
        await _pivot_emails(extra, report, risk, profile, profile.email_pivots)

    graph = build_graph(target, report.data["sections"])
    report.set_graph(graph.to_dict(), graph.to_mermaid())

    section("CORRELATION GRAPH")
    from surface.ui import dim, white
    print(f"\n  {white(graph_summary(graph))}")
    gdata = graph.to_dict()
    by_type: dict[str, int] = {}
    for node in gdata["nodes"]:
        by_type[node["type"]] = by_type.get(node["type"], 0) + 1
    if by_type:
        print(f"  {dim('Entities:')} {dim(', '.join(f'{v} {k}' for k, v in sorted(by_type.items())))}")
    print(f"  {dim('Relationships:')} {white(str(len(gdata['links'])))}\n")


async def scan_org(domain: str, report: Report, risk: RiskScore, profile: ScanProfile | None = None):
    """Organization sweep — domain recon + common email prefix audit."""
    profile = profile or get_profile("standard")
    section(f"ORG SWEEP  ·  {domain}")
    await scan_domain_surface(domain, report, risk, profile)

    separator()
    print(f"\n  {teal('►')} {bold('Scanning common corporate email prefixes...')}")
    for prefix in ORG_EMAIL_PREFIXES:
        email = f"{prefix}@{domain}"
        section(f"ORG EMAIL  ·  {email}")
        if profile.hibp and os.environ.get("HIBP_API_KEY"):
            breaches = await run_timed(f"Breach check ({email})", run_breach_osint(email))
            result_block(breaches)
            report.add(f"org_{prefix}_breaches", breaches)
            if breaches.count("[+]") > 0:
                risk.add(20, f"Org email {email} found in breaches")
        if profile.holehe:
            accounts = await run_timed(f"Quick account check ({email})", run_email_osint(email))
            result_block(accounts)
            report.add(f"org_{prefix}_accounts", accounts)
            if accounts.count("[+]") > 3:
                risk.add(10, f"Org email {email} linked to {accounts.count('[+]')} services")


SCAN_DISPATCH = {
    "domain": scan_domain_surface,
    "email": scan_email_surface,
    "username": scan_username_surface,
    "ip": scan_ip_surface,
    "phone": scan_phone_surface,
    "full": scan_full,
    "map": scan_map,
    "org": scan_org,
}


async def run_scan(mode: str, target: str, report: Report, risk: RiskScore, profile: ScanProfile | None = None):
    profile = profile or get_profile(report.profile)
    fn = SCAN_DISPATCH[mode]
    await fn(target, report, risk, profile)
