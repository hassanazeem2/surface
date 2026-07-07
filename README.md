# SURFACE

**Attack surface intelligence from the terminal.**

SURFACE is a CLI tool I built on top of [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) — it runs a fixed set of OSINT checks against a domain, email, username, IP, or phone number, prints everything in a readable terminal UI, and spits out a risk score at the end. One command, no AI agent, no browser tab.

If you've used OpenOSINT before, you know it's powerful but it's also a whole platform — REPL, web UI, MCP server, agent loop, the works. I wanted something simpler: give it a target, get a structured recon report back in ~20 seconds. That's what this is.

<img width="2140" height="1676" alt="image" src="https://github.com/user-attachments/assets/be755018-d8a7-4708-a97b-54dbb5408ebb" />

---

## Why this exists

OpenOSINT wraps a bunch of real OSINT tools (Holehe, Sherlock, Sublist3r, HIBP, etc.) behind a clean async Python API. You can call `run_whois_osint()`, `run_dns_osint()`, `run_email_osint()` and so on from your own code without shelling out to a dozen different binaries.

SURFACE is my opinionated wrapper around that API. It:

- chains the right tools together depending on what you're investigating
- prints results with timing per step so you know what's slow
- scores the findings with a simple risk model (not a vuln scan — just exposure)
- can save JSON + Markdown reports if you need to hand something off

It's a modular Python project — `surface/` package, `graph.py`, `report_html.py`, SQLite history. No Docker required.

**v2.2 highlights:** ([CHANGELOG.md](CHANGELOG.md))
- **`triage` mode** — batch-scan and rank targets by risk score
- **`export` command** — dump scan history to CSV or JSON
- **`version` command** — version info + dependency check
- **Risk recommendations** — actionable remediation hints after every scan
- **`--export-graph`** — save correlation graph as Mermaid, GraphML, or JSON
- **`--parallel N`** — concurrent batch/triage scans
- **Config file** — defaults in `~/.surface/config.json`

---

## What OpenOSINT actually does here

[OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) is an open-source OSINT framework. Under the hood it integrates tools like:

| OpenOSINT function | What it calls | What you get |
|---|---|---|
| `run_whois_osint()` | python-whois | Registrar, dates, nameservers, contact emails |
| `run_dns_osint()` | dnspython | A/MX/TXT records + SPF/DMARC/DKIM checks |
| `run_domain_osint()` | Sublist3r | Subdomain enumeration |
| `run_ip_osint()` | ipinfo.io | Geolocation, ASN, org |
| `run_email_osint()` | Holehe | Accounts registered to an email across 50+ sites |
| `run_breach_osint()` | HaveIBeenPwned | Known breach exposure |
| `run_username_osint()` | Sherlock | Username hits across 300+ platforms |
| `run_github_osint()` | GitHub API | Repos, commits, leaked emails in git history |
| `run_paste_osint()` | psbdmp.ws | Pastebin dump mentions |
| `run_dork_osint()` | built-in | Google dork URLs for manual follow-up |
| `run_shodan_osint()` | Shodan API | Open ports, banners, CVEs (needs key) |
| `run_abuseipdb_osint()` | AbuseIPDB API | IP abuse confidence score (needs key) |
| `run_phone_osint()` | phoneinfoga | Carrier, country, line type |

SURFACE imports these directly and orchestrates them. OpenOSINT handles the actual API calls, rate limiting, and output formatting from each tool. SURFACE handles the workflow, the terminal UX, risk scoring, and report export.

If you want the full OpenOSINT experience — AI agent, interactive REPL, web UI at `localhost:8080` — go use OpenOSINT directly. SURFACE is for when you already know what you want to check and just want the results fast.

---

## Scan modes

### `domain` — full domain recon

Runs in this order:

1. **WHOIS** — registration info, nameservers, any emails in the record
2. **DNS** — A/MX/NS/TXT records, SPF/DMARC/DKIM audit
3. **Subdomains** — Sublist3r enumeration (this is usually the slowest step, ~15–25s)
4. **IP intel** — resolves the apex IP and looks up geolocation/ASN via ipinfo
5. **Shodan + AbuseIPDB** — optional enrichment when API keys are set
6. **Google dorks** — generates search URLs you can open manually

```bash
python surface.py domain example.com
```

### `email` — email exposure audit

1. **Holehe** — checks 50+ platforms for accounts tied to the email
2. **HIBP** — breach database lookup (needs `HIBP_API_KEY`)
3. **Paste dumps** — searches psbdmp.ws for the email in pastes
4. **Google dorks**

```bash
python surface.py email admin@example.com
```

### `username` — username footprint

1. **Sherlock** — scans 300+ sites for the username
2. **GitHub deep scan** — repos, activity, emails leaked in commits
3. **Paste dumps**
4. **Google dorks**

```bash
python surface.py username johndoe
```

### `ip` — IP address intelligence

1. **ipinfo** — geolocation, ASN, org
2. **Shodan** — open ports and CVEs (needs `SHODAN_API_KEY`)
3. **AbuseIPDB** — abuse reputation score (needs `ABUSEIPDB_API_KEY`)
4. **Google dorks**

```bash
python surface.py ip 8.8.8.8
```

### `phone` — phone number lookup

1. **phoneinfoga** — carrier, country, line type
2. **Google dorks**

Requires [phoneinfoga](https://github.com/sundowndev/phoneinfoga) installed and on your PATH.

```bash
python surface.py phone +14155552671
```

### `full` — auto-detect and pivot

Figures out what you gave it:

- looks like an email → runs email audit
- looks like an IP → runs IP intel
- looks like a phone number → runs phone lookup
- has `.` or `/` → runs domain recon, then **pivots** to the first email found in WHOIS and runs email audit on it
- otherwise → treats it as a username

This is the mode I use most. You throw a domain at it and it follows the trail.

```bash
python surface.py full example.com
```

### `batch` — scan a list of targets

Reads a text file (one target per line, `#` for comments) and runs a scan on each. Saves an individual JSON report per target plus a combined batch summary.

```bash
python surface.py batch targets.txt
python surface.py batch targets.txt --scan full --outdir ./reports/
```

Example `targets.txt`:

```
# domains
example.com
company.io

# emails
admin@company.io

# IPs
8.8.8.8
```

### Interactive menu

Run with no arguments and you get a simple numbered menu — pick a mode, enter a target, done.

```bash
python surface.py
```

### `map` — attack surface map (v2.0)

The headline feature. Runs a full investigation, pivots on up to 2 additional emails discovered in WHOIS/GitHub output, builds an **entity correlation graph** linking domains → IPs → emails → breaches → platform accounts, and exports an **interactive HTML report** with a draggable D3 graph.

```bash
python surface.py map example.com
```

Also available as flags on any mode:

```bash
python surface.py full company.com --graph --html --save
```

The HTML report is a single self-contained file — risk score, entity graph, and all scan sections. Open it in any browser.

### `org` — organization email sweep (v2.1)

Domain recon plus automated checks on common corporate inboxes: `admin@`, `info@`, `security@`, `hr@`, etc. Finds which addresses are in breach databases or registered on public platforms.

```bash
python surface.py org company.com --profile standard
```

### `watch` — continuous monitoring (v2.1)

Re-runs scans on an interval, stores every result in SQLite (`~/.surface/history.db`), and prints a diff when anything changes — new subdomains, new breaches, risk score shifts.

```bash
python surface.py watch example.com --interval 6h --profile quick
python surface.py watch company.com --mode full --interval 1d --runs 7
```

### `history` and `diff` — scan timeline (v2.1)

Every scan is saved locally. List past runs or compare two by ID.

```bash
python surface.py history
python surface.py history --target example.com
python surface.py diff 12 15
```

### Scan profiles (v2.1)

Use `--profile` to control depth vs speed:

| Profile | What runs | Best for |
|---------|-----------|----------|
| `quick` | WHOIS + DNS + IP only | Fast checks, watch mode |
| `standard` | Full module chain (default) | Day-to-day recon |
| `deep` | Everything + 5 email pivots + auto graph | Investigations |

```bash
python surface.py domain example.com --profile quick
python surface.py map company.com --profile deep
```

### `triage` — rank targets by risk (v2.2)

Batch-scan a file and get a sorted table — highest risk first. Good for prioritizing a bug bounty scope or client asset list.

```bash
python surface.py triage examples/targets.txt --profile quick
python surface.py triage targets.txt --parallel 3 --save --outdir ./reports/
```

### `export` — history dump (v2.2)

Export everything in your SQLite history to CSV or JSON for spreadsheets or SIEM ingestion.

```bash
python surface.py export --format csv --output scans.csv
python surface.py export --format json --target example.com
```

### Config file (v2.2)

Copy `examples/config.json` to `~/.surface/config.json` to set defaults:

```json
{
  "profile": "standard",
  "outdir": "./reports",
  "auto_save": true
}
```

### Graph export (v2.2)

Save the correlation graph separately for Gephi, Mermaid Live, or custom tooling:

```bash
python surface.py map example.com --export-graph mermaid --save
python surface.py domain example.com --graph --export-graph graphml
```

---

## Install

You need Python 3.11+ and OpenOSINT installed.

```bash
git clone https://github.com/hassanazeem2/surface.git
cd surface

pip install -r requirements.txt
```

That's it. One file to run:

```bash
python surface.py domain example.com
```

### API keys (optional but worth setting)

Some checks work without keys, others are rate-limited or skipped entirely without them.

```bash
# Breach checks — without this, email mode skips HIBP entirely
export HIBP_API_KEY=your_key        # https://haveibeenpwned.com/API/Key

# IP lookups — works without it, but you'll hit rate limits faster
export IPINFO_TOKEN=your_token      # https://ipinfo.io/signup

# GitHub scans — avoids anonymous API rate limits
export GITHUB_TOKEN=your_token      # https://github.com/settings/tokens

# Shodan — open ports/CVEs on resolved IPs (domain + ip modes)
export SHODAN_API_KEY=your_key      # https://account.shodan.io/

# AbuseIPDB — IP abuse reputation (domain + ip modes)
export ABUSEIPDB_API_KEY=your_key   # https://www.abuseipdb.com/account/api
```

Drop those in your `~/.zshrc` if you don't want to export them every session.

---

## Usage

```bash
python surface.py <mode> <target> [flags]
# or just:
python surface.py
```

### Examples

```bash
# interactive menu
python surface.py

# quick domain check
python surface.py domain example.com

# IP lookup with Shodan/AbuseIPDB (if keys set)
python surface.py ip 1.1.1.1 --save

# pipe JSON to another tool
python surface.py domain example.com --json --quiet

# batch scan, auto-detect each target type
python surface.py batch targets.txt --outdir ./reports/

# email audit with saved report
python surface.py email admin@company.com --save --markdown

# attack surface map — graph + HTML report
python surface.py map example.com
```

### Flags

| Flag | What it does |
|---|---|
| `--save` | Write results to a timestamped JSON file |
| `--markdown` | Also write a Markdown report (turns on `--save` too) |
| `--json` | Print structured JSON to stdout (good for scripting) |
| `--html` | Save interactive HTML report with D3 entity graph |
| `--graph` | Build correlation graph and include in JSON/Markdown |
| `--scan MODE` | Batch only: force scan mode or `auto` |
| `--outdir DIR` | Where to save reports (default: current directory) |
| `--quiet` | Skip the ASCII banner |
| `--no-color` | Plain text output, no ANSI colors |
| `--help` | Show all options |

Report files look like:

```
surface_example_com_20260622_112019.json
surface_example_com_20260622_112019.md
```

---

## Risk scoring

At the end of every scan you'll see a **RISK SUMMARY** block. This is not a vulnerability assessment — it's a rough exposure score based on what showed up in public sources.

The scorer is additive. Findings add points, and the total maps to a grade:

| Grade | Score | Meaning |
|---|---|---|
| LOW | 0–24 | Not much public exposure |
| MEDIUM | 25–49 | Worth a closer look |
| HIGH | 50–79 | Significant footprint |
| CRITICAL | 80+ | Heavy public exposure |

Some things that bump the score:

- email found in multiple breaches (+15 to +30)
- permissive SPF like `+all` (+15)
- DNS email security misconfigs (+20)
- large subdomain count (+8 to +15)
- email/username showing up in paste dumps (+15 to +20)
- Shodan vulnerabilities or high abuse scores on IPs (+10 to +25)

The breakdown prints every contributing factor so you can see exactly what moved the needle.

Saved JSON reports now include the full risk object (`score`, `grade`, `findings`) alongside scan sections.

---

## How it's structured

Everything lives in the `surface/` package:

```
surface/
├── cli.py           argparse, menu, command dispatch
├── scanners.py      all scan modules + org sweep
├── profiles.py      quick / standard / deep profiles
├── history.py       SQLite store + diff engine
├── watch.py         continuous monitoring loop
├── triage.py        batch ranking by risk score
├── export.py        history + graph export
├── config.py        ~/.surface/config.json loader
├── report.py        JSON / Markdown export
├── risk.py          scoring + recommendations
├── targets.py       target detection + email extraction
└── ui.py            terminal colors + output helpers

graph.py             OpenOSINT extractors → EntityGraph
report_html.py       self-contained D3 HTML reports
surface.py           backward-compatible entry point
CHANGELOG.md         version history
```

OpenOSINT's async tool functions do the heavy lifting. SURFACE just decides which ones to call, in what order, and how to present the output.

```
┌─────────────┐     imports      ┌──────────────────────────────┐
│  surface.py │ ───────────────► │  OpenOSINT async tool layer  │
│  (CLI/UX)   │                  │  run_whois_osint()           │
│             │ ◄─────────────── │  run_dns_osint()             │
│  RiskScore  │    raw results   │  run_email_osint()          │
│  Report     │                  │  run_username_osint()  ...   │
└─────────────┘                  └──────────────────────────────┘
                                           │
                                           ▼
                                 Holehe, Sherlock, Sublist3r,
                                 HIBP, ipinfo, GitHub API, etc.
```

---

## What SURFACE is not

- **Not a GUI.** It's terminal-only. No web UI. There is an interactive text menu if you run it with no args.
- **Not an AI agent.** OpenOSINT has a REPL and web chat if you want that. SURFACE runs a fixed pipeline.
- **Not a vulnerability scanner.** It maps public exposure, not CVEs or misconfigured services.
- **Not passive-only.** Holehe, Sherlock, and Sublist3r make active requests to third-party services. Know what you're querying.

---

## Typical run times

From my machine (your mileage will vary):

| Mode | Target type | Rough time |
|---|---|---|
| `domain` | small domain | 20–30s (Sublist3r is the bottleneck) |
| `ip` | single address | 5–15s (more with Shodan) |
| `phone` | single number | 10–30s |
| `email` | single address | 30–60s (Holehe checks many sites) |
| `username` | common name | 60–120s (Sherlock is thorough) |
| `full` | domain with WHOIS email | 45–90s |
| `map` | domain + graph + HTML | 60–120s |
| `batch` | 10 mixed targets | depends on types |

Each step prints its own timing (`[0.5s] ✓`) so you can see what's eating the clock.

---

## Legal

**Authorized use only.**

You're responsible for making sure your use of this tool complies with applicable laws and the terms of service of every platform it queries. SURFACE makes real HTTP requests to third-party APIs and services on your behalf.

Don't use this on targets you don't have permission to investigate. The author is not liable for misuse.

---

## Credits

- Built by [Hassan Azeem](https://hazeem.org) · [GitHub](https://github.com/hassanazeem2)
- Powered by [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT)
- v2.2.0 · [Changelog](CHANGELOG.md)
