# Changelog

All notable changes to SURFACE are documented here.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [2.2.0] — 2026-07-07

### Added
- **`triage` mode** — batch-scan a targets file and rank results by risk score
- **`export` command** — dump scan history to CSV or JSON for reporting
- **`version` command** — print version, author, and dependency check
- **`surface/config.py`** — load defaults from `~/.surface/config.json`
- **Risk recommendations** — actionable remediation hints after every scan
- **Graph export** — `--export-graph mermaid|graphml|json` saves correlation graph separately
- **Parallel batch** — `--parallel N` runs up to N targets concurrently
- **`examples/config.json`** — sample configuration file

### Changed
- Banner and HTML reports now show **v2.2.0**
- Batch scans print a ranked triage table when complete
- History listings show profile column
- README restructured with changelog link and v2.2 docs
- `requirements.txt` pinned with optional comment blocks

### Fixed
- Graph builder handles org-email section keys consistently
- HTML diff card renders when no findings changed but risk shifted

---

## [2.1.0] — 2026-06-22

### Added
- **`org` mode** — domain recon + sweep of 13 corporate email prefixes
- **`watch` mode** — continuous monitoring with interval and diff alerts
- **`history` / `diff` commands** — SQLite scan timeline at `~/.surface/history.db`
- **`--profile quick|standard|deep`** — control scan depth and speed
- Modular **`surface/` package** — cli, scanners, profiles, history, watch, report, risk, targets, ui
- Auto-diff against previous scan on every run
- HTML reports: profile badge and change summary card

---

## [2.0.0] — 2026-06-22

### Added
- **`map` mode** — full recon + multi-email pivots + entity correlation graph
- **`--graph` and `--html` flags** — interactive D3 HTML reports
- **`graph.py`** — EntityGraph builder via OpenOSINT extractors
- **`report_html.py`** — self-contained HTML report generator

---

## [1.1.0] — 2026-06-22

### Added
- **`ip` and `phone` scan modes**
- **Interactive menu** — run with no arguments
- **`batch` mode** — scan targets from a file
- **`--json` flag** — structured stdout output
- Optional Shodan and AbuseIPDB enrichment on domain/IP scans

---

## [1.0.0] — 2026-06-22

### Added
- Initial release: `domain`, `email`, `username`, `full` modes
- Risk scoring engine with LOW / MEDIUM / HIGH / CRITICAL grades
- JSON and Markdown report export
- Powered by [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT)
