"""SQLite scan history store and diff engine."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime
from pathlib import Path

DEFAULT_DB = Path.home() / ".surface" / "history.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT NOT NULL,
    mode        TEXT NOT NULL,
    profile     TEXT NOT NULL DEFAULT 'standard',
    risk_score  INTEGER NOT NULL DEFAULT 0,
    risk_grade  TEXT NOT NULL DEFAULT 'LOW',
    elapsed     REAL,
    created_at  TEXT NOT NULL,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);
"""

_PLUS_LINE = re.compile(r"^\[\+\]\s+(.+)$", re.MULTILINE)


class ScanHistory:
    def __init__(self, db_path: Path | str | None = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def save(self, report_data: dict) -> int:
        risk = report_data.get("risk") or {}
        with self._connect() as conn:
            cur = conn.execute(
                """INSERT INTO scans (target, mode, profile, risk_score, risk_grade,
                   elapsed, created_at, report_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    report_data["target"],
                    report_data["mode"],
                    report_data.get("profile", "standard"),
                    risk.get("score", 0),
                    risk.get("grade", "LOW"),
                    report_data.get("elapsed_seconds"),
                    report_data.get("timestamp", datetime.now().isoformat()),
                    json.dumps(report_data, default=str),
                ),
            )
            return cur.lastrowid or 0

    def latest_for_target(self, target: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1",
                (target,),
            ).fetchone()
        if not row:
            return None
        return dict(row)

    def get(self, scan_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        return dict(row)

    def list_scans(self, target: str | None = None, limit: int = 20) -> list[dict]:
        with self._connect() as conn:
            if target:
                rows = conn.execute(
                    "SELECT id, target, mode, profile, risk_score, risk_grade, elapsed, created_at "
                    "FROM scans WHERE target = ? ORDER BY id DESC LIMIT ?",
                    (target, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, target, mode, profile, risk_score, risk_grade, elapsed, created_at "
                    "FROM scans ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]


def _extract_findings(report_data: dict) -> set[str]:
    findings: set[str] = set()
    for content in report_data.get("sections", {}).values():
        for match in _PLUS_LINE.finditer(content):
            findings.add(match.group(1).strip())
    return findings


def diff_reports(old_data: dict, new_data: dict) -> dict:
    """Compare two scan reports and return added/removed/changed findings."""
    old_findings = _extract_findings(old_data)
    new_findings = _extract_findings(new_data)
    added = sorted(new_findings - old_findings)
    removed = sorted(old_findings - new_findings)

    old_risk = (old_data.get("risk") or {}).get("score", 0)
    new_risk = (new_data.get("risk") or {}).get("score", 0)
    risk_delta = new_risk - old_risk

    old_graph = old_data.get("graph") or {}
    new_graph = new_data.get("graph") or {}
    old_nodes = {n["value"] for n in old_graph.get("nodes", [])}
    new_nodes = {n["value"] for n in new_graph.get("nodes", [])}
    new_entities = sorted(new_nodes - old_nodes)
    gone_entities = sorted(old_nodes - new_nodes)

    return {
        "added": len(added),
        "removed": len(removed),
        "risk_delta": risk_delta,
        "old_risk": old_risk,
        "new_risk": new_risk,
        "added_findings": added[:50],
        "removed_findings": removed[:50],
        "new_entities": new_entities[:30],
        "gone_entities": gone_entities[:30],
    }


def render_diff(diff: dict) -> None:
    from surface.ui import bold, dim, red, section, teal, white, yellow

    section("SCAN DIFF")
    delta = diff.get("risk_delta", 0)
    delta_str = f"+{delta}" if delta > 0 else str(delta)
    print(f"\n  {bold('Risk change')}  {white(str(diff.get('old_risk', 0)))} → {white(str(diff.get('new_risk', 0)))} ({delta_str})")
    added_n = diff.get("added", 0)
    removed_n = diff.get("removed", 0)
    print(f"  {bold('Findings')}     {teal(f'+{added_n} new')}  {red(f'-{removed_n} gone')}\n")

    if diff.get("added_findings"):
        print(f"  {dim('New findings:')}")
        for f in diff["added_findings"][:15]:
            print(f"  {teal('[+]')} {f}")
    if diff.get("removed_findings"):
        print(f"\n  {dim('Removed findings:')}")
        for f in diff["removed_findings"][:15]:
            print(f"  {red('[-]')} {f}")
    if diff.get("new_entities"):
        print(f"\n  {dim('New graph entities:')}")
        for e in diff["new_entities"][:10]:
            print(f"  {yellow('◆')} {e}")
    print()
