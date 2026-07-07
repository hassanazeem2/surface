"""Target type detection and entity extraction helpers."""

from __future__ import annotations

import re
from pathlib import Path

_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_EMAIL_FIND_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")

# Common corporate email prefixes for org sweeps
ORG_EMAIL_PREFIXES = (
    "admin", "info", "contact", "support", "help", "sales",
    "hr", "security", "dev", "ops", "abuse", "webmaster", "postmaster",
)


def load_targets_file(path: str) -> list[str]:
    """Read targets from a text file, skipping blanks and # comments."""
    lines = Path(path).read_text().splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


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


def collect_emails_from_sections(sections: dict[str, str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for content in sections.values():
        for email in _EMAIL_FIND_RE.findall(content):
            low = email.lower()
            if low not in seen and "noreply" not in low:
                seen.add(low)
                ordered.append(email)
    return ordered
