"""Scan depth profiles — control which modules run and how deep pivots go."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScanProfile:
    name: str
    subdomains: bool
    holehe: bool
    sherlock: bool
    github: bool
    pastes: bool
    dorks: bool
    shodan: bool
    abuseipdb: bool
    hibp: bool
    email_pivots: int
    description: str


PROFILES: dict[str, ScanProfile] = {
    "quick": ScanProfile(
        name="quick",
        subdomains=False,
        holehe=False,
        sherlock=False,
        github=False,
        pastes=False,
        dorks=False,
        shodan=False,
        abuseipdb=False,
        hibp=False,
        email_pivots=0,
        description="WHOIS + DNS + IP only — fast passive check (~5s)",
    ),
    "standard": ScanProfile(
        name="standard",
        subdomains=True,
        holehe=True,
        sherlock=True,
        github=True,
        pastes=True,
        dorks=True,
        shodan=True,
        abuseipdb=True,
        hibp=True,
        email_pivots=1,
        description="Full module chain — default behavior",
    ),
    "deep": ScanProfile(
        name="deep",
        subdomains=True,
        holehe=True,
        sherlock=True,
        github=True,
        pastes=True,
        dorks=True,
        shodan=True,
        abuseipdb=True,
        hibp=True,
        email_pivots=5,
        description="Maximum coverage + extra email pivots + graph + recommendations",
    ),
}


def get_profile(name: str) -> ScanProfile:
    return PROFILES.get(name, PROFILES["standard"])
