"""Additive risk scoring engine with remediation recommendations."""

from __future__ import annotations

from surface.ui import C, bold, dim, orange, red, section, teal, yellow


RECOMMENDATIONS: dict[str, str] = {
    "breach": "Rotate credentials for affected services and enable MFA everywhere possible.",
    "spf": "Tighten SPF policy — replace ~all or +all with -all after verifying senders.",
    "dmarc": "Add a DMARC record with p=reject or p=quarantine to prevent email spoofing.",
    "subdomain": "Review exposed subdomains — decommission unused ones and restrict dev/staging.",
    "paste": "Assume credentials in paste dumps are compromised — rotate immediately.",
    "shodan": "Close unnecessary ports and patch CVEs flagged by Shodan.",
    "github": "Remove leaked emails from git history using git filter-repo or BFG.",
    "holehe": "Audit linked accounts — remove unused profiles that expand attack surface.",
    "abuse": "Investigate IP abuse reports — may indicate compromised host or open relay.",
}


class RiskScore:
    def __init__(self) -> None:
        self.score = 0
        self.findings: list[str] = []
        self.contributions: list[dict[str, int | str | None]] = []
        self.recommendations: list[str] = []

    def add(self, points: int, reason: str, rec_key: str | None = None) -> None:
        self.score += points
        self.findings.append(f"  +{points:>3}  {reason}")
        self.contributions.append(
            {
                "points": points,
                "reason": reason,
                "category": rec_key,
            }
        )
        if rec_key and rec_key in RECOMMENDATIONS:
            rec = RECOMMENDATIONS[rec_key]
            if rec not in self.recommendations:
                self.recommendations.append(rec)

    def grade(self) -> tuple[str, str, str]:
        if self.score >= 80:
            return "CRITICAL", "Severe public exposure detected", "critical"
        if self.score >= 50:
            return "HIGH", "Significant attack surface found", "high"
        if self.score >= 25:
            return "MEDIUM", "Moderate exposure — review recommended", "medium"
        return "LOW", "Minimal public exposure", "low"

    def render(self) -> None:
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
        if self.recommendations:
            print(f"\n  {dim('Recommendations:')}")
            for i, rec in enumerate(self.recommendations, 1):
                print(f"  {teal(f'{i}.')} {dim(rec)}")

    def to_dict(self) -> dict:
        grade, summary, level = self.grade()
        return {
            "score": self.score,
            "grade": grade,
            "level": level,
            "summary": summary,
            "findings": [f.strip() for f in self.findings],
            "contributions": [dict(contribution) for contribution in self.contributions],
            "recommendations": self.recommendations,
        }
