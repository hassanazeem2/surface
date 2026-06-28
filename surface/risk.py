"""Additive risk scoring engine."""

from __future__ import annotations

from surface.ui import C, bold, dim, orange, red, section, teal, yellow


class RiskScore:
    def __init__(self) -> None:
        self.score = 0
        self.findings: list[str] = []

    def add(self, points: int, reason: str) -> None:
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

    def to_dict(self) -> dict:
        grade, summary, level = self.grade()
        return {
            "score": self.score,
            "grade": grade,
            "level": level,
            "summary": summary,
            "findings": [f.strip() for f in self.findings],
        }
