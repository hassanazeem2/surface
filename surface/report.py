"""JSON / Markdown report writer."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from surface import __version__ as VERSION


class Report:
    def __init__(self, target: str, mode: str, profile: str = "standard"):
        self.target = target
        self.mode = mode
        self.profile = profile
        self.ts = datetime.now().isoformat()
        self.elapsed: float | None = None
        self.data: dict = {
            "target": target,
            "mode": mode,
            "profile": profile,
            "timestamp": self.ts,
            "version": VERSION,
            "sections": {},
            "risk": None,
            "graph": None,
            "diff": None,
        }

    def add(self, key: str, value: str) -> None:
        self.data["sections"][key] = value

    def set_risk(self, risk) -> None:
        self.data["risk"] = risk.to_dict()

    def set_elapsed(self, seconds: float) -> None:
        self.elapsed = seconds
        self.data["elapsed_seconds"] = round(seconds, 1)

    def set_graph(self, graph_dict: dict, mermaid: str = "") -> None:
        self.data["graph"] = graph_dict
        self.data["graph_mermaid"] = mermaid

    def set_diff(self, diff: dict) -> None:
        self.data["diff"] = diff

    def to_json(self) -> str:
        return json.dumps(self.data, indent=2, default=str)

    def save(self, outdir: str = ".") -> str:
        safe = self.target.replace("@", "_at_").replace(".", "_").replace("/", "_")
        fname = f"surface_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        fpath = Path(outdir) / fname
        fpath.write_text(self.to_json())
        return str(fpath)

    def save_markdown(self, outdir: str = ".") -> str:
        safe = self.target.replace("@", "_at_").replace(".", "_").replace("/", "_")
        fname = f"surface_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        fpath = Path(outdir) / fname
        lines = [
            f"# SURFACE Report — `{self.target}`",
            f"**Mode:** {self.mode}  |  **Profile:** {self.profile}  |  **Generated:** {self.ts}  |  **v{VERSION}**",
            "",
        ]
        if self.data.get("risk"):
            r = self.data["risk"]
            lines += [f"**Risk:** {r['grade']} ({r['score']}/100+) — {r['summary']}", ""]
            if r.get("recommendations"):
                lines += ["**Recommendations:**"]
                for i, rec in enumerate(r["recommendations"], 1):
                    lines.append(f"{i}. {rec}")
                lines.append("")
        if self.data.get("diff"):
            d = self.data["diff"]
            lines += [f"**Changes since last scan:** +{d.get('added', 0)} new, -{d.get('removed', 0)} gone", ""]
        for section_name, content in self.data["sections"].items():
            lines += [f"## {section_name}", "```", content.strip(), "```", ""]
        if self.data.get("graph_mermaid"):
            lines += ["## Entity Graph", "```mermaid", self.data["graph_mermaid"], "```", ""]
        fpath.write_text("\n".join(lines))
        return str(fpath)
