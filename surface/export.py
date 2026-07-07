"""Export scan history and correlation graphs to external formats."""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path

from openosint.correlation import EntityGraph

from surface.history import ScanHistory


def export_history_csv(history: ScanHistory, outpath: str, target: str | None = None) -> str:
    rows = history.list_scans(target=target, limit=10_000)
    path = Path(outpath)
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["id", "target", "mode", "profile", "risk_score", "risk_grade", "elapsed", "created_at"],
        )
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "id": r["id"],
                "target": r["target"],
                "mode": r["mode"],
                "profile": r.get("profile", "standard"),
                "risk_score": r["risk_score"],
                "risk_grade": r["risk_grade"],
                "elapsed": r.get("elapsed", ""),
                "created_at": r["created_at"],
            })
    return str(path)


def export_history_json(history: ScanHistory, outpath: str, target: str | None = None) -> str:
    rows = history.list_scans(target=target, limit=10_000)
    full = []
    for r in rows:
        entry = dict(r)
        detail = history.get(r["id"])
        if detail:
            entry["report"] = json.loads(detail["report_json"])
        full.append(entry)
    path = Path(outpath)
    path.write_text(json.dumps(full, indent=2, default=str))
    return str(path)


def export_graph(graph_dict: dict, fmt: str, outdir: str, target: str) -> str:
    """Export graph as mermaid, graphml, or json."""
    safe = target.replace("@", "_at_").replace(".", "_").replace("/", "_")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fmt = fmt.lower()
    path = Path(outdir) / f"surface_graph_{safe}_{ts}.{fmt}"

    if fmt == "json":
        path.write_text(json.dumps(graph_dict, indent=2))
        return str(path)

    # Rebuild EntityGraph from dict for mermaid/graphml export
    from openosint.correlation import Entity, EntityGraph, EntityType, Relationship, make_entity

    graph = EntityGraph()
    nodes = graph_dict.get("nodes", [])
    index: dict[int, Entity] = {}
    for n in nodes:
        etype = EntityType(n["type"])
        e = make_entity(etype, n["value"], n.get("confidence", 0.8), ",".join(n.get("tools", [])))
        canonical = graph.add_entity(e)
        index[n["id"]] = canonical

    for link in graph_dict.get("links", []):
        src = index.get(link["source"])
        tgt = index.get(link["target"])
        if src and tgt:
            graph.add_relationship(
                Relationship(src, tgt, link.get("kind", "linked"), link.get("tool", "surface"), 0.8)
            )

    if fmt == "mermaid":
        path.write_text(graph.to_mermaid())
    elif fmt == "graphml":
        path.write_text(graph.to_graphml())
    else:
        raise ValueError(f"Unknown graph format: {fmt}")
    return str(path)
