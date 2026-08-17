"""
Self-contained HTML report with interactive entity graph (D3).
"""

from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path

NODE_COLORS = {
    "email": "#f59e0b",
    "username": "#8b5cf6",
    "domain": "#00c8b4",
    "ip": "#3b82f6",
    "phone": "#ec4899",
    "url": "#64748b",
    "org": "#f97316",
    "asn": "#06b6d4",
    "person": "#a78bfa",
    "hash": "#ef4444",
}

RISK_COLORS = {
    "LOW": "#00c8b4",
    "MEDIUM": "#eab308",
    "HIGH": "#f97316",
    "CRITICAL": "#ef4444",
}


def _esc(text: str) -> str:
    return html.escape(str(text))


def _render_risk_contributions(risk: dict) -> str:
    contributions = []
    for item in risk.get("contributions", []):
        if not isinstance(item, dict):
            continue
        points = item.get("points")
        if not isinstance(points, int) or isinstance(points, bool) or points <= 0:
            continue
        contributions.append(
            {
                "points": points,
                "reason": item.get("reason", "Unspecified risk"),
                "category": item.get("category") or "general",
            }
        )

    if not contributions:
        return ""

    total = sum(item["points"] for item in contributions)
    rows = []
    for item in contributions:
        percentage = item["points"] / total * 100
        rows.append(
            f"""<div class="contribution-row">
  <div class="contribution-label">
    <span>{_esc(item["reason"])}</span>
    <span class="contribution-category">{_esc(item["category"])}</span>
  </div>
  <div class="contribution-value">+{item["points"]} <span>{percentage:.0f}%</span></div>
  <div class="contribution-track" aria-hidden="true">
    <div class="contribution-bar" style="width:{percentage:.2f}%"></div>
  </div>
</div>"""
        )

    return (
        "<section class='contributions-card' aria-labelledby='risk-contributions-title'>"
        "<div class='contributions-heading'>"
        "<h2 id='risk-contributions-title'>Risk contribution</h2>"
        f"<span>{total} total points</span>"
        "</div>"
        f"<div class='contributions-list'>{''.join(rows)}</div>"
        "</section>"
    )


def render_html(report_data: dict, graph_dict: dict, mermaid: str) -> str:
    target = _esc(report_data.get("target", "unknown"))
    mode = _esc(report_data.get("mode", ""))
    ts = _esc(report_data.get("timestamp", datetime.now().isoformat()))
    version = _esc(report_data.get("version", ""))
    risk = report_data.get("risk") or {}
    grade = risk.get("grade", "LOW")
    score = risk.get("score", 0)
    summary = _esc(risk.get("summary", ""))
    profile = _esc(report_data.get("profile", "standard"))
    diff = report_data.get("diff")

    sections_html = []
    for name, content in report_data.get("sections", {}).items():
        sections_html.append(
            f"""<details class="section" open>
  <summary>{_esc(name)}</summary>
  <pre>{_esc(content.strip())}</pre>
</details>"""
        )

    elapsed = report_data.get("elapsed_seconds", "—")
    risk_color = RISK_COLORS.get(grade, "#00c8b4")

    findings_html = ""
    for f in risk.get("findings", []):
        findings_html += f"<li>{_esc(f)}</li>"

    recs_html = ""
    for i, rec in enumerate(risk.get("recommendations", []), 1):
        recs_html += f"<li>{_esc(rec)}</li>"
    recs_block = (
        f"<div class='recs-card'><h3>Recommendations</h3><ol>{recs_html}</ol></div>"
        if recs_html else ""
    )
    contributions_block = _render_risk_contributions(risk)

    diff_html = ""
    if diff:
        diff_items = ""
        for f in diff.get("added_findings", [])[:10]:
            diff_items += f"<li class='added'>+ {_esc(f)}</li>"
        for f in diff.get("removed_findings", [])[:10]:
            diff_items += f"<li class='removed'>- {_esc(f)}</li>"
        delta = diff.get("risk_delta", 0)
        diff_html = (
            f"<div class='diff-card'><h3>Changes since last scan</h3>"
            f"<p>Risk {diff.get('old_risk', 0)} → {diff.get('new_risk', 0)} "
            f"({'+' if delta > 0 else ''}{delta}) · "
            f"+{diff.get('added', 0)} new · -{diff.get('removed', 0)} gone</p>"
            f"<ul>{diff_items}</ul></div>"
        )

    graph_json = json.dumps(graph_dict)
    nodes = graph_dict.get("nodes", [])
    links = graph_dict.get("links", [])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SURFACE Report — {target}</title>
<style>
  :root {{
    --bg: #0d1117;
    --panel: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --teal: #00c8b4;
    --accent: {risk_color};
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    padding: 2rem;
    max-width: 1200px;
    margin: 0 auto;
  }}
  header {{
    border-bottom: 1px solid var(--border);
    padding-bottom: 1.5rem;
    margin-bottom: 2rem;
  }}
  h1 {{ font-size: 1.75rem; color: var(--teal); letter-spacing: 0.05em; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; margin-top: 0.5rem; }}
  .risk-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-left: 4px solid var(--accent);
    border-radius: 8px;
    padding: 1.25rem 1.5rem;
    margin-bottom: 2rem;
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 1rem 2rem;
    align-items: center;
  }}
  .risk-score {{
    font-size: 2.5rem;
    font-weight: 700;
    color: var(--accent);
  }}
  .risk-grade {{ font-size: 1.25rem; font-weight: 600; color: var(--accent); }}
  .risk-note {{ color: var(--muted); }}
  .risk-findings {{ grid-column: 1 / -1; margin-top: 0.5rem; }}
  .risk-findings ul {{ margin-left: 1.25rem; color: var(--muted); font-size: 0.85rem; }}
  .contributions-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1.25rem 1.5rem;
    margin-bottom: 2rem;
  }}
  .contributions-heading {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 1rem;
    margin-bottom: 1rem;
  }}
  .contributions-heading h2 {{
    color: var(--text);
    font-size: 1rem;
  }}
  .contributions-heading span {{ color: var(--muted); font-size: 0.8rem; }}
  .contributions-list {{ display: grid; gap: 0.9rem; }}
  .contribution-row {{
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 0.35rem 1rem;
  }}
  .contribution-label {{
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.85rem;
  }}
  .contribution-label > span:first-child {{
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}
  .contribution-category {{
    flex: none;
    color: var(--muted);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 0.05rem 0.4rem;
    font-size: 0.68rem;
  }}
  .contribution-value {{
    color: var(--accent);
    font-size: 0.8rem;
    font-weight: 600;
  }}
  .contribution-value span {{ color: var(--muted); font-weight: 400; margin-left: 0.25rem; }}
  .contribution-track {{
    grid-column: 1 / -1;
    height: 7px;
    overflow: hidden;
    background: var(--border);
    border-radius: 999px;
  }}
  .contribution-bar {{
    height: 100%;
    min-width: 2px;
    background: var(--accent);
    border-radius: inherit;
  }}
  .grid {{ display: grid; grid-template-columns: 1fr; gap: 2rem; }}
  @media (min-width: 900px) {{ .grid {{ grid-template-columns: 1fr 1fr; }} }}
  .panel {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }}
  .panel h2 {{
    font-size: 0.85rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    padding: 0.75rem 1rem;
    border-bottom: 1px solid var(--border);
  }}
  #graph-wrap {{ width: 100%; height: 420px; position: relative; }}
  #graph {{ width: 100%; height: 100%; }}
  .node-label {{
    font-size: 10px;
    fill: var(--text);
    pointer-events: none;
  }}
  details.section {{
    border-bottom: 1px solid var(--border);
  }}
  details.section summary {{
    cursor: pointer;
    padding: 0.75rem 1rem;
    font-weight: 600;
    color: var(--teal);
    user-select: none;
  }}
  details.section summary:hover {{ background: rgba(0,200,180,0.05); }}
  details.section pre {{
    padding: 0 1rem 1rem;
    font-size: 0.78rem;
    color: var(--muted);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 300px;
    overflow-y: auto;
  }}
  .stats {{
    display: flex;
    gap: 1.5rem;
    padding: 0.75rem 1rem;
    font-size: 0.85rem;
    color: var(--muted);
    border-top: 1px solid var(--border);
  }}
  .legend {{ display: flex; flex-wrap: wrap; gap: 0.5rem 1rem; padding: 0.75rem 1rem; }}
  .legend span {{ font-size: 0.75rem; display: flex; align-items: center; gap: 0.35rem; }}
  .dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; }}
  .diff-card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    padding: 1rem 1.25rem; margin-bottom: 2rem;
  }}
  .diff-card h3 {{ font-size: 0.85rem; color: var(--muted); margin-bottom: 0.5rem; }}
  .diff-card .added {{ color: #00c8b4; }}
  .diff-card .removed {{ color: #ef4444; }}
  .profile-badge {{
    display: inline-block; background: rgba(0,200,180,0.15); color: var(--teal);
    padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.8rem; margin-left: 0.5rem;
  }}
  .recs-card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    padding: 1rem 1.25rem; margin-bottom: 2rem;
  }}
  .recs-card h3 {{ font-size: 0.85rem; color: var(--muted); margin-bottom: 0.5rem; }}
  .recs-card ol {{ margin-left: 1.25rem; color: var(--muted); font-size: 0.85rem; }}
  footer {{
    margin-top: 3rem;
    padding-top: 1rem;
    border-top: 1px solid var(--border);
    color: var(--muted);
    font-size: 0.8rem;
    text-align: center;
  }}
</style>
</head>
<body>
<header>
  <h1>SURFACE</h1>
  <p class="meta">Target: <strong>{target}</strong> &nbsp;·&nbsp; Mode: {mode}
  <span class="profile-badge">{profile}</span> &nbsp;·&nbsp; {ts} &nbsp;·&nbsp; v{version}</p>
</header>

{diff_html}

{recs_block}

<div class="risk-card">
  <div>
    <div class="risk-score">{score}</div>
    <div style="color:var(--muted);font-size:0.8rem">/ 100+</div>
  </div>
  <div>
    <div class="risk-grade">{_esc(grade)}</div>
    <div class="risk-note">{summary}</div>
    <div class="meta" style="margin-top:0.25rem">Completed in {elapsed}s</div>
  </div>
  {"<div class='risk-findings'><ul>" + findings_html + "</ul></div>" if findings_html else ""}
</div>

{contributions_block}

<div class="grid">
  <div class="panel">
    <h2>Entity Correlation Graph</h2>
    <div class="legend">
      {"".join(f'<span><span class="dot" style="background:{c}"></span>{t}</span>' for t, c in NODE_COLORS.items())}
    </div>
    <div id="graph-wrap"><svg id="graph"></svg></div>
    <div class="stats">
      <span>{len(nodes)} entities</span>
      <span>{len(links)} relationships</span>
    </div>
  </div>
  <div class="panel">
    <h2>Scan Sections</h2>
    {"".join(sections_html) if sections_html else "<p style='padding:1rem;color:var(--muted)'>No sections.</p>"}
  </div>
</div>

<footer>
  SURFACE · Powered by <a href="https://github.com/OpenOSINT/OpenOSINT" style="color:var(--teal)">OpenOSINT</a>
  · Authorized use only
</footer>

<script src="https://cdn.jsdelivr.net/npm/d3@7/dist/d3.min.js"></script>
<script>
const graphData = {graph_json};
const nodeColors = {json.dumps(NODE_COLORS)};

(function() {{
  const svg = d3.select("#graph");
  const wrap = document.getElementById("graph-wrap");
  const width = wrap.clientWidth;
  const height = wrap.clientHeight;
  svg.attr("viewBox", [0, 0, width, height]);

  const nodes = graphData.nodes.map(d => ({{...d}}));
  const links = graphData.links.map(d => ({{...d}}));

  if (!nodes.length) {{
    svg.append("text")
      .attr("x", width / 2).attr("y", height / 2)
      .attr("text-anchor", "middle").attr("fill", "#8b949e")
      .text("No entities extracted — run a fuller scan or check API keys.");
    return;
  }}

  const simulation = d3.forceSimulation(nodes)
    .force("link", d3.forceLink(links).id(d => d.id).distance(90))
    .force("charge", d3.forceManyBody().strength(-280))
    .force("center", d3.forceCenter(width / 2, height / 2))
    .force("collide", d3.forceCollide(28));

  const link = svg.append("g")
    .selectAll("line")
    .data(links)
    .join("line")
    .attr("stroke", "#30363d")
    .attr("stroke-width", 1.5)
    .attr("stroke-opacity", 0.7);

  const node = svg.append("g")
    .selectAll("g")
    .data(nodes)
    .join("g")
    .call(d3.drag()
      .on("start", (e, d) => {{
        if (!e.active) simulation.alphaTarget(0.3).restart();
        d.fx = d.x; d.fy = d.y;
      }})
      .on("drag", (e, d) => {{ d.fx = e.x; d.fy = e.y; }})
      .on("end", (e, d) => {{
        if (!e.active) simulation.alphaTarget(0);
        d.fx = null; d.fy = null;
      }}));

  node.append("circle")
    .attr("r", 14)
    .attr("fill", d => nodeColors[d.type] || "#64748b")
    .attr("stroke", "#0d1117")
    .attr("stroke-width", 2);

  node.append("title")
    .text(d => d.type + ": " + d.value + "\\nTools: " + (d.tools || []).join(", "));

  node.append("text")
    .attr("class", "node-label")
    .attr("dy", 28)
    .attr("text-anchor", "middle")
    .text(d => d.value.length > 22 ? d.value.slice(0, 20) + "…" : d.value);

  simulation.on("tick", () => {{
    link
      .attr("x1", d => d.source.x).attr("y1", d => d.source.y)
      .attr("x2", d => d.target.x).attr("y2", d => d.target.y);
    node.attr("transform", d => `translate(${{d.x}},${{d.y}})`);
  }});
}})();
</script>
</body>
</html>"""


def save_html(report_data: dict, graph_dict: dict, mermaid: str, outdir: str = ".") -> str:
    target = report_data.get("target", "unknown")
    safe = target.replace("@", "_at_").replace(".", "_").replace("/", "_")
    fname = f"surface_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    fpath = Path(outdir) / fname
    fpath.write_text(render_html(report_data, graph_dict, mermaid), encoding="utf-8")
    return str(fpath)
