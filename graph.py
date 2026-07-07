"""
Build an entity correlation graph from SURFACE scan results.

Uses OpenOSINT's extractors to parse tool output into linked entities.
"""

from __future__ import annotations

import re

from openosint.correlation import Entity, EntityGraph, EntityType, Relationship, make_entity
from openosint.extractors import EXTRACTOR_REGISTRY
from openosint.pivot import _detect_entity_type

SECTION_TOOL_MAP: dict[str, str] = {
    "whois": "search_whois",
    "dns": "search_dns",
    "subdomains": "search_domain",
    "ip_intel": "search_ip",
    "shodan": "search_shodan",
    "abuseipdb": "search_abuseipdb",
    "email_accounts": "search_email",
    "breaches": "search_breach",
    "platforms": "search_username",
    "github": "search_github",
    "pastes": "search_paste",
}

_EMAIL_FIND_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")


def _tool_for_section(section_key: str) -> str | None:
    if section_key in SECTION_TOOL_MAP:
        return SECTION_TOOL_MAP[section_key]
    if section_key.endswith("_accounts"):
        return "search_email"
    if section_key.endswith("_breaches"):
        return "search_breach"
    return None


def _primary_email(target: str, sections: dict[str, str]) -> str | None:
    if "@" in target:
        return target.strip()
    whois = sections.get("whois", "")
    found = _EMAIL_FIND_RE.findall(whois)
    return found[0] if found else None


def _domain_from_target(target: str, sections: dict[str, str]) -> str:
    if "@" not in target and "." in target:
        return target.strip().lower()
    whois = sections.get("whois", "")
    m = re.search(r"\[+\] Domain:\s*(\S+)", whois, re.IGNORECASE)
    return m.group(1).lower() if m else target


def _seed_for_section(section_key: str, target: str, sections: dict[str, str]) -> Entity:
    if section_key in ("email_accounts", "breaches", "pastes"):
        email = _primary_email(target, sections)
        if email:
            return make_entity(EntityType.EMAIL, email, 1.0, "surface")
    if section_key in ("platforms", "github") and "@" in target:
        local = target.split("@")[0]
        return make_entity(EntityType.USERNAME, local, 0.9, "surface")
    return _detect_entity_type(target)


def _email_from_pivot_key(section_key: str) -> str | None:
    if section_key.startswith("pivot_"):
        body = section_key[6:]
        for suffix in ("_accounts", "_breaches"):
            if body.endswith(suffix):
                return body[: -len(suffix)].replace("_at_", "@")
    if section_key.startswith("org_") and (section_key.endswith("_accounts") or section_key.endswith("_breaches")):
        prefix = section_key[4:].rsplit("_", 1)[0]
        return None  # handled separately with domain
    return None


def _org_email_from_section(section_key: str, target: str, sections: dict[str, str]) -> str | None:
    if not section_key.startswith("org_"):
        return None
    domain = _domain_from_target(target, sections)
    if section_key.endswith("_accounts"):
        prefix = section_key[4:-9]
        return f"{prefix}@{domain}"
    if section_key.endswith("_breaches"):
        prefix = section_key[4:-9]
        return f"{prefix}@{domain}"
    return None


def build_graph(target: str, sections: dict[str, str]) -> EntityGraph:
    graph = EntityGraph()
    root = _detect_entity_type(target)
    graph.add_entity(root)

    for section_key, raw in sections.items():
        if not raw or not raw.strip():
            continue

        tool = _tool_for_section(section_key)
        if not tool:
            continue

        extractor = EXTRACTOR_REGISTRY.get(tool)
        if not extractor:
            continue

        pivot_email = _email_from_pivot_key(section_key) or _org_email_from_section(section_key, target, sections)
        seed = (
            make_entity(EntityType.EMAIL, pivot_email, 1.0, "surface")
            if pivot_email
            else _seed_for_section(section_key, target, sections)
        )
        graph.add_entity(seed)

        try:
            entities, rels = extractor(raw, seed)
        except Exception:
            continue

        for entity in entities:
            graph.add_entity(entity)
        for rel in rels:
            graph.add_relationship(
                Relationship(
                    graph.add_entity(rel.source),
                    graph.add_entity(rel.target),
                    rel.kind,
                    rel.source_tool,
                    rel.confidence,
                )
            )

    return graph


def graph_summary(graph: EntityGraph) -> str:
    return graph.summary()


def export_formats() -> list[str]:
    """Supported standalone graph export formats."""
    return ["json", "mermaid", "graphml"]
