"""Personal relevance scorer comparing clusters against local profile.yaml (FR-24)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from threat_horizon.models.cluster import PersonalRelevance, ThreatCluster
from threat_horizon.models.event import Entity, UnifiedEvent
from threat_horizon.relevance.profile import PersonalProfile, load_profile

_PRODUCT_ENTITY_TYPES: frozenset[str] = frozenset(
    {"product", "software", "cpe", "technology", "tech", "org"}
)

_ORG_SECTOR_MAP: dict[str, str] = {
    "microsoft": "technology",
    "google": "technology",
    "alphabet": "technology",
    "apple": "technology",
    "amazon": "technology",
    "aws": "technology",
    "meta": "technology",
    "oracle": "technology",
    "ibm": "technology",
    "cisco": "technology",
    "connectwise": "technology",
    "crowdstrike": "cybersecurity",
    "palo alto networks": "cybersecurity",
    "fortinet": "cybersecurity",
    "mandiant": "cybersecurity",
    "sentinelone": "cybersecurity",
}


def _dedupe_preserve_order(items: Sequence[str]) -> list[str]:
    """Deduplicate strings case-insensitively while preserving order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        key = item.strip().lower()
        if key and key not in seen:
            seen.add(key)
            result.append(item)
    return result


def _extract_cve_ids(cluster: ThreatCluster) -> list[str]:
    """Return CVE identifiers present in the cluster's entities."""
    cves: list[str] = []
    for entity in cluster.entities:
        val = entity.value.strip()
        if entity.type.strip().lower() == "cve" or val.upper().startswith("CVE-"):
            cves.append(val.upper())
    return _dedupe_preserve_order(cves)


def _extract_product_entities(
    cluster: ThreatCluster,
    events: Sequence[UnifiedEvent] | None = None,
) -> list[Entity]:
    """Return product/CPE/org/tech entities from cluster and optional events."""
    products: list[Entity] = [
        entity
        for entity in cluster.entities
        if entity.type.strip().lower() in _PRODUCT_ENTITY_TYPES
    ]
    if events:
        for ev in events:
            for entity in ev.entities:
                if entity.type.strip().lower() in _PRODUCT_ENTITY_TYPES:
                    products.append(entity)
    return products


def _match_sectors(cluster: ThreatCluster, profile_sectors: Sequence[str]) -> list[str]:
    """Match cluster sector and known org entities against profile.sectors."""
    profile_by_lower = {s.strip().lower(): s for s in profile_sectors if s.strip()}
    matched: list[str] = []

    for entity in cluster.entities:
        val_lower = entity.value.strip().lower()
        etype = entity.type.strip().lower()
        if val_lower in profile_by_lower:
            matched.append(profile_by_lower[val_lower])
        if etype == "org" and val_lower in _ORG_SECTOR_MAP:
            mapped_sector = _ORG_SECTOR_MAP[val_lower]
            if mapped_sector in profile_by_lower:
                matched.append(profile_by_lower[mapped_sector])

    return _dedupe_preserve_order(matched)


def _match_terms(entities: Sequence[Entity], profile_terms: Sequence[str]) -> list[str]:
    """Match entity values against a list of profile terms (case-insensitive)."""
    entity_values = {e.value.strip().lower(): e.value.strip() for e in entities if e.value.strip()}
    matched: list[str] = []
    for term in profile_terms:
        key = term.strip().lower()
        if not key:
            continue
        if key in entity_values or any(key in ev or ev in key for ev in entity_values):
            matched.append(term)
    return _dedupe_preserve_order(matched)


def score_relevance(
    cluster: ThreatCluster,
    profile: PersonalProfile | None = None,
    *,
    events: Sequence[UnifiedEvent] | None = None,
    profile_path: Path | str | None = None,
) -> PersonalRelevance | None:
    """Score a ThreatCluster against a PersonalProfile per FR-24.

    Returns ``None`` gracefully when no profile is available.
    """
    resolved_profile = profile
    if resolved_profile is None and profile_path is not None:
        resolved_profile = load_profile(profile_path)
    if resolved_profile is None:
        return None

    action_items: list[str] = []

    if not resolved_profile.sectors:
        affected_sectors: list[str] = []
        action_items.append("profile incomplete — add sectors")
    else:
        affected_sectors = _match_sectors(cluster, resolved_profile.sectors)

    affected_skills = _match_terms(cluster.entities, resolved_profile.skills)

    product_entities = _extract_product_entities(cluster, events)
    tech_exposure = _match_terms(cluster.entities, resolved_profile.technologies)

    cve_ids = _extract_cve_ids(cluster)
    homelab_risk: str | None = None

    if cve_ids:
        primary_cve = cve_ids[0]
        if not product_entities:
            homelab_risk = "CVE product data unavailable — check manually"
        else:
            matched_homelab = _match_terms(product_entities, resolved_profile.homelab)
            if matched_homelab:
                # Preserve original entity casing if available for display
                first_key = matched_homelab[0].strip().lower()
                display_name = next(
                    (
                        e.value.strip()
                        for e in product_entities
                        if first_key in e.value.strip().lower()
                    ),
                    matched_homelab[0],
                )
                homelab_risk = f"{primary_cve} affects your {display_name}"
                for item in matched_homelab:
                    action_items.append(f"patch {item.lower()}")

        for tech in tech_exposure:
            action_items.append(f"patch {tech.lower()}")

    return PersonalRelevance(
        affected_sectors=affected_sectors,
        affected_skills=affected_skills,
        career_signal=None,
        homelab_risk=homelab_risk,
        tech_exposure=tech_exposure,
        action_items=_dedupe_preserve_order(action_items),
    )


__all__ = ["score_relevance"]
