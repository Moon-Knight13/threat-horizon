"""Enrichment pipeline chaining keyword and structured metadata extractors (FR-04)."""

from __future__ import annotations

from threat_horizon.engine.enrichment.keywords import (
    extract_countries,
    extract_cves,
    extract_orgs,
    extract_sectors,
)
from threat_horizon.models.event import Entity, UnifiedEvent


def _extract_structured_metadata_entities(event: UnifiedEvent) -> list[Entity]:
    """Extract additional CVE, org, and sector entities from structured EventMetadata."""
    if event.metadata is None:
        return []

    extra: list[Entity] = []

    if event.metadata.external_id:
        extra.extend(extract_cves(event.metadata.external_id))

    if event.metadata.company:
        company_clean = event.metadata.company.strip()
        if len(company_clean) >= 2:
            matched_orgs = extract_orgs(company_clean)
            if matched_orgs:
                extra.extend(matched_orgs)
            else:
                extra.append(Entity(type="org", value=company_clean, source="keyword_org"))

    if event.metadata.sector:
        sector_clean = event.metadata.sector.strip()
        if len(sector_clean) >= 2:
            matched_sectors = extract_sectors(sector_clean)
            if matched_sectors:
                extra.extend(matched_sectors)
            else:
                extra.append(
                    Entity(type="sector", value=sector_clean.lower(), source="keyword_sector")
                )

    return extra


def enrich(event: UnifiedEvent) -> UnifiedEvent:
    """Enrich a UnifiedEvent with extracted CVE, country, org, and sector entities.

    Preserves existing entities on the event and deduplicates case-insensitively by
    ``(entity.type.lower(), entity.value.lower())``. Returns an updated copy without
    mutating the input instance.
    """
    title = event.title or ""
    summary = event.summary or ""
    text = f"{title} {summary}".strip()

    candidates: list[Entity] = [
        *(event.entities or []),
        *extract_cves(text),
        *extract_countries(event),
        *extract_orgs(text),
        *extract_sectors(text),
        *_extract_structured_metadata_entities(event),
    ]

    merged: list[Entity] = []
    seen: set[tuple[str, str]] = set()
    for entity in candidates:
        dedup_key = (entity.type.lower(), entity.value.lower())
        if dedup_key not in seen:
            seen.add(dedup_key)
            merged.append(entity)

    return event.model_copy(update={"entities": merged})
