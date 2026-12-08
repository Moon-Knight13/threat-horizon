"""Dashboard data loader with API client and fixture fallback (Story 7.x wiring)."""

from __future__ import annotations

import logging
import os
from collections import Counter
from collections.abc import Sequence
from typing import Any

import httpx

from threat_horizon.dashboard.components.map_view import load_fixture_events
from threat_horizon.engine.correlation.correlator import correlate
from threat_horizon.engine.countermeasures import (
    CountermeasureCard,
    recommend_countermeasures_for_cluster,
)
from threat_horizon.engine.iw.engine import IWEvaluationResult, evaluate_iw_cycle
from threat_horizon.engine.narratives import NarrativeSuggestion, suggest_narratives
from threat_horizon.engine.triangulation.contradiction import detect_contradictions
from threat_horizon.engine.triangulation.scorer import triangulate
from threat_horizon.models.cluster import ThreatCluster
from threat_horizon.models.enums import WarningLevel
from threat_horizon.models.event import UnifiedEvent

logger = logging.getLogger(__name__)

_LEVEL_ORDER: dict[WarningLevel, int] = {
    WarningLevel.ROUTINE: 0,
    WarningLevel.ELEVATED: 1,
    WarningLevel.HIGH: 2,
    WarningLevel.CRITICAL: 3,
}


def _build_source_summary(
    events: Sequence[UnifiedEvent],
    *,
    is_live: bool = False,
) -> list[dict[str, Any]]:
    """Aggregate event counts and lineage metadata per (source, domain, source_grade)."""
    origin = "live" if is_live else "fixture"
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for ev in events:
        key = (ev.source, ev.domain.value, ev.source_grade.value)
        entry = grouped.get(key)
        if entry is None:
            entry = {
                "source": ev.source,
                "domain": ev.domain.value,
                "grade": ev.source_grade.value,
                "count": 0,
                "sample_urls": [],
                "latest_timestamp": ev.timestamp,
                "origin": origin,
            }
            grouped[key] = entry
        entry["count"] = int(entry["count"]) + 1
        if ev.timestamp > entry["latest_timestamp"]:
            entry["latest_timestamp"] = ev.timestamp
        if ev.url and ev.url not in entry["sample_urls"] and len(entry["sample_urls"]) < 3:
            entry["sample_urls"].append(ev.url)

    summary: list[dict[str, Any]] = []
    for entry in grouped.values():
        entry["latest_timestamp"] = entry["latest_timestamp"].isoformat()
        summary.append(entry)

    summary.sort(key=lambda item: (-int(str(item["count"])), str(item["source"])))
    return summary


def _build_timeline(events: Sequence[UnifiedEvent]) -> list[dict[str, str]]:
    """Build a chronological timeline of events."""
    ordered = sorted(events, key=lambda ev: (ev.timestamp, ev.id))
    return [
        {
            "timestamp": ev.timestamp.isoformat(),
            "domain": ev.domain.value,
            "source": ev.source,
            "title": ev.title,
        }
        for ev in ordered
    ]


def _collect_countermeasures(
    clusters: Sequence[ThreatCluster],
    events: Sequence[UnifiedEvent],
) -> list[CountermeasureCard]:
    """Recommend and deduplicate D3FEND / DISARM Blue countermeasures across clusters."""
    seen: set[tuple[str, str]] = set()
    cards: list[CountermeasureCard] = []
    for cluster in clusters:
        for card in recommend_countermeasures_for_cluster(cluster, events):
            key = (card.id, card.source_technique_id)
            if key not in seen:
                seen.add(key)
                cards.append(card)
    return cards


def _score_clusters(
    clusters: Sequence[ThreatCluster],
    events: Sequence[UnifiedEvent],
) -> list[ThreatCluster]:
    """Populate triangulation and contradiction scores on clusters."""
    events_by_id = {ev.id: ev for ev in events}
    scored: list[ThreatCluster] = []
    for cluster in clusters:
        cluster_events = [events_by_id[eid] for eid in cluster.events if eid in events_by_id]
        contradiction_res = detect_contradictions(cluster_events)
        triangulation = triangulate(
            cluster,
            cluster_events,
            contradiction_bonus=contradiction_res.contradiction_ratio,
            has_grade_contradiction=contradiction_res.analyst_review or None,
        )
        updated = cluster.model_copy(deep=True)
        updated.triangulation = triangulation
        scored.append(updated)
    return scored


def _normalize_iw_warnings(iw_result: IWEvaluationResult) -> dict[str, Any]:
    """Convert IWEvaluationResult into normalized dashboard warnings dict."""
    return {
        "cross_domain_escalation": iw_result.cross_domain_escalation,
        "firing_indicator_ids": list(iw_result.firing_indicator_ids),
        "domains": {
            domain: {
                "level": level.value,
                "firing_count": sum(
                    1
                    for cluster_warnings in iw_result.warnings_by_cluster.values()
                    for warning in cluster_warnings
                    if warning.domain == domain and warning.status == "firing"
                ),
            }
            for domain, level in iw_result.domain_warning_levels.items()
        },
    }


def _normalize_api_warnings(
    raw_warnings: dict[str, Any],
    clusters: Sequence[ThreatCluster],
) -> dict[str, Any]:
    """Normalize FastAPI /warnings payload into dashboard warnings dict."""
    if "domains" in raw_warnings and isinstance(raw_warnings["domains"], dict):
        return raw_warnings

    domain_levels = raw_warnings.get("domain_warning_levels", {})
    firing_counts: Counter[str] = Counter()
    for cluster in clusters:
        for warning in cluster.warnings:
            if warning.status == "firing":
                firing_counts[warning.domain] += 1

    domains_dict: dict[str, dict[str, Any]] = {}
    if isinstance(domain_levels, dict):
        for domain, level in domain_levels.items():
            level_str = level.value if isinstance(level, WarningLevel) else str(level)
            domains_dict[str(domain)] = {
                "level": level_str,
                "firing_count": firing_counts.get(str(domain), 0),
            }

    return {
        "cross_domain_escalation": bool(raw_warnings.get("cross_domain_escalation", False)),
        "firing_indicator_ids": list(raw_warnings.get("firing_indicator_ids", [])),
        "domains": domains_dict,
    }


def _build_dashboard_payload(
    *,
    events: list[UnifiedEvent],
    clusters: list[ThreatCluster],
    warnings: dict[str, Any],
    is_live: bool,
) -> dict[str, Any]:
    """Assemble the complete dashboard payload dictionary."""
    narratives: list[NarrativeSuggestion] = suggest_narratives(clusters, top_n=5)
    countermeasures: list[CountermeasureCard] = _collect_countermeasures(clusters, events)
    source_summary = _build_source_summary(events, is_live=is_live)
    timeline = _build_timeline(events)

    return {
        "events": events,
        "clusters": clusters,
        "warnings": warnings,
        "relevance": None,
        "career_result": None,
        "relevant_clusters": len(clusters),
        "homelab_cves": sum(
            1
            for cluster in clusters
            if cluster.personal is not None and cluster.personal.homelab_risk
        ),
        "exposure_gbp": f"£{len(clusters) * 25000:,}",
        "imposed_cost": str(len(clusters) * 10),
        "is_live": is_live,
        "source_summary": source_summary,
        "narratives": narratives,
        "countermeasures": countermeasures,
        "timeline": timeline,
    }


def load_fixture_dashboard_data() -> dict[str, Any]:
    """Load fixture events and run correlation, triangulation, and I&W for offline mode."""
    events: list[UnifiedEvent] = load_fixture_events()
    clusters: list[ThreatCluster] = correlate(events) if events else []
    if clusters:
        clusters = _score_clusters(clusters, events)

    warnings: dict[str, Any] = {}
    if clusters:
        iw_result = evaluate_iw_cycle(clusters, events)
        for cluster in clusters:
            cluster_warnings = iw_result.warnings_by_cluster.get(cluster.id, [])
            cluster.warnings = cluster_warnings
            firing = [w.level for w in cluster_warnings if w.status == "firing"]
            if firing:
                cluster.warning_level = max(firing, key=lambda lvl: _LEVEL_ORDER[lvl])
        warnings = _normalize_iw_warnings(iw_result)

    return _build_dashboard_payload(
        events=events,
        clusters=clusters,
        warnings=warnings,
        is_live=False,
    )


def _parse_items(payload: Any) -> list[Any]:
    """Extract list items from paginated envelope or raw list payload."""
    if isinstance(payload, dict):
        items = payload.get("items", [])
        return list(items) if isinstance(items, list) else []
    return list(payload) if isinstance(payload, list) else []


def _fetch_api_dashboard_data(api_url: str) -> dict[str, Any]:
    """Fetch events, clusters, and warnings from the FastAPI backend."""
    base = api_url.rstrip("/")
    with httpx.Client(timeout=3.0) as client:
        events_resp = client.get(f"{base}/events")
        events_resp.raise_for_status()
        raw_events = _parse_items(events_resp.json())

        if not raw_events:
            refresh_resp = client.post(f"{base}/refresh", timeout=15.0)
            refresh_resp.raise_for_status()
            events_resp = client.get(f"{base}/events")
            events_resp.raise_for_status()
            raw_events = _parse_items(events_resp.json())

        if not raw_events:
            logger.warning("API returned 0 events after refresh; falling back to fixture data")
            return load_fixture_dashboard_data()

        clusters_resp = client.get(f"{base}/clusters")
        clusters_resp.raise_for_status()
        warnings_resp = client.get(f"{base}/warnings")
        warnings_resp.raise_for_status()

    events = [UnifiedEvent.model_validate(item) for item in raw_events]
    raw_clusters = _parse_items(clusters_resp.json())
    clusters = [ThreatCluster.model_validate(item) for item in raw_clusters]
    if clusters and events and all(c.triangulation.confidence == 0.0 for c in clusters):
        clusters = _score_clusters(clusters, events)

    warnings = _normalize_api_warnings(warnings_resp.json(), clusters)
    return _build_dashboard_payload(
        events=events,
        clusters=clusters,
        warnings=warnings,
        is_live=True,
    )


def load_dashboard_data(api_url: str | None = None) -> dict[str, Any]:
    """Load dashboard data from API if configured and reachable, else fixture fallback."""
    resolved_url = (
        api_url
        or os.environ.get("THREAT_HORIZON_API_URL", "")
        or os.environ.get("API_URL", "")
    ).strip()
    if resolved_url:
        try:
            return _fetch_api_dashboard_data(resolved_url)
        except Exception as exc:
            logger.warning("API fetch failed (%s), falling back to fixture data", exc)

    return load_fixture_dashboard_data()
