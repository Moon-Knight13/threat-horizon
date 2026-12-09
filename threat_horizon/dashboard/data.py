"""Dashboard data loader with API client and fixture fallback (Story 7.x wiring)."""

from __future__ import annotations

import json
import logging
import os
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

import httpx

from threat_horizon.dashboard.components.map_view import load_fixture_events
from threat_horizon.engine.correlation.correlator import correlate
from threat_horizon.engine.countermeasures import (
    CountermeasureCard,
    recommend_countermeasures_for_cluster,
)
from threat_horizon.engine.demo import DEFAULT_SCENARIO_PATH, load_demo_scenario
from threat_horizon.engine.iw.engine import IWEvaluationResult, evaluate_iw_cycle
from threat_horizon.engine.narratives import NarrativeSuggestion, suggest_narratives
from threat_horizon.engine.triangulation.contradiction import detect_contradictions
from threat_horizon.engine.triangulation.scorer import triangulate
from threat_horizon.models.cluster import PersonalRelevance, ThreatCluster
from threat_horizon.models.enums import WarningLevel
from threat_horizon.models.event import UnifiedEvent
from threat_horizon.relevance.career import CareerSignalResult, detect_career_signals
from threat_horizon.relevance.profile import load_profile
from threat_horizon.relevance.scorer import score_relevance

logger = logging.getLogger(__name__)

_LEVEL_ORDER: dict[WarningLevel, int] = {
    WarningLevel.ROUTINE: 0,
    WarningLevel.ELEVATED: 1,
    WarningLevel.HIGH: 2,
    WarningLevel.CRITICAL: 3,
}


def _resolve_origin(*, is_live: bool, feed_mode: str) -> str:
    """Resolve canonical provenance origin string for the current feed mode."""
    if feed_mode == "replay":
        return "simulated"
    return "live" if is_live else "fixture"


def _build_source_summary(
    events: Sequence[UnifiedEvent],
    *,
    is_live: bool = False,
    origin: str | None = None,
) -> list[dict[str, Any]]:
    """Aggregate event counts and lineage metadata per (source, domain, source_grade)."""
    resolved_origin = origin if origin is not None else ("live" if is_live else "fixture")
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
                "origin": resolved_origin,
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


def _build_triangulation_proofs(
    clusters: Sequence[ThreatCluster],
    events: Sequence[UnifiedEvent],
    *,
    limit: int = 10,
    origin: str = "fixture",
) -> list[dict[str, Any]]:
    """Build triangulation proof cards prioritizing corroborated multi-source/domain clusters."""
    events_by_id = {ev.id: ev for ev in events}
    proofs: list[dict[str, Any]] = []

    for cluster in clusters:
        cluster_events = [events_by_id[eid] for eid in cluster.events if eid in events_by_id]
        pills_map: dict[tuple[str, str, str], dict[str, Any]] = {}
        entity_event_counts: Counter[str] = Counter()

        for ev in cluster_events:
            pill_key = (ev.domain.value, ev.source, ev.source_grade.value)
            pill = pills_map.get(pill_key)
            if pill is None:
                pill = {
                    "domain": ev.domain.value,
                    "source": ev.source,
                    "grade": ev.source_grade.value,
                    "count": 0,
                    "urls": [],
                }
                pills_map[pill_key] = pill
            pill["count"] = int(pill["count"]) + 1
            if ev.url and ev.url not in pill["urls"] and len(pill["urls"]) < 3:
                pill["urls"].append(ev.url)
            for ent in {e.value for e in ev.entities}:
                entity_event_counts[ent] += 1

        shared_entities = [ent for ent, cnt in entity_event_counts.most_common() if cnt >= 2]
        if not shared_entities:
            shared_entities = [e.value for e in cluster.entities[:5]]

        unique_sources = {ev.source for ev in cluster_events}
        unique_domains = {ev.domain for ev in cluster_events} or set(cluster.domains)
        is_corroborated = len(unique_sources) >= 2 or len(unique_domains) >= 2
        title_parts = shared_entities[:3] or [e.value for e in cluster.entities[:3]]
        title = ", ".join(title_parts) if title_parts else f"Cluster {cluster.id}"

        proofs.append(
            {
                "cluster_id": cluster.id,
                "title": title,
                "confidence_pct": round(cluster.triangulation.confidence * 100),
                "breakdown": {
                    "independence": round(cluster.triangulation.source_independence, 3),
                    "domain_spread": round(cluster.triangulation.domain_spread, 3),
                    "temporal": round(cluster.triangulation.temporal_coherence, 3),
                    "contradiction": round(cluster.triangulation.contradiction_bonus, 3),
                },
                "domain_grade_pills": list(pills_map.values()),
                "shared_entities": shared_entities,
                "contradiction_flag": cluster.triangulation.contradiction_bonus > 0.0,
                "analyst_review": cluster.triangulation.analyst_review,
                "is_corroborated": is_corroborated,
                "origin": origin,
                "_domain_count": len(unique_domains),
                "_source_count": len(unique_sources),
            }
        )

    proofs.sort(
        key=lambda p: (
            bool(p["is_corroborated"]),
            int(str(p["_domain_count"])) > 1,
            int(str(p["_source_count"])) > 1,
            int(str(p["_domain_count"])),
            int(str(p["_source_count"])),
            int(str(p["confidence_pct"])),
        ),
        reverse=True,
    )
    for proof in proofs:
        proof.pop("_domain_count", None)
        proof.pop("_source_count", None)
    return proofs[:limit]


def _build_noise_reduction(
    events: Sequence[UnifiedEvent],
    proofs: Sequence[Mapping[str, Any]] | Sequence[dict[str, Any]],
    total_clusters: int,
) -> dict[str, int]:
    """Summarize raw events -> total clusters -> corroborated clusters."""
    corroborated = sum(1 for p in proofs if p.get("is_corroborated"))
    return {
        "raw_events": len(events),
        "total_clusters": total_clusters,
        "corroborated_clusters": corroborated,
    }


def _build_iw_evidence(
    clusters: Sequence[ThreatCluster],
    events: Sequence[UnifiedEvent],
    warnings: dict[str, Any],
) -> list[dict[str, Any]]:
    """Build firing Grabo I&W indicator evidence list tied to clusters and source URLs."""
    events_by_id = {ev.id: ev for ev in events}
    by_indicator: dict[str, dict[str, Any]] = {}

    for cluster in clusters:
        for warning in cluster.warnings:
            if warning.status != "firing":
                continue
            entry = by_indicator.get(warning.indicator_id)
            if entry is None:
                entry = {
                    "id": warning.indicator_id,
                    "domain": warning.domain,
                    "description": warning.description,
                    "weight": warning.weight,
                    "status": warning.status,
                    "evidence_cluster_ids": [],
                    "evidence_urls": [],
                }
                by_indicator[warning.indicator_id] = entry
            if cluster.id not in entry["evidence_cluster_ids"]:
                entry["evidence_cluster_ids"].append(cluster.id)
            for eid in warning.evidence_event_ids:
                ev = events_by_id.get(eid)
                if (
                    ev is not None
                    and ev.url
                    and ev.url not in entry["evidence_urls"]
                    and len(entry["evidence_urls"]) < 5
                ):
                    entry["evidence_urls"].append(ev.url)

    if not by_indicator and warnings.get("firing_indicator_ids"):
        for ind_id in warnings["firing_indicator_ids"]:
            by_indicator[str(ind_id)] = {
                "id": str(ind_id),
                "domain": "unknown",
                "description": f"Grabo I&W indicator {ind_id}",
                "weight": 0.0,
                "status": "firing",
                "evidence_cluster_ids": [],
                "evidence_urls": [],
            }

    evidence = list(by_indicator.values())
    evidence.sort(key=lambda item: (-float(str(item["weight"])), str(item["id"])))
    return evidence


def _compute_personal_intelligence(
    clusters: list[ThreatCluster],
    events: Sequence[UnifiedEvent],
) -> tuple[list[ThreatCluster], PersonalRelevance | None, CareerSignalResult | None, int]:
    """Compute PersonalRelevance and CareerSignalResult when a local profile.yaml exists."""
    profile = load_profile()
    if profile is None:
        return clusters, None, None, len(clusters)

    career_result = detect_career_signals(events, profile=profile)
    scored_clusters: list[ThreatCluster] = []
    affected_sectors: list[str] = []
    affected_skills: list[str] = []
    tech_exposure: list[str] = []
    action_items: list[str] = []
    homelab_risk: str | None = None
    relevant_count = 0

    for cluster in clusters:
        personal = cluster.personal
        if personal is None:
            personal = score_relevance(cluster, profile, events=events)
        updated = cluster.model_copy(deep=True)
        updated.personal = personal
        scored_clusters.append(updated)

        if personal is None:
            continue
        if (
            personal.affected_sectors
            or personal.affected_skills
            or personal.tech_exposure
            or personal.homelab_risk
        ):
            relevant_count += 1
        for s in personal.affected_sectors:
            if s not in affected_sectors:
                affected_sectors.append(s)
        for sk in personal.affected_skills:
            if sk not in affected_skills:
                affected_skills.append(sk)
        for tech in personal.tech_exposure:
            if tech not in tech_exposure:
                tech_exposure.append(tech)
        for act in personal.action_items:
            if act not in action_items:
                action_items.append(act)
        if homelab_risk is None and personal.homelab_risk:
            homelab_risk = personal.homelab_risk

    aggregate_relevance: PersonalRelevance | None = None
    if scored_clusters or career_result.career_signal:
        aggregate_relevance = PersonalRelevance(
            affected_sectors=affected_sectors,
            affected_skills=affected_skills,
            career_signal=career_result.career_signal,
            homelab_risk=homelab_risk,
            tech_exposure=tech_exposure,
            action_items=action_items,
        )

    return scored_clusters, aggregate_relevance, career_result, relevant_count


def _build_dashboard_payload(
    *,
    events: list[UnifiedEvent],
    clusters: list[ThreatCluster],
    warnings: dict[str, Any],
    is_live: bool,
    feed_mode: str = "live",
    origin: str | None = None,
    scenario_snapshots: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble the complete dashboard payload dictionary."""
    resolved_origin = (
        origin if origin is not None else _resolve_origin(is_live=is_live, feed_mode=feed_mode)
    )
    scored_clusters, relevance, career_result, relevant_count = _compute_personal_intelligence(
        clusters,
        events,
    )
    narratives: list[NarrativeSuggestion] = suggest_narratives(scored_clusters, top_n=5)
    countermeasures: list[CountermeasureCard] = _collect_countermeasures(scored_clusters, events)
    source_summary = _build_source_summary(events, is_live=is_live, origin=resolved_origin)
    timeline = _build_timeline(events)
    all_proofs = _build_triangulation_proofs(
        scored_clusters,
        events,
        limit=len(scored_clusters) or 10,
        origin=resolved_origin,
    )
    noise_reduction = _build_noise_reduction(events, all_proofs, len(scored_clusters))
    iw_evidence = _build_iw_evidence(scored_clusters, events, warnings)

    return {
        "events": events,
        "clusters": scored_clusters,
        "warnings": warnings,
        "relevance": relevance,
        "career_result": career_result,
        "relevant_clusters": relevant_count,
        "homelab_cves": sum(
            1
            for cluster in scored_clusters
            if cluster.personal is not None and cluster.personal.homelab_risk
        ),
        "exposure_gbp": f"£{len(scored_clusters) * 25000:,}",
        "imposed_cost": str(len(scored_clusters) * 10),
        "is_live": is_live,
        "feed_mode": feed_mode,
        "origin": resolved_origin,
        "scenario_snapshots": list(scenario_snapshots) if scenario_snapshots else [],
        "source_summary": source_summary,
        "narratives": narratives,
        "countermeasures": countermeasures,
        "timeline": timeline,
        "triangulation_proofs": all_proofs[:10],
        "noise_reduction": noise_reduction,
        "iw_evidence": iw_evidence,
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
        events_resp = client.get(f"{base}/events?limit=500")
        events_resp.raise_for_status()
        raw_events = _parse_items(events_resp.json())

        if not raw_events:
            refresh_resp = client.post(f"{base}/refresh", timeout=15.0)
            refresh_resp.raise_for_status()
            events_resp = client.get(f"{base}/events?limit=500")
            events_resp.raise_for_status()
            raw_events = _parse_items(events_resp.json())

        if not raw_events:
            logger.warning("API returned 0 events after refresh; falling back to fixture data")
            return load_fixture_dashboard_data()

        clusters_resp = client.get(f"{base}/clusters?limit=250")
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
        feed_mode="live",
        origin="live",
    )


def _load_scenario_snapshots() -> list[dict[str, Any]]:
    """Read T-48h/T-0/T+24h narrative snapshots from judge_demo_scenario.json if present."""
    if not DEFAULT_SCENARIO_PATH.is_file():
        return []
    raw = json.loads(DEFAULT_SCENARIO_PATH.read_text(encoding="utf-8"))
    snapshots = raw.get("narrative_snapshots", []) if isinstance(raw, dict) else []
    return list(snapshots) if isinstance(snapshots, list) else []


def load_replay_dashboard_data() -> dict[str, Any]:
    """Load Historical Replay (Golden Thread) scenario data strictly isolated from live feeds."""
    events: list[UnifiedEvent] = load_demo_scenario()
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
        feed_mode="replay",
        origin="simulated",
        scenario_snapshots=_load_scenario_snapshots(),
    )


def load_dashboard_data(
    api_url: str | None = None,
    *,
    feed_mode: str = "live",
) -> dict[str, Any]:
    """Load dashboard data for ``feed_mode`` ('live' or 'replay') with strict isolation."""
    if feed_mode not in {"live", "replay"}:
        msg = f"Unsupported feed_mode: {feed_mode!r}. Expected 'live' or 'replay'."
        raise ValueError(msg)

    if feed_mode == "replay":
        return load_replay_dashboard_data()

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
