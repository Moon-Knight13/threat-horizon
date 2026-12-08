"""Dashboard data loader with API client and fixture fallback (Story 7.x wiring)."""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx

from threat_horizon.dashboard.components.map_view import load_fixture_events
from threat_horizon.engine.correlation.correlator import correlate
from threat_horizon.engine.iw.engine import evaluate_iw_cycle
from threat_horizon.models.cluster import ThreatCluster
from threat_horizon.models.event import UnifiedEvent

logger = logging.getLogger(__name__)


def load_fixture_dashboard_data() -> dict[str, Any]:
    """Load fixture events and run correlation + I&W evaluation for offline/demo mode."""
    events: list[UnifiedEvent] = load_fixture_events()
    clusters: list[ThreatCluster] = correlate(events) if events else []
    warnings: dict[str, Any] = {}

    if clusters:
        iw_result = evaluate_iw_cycle(clusters, events)
        warnings = {
            "cross_domain_escalation": iw_result.cross_domain_escalation,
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
    }


def _fetch_api_dashboard_data(api_url: str) -> dict[str, Any]:
    """Fetch events, clusters, and warnings from the FastAPI backend."""
    base = api_url.rstrip("/")
    with httpx.Client(timeout=3.0) as client:
        events_resp = client.get(f"{base}/events")
        events_resp.raise_for_status()
        clusters_resp = client.get(f"{base}/clusters")
        clusters_resp.raise_for_status()
        warnings_resp = client.get(f"{base}/warnings")
        warnings_resp.raise_for_status()

    events_payload = events_resp.json()
    raw_events = (
        events_payload.get("items", events_payload)
        if isinstance(events_payload, dict)
        else events_payload
    )
    events = [UnifiedEvent.model_validate(item) for item in raw_events]

    clusters_payload = clusters_resp.json()
    raw_clusters = (
        clusters_payload.get("items", clusters_payload)
        if isinstance(clusters_payload, dict)
        else clusters_payload
    )
    clusters = [ThreatCluster.model_validate(item) for item in raw_clusters]

    warnings = warnings_resp.json()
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
    }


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
