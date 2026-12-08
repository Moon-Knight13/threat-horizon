"""End-to-end pipeline integration test across all Threat Horizon stages."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from threat_horizon.api.app import ApiState, create_app
from threat_horizon.engine.correlation import correlate
from threat_horizon.engine.enrichment.pipeline import enrich
from threat_horizon.engine.iw.engine import evaluate_iw_cycle
from threat_horizon.engine.iw.snapshots import InMemoryIWSnapshotStore, IWSnapshot
from threat_horizon.engine.store import InMemoryEventStore
from threat_horizon.engine.triangulation.contradiction import detect_contradictions
from threat_horizon.engine.triangulation.scorer import triangulate
from threat_horizon.models.enums import WarningLevel
from threat_horizon.models.event import UnifiedEvent
from threat_horizon.relevance import load_profile, score_relevance

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"


def _load_all_fixture_events() -> list[UnifiedEvent]:
    """Load and validate all domain fixture JSON files."""
    events: list[UnifiedEvent] = []
    for fixture_path in sorted(FIXTURES_DIR.glob("events_*.json")):
        raw = json.loads(fixture_path.read_text(encoding="utf-8"))
        events.extend(UnifiedEvent.model_validate(item) for item in raw)
    return events


@pytest.mark.asyncio
async def test_e2e_pipeline_fixtures_to_fastapi() -> None:
    """Exercise enrichment -> store -> correlation -> triangulation -> I&W -> relevance -> API."""
    # 1. Load fixtures & enrich
    raw_events = _load_all_fixture_events()
    assert len(raw_events) >= 6
    enriched_events = [enrich(event) for event in raw_events]

    # 2. Persist in InMemoryEventStore
    event_store = InMemoryEventStore()
    for event in enriched_events:
        inserted = await event_store.insert(event)
        assert inserted is True
    assert await event_store.count() == len(enriched_events)
    events_by_id = {ev.id: ev for ev in enriched_events}

    # 3. Correlate into ThreatClusters
    clusters = correlate(enriched_events)
    assert len(clusters) >= 1
    multi_event_clusters = [c for c in clusters if len(c.events) >= 2]
    assert len(multi_event_clusters) >= 1

    # 4. Contradiction detection + Triangulation scoring per cluster
    for cluster in clusters:
        cluster_events = [events_by_id[eid] for eid in cluster.events]
        contradiction_res = detect_contradictions(cluster_events)
        triangulation = triangulate(
            cluster,
            cluster_events,
            contradiction_bonus=contradiction_res.contradiction_ratio,
        )
        cluster.triangulation = triangulation
        assert 0.0 <= cluster.triangulation.confidence <= 1.0

    # 5. Grabo I&W evaluation + snapshot storage
    eval_now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    iw_result = evaluate_iw_cycle(clusters, enriched_events, now=eval_now)
    assert len(iw_result.domain_warning_levels) == 6
    assert len(iw_result.firing_indicator_ids) >= 1

    for cluster in clusters:
        cluster.warnings = iw_result.warnings_by_cluster[cluster.id]
        firing_weights = [w.weight for w in cluster.warnings if w.status == "firing"]
        if firing_weights:
            cluster.warning_level = max(
                (w.level for w in cluster.warnings if w.status == "firing"),
                key=lambda lvl: [
                    WarningLevel.ROUTINE,
                    WarningLevel.ELEVATED,
                    WarningLevel.HIGH,
                    WarningLevel.CRITICAL,
                ].index(lvl),
            )

    snapshot_store = InMemoryIWSnapshotStore()
    snapshot = IWSnapshot(
        timestamp=eval_now,
        domain_warning_levels=iw_result.domain_warning_levels,
        firing_indicator_ids=iw_result.firing_indicator_ids,
        cluster_count=len(clusters),
        cross_domain_escalation=iw_result.cross_domain_escalation,
    )
    await snapshot_store.store(snapshot)
    assert await snapshot_store.count() == 1

    # 6. Personal Relevance scoring against profile.yaml.example
    profile = load_profile(REPO_ROOT / "profile.yaml.example")
    assert profile is not None
    for cluster in clusters:
        cluster.personal = score_relevance(
            cluster,
            profile,
            events=[events_by_id[eid] for eid in cluster.events],
        )
        assert cluster.personal is not None

    # 7. FastAPI TestClient verification
    app = create_app(
        ApiState(
            event_store=event_store,
            clusters=clusters,
            snapshot_store=snapshot_store,
        )
    )
    client = TestClient(app)

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"

    events_resp = client.get("/events", params={"limit": 100})
    assert events_resp.status_code == 200
    assert events_resp.json()["total"] == len(enriched_events)

    clusters_resp = client.get("/clusters")
    assert clusters_resp.status_code == 200
    clusters_data = clusters_resp.json()
    assert clusters_data["total"] == len(clusters)

    top_cluster_id = clusters_data["items"][0]["id"]
    detail_resp = client.get(f"/clusters/{top_cluster_id}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["id"] == top_cluster_id

    warnings_resp = client.get("/warnings")
    assert warnings_resp.status_code == 200
    warnings_data = warnings_resp.json()
    assert warnings_data["cluster_count"] == len(clusters)
    assert len(warnings_data["domain_warning_levels"]) == 6
