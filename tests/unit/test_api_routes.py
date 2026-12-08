"""Unit tests for FastAPI Core Endpoints (Story 6.1, FR-40)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from threat_horizon.api.app import ApiState, create_app
from threat_horizon.engine.iw.snapshots import InMemoryIWSnapshotStore, build_snapshot
from threat_horizon.engine.store import InMemoryEventStore
from threat_horizon.models.cluster import (
    GraboWarning,
    PersonalRelevance,
    ThreatCluster,
    TriangulationScore,
)
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    UnifiedEvent,
)


def _make_event(idx: int, domain: Domain = Domain.CYBER) -> UnifiedEvent:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC) + timedelta(minutes=idx)
    return UnifiedEvent(
        id=f"evt-{idx}",
        source="nvd",
        source_grade=SourceGrade.A,
        domain=domain,
        event_type="CVE",
        title=f"CVE-2026-{1000 + idx}",
        summary=f"Summary for event {idx}",
        entities=[Entity(type="cve", value=f"CVE-2026-{1000 + idx}")],
        timestamp=now,
        ingested_at=now,
        freshness=EventFreshness(
            fetched_at=now,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=now + timedelta(minutes=15),
        ),
        metadata=EventMetadata(external_id=f"CVE-2026-{1000 + idx}"),
    )


def _make_cluster(
    cluster_id: str,
    confidence: float,
    *,
    warning_level: WarningLevel = WarningLevel.ELEVATED,
) -> ThreatCluster:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    return ThreatCluster(
        id=cluster_id,
        events=["evt-1"],
        entities=[Entity(type="cve", value="CVE-2026-1001")],
        domains=[Domain.CYBER],
        triangulation=TriangulationScore(
            source_independence=0.8,
            domain_spread=0.5,
            temporal_coherence=0.9,
            contradiction_bonus=0.0,
            grade_weight=1.0,
            confidence=confidence,
            importance="high",
            analyst_review=False,
        ),
        warnings=[
            GraboWarning(
                indicator_id="CYB-01",
                domain="cyber",
                description="Spike in critical CVEs",
                level=warning_level,
                weight=0.8,
                fired_at=now,
            )
        ],
        warning_level=warning_level,
        personal=PersonalRelevance(
            affected_sectors=["technology"],
            homelab_risk="Check Proxmox",
            action_items=["Patch"],
        ),
        created_at=now,
        updated_at=now,
    )


@pytest.mark.unit
class TestApiCoreEndpoints:
    """Tests for /health, /events, /clusters, /clusters/{id}, and /warnings."""

    def test_health_endpoint_included(self) -> None:
        client = TestClient(create_app())
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    async def test_events_paginated_default_and_custom_limit(self) -> None:
        store = InMemoryEventStore()
        for idx in range(60):
            await store.insert(_make_event(idx))

        client = TestClient(create_app(ApiState(event_store=store)))

        # Default limit=50
        resp_default = client.get("/events")
        assert resp_default.status_code == 200
        body_default = resp_default.json()
        assert body_default["total"] == 60
        assert body_default["limit"] == 50
        assert body_default["offset"] == 0
        assert len(body_default["items"]) == 50

        # Custom limit=10, offset=5
        resp_page = client.get("/events?limit=10&offset=5")
        assert resp_page.status_code == 200
        body_page = resp_page.json()
        assert body_page["total"] == 60
        assert body_page["limit"] == 10
        assert body_page["offset"] == 5
        assert len(body_page["items"]) == 10

    def test_clusters_ranked_by_confidence_and_paginated(self) -> None:
        c_low = _make_cluster("c-low", confidence=0.3)
        c_high = _make_cluster("c-high", confidence=0.92)
        c_mid = _make_cluster("c-mid", confidence=0.65)

        client = TestClient(create_app(ApiState(clusters=[c_low, c_high, c_mid])))

        resp = client.get("/clusters?limit=2&offset=0")
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 3
        assert [item["id"] for item in body["items"]] == ["c-high", "c-mid"]

    def test_cluster_by_id_returns_full_cluster_and_404_when_missing(self) -> None:
        cluster = _make_cluster("c-123", confidence=0.88)
        client = TestClient(create_app(ApiState(clusters=[cluster])))

        resp = client.get("/clusters/c-123")
        assert resp.status_code == 200
        data = resp.json()
        assert data["id"] == "c-123"
        assert data["triangulation"]["confidence"] == pytest.approx(0.88)
        assert len(data["warnings"]) == 1
        assert data["personal"]["homelab_risk"] == "Check Proxmox"

        missing = client.get("/clusters/does-not-exist")
        assert missing.status_code == 404

    async def test_warnings_returns_latest_snapshot_or_routine_defaults(self) -> None:
        # Empty snapshot store -> default ROUTINE levels
        empty_client = TestClient(create_app())
        resp_empty = empty_client.get("/warnings")
        assert resp_empty.status_code == 200
        empty_body = resp_empty.json()
        assert len(empty_body["domain_warning_levels"]) == 6
        assert empty_body["cross_domain_escalation"] is False

        # With stored snapshot
        snap_store = InMemoryIWSnapshotStore()
        levels = {
            "political": WarningLevel.ELEVATED,
            "economic": WarningLevel.ELEVATED,
            "cyber": WarningLevel.HIGH,
            "info_ops": WarningLevel.ROUTINE,
            "civil_defense": WarningLevel.ROUTINE,
            "critical_infrastructure": WarningLevel.ROUTINE,
        }
        await snap_store.store(
            build_snapshot(
                domain_warning_levels=levels,
                firing_indicator_ids=["CYB-01", "POL-02"],
                cluster_count=4,
            )
        )

        client = TestClient(create_app(ApiState(snapshot_store=snap_store)))
        resp = client.get("/warnings")
        assert resp.status_code == 200
        body = resp.json()
        assert body["domain_warning_levels"]["cyber"] == "HIGH"
        assert body["cross_domain_escalation"] is True
        assert body["firing_indicator_ids"] == ["CYB-01", "POL-02"]
        assert body["cluster_count"] == 4
