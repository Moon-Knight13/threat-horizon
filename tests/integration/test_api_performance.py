"""Performance integration test for FastAPI list endpoints (Story 6.1, FR-40)."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from threat_horizon.api.app import ApiState, create_app
from threat_horizon.engine.store import InMemoryEventStore
from threat_horizon.models.cluster import ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import EventFreshness, EventMetadata, UnifiedEvent


@pytest.mark.integration
async def test_api_list_endpoints_respond_under_500ms() -> None:
    """Verify /events and /clusters respond well under 500ms with 200 items."""
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    store = InMemoryEventStore()
    clusters: list[ThreatCluster] = []

    for idx in range(200):
        await store.insert(
            UnifiedEvent(
                id=f"perf-evt-{idx}",
                source="nvd",
                source_grade=SourceGrade.A,
                domain=Domain.CYBER,
                event_type="CVE",
                title=f"CVE-2026-{2000 + idx}",
                summary=f"Performance test event {idx}",
                timestamp=now + timedelta(seconds=idx),
                ingested_at=now,
                freshness=EventFreshness(
                    fetched_at=now,
                    source_lag=timedelta(minutes=5),
                    status="live",
                    next_poll=now + timedelta(minutes=15),
                ),
                metadata=EventMetadata(external_id=f"CVE-2026-{2000 + idx}"),
            )
        )
        clusters.append(
            ThreatCluster(
                id=f"perf-cluster-{idx}",
                events=[f"perf-evt-{idx}"],
                domains=[Domain.CYBER],
                triangulation=TriangulationScore(
                    source_independence=0.5,
                    domain_spread=0.3,
                    temporal_coherence=0.8,
                    contradiction_bonus=0.0,
                    grade_weight=1.0,
                    confidence=min(1.0, idx / 200.0),
                    importance="elevated",
                ),
                warning_level=WarningLevel.ROUTINE,
                created_at=now,
                updated_at=now,
            )
        )

    client = TestClient(create_app(ApiState(event_store=store, clusters=clusters)))

    for path in ("/events", "/clusters", "/warnings"):
        start = time.perf_counter()
        resp = client.get(path)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        assert resp.status_code == 200
        assert elapsed_ms < 500.0
