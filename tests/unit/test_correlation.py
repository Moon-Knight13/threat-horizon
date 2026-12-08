"""Unit tests for the Correlation Engine (Story 3.1 / FR-20)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from threat_horizon.engine.correlation.correlator import correlate, entity_overlap
from threat_horizon.models.cluster import ThreatCluster
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import Entity, EventFreshness, UnifiedEvent

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def _make_event(
    event_id: str,
    entities: list[tuple[str, str]] | list[Entity],
    *,
    timestamp: datetime | None = None,
    domain: Domain = Domain.CYBER,
    source: str = "test_source",
) -> UnifiedEvent:
    """Construct a valid UnifiedEvent for correlation testing."""
    ts = timestamp or datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    parsed_entities = [
        e if isinstance(e, Entity) else Entity(type=e[0], value=e[1], confidence=0.9)
        for e in entities
    ]
    return UnifiedEvent(
        id=event_id,
        source=source,
        source_grade=SourceGrade.A,
        domain=domain,
        event_type="test_event",
        title=f"Event {event_id}",
        summary=f"Summary for {event_id}",
        entities=parsed_entities,
        timestamp=ts,
        ingested_at=ts,
        freshness=EventFreshness(
            fetched_at=ts,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=ts + timedelta(minutes=15),
        ),
    )


class TestEntityOverlap:
    """Tests for FR-20 entity overlap calculation and single-entity guard."""

    def test_empty_entities_returns_zero(self) -> None:
        assert entity_overlap([], [("cve", "CVE-2024-1709")]) == 0.0
        assert entity_overlap([("cve", "CVE-2024-1709")], []) == 0.0
        assert entity_overlap([], []) == 0.0

    def test_overlap_ratio_uses_min_cardinality(self) -> None:
        a = [
            Entity(type="cve", value="CVE-2024-1709"),
            Entity(type="sector", value="healthcare"),
        ]
        b = [
            Entity(type="cve", value="CVE-2024-1709"),
            Entity(type="malware", value="ALPHV"),
            Entity(type="org", value="ConnectWise"),
            Entity(type="country", value="US"),
        ]
        # 1 shared / min(2, 4) = 0.5
        assert entity_overlap(a, b) == pytest.approx(0.5)

    def test_single_entity_exact_match(self) -> None:
        a = [Entity(type="cve", value="CVE-2024-1709")]
        b = [Entity(type="cve", value="cve-2024-1709")]
        assert entity_overlap(a, b) == 1.0


class TestCorrelateBasic:
    """Tests for basic cluster formation and empty/single inputs."""

    def test_empty_events_returns_empty_list(self) -> None:
        assert correlate([]) == []

    def test_single_event_forms_single_cluster(self) -> None:
        ev = _make_event("ev-1", [("cve", "CVE-2024-1709"), ("sector", "healthcare")])
        clusters = correlate([ev])

        assert len(clusters) == 1
        cluster = clusters[0]
        assert isinstance(cluster, ThreatCluster)
        assert cluster.events == ["ev-1"]
        assert {(e.type, e.value) for e in cluster.entities} == {
            ("cve", "CVE-2024-1709"),
            ("sector", "healthcare"),
        }
        assert cluster.domains == [Domain.CYBER]
        assert cluster.created_at == ev.timestamp
        assert cluster.updated_at == ev.timestamp

    def test_shared_entity_within_72h_groups_events(self) -> None:
        base = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
        ev_a = _make_event(
            "ev-a",
            [("cve", "CVE-2024-1709"), ("sector", "healthcare")],
            timestamp=base,
            domain=Domain.CYBER,
        )
        ev_b = _make_event(
            "ev-b",
            [("cve", "CVE-2024-1709"), ("malware", "ALPHV")],
            timestamp=base + timedelta(hours=12),
            domain=Domain.INFO_OPS,
        )

        clusters = correlate([ev_a, ev_b])

        assert len(clusters) == 1
        cluster = clusters[0]
        assert set(cluster.events) == {"ev-a", "ev-b"}
        entity_values = {e.value for e in cluster.entities}
        assert entity_values == {"CVE-2024-1709", "healthcare", "ALPHV"}
        assert set(cluster.domains) == {Domain.CYBER, Domain.INFO_OPS}
        assert cluster.created_at == base
        assert cluster.updated_at == base + timedelta(hours=12)

    def test_no_shared_entities_keeps_events_separate(self) -> None:
        ev_a = _make_event("ev-a", [("cve", "CVE-2024-1709")])
        ev_b = _make_event("ev-b", [("software", "Log4j")])

        clusters = correlate([ev_a, ev_b])

        assert len(clusters) == 2
        assert {tuple(c.events) for c in clusters} == {("ev-a",), ("ev-b",)}


class TestOverlapThresholdAndGuard:
    """Tests for overlap >= 0.3 threshold and FR-20 single-entity guard."""

    def test_overlap_at_least_0_3_with_two_plus_entities_clusters(self) -> None:
        # 1 shared out of min(3, 3) = 0.333... >= 0.3 -> clustered
        ev_a = _make_event(
            "ev-a",
            [("cve", "CVE-2024-1709"), ("org", "Acme"), ("country", "US")],
        )
        ev_b = _make_event(
            "ev-b",
            [("cve", "CVE-2024-1709"), ("org", "Beta"), ("sector", "finance")],
        )

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 1
        assert set(clusters[0].events) == {"ev-a", "ev-b"}

    def test_overlap_below_0_3_does_not_cluster(self) -> None:
        # 1 shared out of min(4, 4) = 0.25 < 0.3 -> NOT clustered
        ev_a = _make_event(
            "ev-a",
            [
                ("country", "US"),
                ("org", "Acme"),
                ("sector", "energy"),
                ("cve", "CVE-2024-0001"),
            ],
        )
        ev_b = _make_event(
            "ev-b",
            [
                ("country", "US"),
                ("org", "Beta"),
                ("sector", "finance"),
                ("cve", "CVE-2024-0002"),
            ],
        )

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 2

    def test_single_entity_guard_exact_match_clusters(self) -> None:
        ev_a = _make_event("ev-a", [("cve", "CVE-2024-1709")])
        ev_b = _make_event("ev-b", [("cve", "CVE-2024-1709")])

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 1
        assert set(clusters[0].events) == {"ev-a", "ev-b"}

    def test_single_entity_guard_mismatch_does_not_cluster(self) -> None:
        ev_a = _make_event("ev-a", [("cve", "CVE-2024-1709")])
        ev_b = _make_event("ev-b", [("cve", "CVE-2024-9999")])

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 2

    def test_single_entity_and_multi_entity_sharing_entity_clusters(self) -> None:
        ev_a = _make_event("ev-a", [("cve", "CVE-2024-1709")])
        ev_b = _make_event(
            "ev-b",
            [
                ("cve", "CVE-2024-1709"),
                ("org", "ConnectWise"),
                ("sector", "healthcare"),
                ("country", "US"),
                ("malware", "ALPHV"),
            ],
        )

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 1
        assert set(clusters[0].events) == {"ev-a", "ev-b"}

    def test_zero_entity_events_never_cluster(self) -> None:
        ev_a = _make_event("ev-a", [])
        ev_b = _make_event("ev-b", [])

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 2


class TestTemporalWindow:
    """Tests for exclusive < 72h temporal window."""

    def test_events_just_under_72h_apart_cluster(self) -> None:
        base = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        ev_a = _make_event("ev-a", [("cve", "CVE-2024-1709")], timestamp=base)
        ev_b = _make_event(
            "ev-b",
            [("cve", "CVE-2024-1709")],
            timestamp=base + timedelta(hours=71, minutes=59, seconds=59),
        )

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 1

    def test_events_exactly_72h_apart_do_not_cluster(self) -> None:
        base = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        ev_a = _make_event("ev-a", [("cve", "CVE-2024-1709")], timestamp=base)
        ev_b = _make_event(
            "ev-b",
            [("cve", "CVE-2024-1709")],
            timestamp=base + timedelta(hours=72),
        )

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 2

    def test_events_over_72h_apart_do_not_cluster(self) -> None:
        base = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        ev_a = _make_event("ev-a", [("cve", "CVE-2024-1709")], timestamp=base)
        ev_b = _make_event(
            "ev-b",
            [("cve", "CVE-2024-1709")],
            timestamp=base + timedelta(days=6),
        )

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 2


class TestConnectedComponentsAndUpdates:
    """Tests for transitive connected-component clustering and cluster updates."""

    def test_transitive_connected_components(self) -> None:
        base = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
        ev_a = _make_event(
            "ev-a",
            [("cve", "CVE-2024-1709"), ("org", "ConnectWise")],
            timestamp=base,
        )
        ev_b = _make_event(
            "ev-b",
            [("org", "ConnectWise"), ("malware", "ALPHV")],
            timestamp=base + timedelta(hours=5),
        )
        ev_c = _make_event(
            "ev-c",
            [("malware", "ALPHV"), ("sector", "healthcare")],
            timestamp=base + timedelta(hours=10),
        )

        clusters = correlate([ev_a, ev_b, ev_c])
        assert len(clusters) == 1
        assert clusters[0].events == ["ev-a", "ev-b", "ev-c"]

    def test_new_event_joins_existing_cluster(self) -> None:
        base = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
        ev_initial = _make_event(
            "ev-1",
            [("malware", "ALPHV"), ("sector", "healthcare")],
            timestamp=base,
            domain=Domain.CYBER,
        )
        existing = correlate([ev_initial])

        ev_new = _make_event(
            "ev-2",
            [("malware", "ALPHV"), ("tag", "ransomware")],
            timestamp=base + timedelta(hours=6),
            domain=Domain.INFO_OPS,
        )
        updated = correlate([ev_new], existing_clusters=existing)

        assert len(updated) == 1
        cluster = updated[0]
        assert set(cluster.events) == {"ev-1", "ev-2"}
        assert {e.value for e in cluster.entities} == {"ALPHV", "healthcare", "ransomware"}
        assert set(cluster.domains) == {Domain.CYBER, Domain.INFO_OPS}
        assert cluster.updated_at == base + timedelta(hours=6)

    def test_correlates_cyber_fixtures(self) -> None:
        raw = json.loads((FIXTURES_DIR / "events_cyber.json").read_text(encoding="utf-8"))
        events = [UnifiedEvent.model_validate(item) for item in raw]

        clusters = correlate(events)
        # First two cyber fixtures share CVE-2024-1709, ConnectWise, healthcare within 2.5h
        assert len(clusters) >= 1
        cluster_sets = [set(c.events) for c in clusters]
        assert any(
            {
                "11111111-0001-4000-8000-000000000001",
                "11111111-0001-4000-8000-000000000002",
            }.issubset(s)
            for s in cluster_sets
        )
