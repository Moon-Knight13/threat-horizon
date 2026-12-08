"""Unit tests for Narrative Suggestion & Pinning (Story 9.4, FR-46, FR-47)."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

import pytest

from threat_horizon.engine.narratives import (
    NarrativeSnapshot,
    NarrativeSuggestion,
    NarrativeTracker,
    PinnedNarrative,
    compute_impact,
    suggest_narratives,
)
from threat_horizon.models.cluster import GraboWarning, ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    UnifiedEvent,
)

NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


def _make_cluster(
    cluster_id: str,
    *,
    contradiction: float = 0.5,
    domains: list[Domain] | None = None,
    iw_firing: int = 1,
    iw_decayed: int = 0,
    event_count: int = 4,
    entities: list[Entity] | None = None,
) -> ThreatCluster:
    warnings: list[GraboWarning] = []
    for i in range(iw_firing):
        warnings.append(
            GraboWarning(
                indicator_id=f"P-{i + 1:02d}",
                domain="political",
                description="Firing indicator",
                level=WarningLevel.HIGH,
                weight=0.5,
                status="firing",
                fired_at=NOW,
            )
        )
    for j in range(iw_decayed):
        warnings.append(
            GraboWarning(
                indicator_id=f"C-{j + 1:02d}",
                domain="cyber",
                description="Decayed indicator",
                level=WarningLevel.ROUTINE,
                weight=0.2,
                status="decayed",
                fired_at=NOW - timedelta(days=10),
            )
        )

    return ThreatCluster(
        id=cluster_id,
        events=[f"{cluster_id}-evt-{k}" for k in range(event_count)],
        entities=entities or [Entity(type="country", value="UA", confidence=1.0)],
        domains=domains or [Domain.GEOPOLITICAL, Domain.CYBER],
        triangulation=TriangulationScore(
            source_independence=0.8,
            domain_spread=0.6,
            temporal_coherence=0.9,
            contradiction_bonus=contradiction,
            grade_weight=0.85,
            confidence=0.75,
            importance="high",
            analyst_review=contradiction > 0.5,
        ),
        warnings=warnings,
        warning_level=WarningLevel.HIGH if iw_firing else WarningLevel.ROUTINE,
        created_at=NOW,
        updated_at=NOW,
    )


def _make_event(
    event_id: str,
    *,
    tone: float | None = None,
    cameo_code: str | None = None,
) -> UnifiedEvent:
    return UnifiedEvent(
        id=event_id,
        source="gdelt_events",
        source_grade=SourceGrade.B,
        domain=Domain.GEOPOLITICAL,
        event_type="gdelt_event",
        title="Sample geopolitical event",
        summary="Sample summary for narrative snapshot testing.",
        timestamp=NOW,
        ingested_at=NOW,
        freshness=EventFreshness(
            fetched_at=NOW,
            source_lag=timedelta(minutes=15),
            status="live",
            next_poll=NOW + timedelta(minutes=15),
        ),
        metadata=EventMetadata(
            external_id=event_id,
            tone=tone,
            cameo_code=cameo_code,
        ),
    )


class TestImpactFormulaAndSuggestions:
    def test_compute_impact_matches_fr46_formula(self) -> None:
        cluster = _make_cluster(
            "c1",
            contradiction=0.8,
            domains=[Domain.GEOPOLITICAL, Domain.CYBER, Domain.INFO_OPS],
            iw_firing=2,
            iw_decayed=1,  # decayed must not count toward active firing count
            event_count=7,
        )
        expected = 0.8 * 3 * 2 * math.log2(1 + 7)
        assert compute_impact(cluster) == pytest.approx(expected)

    def test_compute_impact_zero_volume_returns_zero_without_error(self) -> None:
        cluster = _make_cluster("c-empty", event_count=0)
        assert compute_impact(cluster) == 0.0

    def test_suggest_narratives_ranks_descending_and_caps_at_top_n(self) -> None:
        clusters = [
            _make_cluster(
                "low",
                contradiction=0.1,
                domains=[Domain.CYBER],
                iw_firing=1,
                event_count=2,
            ),
            _make_cluster(
                "top1",
                contradiction=0.9,
                domains=[Domain.GEOPOLITICAL, Domain.CYBER, Domain.INFO_OPS],
                iw_firing=3,
                event_count=15,
            ),
            _make_cluster(
                "top2",
                contradiction=0.7,
                domains=[Domain.GEOPOLITICAL, Domain.CYBER],
                iw_firing=2,
                event_count=10,
            ),
            _make_cluster(
                "top3",
                contradiction=0.6,
                domains=[Domain.GEOPOLITICAL, Domain.CYBER],
                iw_firing=1,
                event_count=8,
            ),
            _make_cluster(
                "top4",
                contradiction=0.4,
                domains=[Domain.GEOPOLITICAL],
                iw_firing=1,
                event_count=5,
            ),
            _make_cluster(
                "top5",
                contradiction=0.3,
                domains=[Domain.CYBER],
                iw_firing=1,
                event_count=3,
            ),
        ]

        suggestions = suggest_narratives(clusters, top_n=5)
        assert len(suggestions) == 5
        assert all(isinstance(s, NarrativeSuggestion) for s in suggestions)
        assert [s.cluster_id for s in suggestions] == ["top1", "top2", "top3", "top4", "top5"]
        assert suggestions[0].impact_score > suggestions[1].impact_score
        assert "contradiction" in suggestions[0].reason.lower()
        assert "domains" in suggestions[0].reason.lower()


class TestNarrativePinningAndSnapshots:
    def test_pin_unpin_and_idempotency(self) -> None:
        tracker = NarrativeTracker()
        cluster = _make_cluster("c-iran", contradiction=0.93, event_count=5)

        pinned = tracker.pin(cluster, label="Iran Grid Narrative", reason="High contradiction")
        assert isinstance(pinned, PinnedNarrative)
        assert pinned.cluster_id == "c-iran"
        assert pinned.label == "Iran Grid Narrative"
        assert len(tracker.list_pinned()) == 1

        # Idempotent pin returns existing entry without duplicating
        pinned_again = tracker.pin(cluster)
        assert pinned_again.id == pinned.id
        assert len(tracker.list_pinned()) == 1

        assert tracker.unpin("c-iran") is True
        assert tracker.unpin("c-iran") is False
        assert tracker.list_pinned() == []

    def test_record_snapshot_and_cycle_captures_fr47_metrics(self) -> None:
        tracker = NarrativeTracker()
        cluster = _make_cluster(
            "c-grid",
            contradiction=0.75,
            domains=[Domain.GEOPOLITICAL, Domain.CYBER, Domain.GOVERNMENT],
            iw_firing=2,
            event_count=3,
        )
        tracker.pin(cluster, label="Grid Disruption")

        events = {
            "c-grid-evt-0": _make_event("c-grid-evt-0", tone=-4.0, cameo_code="190"),
            "c-grid-evt-1": _make_event("c-grid-evt-1", tone=2.0, cameo_code="042"),
            "c-grid-evt-2": _make_event("c-grid-evt-2", tone=-1.0, cameo_code="190"),
        }

        snapshots = tracker.record_cycle([cluster], events_by_id=events, cycle_at=NOW)
        assert len(snapshots) == 1
        snap = snapshots[0]
        assert isinstance(snap, NarrativeSnapshot)
        assert snap.cluster_id == "c-grid"
        assert snap.mean_tone == pytest.approx(-1.0)
        assert snap.cameo_codes == {"190": 2, "042": 1}
        assert snap.contradiction_score == pytest.approx(0.75)
        assert snap.article_volume == 3
        assert snap.domain_spread == 3
        assert snap.iw_firing_count == 2

        pinned = tracker.get_pinned("c-grid")
        assert pinned is not None
        assert len(pinned.snapshots) == 1

    def test_record_snapshot_unpinned_raises_key_error(self) -> None:
        tracker = NarrativeTracker()
        cluster = _make_cluster("unpinned")
        with pytest.raises(KeyError, match="unpinned"):
            tracker.record_snapshot(cluster)
