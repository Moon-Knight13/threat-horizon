"""Unit tests for the Triangulation Scorer (Story 3.2 / FR-21)."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

import pytest

from threat_horizon.engine.triangulation.scorer import (
    WEIGHT_CONTRADICTION,
    WEIGHT_DOMAIN_SPREAD,
    WEIGHT_INDEPENDENCE,
    WEIGHT_TEMPORAL,
    triangulate,
)
from threat_horizon.models.cluster import ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    UnifiedEvent,
)


def _make_event(
    event_id: str,
    *,
    source: str = "nvd",
    grade: SourceGrade = SourceGrade.A,
    domain: Domain = Domain.CYBER,
    timestamp: datetime | None = None,
    goldstein_scale: float | None = None,
    tone: float | None = None,
) -> UnifiedEvent:
    ts = timestamp or datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    return UnifiedEvent(
        id=event_id,
        source=source,
        source_grade=grade,
        domain=domain,
        event_type="test_event",
        title=f"Event {event_id}",
        summary=f"Summary for {event_id}",
        entities=[Entity(type="cve", value="CVE-2024-1709", confidence=1.0)],
        timestamp=ts,
        ingested_at=ts,
        freshness=EventFreshness(
            fetched_at=ts,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=ts + timedelta(minutes=15),
        ),
        metadata=EventMetadata(goldstein_scale=goldstein_scale, tone=tone),
    )


def _make_cluster(events: list[UnifiedEvent]) -> ThreatCluster:
    now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    return ThreatCluster(
        id="cluster-1",
        events=[e.id for e in events],
        entities=[Entity(type="cve", value="CVE-2024-1709", confidence=1.0)],
        domains=list({e.domain for e in events}),
        triangulation=TriangulationScore(
            source_independence=0.0,
            domain_spread=0.0,
            temporal_coherence=0.0,
            contradiction_bonus=0.0,
            grade_weight=0.0,
            confidence=0.0,
            importance="routine",
        ),
        created_at=min((e.timestamp for e in events), default=now),
        updated_at=max((e.timestamp for e in events), default=now),
    )


class TestTriangulationWeightsAndBounds:
    """Tests for formula weights, bounds, and NaN/Inf guards."""

    def test_weights_sum_to_one(self) -> None:
        assert (
            WEIGHT_INDEPENDENCE + WEIGHT_DOMAIN_SPREAD + WEIGHT_TEMPORAL + WEIGHT_CONTRADICTION
        ) == pytest.approx(1.0)
        assert WEIGHT_INDEPENDENCE == pytest.approx(0.35)
        assert WEIGHT_DOMAIN_SPREAD == pytest.approx(0.30)
        assert WEIGHT_TEMPORAL == pytest.approx(0.25)
        assert WEIGHT_CONTRADICTION == pytest.approx(0.10)

    def test_ac1_three_independent_sources_two_domains_within_24h(self) -> None:
        base = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
        events = [
            _make_event(
                "e1", source="nvd", grade=SourceGrade.A, domain=Domain.CYBER, timestamp=base
            ),
            _make_event(
                "e2",
                source="cisa_kev",
                grade=SourceGrade.A,
                domain=Domain.CYBER,
                timestamp=base + timedelta(hours=2),
            ),
            _make_event(
                "e3",
                source="gdelt_events",
                grade=SourceGrade.B,
                domain=Domain.GEOPOLITICAL,
                timestamp=base + timedelta(hours=12),
            ),
        ]
        cluster = _make_cluster(events)

        score = triangulate(cluster, events)

        assert 0.0 <= score.confidence <= 1.0
        assert math.isfinite(score.confidence)
        expected_raw = (
            0.35 * score.source_independence
            + 0.30 * score.domain_spread
            + 0.25 * score.temporal_coherence
            + 0.10 * score.contradiction_bonus
        )
        assert score.confidence == pytest.approx(expected_raw * score.grade_weight)

    def test_empty_cluster_no_nan_or_inf(self) -> None:
        cluster = _make_cluster([])
        score = triangulate(cluster, [])

        assert 0.0 <= score.confidence <= 1.0
        assert math.isfinite(score.confidence)
        assert score.importance == "routine"


class TestGradeCapping:
    """Tests for source grade weighting and capping."""

    def test_ac2_all_c_grade_sources_capped_at_0_4(self) -> None:
        base = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
        events = [
            _make_event(
                "e1", source="hn", grade=SourceGrade.C, domain=Domain.CYBER, timestamp=base
            ),
            _make_event(
                "e2",
                source="mastodon",
                grade=SourceGrade.C,
                domain=Domain.SOCIAL,
                timestamp=base,
            ),
            _make_event(
                "e3",
                source="reddit",
                grade=SourceGrade.C,
                domain=Domain.INFO_OPS,
                timestamp=base,
            ),
        ]
        cluster = _make_cluster(events)

        score = triangulate(cluster, events, contradiction_bonus=1.0)

        assert score.grade_weight == pytest.approx(0.4)
        assert score.confidence <= 0.4 + 1e-9
        assert score.confidence == pytest.approx(0.4)


class TestAnalystReviewFlag:
    """Tests for A-grade vs C-grade contradiction flagging analyst_review."""

    def test_ac3_a_grade_and_c_grade_disagreeing_flags_analyst_review(self) -> None:
        base = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
        events = [
            _make_event(
                "e1",
                source="nvd",
                grade=SourceGrade.A,
                domain=Domain.CYBER,
                timestamp=base,
                tone=5.0,
            ),
            _make_event(
                "e2",
                source="social",
                grade=SourceGrade.C,
                domain=Domain.SOCIAL,
                timestamp=base + timedelta(hours=1),
                tone=-5.0,
            ),
        ]
        cluster = _make_cluster(events)

        score = triangulate(cluster, events)
        assert score.analyst_review is True
        assert score.contradiction_bonus > 0.0

    def test_a_grade_and_c_grade_with_explicit_contradiction_bonus_flags_review(self) -> None:
        events = [
            _make_event("e1", source="nvd", grade=SourceGrade.A, domain=Domain.CYBER),
            _make_event("e2", source="hn", grade=SourceGrade.C, domain=Domain.SOCIAL),
        ]
        cluster = _make_cluster(events)

        score = triangulate(cluster, events, contradiction_bonus=0.5)
        assert score.analyst_review is True

    def test_agreeing_a_grade_sources_do_not_flag_analyst_review(self) -> None:
        events = [
            _make_event("e1", source="nvd", grade=SourceGrade.A, domain=Domain.CYBER, tone=-3.0),
            _make_event(
                "e2", source="cisa_kev", grade=SourceGrade.A, domain=Domain.CYBER, tone=-4.0
            ),
        ]
        cluster = _make_cluster(events)

        score = triangulate(cluster, events)
        assert score.analyst_review is False
