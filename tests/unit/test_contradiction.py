"""Unit tests for Contradiction Detection (Story 3.3, FR-22)."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

import pytest

from threat_horizon.engine.triangulation.contradiction import (
    ContradictionResult,
    detect_contradictions,
)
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
    entities: list[Entity] | None = None,
    goldstein_scale: float | None = None,
    cameo_code: str | None = None,
    tone: float | None = None,
    kev_listed: bool | None = None,
    grade: SourceGrade = SourceGrade.B,
) -> UnifiedEvent:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    return UnifiedEvent(
        id=event_id,
        source="gdelt_events",
        source_grade=grade,
        domain=Domain.GEOPOLITICAL,
        event_type="gdelt_event",
        title=f"Event {event_id}",
        summary=f"Summary for {event_id}",
        entities=entities if entities is not None else [Entity(type="country", value="UA")],
        timestamp=now,
        ingested_at=now,
        freshness=EventFreshness(
            fetched_at=now,
            source_lag=timedelta(minutes=15),
            status="live",
            next_poll=now + timedelta(minutes=15),
        ),
        metadata=EventMetadata(
            external_id=event_id,
            goldstein_scale=goldstein_scale,
            cameo_code=cameo_code,
            tone=tone,
            kev_listed=kev_listed,
        ),
    )


@pytest.mark.unit
class TestContradictionDetection:
    """Acceptance criteria tests for structured contradiction detection."""

    def test_three_opposing_goldstein_pairs_computes_ratio_and_importance(self) -> None:
        # 3 positive Goldstein events and 1 negative Goldstein event for UA:
        # Total Goldstein pairs = C(4, 2) = 6
        # Opposing pairs = 3 * 1 = 3
        events = [
            _make_event("e1", goldstein_scale=7.0),
            _make_event("e2", goldstein_scale=5.5),
            _make_event("e3", goldstein_scale=3.0),
            _make_event("e4", goldstein_scale=-8.0),
        ]

        result = detect_contradictions(events)
        assert isinstance(result, ContradictionResult)
        assert result.opposing_pairs == 3
        assert result.total_signal_pairs == 6
        expected_ratio = 3 / 6
        assert result.contradiction_ratio == pytest.approx(expected_ratio)
        assert result.importance == pytest.approx(expected_ratio * math.log2(1 + 3))
        assert result.analyst_review is True

    def test_single_opposing_pair_returns_zero_importance(self) -> None:
        events = [
            _make_event("e1", goldstein_scale=6.0),
            _make_event("e2", goldstein_scale=-6.0),
        ]

        result = detect_contradictions(events)
        assert result.opposing_pairs == 1
        assert result.total_signal_pairs == 1
        assert result.contradiction_ratio == pytest.approx(1.0)
        assert result.importance == 0.0
        assert result.analyst_review is False

    def test_zero_signal_pairs_returns_zero_ratio_without_division_error(self) -> None:
        events = [
            _make_event("e1"),
            _make_event("e2"),
        ]

        result = detect_contradictions(events)
        assert result.opposing_pairs == 0
        assert result.total_signal_pairs == 0
        assert result.contradiction_ratio == 0.0
        assert result.importance == 0.0
        assert result.analyst_review is False

    def test_cameo_cooperation_vs_conflict_counted_as_opposing_pair(self) -> None:
        # 2 cooperation (01-05) and 1 conflict (13-20) => 2 opposing CAMEO pairs, 3 total
        events = [
            _make_event("e1", cameo_code="042"),
            _make_event("e2", cameo_code="057"),
            _make_event("e3", cameo_code="190"),
        ]

        result = detect_contradictions(events)
        assert result.opposing_pairs == 2
        assert result.total_signal_pairs == 3
        assert result.contradiction_ratio == pytest.approx(2 / 3)
        assert result.importance == pytest.approx((2 / 3) * math.log2(1 + 2))
        assert result.analyst_review is True

    def test_tone_divergence_and_kev_disagreement_detected(self) -> None:
        cve = [Entity(type="cve", value="CVE-2024-1709")]
        events = [
            _make_event("k1", entities=cve, kev_listed=True, tone=2.5),
            _make_event("k2", entities=cve, kev_listed=False, tone=-5.0),
        ]

        result = detect_contradictions(events)
        # 1 tone opposing pair + 1 kev opposing pair = 2 opposing out of 2 total
        assert result.opposing_pairs == 2
        assert result.total_signal_pairs == 2
        assert result.contradiction_ratio == pytest.approx(1.0)
        assert result.importance == pytest.approx(1.0 * math.log2(1 + 2))

    def test_disjoint_entities_do_not_produce_contradiction(self) -> None:
        events = [
            _make_event("e1", entities=[Entity(type="country", value="UA")], goldstein_scale=7.0),
            _make_event("e2", entities=[Entity(type="country", value="JP")], goldstein_scale=-7.0),
            _make_event("e3", entities=[Entity(type="country", value="DE")], goldstein_scale=-5.0),
        ]

        result = detect_contradictions(events)
        assert result.total_signal_pairs == 0
        assert result.opposing_pairs == 0
        assert result.contradiction_ratio == 0.0
        assert result.importance == 0.0
