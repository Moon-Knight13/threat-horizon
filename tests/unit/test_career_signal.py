"""Unit tests for Career Signal Detection (Story 5.2 / FR-24)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    UnifiedEvent,
)
from threat_horizon.relevance.career import CareerSignalResult, detect_career_signals


def _make_job_event(
    event_id: str,
    *,
    sector: str = "cybersecurity",
    skills: list[str] | None = None,
    title: str = "Security Engineer",
    timestamp: datetime | None = None,
) -> UnifiedEvent:
    """Construct a valid career UnifiedEvent for signal detection tests."""
    ts = timestamp or datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    skill_list = skills or []
    return UnifiedEvent(
        id=event_id,
        source="arbeitnow",
        source_grade=SourceGrade.B,
        domain=Domain.CAREER,
        event_type="job_posting",
        title=title,
        summary=f"Job posting in {sector} requiring {', '.join(skill_list) or 'security'}",
        entities=[Entity(type="sector", value=sector, confidence=0.95)],
        timestamp=ts,
        ingested_at=ts,
        freshness=EventFreshness(
            fetched_at=ts,
            source_lag=timedelta(minutes=15),
            status="live",
            next_poll=ts + timedelta(hours=1),
        ),
        metadata=EventMetadata(
            sector=sector,
            skills=skill_list,
        ),
    )


class TestDetectCareerSignals:
    """Tests for FR-24 career signal detection acceptance criteria."""

    def test_empty_events_returns_empty_result(self) -> None:
        result = detect_career_signals([], career_keywords=["threat intelligence"])
        assert isinstance(result, CareerSignalResult)
        assert result.career_signal is None
        assert result.sector_trends == {}

    def test_ac1_calculates_demand_change_percentage_when_sample_at_least_20(self) -> None:
        baseline = [
            _make_job_event(f"base-{i}", sector="cybersecurity") for i in range(20)
        ]
        current = [
            _make_job_event(f"curr-{i}", sector="cybersecurity") for i in range(25)
        ]

        result = detect_career_signals(current, baseline_events=baseline)
        # (25 - 20) / 20 * 100 = +25.0%
        assert result.sector_trends["cybersecurity"] == pytest.approx(25.0)

    def test_ac2_populates_career_signal_when_keyword_demand_rises_over_15_percent(self) -> None:
        baseline = [
            _make_job_event(
                f"base-{i}",
                sector="cybersecurity",
                skills=["threat intelligence"] if i < 20 else ["python"],
            )
            for i in range(25)
        ]
        current = [
            _make_job_event(
                f"curr-{i}",
                sector="cybersecurity",
                skills=["threat intelligence"] if i < 25 else ["python"],
            )
            for i in range(30)
        ]

        result = detect_career_signals(
            current,
            baseline_events=baseline,
            career_keywords=["threat intelligence"],
        )
        assert result.career_signal is not None
        assert "threat intelligence" in result.career_signal
        assert "+25%" in result.career_signal
        assert "add threat intelligence to CV" in result.action_items

    def test_demand_change_at_or_below_15_percent_does_not_trigger_signal(self) -> None:
        baseline = [
            _make_job_event(
                f"base-{i}",
                sector="cybersecurity",
                skills=["threat intelligence"],
            )
            for i in range(20)
        ]
        # +10% (22 vs 20) <= 15%
        current = [
            _make_job_event(
                f"curr-{i}",
                sector="cybersecurity",
                skills=["threat intelligence"],
            )
            for i in range(22)
        ]

        result = detect_career_signals(
            current,
            baseline_events=baseline,
            career_keywords=["threat intelligence"],
        )
        assert result.career_signal is None

    def test_ac3_below_20_postings_emits_insufficient_data(self) -> None:
        baseline = [_make_job_event(f"base-{i}", sector="cybersecurity") for i in range(10)]
        current = [_make_job_event(f"curr-{i}", sector="cybersecurity") for i in range(15)]

        result = detect_career_signals(current, baseline_events=baseline)
        assert result.sector_trends["cybersecurity"] == "insufficient data"
        assert result.career_signal is None

    def test_ac4_zero_baseline_emits_new_demand_no_zero_division(self) -> None:
        current = [_make_job_event(f"curr-{i}", sector="ai-security") for i in range(25)]

        result = detect_career_signals(current, baseline_events=[])
        assert result.sector_trends["ai-security"] == "new_demand"

    def test_declining_profile_sector_adds_diversify_action(self) -> None:
        baseline = [_make_job_event(f"base-{i}", sector="telecom") for i in range(30)]
        current = [_make_job_event(f"curr-{i}", sector="telecom") for i in range(20)]

        result = detect_career_signals(
            current,
            baseline_events=baseline,
            profile_sectors=["telecom"],
        )
        assert result.sector_trends["telecom"] == pytest.approx(-33.333333, rel=1e-3)
        assert "your sector declining — diversify skills" in result.action_items

    def test_declining_non_profile_sector_adds_monitor_action(self) -> None:
        baseline = [_make_job_event(f"base-{i}", sector="retail") for i in range(30)]
        current = [_make_job_event(f"curr-{i}", sector="retail") for i in range(20)]

        result = detect_career_signals(
            current,
            baseline_events=baseline,
            profile_sectors=["cybersecurity"],
        )
        assert "sector retail declining — monitor if relevant" in result.action_items

    def test_auto_splits_single_event_list_by_30_day_window(self) -> None:
        ref = datetime(2026, 12, 8, 0, 0, tzinfo=UTC)
        baseline = [
            _make_job_event(
                f"base-{i}",
                sector="cybersecurity",
                timestamp=ref - timedelta(days=40),
            )
            for i in range(20)
        ]
        current = [
            _make_job_event(
                f"curr-{i}",
                sector="cybersecurity",
                timestamp=ref - timedelta(days=5),
            )
            for i in range(25)
        ]

        result = detect_career_signals([*baseline, *current], reference_time=ref)
        assert result.sector_trends["cybersecurity"] == pytest.approx(25.0)
