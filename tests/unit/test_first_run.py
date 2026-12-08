"""Unit tests for first-run and sparse-data handling (Story 5.3, FR-24)."""

from __future__ import annotations

from pathlib import Path

import pytest

from threat_horizon.relevance.first_run import (
    CAREER_MIN_POSTINGS,
    GDELT_BASELINE_DAYS,
    FirstRunNotice,
    FirstRunState,
    GdeltVolumeResult,
    assess_first_run_state,
    check_career_data_readiness,
    check_profile_readiness,
    evaluate_gdelt_volume,
)


@pytest.mark.unit
def test_missing_profile_returns_setup_prompt(tmp_path: Path) -> None:
    """When no profile.yaml exists, return setup prompt linking to profile.yaml.example."""
    missing = tmp_path / "profile.yaml"
    notice = check_profile_readiness(profile_path=missing)

    assert isinstance(notice, FirstRunNotice)
    assert notice.ready is False
    assert notice.message == "Set up your profile to see personal relevance"
    assert notice.link == "profile.yaml.example"


@pytest.mark.unit
def test_existing_profile_marks_ready(tmp_path: Path) -> None:
    """When profile.yaml exists, profile readiness is True with no blocking notice."""
    profile = tmp_path / "profile.yaml"
    profile.write_text("sectors:\n  - cybersecurity\n", encoding="utf-8")

    notice = check_profile_readiness(profile_path=profile)
    assert notice.ready is True
    assert notice.message is None


@pytest.mark.unit
@pytest.mark.parametrize("posting_count", [0, 5, 19])
def test_insufficient_career_postings_returns_collecting_message(posting_count: int) -> None:
    """Fewer than 20 job postings returns the sparse-data career message."""
    notice = check_career_data_readiness(posting_count)

    assert notice.ready is False
    assert notice.message == (
        "Collecting career data — signals available after ~20 postings in your sectors"
    )
    assert notice.current_count == posting_count
    assert notice.target_count == CAREER_MIN_POSTINGS


@pytest.mark.unit
def test_sufficient_career_postings_marks_ready() -> None:
    """At 20+ job postings, career signal detection is ready."""
    notice = check_career_data_readiness(20)
    assert notice.ready is True
    assert notice.message is None


@pytest.mark.unit
def test_gdelt_cold_start_uses_absolute_thresholds_and_emits_baseline_notice() -> None:
    """With <30 days of GDELT data, use absolute thresholds and emit baseline message."""
    result = evaluate_gdelt_volume(volume_7d=15, days_accumulated=10)

    assert isinstance(result, GdeltVolumeResult)
    assert result.mode == "absolute"
    assert result.baseline_ready is False
    assert result.signal == "elevated"
    assert result.message == "Building baseline — relative trends available after ~30 days"
    assert result.days_accumulated == 10
    assert result.target_days == GDELT_BASELINE_DAYS


@pytest.mark.unit
def test_gdelt_cold_start_high_and_normal_absolute_thresholds() -> None:
    """Absolute thresholds distinguish normal, elevated, and high volume during cold-start."""
    normal = evaluate_gdelt_volume(volume_7d=3, days_accumulated=5)
    high = evaluate_gdelt_volume(volume_7d=30, days_accumulated=5)

    assert normal.mode == "absolute"
    assert normal.signal == "normal"
    assert high.mode == "absolute"
    assert high.signal == "high"


@pytest.mark.unit
def test_gdelt_zero_coverage_guard() -> None:
    """Zero volume in 30d window emits 'no_coverage' without division by zero."""
    result = evaluate_gdelt_volume(volume_7d=0, days_accumulated=35, volume_30d_avg=0.0)

    assert result.signal == "no_coverage"
    assert result.ratio is None


@pytest.mark.unit
def test_gdelt_mature_baseline_uses_relative_ratio() -> None:
    """With >=30 days of data and positive baseline, relative trend ratio is computed."""
    result = evaluate_gdelt_volume(volume_7d=20, days_accumulated=30, volume_30d_avg=10.0)

    assert result.mode == "relative"
    assert result.baseline_ready is True
    assert result.signal == "spike"
    assert result.ratio == pytest.approx(2.0)
    assert result.message is None


@pytest.mark.unit
def test_assess_first_run_state_aggregates_all_cold_start_notices(tmp_path: Path) -> None:
    """assess_first_run_state returns all active notices for a fresh installation."""
    state = assess_first_run_state(
        profile_path=tmp_path / "missing.yaml",
        career_postings_count=4,
        gdelt_days_accumulated=7,
        gdelt_volume_7d=5,
    )

    assert isinstance(state, FirstRunState)
    assert state.profile.ready is False
    assert state.career.ready is False
    assert state.gdelt.baseline_ready is False
    assert len(state.notices) == 3
