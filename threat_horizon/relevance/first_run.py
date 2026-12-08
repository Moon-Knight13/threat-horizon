"""First-run experience and sparse-data fallback logic (Story 5.3, FR-24)."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

CAREER_MIN_POSTINGS = 20
GDELT_BASELINE_DAYS = 30
DEFAULT_PROFILE_PATH = Path("profile.yaml")
HOME_PROFILE_PATH = Path.home() / ".threat-horizon" / "profile.yaml"

PROFILE_MISSING_MESSAGE = "Set up your profile to see personal relevance"
PROFILE_EXAMPLE_LINK = "profile.yaml.example"
CAREER_SPARSE_MESSAGE = (
    "Collecting career data — signals available after ~20 postings in your sectors"
)
GDELT_BASELINE_MESSAGE = "Building baseline — relative trends available after ~30 days"


class FirstRunNotice(BaseModel):
    """Status and optional user-facing guidance for a sparse-data subsystem."""

    subsystem: Literal["profile", "career", "gdelt"]
    ready: bool
    message: str | None = None
    link: str | None = None
    current_count: int | None = None
    target_count: int | None = None


class GdeltVolumeResult(BaseModel):
    """GDELT article volume evaluation with cold-start absolute fallback."""

    mode: Literal["absolute", "relative"]
    baseline_ready: bool
    signal: Literal["normal", "elevated", "high", "spike", "no_coverage"]
    volume_7d: int = Field(..., ge=0)
    days_accumulated: int = Field(..., ge=0)
    target_days: int = GDELT_BASELINE_DAYS
    ratio: float | None = None
    message: str | None = None


class FirstRunState(BaseModel):
    """Aggregated first-run readiness across profile, career, and GDELT subsystems."""

    profile: FirstRunNotice
    career: FirstRunNotice
    gdelt: GdeltVolumeResult
    notices: list[str] = Field(default_factory=list)


def check_profile_readiness(profile_path: Path | None = None) -> FirstRunNotice:
    """Check whether a local profile.yaml exists; return setup prompt if absent."""
    if profile_path is not None:
        exists = profile_path.is_file()
    else:
        exists = DEFAULT_PROFILE_PATH.is_file() or HOME_PROFILE_PATH.is_file()

    if exists:
        return FirstRunNotice(subsystem="profile", ready=True)

    return FirstRunNotice(
        subsystem="profile",
        ready=False,
        message=PROFILE_MISSING_MESSAGE,
        link=PROFILE_EXAMPLE_LINK,
    )


def check_career_data_readiness(posting_count: int) -> FirstRunNotice:
    """Check whether sufficient job postings have accumulated for career signals."""
    if posting_count >= CAREER_MIN_POSTINGS:
        return FirstRunNotice(
            subsystem="career",
            ready=True,
            current_count=posting_count,
            target_count=CAREER_MIN_POSTINGS,
        )

    return FirstRunNotice(
        subsystem="career",
        ready=False,
        message=CAREER_SPARSE_MESSAGE,
        current_count=posting_count,
        target_count=CAREER_MIN_POSTINGS,
    )


def evaluate_gdelt_volume(
    volume_7d: int,
    days_accumulated: int,
    volume_30d_avg: float | None = None,
    *,
    absolute_elevated_threshold: int = 10,
    absolute_high_threshold: int = 25,
    relative_spike_ratio: float = 1.5,
) -> GdeltVolumeResult:
    """Evaluate GDELT volume using absolute thresholds during <30-day cold-start."""
    if days_accumulated < GDELT_BASELINE_DAYS:
        signal: Literal["normal", "elevated", "high"]
        if volume_7d >= absolute_high_threshold:
            signal = "high"
        elif volume_7d >= absolute_elevated_threshold:
            signal = "elevated"
        else:
            signal = "normal"

        return GdeltVolumeResult(
            mode="absolute",
            baseline_ready=False,
            signal=signal,
            volume_7d=volume_7d,
            days_accumulated=days_accumulated,
            ratio=None,
            message=GDELT_BASELINE_MESSAGE,
        )

    if volume_30d_avg is None or volume_30d_avg <= 0.0:
        return GdeltVolumeResult(
            mode="relative",
            baseline_ready=True,
            signal="no_coverage",
            volume_7d=volume_7d,
            days_accumulated=days_accumulated,
            ratio=None,
        )

    ratio = volume_7d / volume_30d_avg
    rel_signal: Literal["normal", "spike"] = "spike" if ratio >= relative_spike_ratio else "normal"
    return GdeltVolumeResult(
        mode="relative",
        baseline_ready=True,
        signal=rel_signal,
        volume_7d=volume_7d,
        days_accumulated=days_accumulated,
        ratio=ratio,
    )


def assess_first_run_state(
    *,
    profile_path: Path | None = None,
    career_postings_count: int = 0,
    gdelt_days_accumulated: int = 0,
    gdelt_volume_7d: int = 0,
    gdelt_volume_30d_avg: float | None = None,
) -> FirstRunState:
    """Assess all sparse-data cold-start guards for the dashboard."""
    profile_notice = check_profile_readiness(profile_path)
    career_notice = check_career_data_readiness(career_postings_count)
    gdelt_result = evaluate_gdelt_volume(
        volume_7d=gdelt_volume_7d,
        days_accumulated=gdelt_days_accumulated,
        volume_30d_avg=gdelt_volume_30d_avg,
    )

    notices = [
        msg
        for msg in (profile_notice.message, career_notice.message, gdelt_result.message)
        if msg is not None
    ]

    return FirstRunState(
        profile=profile_notice,
        career=career_notice,
        gdelt=gdelt_result,
        notices=notices,
    )
