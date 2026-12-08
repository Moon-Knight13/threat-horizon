"""Countermeasure effectiveness measurement over 7-day pre/post windows (Story 9.6, FR-49)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import BaseModel, Field

from threat_horizon.engine.narratives import NarrativeSnapshot, PinnedNarrative

DEFAULT_WINDOW_DAYS = 7
EffectivenessStatus = Literal["effective", "mixed", "ineffective", "insufficient_data"]


class WindowMetrics(BaseModel):
    """Aggregated longitudinal metrics for a pre- or post-application window."""

    snapshot_count: int = Field(..., ge=0)
    mean_tone: float | None = None
    mean_contradiction: float = Field(default=0.0, ge=0.0)
    mean_volume: float = Field(default=0.0, ge=0.0)
    mean_iw_firing: float = Field(default=0.0, ge=0.0)
    mean_domain_spread: float = Field(default=0.0, ge=0.0)


class EffectivenessReport(BaseModel):
    """7-day pre/post effectiveness comparison for a tracked narrative (FR-49)."""

    narrative_id: str = Field(..., min_length=1)
    applied_at: datetime
    countermeasure_id: str | None = None
    status: EffectivenessStatus
    pre_window: WindowMetrics
    post_window: WindowMetrics
    tone_delta: float | None = None
    contradiction_delta: float | None = None
    volume_delta: float | None = None
    iw_firing_delta: float | None = None
    summary: str = Field(..., min_length=1)


def _normalize_ts(ts: datetime) -> datetime:
    """Ensure datetime is timezone-aware (defaulting naive timestamps to UTC)."""
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts


def _compute_window_metrics(snapshots: Sequence[NarrativeSnapshot]) -> WindowMetrics:
    """Compute average tone, contradiction, volume, I&W firing, and domain spread."""
    if not snapshots:
        return WindowMetrics(snapshot_count=0)

    count = len(snapshots)
    tones = [s.mean_tone for s in snapshots if s.mean_tone is not None]
    mean_tone = (sum(tones) / len(tones)) if tones else None

    return WindowMetrics(
        snapshot_count=count,
        mean_tone=mean_tone,
        mean_contradiction=sum(s.contradiction_score for s in snapshots) / count,
        mean_volume=sum(s.article_volume for s in snapshots) / count,
        mean_iw_firing=sum(s.iw_firing_count for s in snapshots) / count,
        mean_domain_spread=sum(s.domain_spread for s in snapshots) / count,
    )


def measure_effectiveness(
    narrative: PinnedNarrative,
    applied_at: datetime,
    *,
    countermeasure_id: str | None = None,
    window_days: int = DEFAULT_WINDOW_DAYS,
    min_snapshots_per_window: int = 1,
) -> EffectivenessReport:
    """Compare 7-day pre/post metrics for a tracked narrative with cold-start guards."""
    ref = _normalize_ts(applied_at)
    window = timedelta(days=window_days)
    pre_start = ref - window
    post_end = ref + window

    pre_snapshots: list[NarrativeSnapshot] = []
    post_snapshots: list[NarrativeSnapshot] = []
    for snap in narrative.snapshots:
        ts = _normalize_ts(snap.cycle_at)
        if pre_start <= ts < ref:
            pre_snapshots.append(snap)
        elif ref <= ts <= post_end:
            post_snapshots.append(snap)

    pre_metrics = _compute_window_metrics(pre_snapshots)
    post_metrics = _compute_window_metrics(post_snapshots)

    if (
        pre_metrics.snapshot_count < min_snapshots_per_window
        or post_metrics.snapshot_count < min_snapshots_per_window
    ):
        return EffectivenessReport(
            narrative_id=narrative.id,
            applied_at=ref,
            countermeasure_id=countermeasure_id,
            status="insufficient_data",
            pre_window=pre_metrics,
            post_window=post_metrics,
            summary=(
                f"Insufficient pre/post snapshots ({pre_metrics.snapshot_count} pre, "
                f"{post_metrics.snapshot_count} post) for {window_days}-day comparison."
            ),
        )

    tone_delta = (
        post_metrics.mean_tone - pre_metrics.mean_tone
        if pre_metrics.mean_tone is not None and post_metrics.mean_tone is not None
        else None
    )
    contradiction_delta = post_metrics.mean_contradiction - pre_metrics.mean_contradiction
    volume_delta = post_metrics.mean_volume - pre_metrics.mean_volume
    iw_firing_delta = post_metrics.mean_iw_firing - pre_metrics.mean_iw_firing

    improved_signals = sum(
        [
            tone_delta is not None and tone_delta > 0,
            contradiction_delta < 0,
            volume_delta < 0,
            iw_firing_delta < 0,
        ]
    )

    if improved_signals >= 3 or (iw_firing_delta < 0 and contradiction_delta < 0):
        status: EffectivenessStatus = "effective"
    elif improved_signals >= 1:
        status = "mixed"
    else:
        status = "ineffective"

    summary = (
        f"Status {status}: contradiction {contradiction_delta:+.2f}, "
        f"I&W firing {iw_firing_delta:+.2f}, volume {volume_delta:+.1f}"
    )
    if tone_delta is not None:
        summary += f", tone {tone_delta:+.2f}"

    return EffectivenessReport(
        narrative_id=narrative.id,
        applied_at=ref,
        countermeasure_id=countermeasure_id,
        status=status,
        pre_window=pre_metrics,
        post_window=post_metrics,
        tone_delta=tone_delta,
        contradiction_delta=contradiction_delta,
        volume_delta=volume_delta,
        iw_firing_delta=iw_firing_delta,
        summary=summary,
    )
