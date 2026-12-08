"""Career signal detection from job posting demand trends (Story 5.2 / FR-24)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field

from threat_horizon.models.event import UnifiedEvent

MIN_SAMPLE_SIZE = 20
DEMAND_CHANGE_THRESHOLD = 0.15
DEFAULT_WINDOW_DAYS = 30

TrendValue = float | Literal["insufficient data", "new_demand"]


class CareerSignalResult(BaseModel):
    """Output of career demand trend analysis."""

    sector_trends: dict[str, TrendValue] = Field(default_factory=dict)
    skill_trends: dict[str, TrendValue] = Field(default_factory=dict)
    career_signal: str | None = None
    action_items: list[str] = Field(default_factory=list)


def _normalize_ts(ts: datetime) -> datetime:
    """Ensure datetime is timezone-aware (defaulting naive timestamps to UTC)."""
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts


def _extract_sectors(event: UnifiedEvent) -> set[str]:
    """Extract normalised sector names from event metadata and entities."""
    sectors: set[str] = set()
    if event.metadata.sector:
        sectors.add(event.metadata.sector.strip().lower())
    for entity in event.entities:
        if entity.type.strip().lower() == "sector" and entity.value.strip():
            sectors.add(entity.value.strip().lower())
    return sectors


def _event_matches_keyword(event: UnifiedEvent, keyword: str) -> bool:
    """Return True if a job posting event mentions the target skill/career keyword."""
    needle = keyword.strip().lower()
    if not needle:
        return False

    for skill in event.metadata.skills:
        if needle in skill.strip().lower():
            return True

    raw_tags = event.raw_data.get("tags")
    if isinstance(raw_tags, list):
        for tag in raw_tags:
            if isinstance(tag, str) and needle in tag.strip().lower():
                return True

    for entity in event.entities:
        if needle in entity.value.strip().lower():
            return True

    return needle in event.title.lower() or needle in event.summary.lower()


def _compute_trend(
    current_count: int,
    baseline_count: int,
    min_sample_size: int,
) -> TrendValue:
    """Compute percentage demand change with zero-baseline and min-sample guards."""
    if baseline_count == 0:
        return "new_demand" if current_count > 0 else "insufficient data"
    if current_count < min_sample_size:
        return "insufficient data"
    return ((current_count - baseline_count) / baseline_count) * 100.0


def _split_by_window(
    events: Sequence[UnifiedEvent],
    reference_time: datetime | None,
    window_days: int,
) -> tuple[list[UnifiedEvent], list[UnifiedEvent]]:
    """Partition a single event sequence into current and baseline 30-day windows."""
    if not events:
        return [], []
    ref = _normalize_ts(
        reference_time
        if reference_time is not None
        else max(_normalize_ts(ev.timestamp) for ev in events)
    )
    window = timedelta(days=window_days)
    current_start = ref - window
    baseline_start = ref - (window * 2)

    current: list[UnifiedEvent] = []
    baseline: list[UnifiedEvent] = []
    for ev in events:
        ts = _normalize_ts(ev.timestamp)
        if current_start <= ts <= ref:
            current.append(ev)
        elif baseline_start <= ts < current_start:
            baseline.append(ev)
    return current, baseline


def _resolve_profile_lists(
    career_keywords: Sequence[str] | None,
    profile_sectors: Sequence[str] | None,
    profile: Any | None,
) -> tuple[list[str], set[str]]:
    """Extract career keywords and profile sectors from explicit args or profile object."""
    keywords: list[str] = list(career_keywords or [])
    if not keywords and profile is not None:
        raw_kw = getattr(profile, "career_keywords", None) or getattr(profile, "skills", None)
        if isinstance(raw_kw, Sequence) and not isinstance(raw_kw, str):
            keywords = [str(k) for k in raw_kw]

    sectors: set[str] = {s.strip().lower() for s in (profile_sectors or []) if s.strip()}
    if not sectors and profile is not None:
        raw_sec = getattr(profile, "sectors", None)
        if isinstance(raw_sec, Sequence) and not isinstance(raw_sec, str):
            sectors = {str(s).strip().lower() for s in raw_sec if str(s).strip()}

    return keywords, sectors


def detect_career_signals(
    current_events: Sequence[UnifiedEvent],
    *,
    baseline_events: Sequence[UnifiedEvent] | None = None,
    career_keywords: Sequence[str] | None = None,
    profile_sectors: Sequence[str] | None = None,
    profile: Any | None = None,
    window_days: int = DEFAULT_WINDOW_DAYS,
    reference_time: datetime | None = None,
    min_sample_size: int = MIN_SAMPLE_SIZE,
    change_threshold: float = DEMAND_CHANGE_THRESHOLD,
) -> CareerSignalResult:
    """Detect career demand trends from job posting events per FR-24.

    Requires at least ``min_sample_size`` (default 20) postings before computing
    a percentage change, emits ``"insufficient data"`` below minimum, and emits
    ``"new_demand"`` when the baseline period count is zero.
    """
    if baseline_events is None:
        curr, base = _split_by_window(current_events, reference_time, window_days)
    else:
        curr, base = list(current_events), list(baseline_events)

    keywords, user_sectors = _resolve_profile_lists(career_keywords, profile_sectors, profile)

    curr_sector_counts: Counter[str] = Counter()
    base_sector_counts: Counter[str] = Counter()
    for ev in curr:
        for sector in _extract_sectors(ev):
            curr_sector_counts[sector] += 1
    for ev in base:
        for sector in _extract_sectors(ev):
            base_sector_counts[sector] += 1

    all_sectors = sorted(set(curr_sector_counts) | set(base_sector_counts))
    sector_trends: dict[str, TrendValue] = {}
    action_items: list[str] = []
    threshold_pct = change_threshold * 100.0

    for sector in all_sectors:
        trend = _compute_trend(
            curr_sector_counts[sector],
            base_sector_counts[sector],
            min_sample_size,
        )
        sector_trends[sector] = trend
        if isinstance(trend, float) and trend < -threshold_pct:
            if sector in user_sectors:
                action_items.append("your sector declining — diversify skills")
            else:
                action_items.append(f"sector {sector} declining — monitor if relevant")

    skill_trends: dict[str, TrendValue] = {}
    signal_parts: list[str] = []

    for keyword in keywords:
        curr_kw = sum(1 for ev in curr if _event_matches_keyword(ev, keyword))
        base_kw = sum(1 for ev in base if _event_matches_keyword(ev, keyword))
        kw_trend = _compute_trend(curr_kw, base_kw, min_sample_size)
        skill_trends[keyword] = kw_trend
        if isinstance(kw_trend, float) and kw_trend > threshold_pct:
            signal_parts.append(f"{keyword} roles +{round(kw_trend)}%")
            action_items.append(f"add {keyword} to CV")

    career_signal = "; ".join(signal_parts) if signal_parts else None
    deduped_actions = list(dict.fromkeys(action_items))

    return CareerSignalResult(
        sector_trends=sector_trends,
        skill_trends=skill_trends,
        career_signal=career_signal,
        action_items=deduped_actions,
    )


__all__ = [
    "CareerSignalResult",
    "DEFAULT_WINDOW_DAYS",
    "DEMAND_CHANGE_THRESHOLD",
    "MIN_SAMPLE_SIZE",
    "detect_career_signals",
]
