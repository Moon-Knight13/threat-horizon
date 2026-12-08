"""Multi-source triangulation confidence scorer (Story 3.2 / FR-21)."""

from __future__ import annotations

import math
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Literal

from threat_horizon.models.cluster import ThreatCluster, TriangulationScore
from threat_horizon.models.enums import SourceGrade
from threat_horizon.models.event import UnifiedEvent

WEIGHT_INDEPENDENCE = 0.35
WEIGHT_DOMAIN_SPREAD = 0.30
WEIGHT_TEMPORAL = 0.25
WEIGHT_CONTRADICTION = 0.10

_MAX_INDEPENDENCE_SOURCES = 3.0
_MAX_DOMAIN_SPREAD = 3.0
_CORRELATION_WINDOW_HOURS = 72.0


def _clamp01(value: float) -> float:
    """Clamp a float to [0.0, 1.0], guarding against NaN and Inf."""
    if not math.isfinite(value):
        return 0.0
    return max(0.0, min(1.0, value))


def _normalize_ts(ts: datetime) -> datetime:
    """Ensure datetime is timezone-aware (defaulting naive timestamps to UTC)."""
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts


def _events_disagree(ev_a: UnifiedEvent, ev_b: UnifiedEvent) -> bool:
    """Detect polarity or boolean disagreement between two events."""
    g_a, g_b = ev_a.metadata.goldstein_scale, ev_b.metadata.goldstein_scale
    if g_a is not None and g_b is not None and (g_a * g_b) < 0:
        return True

    t_a, t_b = ev_a.metadata.tone, ev_b.metadata.tone
    if t_a is not None and t_b is not None and (t_a * t_b) < 0:
        return True

    k_a, k_b = ev_a.metadata.kev_listed, ev_b.metadata.kev_listed
    return k_a is not None and k_b is not None and k_a != k_b


def _detect_contradictions(events: Sequence[UnifiedEvent]) -> tuple[float, bool]:
    """Return (contradiction_bonus, grade_contradiction) from event pairs."""
    if len(events) < 2:
        return 0.0, False

    total_pairs = 0
    opposing_pairs = 0
    grade_contradiction = False

    for i in range(len(events)):
        for j in range(i + 1, len(events)):
            total_pairs += 1
            if _events_disagree(events[i], events[j]):
                opposing_pairs += 1
                grades = {events[i].source_grade, events[j].source_grade}
                if SourceGrade.A in grades and SourceGrade.C in grades:
                    grade_contradiction = True

    if total_pairs == 0 or opposing_pairs == 0:
        return 0.0, False

    return _clamp01(opposing_pairs / total_pairs), grade_contradiction


def _importance_from_confidence(
    confidence: float,
) -> Literal["routine", "elevated", "high", "critical"]:
    """Map confidence score to categorical importance tier."""
    if confidence >= 0.8:
        return "critical"
    if confidence >= 0.6:
        return "high"
    if confidence >= 0.35:
        return "elevated"
    return "routine"


def triangulate(
    cluster: ThreatCluster,
    events: Sequence[UnifiedEvent] | None = None,
    *,
    contradiction_bonus: float | None = None,
    has_grade_contradiction: bool | None = None,
) -> TriangulationScore:
    """Score a ThreatCluster by independence, domain spread, temporal coherence, and grade."""
    cluster_event_ids = set(cluster.events)
    matched_events = (
        [ev for ev in events if not cluster_event_ids or ev.id in cluster_event_ids]
        if events is not None
        else []
    )

    if matched_events:
        unique_sources = len({ev.source for ev in matched_events})
        unique_domains = len({ev.domain for ev in matched_events})
        timestamps = [_normalize_ts(ev.timestamp) for ev in matched_events]
        grade_weight = _clamp01(
            sum(ev.source_grade.weight for ev in matched_events) / len(matched_events)
        )
    else:
        unique_sources = len(cluster.events)
        unique_domains = len(set(cluster.domains))
        timestamps = [_normalize_ts(cluster.created_at), _normalize_ts(cluster.updated_at)]
        grade_weight = SourceGrade.B.weight if cluster.events else 0.0

    source_independence = _clamp01(unique_sources / _MAX_INDEPENDENCE_SOURCES)
    domain_spread = _clamp01(unique_domains / _MAX_DOMAIN_SPREAD)

    if len(timestamps) <= 1:
        temporal_coherence = 1.0 if (matched_events or cluster.events) else 0.0
    else:
        span_hours = abs((max(timestamps) - min(timestamps)).total_seconds()) / 3600.0
        temporal_coherence = _clamp01(1.0 - (span_hours / _CORRELATION_WINDOW_HOURS))

    detected_bonus, detected_grade_contradiction = _detect_contradictions(matched_events)
    resolved_contradiction = (
        _clamp01(contradiction_bonus) if contradiction_bonus is not None else detected_bonus
    )

    grades_present = {ev.source_grade for ev in matched_events}
    mixed_a_c = SourceGrade.A in grades_present and SourceGrade.C in grades_present
    analyst_review = bool(
        has_grade_contradiction
        if has_grade_contradiction is not None
        else (detected_grade_contradiction or (resolved_contradiction > 0.0 and mixed_a_c))
    )

    raw_score = (
        WEIGHT_INDEPENDENCE * source_independence
        + WEIGHT_DOMAIN_SPREAD * domain_spread
        + WEIGHT_TEMPORAL * temporal_coherence
        + WEIGHT_CONTRADICTION * resolved_contradiction
    )
    confidence = _clamp01(raw_score * grade_weight)
    importance = _importance_from_confidence(confidence)

    return TriangulationScore(
        source_independence=source_independence,
        domain_spread=domain_spread,
        temporal_coherence=temporal_coherence,
        contradiction_bonus=resolved_contradiction,
        grade_weight=grade_weight,
        confidence=confidence,
        importance=importance,
        analyst_review=analyst_review,
    )


__all__ = [
    "WEIGHT_CONTRADICTION",
    "WEIGHT_DOMAIN_SPREAD",
    "WEIGHT_INDEPENDENCE",
    "WEIGHT_TEMPORAL",
    "triangulate",
]
