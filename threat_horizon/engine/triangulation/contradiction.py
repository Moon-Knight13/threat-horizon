"""Structured contradiction detection across correlated events (Story 3.3, FR-22)."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, Field

from threat_horizon.models.event import UnifiedEvent

SignalType = Literal[
    "goldstein_polarity",
    "cameo_mismatch",
    "sentiment_divergence",
    "factual_disagreement",
]

MIN_OPPOSING_PAIRS = 2


class ContradictionSignal(BaseModel):
    """A single detected opposing signal pair between two events."""

    signal_type: SignalType
    entity_keys: list[str] = Field(default_factory=list)
    event_a_id: str
    event_b_id: str


class ContradictionResult(BaseModel):
    """Summary of structured contradiction analysis for an event group."""

    opposing_pairs: int = Field(default=0, ge=0)
    total_signal_pairs: int = Field(default=0, ge=0)
    contradiction_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    importance: float = Field(default=0.0, ge=0.0)
    analyst_review: bool = False
    signals: list[ContradictionSignal] = Field(default_factory=list)


def _entity_keys(event: UnifiedEvent) -> set[str]:
    """Return normalized entity identifiers for entity-overlap checks."""
    keys = {
        f"{entity.type.strip().lower()}:{entity.value.strip().lower()}"
        for entity in event.entities
        if entity.value.strip()
    }
    country_code = event.metadata.country_code
    if isinstance(country_code, str) and country_code.strip():
        keys.add(f"country:{country_code.strip().lower()}")
    return keys


def _cameo_polarity(code: str | None) -> Literal["cooperation", "conflict", "neutral"] | None:
    """Classify a CAMEO event code root (01-05 cooperation, 13-20 conflict)."""
    if not isinstance(code, str):
        return None
    stripped = code.strip()
    if len(stripped) < 2 or not stripped[:2].isdigit():
        return None
    root = int(stripped[:2])
    if 1 <= root <= 5:
        return "cooperation"
    if 13 <= root <= 20:
        return "conflict"
    if 6 <= root <= 12:
        return "neutral"
    return None


def _is_polarity_flip(a: float | None, b: float | None) -> bool:
    """Return True when two numeric scores have strictly opposite signs."""
    if a is None or b is None:
        return False
    return (a > 0.0 and b < 0.0) or (a < 0.0 and b > 0.0)


def _evaluate_pair_signals(
    event_a: UnifiedEvent,
    event_b: UnifiedEvent,
    shared_entities: list[str],
) -> tuple[int, list[ContradictionSignal]]:
    """Evaluate all structured signal channels for a pair sharing >=1 entity."""
    total = 0
    opposing: list[ContradictionSignal] = []

    gold_a = event_a.metadata.goldstein_scale
    gold_b = event_b.metadata.goldstein_scale
    if gold_a is not None and gold_b is not None:
        total += 1
        if _is_polarity_flip(gold_a, gold_b):
            opposing.append(
                ContradictionSignal(
                    signal_type="goldstein_polarity",
                    entity_keys=shared_entities,
                    event_a_id=event_a.id,
                    event_b_id=event_b.id,
                )
            )

    cameo_a = _cameo_polarity(event_a.metadata.cameo_code)
    cameo_b = _cameo_polarity(event_b.metadata.cameo_code)
    if cameo_a is not None and cameo_b is not None:
        total += 1
        if {cameo_a, cameo_b} == {"cooperation", "conflict"}:
            opposing.append(
                ContradictionSignal(
                    signal_type="cameo_mismatch",
                    entity_keys=shared_entities,
                    event_a_id=event_a.id,
                    event_b_id=event_b.id,
                )
            )

    tone_a = event_a.metadata.tone
    tone_b = event_b.metadata.tone
    if tone_a is not None and tone_b is not None:
        total += 1
        if _is_polarity_flip(tone_a, tone_b):
            opposing.append(
                ContradictionSignal(
                    signal_type="sentiment_divergence",
                    entity_keys=shared_entities,
                    event_a_id=event_a.id,
                    event_b_id=event_b.id,
                )
            )

    kev_a = event_a.metadata.kev_listed
    kev_b = event_b.metadata.kev_listed
    if kev_a is not None and kev_b is not None:
        total += 1
        if kev_a != kev_b:
            opposing.append(
                ContradictionSignal(
                    signal_type="factual_disagreement",
                    entity_keys=shared_entities,
                    event_a_id=event_a.id,
                    event_b_id=event_b.id,
                )
            )

    return total, opposing


def detect_contradictions(
    events: Sequence[UnifiedEvent],
    *,
    min_opposing_pairs: int = MIN_OPPOSING_PAIRS,
) -> ContradictionResult:
    """Detect structured opposing signals across events sharing at least one entity."""
    entity_sets = [_entity_keys(event) for event in events]
    total_signal_pairs = 0
    opposing_signals: list[ContradictionSignal] = []

    for idx in range(len(events)):
        for jdx in range(idx + 1, len(events)):
            shared = sorted(entity_sets[idx] & entity_sets[jdx])
            if not shared:
                continue
            pair_total, pair_opposing = _evaluate_pair_signals(
                events[idx], events[jdx], shared
            )
            total_signal_pairs += pair_total
            opposing_signals.extend(pair_opposing)

    opposing_count = len(opposing_signals)
    if total_signal_pairs == 0:
        return ContradictionResult(
            opposing_pairs=0,
            total_signal_pairs=0,
            contradiction_ratio=0.0,
            importance=0.0,
            analyst_review=False,
            signals=[],
        )

    ratio = opposing_count / total_signal_pairs
    if opposing_count < min_opposing_pairs:
        importance = 0.0
        analyst_review = False
    else:
        importance = ratio * math.log2(1 + opposing_count)
        analyst_review = True

    return ContradictionResult(
        opposing_pairs=opposing_count,
        total_signal_pairs=total_signal_pairs,
        contradiction_ratio=ratio,
        importance=importance,
        analyst_review=analyst_review,
        signals=opposing_signals,
    )
