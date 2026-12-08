"""Narrative suggestion ranking and pinned longitudinal tracking (Story 9.4, FR-46, FR-47)."""

from __future__ import annotations

import math
import uuid
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from threat_horizon.models.cluster import ThreatCluster
from threat_horizon.models.event import UnifiedEvent


class NarrativeSuggestion(BaseModel):
    """Ranked narrative candidate suggested for operator pinning (FR-46)."""

    cluster_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    impact_score: float = Field(..., ge=0.0)
    contradiction: float = Field(..., ge=0.0)
    domain_count: int = Field(..., ge=0)
    iw_count: int = Field(..., ge=0)
    volume: int = Field(..., ge=0)
    reason: str = Field(..., min_length=1)


class NarrativeSnapshot(BaseModel):
    """Per-cycle longitudinal snapshot for a pinned narrative (FR-47)."""

    narrative_id: str = Field(..., min_length=1)
    cluster_id: str = Field(..., min_length=1)
    cycle_at: datetime
    mean_tone: float | None = None
    cameo_codes: dict[str, int] = Field(default_factory=dict)
    contradiction_score: float = Field(..., ge=0.0)
    article_volume: int = Field(..., ge=0)
    domain_spread: int = Field(..., ge=0)
    iw_firing_count: int = Field(..., ge=0)


class PinnedNarrative(BaseModel):
    """Operator-pinned narrative tracked across correlation cycles."""

    id: str = Field(..., min_length=1)
    cluster_id: str = Field(..., min_length=1)
    label: str = Field(..., min_length=1)
    pinned_at: datetime
    reason: str = ""
    snapshots: list[NarrativeSnapshot] = Field(default_factory=list)


def _firing_iw_count(cluster: ThreatCluster) -> int:
    """Count active firing Grabo I&W indicators on a cluster."""
    return sum(1 for warning in cluster.warnings if warning.status == "firing")


def compute_impact(cluster: ThreatCluster) -> float:
    """Compute FR-46 impact: contradiction * domains * iw_count * log2(1 + volume)."""
    volume = len(cluster.events)
    if volume == 0:
        return 0.0
    contradiction = cluster.triangulation.contradiction_bonus
    domains = len(cluster.domains)
    iw_count = _firing_iw_count(cluster)
    return float(contradiction * domains * iw_count * math.log2(1 + volume))


def _derive_cluster_title(cluster: ThreatCluster) -> str:
    """Build a concise readable label from a cluster's top entities."""
    if not cluster.entities:
        return f"Cluster {cluster.id}"
    top_values = [entity.value for entity in cluster.entities[:3]]
    return ", ".join(top_values)


def suggest_narratives(
    clusters: Sequence[ThreatCluster],
    *,
    top_n: int = 5,
) -> list[NarrativeSuggestion]:
    """Rank clusters by impact formula and return top_n narrative suggestions (FR-46)."""
    if top_n <= 0 or not clusters:
        return []

    suggestions: list[NarrativeSuggestion] = []
    for cluster in clusters:
        contradiction = cluster.triangulation.contradiction_bonus
        domain_count = len(cluster.domains)
        iw_count = _firing_iw_count(cluster)
        volume = len(cluster.events)
        impact = compute_impact(cluster)
        reason = (
            f"Contradiction {contradiction:.2f}, {domain_count} domains, "
            f"{iw_count} firing I&W, volume {volume}"
        )
        suggestions.append(
            NarrativeSuggestion(
                cluster_id=cluster.id,
                title=_derive_cluster_title(cluster),
                impact_score=impact,
                contradiction=contradiction,
                domain_count=domain_count,
                iw_count=iw_count,
                volume=volume,
                reason=reason,
            )
        )

    suggestions.sort(key=lambda item: (-item.impact_score, item.cluster_id))
    return suggestions[:top_n]


class NarrativeTracker:
    """Manages operator-pinned narratives and per-cycle longitudinal snapshots (FR-47)."""

    def __init__(self) -> None:
        self._pinned: dict[str, PinnedNarrative] = {}

    def pin(
        self,
        cluster_or_id: ThreatCluster | str,
        *,
        label: str | None = None,
        reason: str = "",
        pinned_at: datetime | None = None,
    ) -> PinnedNarrative:
        """Pin a cluster for longitudinal tracking (idempotent per cluster_id)."""
        if isinstance(cluster_or_id, ThreatCluster):
            cluster_id = cluster_or_id.id
            resolved_label = label or _derive_cluster_title(cluster_or_id)
        else:
            cluster_id = cluster_or_id
            resolved_label = label or f"Narrative {cluster_id}"

        if cluster_id in self._pinned:
            return self._pinned[cluster_id]

        narrative = PinnedNarrative(
            id=str(uuid.uuid4()),
            cluster_id=cluster_id,
            label=resolved_label,
            pinned_at=pinned_at or datetime.now(UTC),
            reason=reason,
        )
        self._pinned[cluster_id] = narrative
        return narrative

    def unpin(self, cluster_id: str) -> bool:
        """Remove a cluster from pinned narratives; return True if removed."""
        return self._pinned.pop(cluster_id, None) is not None

    def get_pinned(self, cluster_id: str) -> PinnedNarrative | None:
        """Return the PinnedNarrative for a cluster_id if pinned."""
        return self._pinned.get(cluster_id)

    def list_pinned(self) -> list[PinnedNarrative]:
        """Return all pinned narratives in insertion order."""
        return list(self._pinned.values())

    def record_snapshot(
        self,
        cluster: ThreatCluster,
        events: Sequence[UnifiedEvent] | None = None,
        *,
        cycle_at: datetime | None = None,
    ) -> NarrativeSnapshot:
        """Capture and append a longitudinal snapshot for a pinned cluster."""
        pinned = self._pinned.get(cluster.id)
        if pinned is None:
            msg = f"Cluster {cluster.id!r} is not pinned"
            raise KeyError(msg)

        tones: list[float] = []
        cameo_counter: Counter[str] = Counter()
        for event in events or ():
            if event.metadata.tone is not None:
                tones.append(event.metadata.tone)
            if event.metadata.cameo_code:
                cameo_counter[event.metadata.cameo_code] += 1

        mean_tone = sum(tones) / len(tones) if tones else None
        snapshot = NarrativeSnapshot(
            narrative_id=pinned.id,
            cluster_id=cluster.id,
            cycle_at=cycle_at or datetime.now(UTC),
            mean_tone=mean_tone,
            cameo_codes=dict(cameo_counter),
            contradiction_score=cluster.triangulation.contradiction_bonus,
            article_volume=len(cluster.events),
            domain_spread=len(cluster.domains),
            iw_firing_count=_firing_iw_count(cluster),
        )
        pinned.snapshots.append(snapshot)
        return snapshot

    def record_cycle(
        self,
        clusters: Sequence[ThreatCluster],
        events_by_id: Mapping[str, UnifiedEvent] | None = None,
        *,
        cycle_at: datetime | None = None,
    ) -> list[NarrativeSnapshot]:
        """Record snapshots for all pinned narratives present in the current cycle."""
        timestamp = cycle_at or datetime.now(UTC)
        event_lookup = events_by_id or {}
        recorded: list[NarrativeSnapshot] = []

        for cluster in clusters:
            if cluster.id not in self._pinned:
                continue
            cluster_events = [
                event_lookup[eid] for eid in cluster.events if eid in event_lookup
            ]
            recorded.append(
                self.record_snapshot(cluster, cluster_events, cycle_at=timestamp)
            )
        return recorded
