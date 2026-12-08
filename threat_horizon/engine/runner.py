"""Inline intelligence pipeline cycle runner (Architecture §8a)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from threat_horizon.engine.correlation import correlate
from threat_horizon.engine.enrichment.pipeline import enrich
from threat_horizon.engine.iw.engine import IWEvaluationResult, evaluate_iw_cycle
from threat_horizon.engine.iw.indicators import IndicatorCatalog
from threat_horizon.engine.iw.snapshots import IWSnapshot, IWSnapshotStore
from threat_horizon.engine.store import EventStore, InMemoryEventStore
from threat_horizon.engine.triangulation.contradiction import detect_contradictions
from threat_horizon.engine.triangulation.scorer import triangulate
from threat_horizon.models.cluster import GraboWarning, ThreatCluster
from threat_horizon.models.enums import WarningLevel
from threat_horizon.models.event import UnifiedEvent
from threat_horizon.relevance import PersonalProfile, score_relevance

_LEVEL_ORDER: dict[WarningLevel, int] = {
    WarningLevel.ROUTINE: 0,
    WarningLevel.ELEVATED: 1,
    WarningLevel.HIGH: 2,
    WarningLevel.CRITICAL: 3,
}


class PipelineCycleResult(BaseModel):
    """Structured output from a single intelligence pipeline cycle."""

    enriched_events: list[UnifiedEvent] = Field(default_factory=list)
    persisted_count: int = Field(default=0, ge=0)
    clusters: list[ThreatCluster] = Field(default_factory=list)
    iw_result: IWEvaluationResult
    snapshot: IWSnapshot
    timestamp: datetime


def _highest_firing_level(warnings: Sequence[GraboWarning]) -> WarningLevel:
    """Return the highest WarningLevel among currently firing warnings."""
    firing = [w.level for w in warnings if w.status == "firing"]
    if not firing:
        return WarningLevel.ROUTINE
    return max(firing, key=lambda lvl: _LEVEL_ORDER[lvl])


async def run_pipeline_cycle(
    events: Sequence[UnifiedEvent],
    *,
    profile: PersonalProfile | None = None,
    event_store: EventStore | None = None,
    snapshot_store: IWSnapshotStore | None = None,
    existing_clusters: Sequence[ThreatCluster] | None = None,
    catalog: IndicatorCatalog | None = None,
    catalog_path: Path | str | None = None,
    now: datetime | None = None,
) -> PipelineCycleResult:
    """Execute one full inline intelligence cycle:

    enrich -> store -> correlate -> contradict/triangulate -> I&W -> snapshot -> relevance.
    """
    cycle_now = now if now is not None else datetime.now(UTC)
    if cycle_now.tzinfo is None:
        cycle_now = cycle_now.replace(tzinfo=UTC)

    enriched = [enrich(event) for event in events]

    store = event_store if event_store is not None else InMemoryEventStore()
    persisted_count = 0
    for event in enriched:
        if await store.insert(event):
            persisted_count += 1

    events_by_id = {ev.id: ev for ev in enriched}
    clusters = correlate(enriched, existing_clusters=existing_clusters)

    for cluster in clusters:
        cluster_events = [events_by_id[eid] for eid in cluster.events if eid in events_by_id]
        contradiction_res = detect_contradictions(cluster_events)
        cluster.triangulation = triangulate(
            cluster,
            cluster_events,
            contradiction_bonus=contradiction_res.contradiction_ratio,
            has_grade_contradiction=contradiction_res.analyst_review or None,
        )

    iw_result = evaluate_iw_cycle(
        clusters,
        enriched,
        catalog=catalog,
        catalog_path=catalog_path,
        now=cycle_now,
    )

    for cluster in clusters:
        cluster_warnings = iw_result.warnings_by_cluster.get(cluster.id, [])
        cluster.warnings = cluster_warnings
        cluster.warning_level = _highest_firing_level(cluster_warnings)
        cluster_events = [events_by_id[eid] for eid in cluster.events if eid in events_by_id]
        cluster.personal = score_relevance(cluster, profile, events=cluster_events)

    snapshot = IWSnapshot(
        timestamp=cycle_now,
        domain_warning_levels=iw_result.domain_warning_levels,
        firing_indicator_ids=iw_result.firing_indicator_ids,
        cluster_count=len(clusters),
        cross_domain_escalation=iw_result.cross_domain_escalation,
    )
    if snapshot_store is not None:
        await snapshot_store.store(snapshot)

    return PipelineCycleResult(
        enriched_events=enriched,
        persisted_count=persisted_count,
        clusters=clusters,
        iw_result=iw_result,
        snapshot=snapshot,
        timestamp=cycle_now,
    )


class PipelineCycleRunner:
    """Stateful orchestrator executing intelligence cycles against configured stores."""

    def __init__(
        self,
        *,
        event_store: EventStore | None = None,
        snapshot_store: IWSnapshotStore | None = None,
        profile: PersonalProfile | None = None,
        catalog_path: Path | str | None = None,
    ) -> None:
        self.event_store = event_store if event_store is not None else InMemoryEventStore()
        self.snapshot_store = snapshot_store
        self.profile = profile
        self.catalog_path = catalog_path

    async def run(
        self,
        events: Sequence[UnifiedEvent],
        *,
        existing_clusters: Sequence[ThreatCluster] | None = None,
        now: datetime | None = None,
    ) -> PipelineCycleResult:
        """Run one intelligence cycle using this runner's configured stores and profile."""
        return await run_pipeline_cycle(
            events,
            profile=self.profile,
            event_store=self.event_store,
            snapshot_store=self.snapshot_store,
            existing_clusters=existing_clusters,
            catalog_path=self.catalog_path,
            now=now,
        )


__all__ = ["PipelineCycleResult", "PipelineCycleRunner", "run_pipeline_cycle"]
