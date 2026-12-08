"""Unit tests for the Pipeline Cycle Runner."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from threat_horizon.engine.iw.snapshots import InMemoryIWSnapshotStore
from threat_horizon.engine.runner import (
    PipelineCycleResult,
    PipelineCycleRunner,
    run_pipeline_cycle,
)
from threat_horizon.engine.store import InMemoryEventStore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import Entity, EventFreshness, UnifiedEvent
from threat_horizon.relevance.profile import PersonalProfile, load_profile

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"


def _make_event(
    event_id: str,
    *,
    source: str = "nvd",
    grade: SourceGrade = SourceGrade.A,
    domain: Domain = Domain.CYBER,
    entities: list[tuple[str, str]] | None = None,
    timestamp: datetime | None = None,
) -> UnifiedEvent:
    ts = timestamp or datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    ents = [Entity(type=t, value=v, confidence=0.95) for t, v in (entities or [])]
    return UnifiedEvent(
        id=event_id,
        source=source,
        source_grade=grade,
        domain=domain,
        event_type="test_event",
        title=f"Event {event_id}",
        summary=f"Summary for {event_id}",
        entities=ents,
        timestamp=ts,
        ingested_at=ts,
        freshness=EventFreshness(
            fetched_at=ts,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=ts + timedelta(minutes=15),
        ),
    )


class TestPipelineCycleRunner:
    """Tests for run_pipeline_cycle() and PipelineCycleRunner."""

    @pytest.mark.asyncio
    async def test_empty_events_produces_clean_routine_cycle(self) -> None:
        now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        snapshot_store = InMemoryIWSnapshotStore()

        result = await run_pipeline_cycle([], snapshot_store=snapshot_store, now=now)

        assert isinstance(result, PipelineCycleResult)
        assert result.enriched_events == []
        assert result.persisted_count == 0
        assert result.clusters == []
        assert result.iw_result.overall_level == WarningLevel.ROUTINE
        assert result.snapshot.cluster_count == 0
        assert await snapshot_store.count() == 1

    @pytest.mark.asyncio
    async def test_full_cycle_with_fixtures_and_profile(self) -> None:
        raw = json.loads((FIXTURES_DIR / "events_cyber.json").read_text(encoding="utf-8"))
        events = [UnifiedEvent.model_validate(item) for item in raw]
        profile = load_profile(REPO_ROOT / "profile.yaml.example")
        assert profile is not None

        event_store = InMemoryEventStore()
        snapshot_store = InMemoryIWSnapshotStore()
        now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)

        runner = PipelineCycleRunner(
            event_store=event_store,
            snapshot_store=snapshot_store,
            profile=profile,
        )
        result = await runner.run(events, now=now)

        assert result.persisted_count == len(events)
        assert await event_store.count() == len(events)
        assert len(result.clusters) >= 1
        assert any(len(c.events) >= 2 for c in result.clusters)
        assert all(0.0 <= c.triangulation.confidence <= 1.0 for c in result.clusters)
        assert all(c.personal is not None for c in result.clusters)
        assert len(result.snapshot.domain_warning_levels) == 6
        assert await snapshot_store.count() == 1

    @pytest.mark.asyncio
    async def test_cycle_without_profile_sets_personal_none(self) -> None:
        ev = _make_event("ev-1", entities=[("cve", "CVE-2026-1001")])
        result = await run_pipeline_cycle([ev], profile=None)

        assert len(result.clusters) == 1
        assert result.clusters[0].personal is None

    @pytest.mark.asyncio
    async def test_deduplicates_events_across_repeated_cycles(self) -> None:
        ev = _make_event("ev-dup", entities=[("cve", "CVE-2026-2002")])
        event_store = InMemoryEventStore()
        runner = PipelineCycleRunner(
            event_store=event_store,
            profile=PersonalProfile(sectors=["cybersecurity"]),
        )

        first = await runner.run([ev])
        second = await runner.run([ev])

        assert first.persisted_count == 1
        assert second.persisted_count == 0
        assert await event_store.count() == 1
