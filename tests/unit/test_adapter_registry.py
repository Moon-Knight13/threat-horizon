"""Unit tests for adapter registry and fault-isolated batch runner."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from threat_horizon.adapters.base import BaseAdapter, RawEvent
from threat_horizon.adapters.registry import (
    ADAPTER_CLASSES,
    BatchRunResult,
    get_all_adapters,
    run_all_adapters,
)
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import EventFreshness, UnifiedEvent


class DummyBus:
    """In-memory EventPublisher implementation for unit testing."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


class HealthyStubAdapter(BaseAdapter):
    """Stub adapter returning one valid event."""

    name = "healthy_stub"
    domain = Domain.CYBER
    grade = SourceGrade.A
    poll_interval = timedelta(minutes=5)

    async def fetch(self) -> list[RawEvent]:
        return [{"id": "stub-1", "title": "Healthy stub event"}]

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        return UnifiedEvent(
            id=str(raw["id"]),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type="TEST",
            title=str(raw["title"]),
            summary="Healthy stub summary",
            timestamp=now,
            ingested_at=now,
            freshness=EventFreshness(
                fetched_at=now,
                source_lag=timedelta(0),
                status="live",
                next_poll=now + self.poll_interval,
            ),
        )


class CrashingRunAdapter(BaseAdapter):
    """Stub adapter whose run() raises an unexpected exception."""

    name = "crashing_stub"
    domain = Domain.SOCIAL
    grade = SourceGrade.C
    poll_interval = timedelta(minutes=15)

    async def fetch(self) -> list[RawEvent]:
        return []

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        raise NotImplementedError

    async def run(self, bus: object) -> list[UnifiedEvent]:
        raise RuntimeError("boom in adapter.run")


@pytest.mark.unit
class TestAdapterRegistry:
    """Verify all 8 adapters are registered and instantiable."""

    def test_get_all_adapters_returns_all_eight_unique_adapters(self) -> None:
        adapters = get_all_adapters()

        assert len(ADAPTER_CLASSES) == 8
        assert len(adapters) == 8
        assert all(isinstance(a, BaseAdapter) for a in adapters)

        names = [a.name for a in adapters]
        assert len(set(names)) == 8
        assert {
            "nvd",
            "cisa_kev",
            "gdelt_events",
            "gdelt_gkg",
            "hackernews",
            "hn_whos_hiring",
            "arbeitnow",
            "gov_cert",
        } == set(names)


@pytest.mark.unit
class TestRunAllAdapters:
    """Verify concurrent execution and per-adapter fault isolation."""

    async def test_run_all_adapters_isolates_crashing_adapter(self) -> None:
        bus = DummyBus()
        healthy = HealthyStubAdapter()
        crashing = CrashingRunAdapter()

        result = await run_all_adapters(bus, adapters=[crashing, healthy])

        assert isinstance(result, BatchRunResult)
        assert len(result.events) == 1
        assert len(bus.published) == 1
        assert bus.published[0].source == "healthy_stub"
        assert result.failed_adapters == ["crashing_stub"]
        assert len(result.outcomes) == 2
        assert result.outcomes[0].ok is False
        assert "boom in adapter.run" in (result.outcomes[0].error or "")
        assert result.outcomes[1].ok is True
        assert len(result.outcomes[1].events) == 1

    async def test_run_all_adapters_empty_list_returns_empty_result(self) -> None:
        bus = DummyBus()
        result = await run_all_adapters(bus, adapters=[])

        assert result.events == []
        assert result.outcomes == []
        assert result.failed_adapters == []
