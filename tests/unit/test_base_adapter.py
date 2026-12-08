"""Unit tests for BaseAdapter, AdapterBudget, and AdapterError (Story 1.2, FR-10)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest

from threat_horizon.adapters.base import (
    AdapterBudget,
    AdapterError,
    BaseAdapter,
    EventPublisher,
    RawEvent,
)
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import EventFreshness, EventMetadata, UnifiedEvent


class DummyBus:
    """In-memory EventPublisher implementation for unit testing."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


def _make_raw_event(
    event_id: str = "evt-1",
    external_id: str | None = "CVE-2024-1709",
    title: str = "ConnectWise ScreenConnect Auth Bypass",
    summary: str = "Critical authentication bypass vulnerability.",
    event_type: str = "CVE",
) -> RawEvent:
    return {
        "id": event_id,
        "external_id": external_id,
        "title": title,
        "summary": summary,
        "event_type": event_type,
    }


class ConcreteTestAdapter(BaseAdapter):
    """Concrete adapter used to verify BaseAdapter runtime behaviour."""

    def __init__(
        self,
        raw_events: list[RawEvent] | None = None,
        *,
        error: AdapterError | None = None,
        name: str = "nvd",
        domain: Domain = Domain.CYBER,
        grade: SourceGrade = SourceGrade.A,
        poll_interval: timedelta = timedelta(minutes=15),
        budget: AdapterBudget | None = None,
        known_lag: timedelta = timedelta(minutes=5),
    ) -> None:
        super().__init__(
            name=name,
            domain=domain,
            grade=grade,
            poll_interval=poll_interval,
            budget=budget if budget is not None else AdapterBudget(),
            known_lag=known_lag,
        )
        self._raw_events = raw_events if raw_events is not None else []
        self._error = error
        self.fetch_calls = 0

    async def fetch(self) -> list[RawEvent]:
        self.fetch_calls += 1
        if self._error is not None:
            raise self._error
        return list(self._raw_events)

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
        return UnifiedEvent(
            id=str(raw["id"]),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type=str(raw.get("event_type", "CVE")),
            title=str(raw["title"]),
            summary=str(raw["summary"]),
            timestamp=now,
            ingested_at=now,
            freshness=EventFreshness(
                fetched_at=now,
                source_lag=timedelta(0),
                status="live",
                next_poll=now + self.poll_interval,
            ),
            raw_data=raw,
            metadata=EventMetadata(external_id=raw.get("external_id")),
        )


@pytest.mark.unit
class TestAdapterError:
    """Validate AdapterError fields and defaults."""

    def test_default_error_attributes(self) -> None:
        err = AdapterError("upstream timeout")
        assert str(err) == "upstream timeout"
        assert err.message == "upstream timeout"
        assert err.status_code is None
        assert err.retryable is True

    def test_custom_status_and_retryable(self) -> None:
        err = AdapterError("unauthorized", status_code=401, retryable=False)
        assert err.message == "unauthorized"
        assert err.status_code == 401
        assert err.retryable is False


@pytest.mark.unit
class TestAdapterBudget:
    """Validate AdapterBudget quota tracking."""

    def test_unlimited_budget_always_allows_calls(self) -> None:
        budget = AdapterBudget()
        assert budget.daily_limit is None
        assert budget.used_today == 0
        assert budget.rate_limit == 1.0
        assert budget.cost_per_call == 0.0
        assert budget.can_call() is True

        budget.record_call()
        assert budget.used_today == 1
        assert budget.can_call() is True

    def test_daily_limit_enforced_and_reset(self) -> None:
        budget = AdapterBudget(daily_limit=2, used_today=1, rate_limit=0.5, cost_per_call=0.01)
        assert budget.can_call() is True

        budget.record_call()
        assert budget.used_today == 2
        assert budget.can_call() is False

        budget.reset_daily()
        assert budget.used_today == 0
        assert budget.can_call() is True


@pytest.mark.unit
class TestBaseAdapterContract:
    """Validate ABC enforcement and instantiation modes."""

    def test_cannot_instantiate_base_adapter_directly(self) -> None:
        with pytest.raises(TypeError):
            BaseAdapter(  # type: ignore[abstract]
                name="abstract",
                domain=Domain.CYBER,
                grade=SourceGrade.A,
                poll_interval=timedelta(minutes=5),
                budget=AdapterBudget(),
            )

    def test_incomplete_subclass_rejected(self) -> None:
        class IncompleteAdapter(BaseAdapter):
            async def fetch(self) -> list[RawEvent]:
                return []

        with pytest.raises(TypeError):
            IncompleteAdapter(  # type: ignore[abstract]
                name="incomplete",
                domain=Domain.CYBER,
                grade=SourceGrade.B,
                poll_interval=timedelta(minutes=5),
                budget=AdapterBudget(),
            )

    def test_concrete_subclass_instantiation_with_explicit_args(self) -> None:
        budget = AdapterBudget(daily_limit=50)
        adapter = ConcreteTestAdapter(
            name="cisa_kev",
            domain=Domain.CYBER,
            grade=SourceGrade.A,
            poll_interval=timedelta(minutes=5),
            budget=budget,
            known_lag=timedelta(minutes=2),
        )
        assert adapter.name == "cisa_kev"
        assert adapter.domain is Domain.CYBER
        assert adapter.grade is SourceGrade.A
        assert adapter.poll_interval == timedelta(minutes=5)
        assert adapter.budget is budget
        assert adapter._known_lag == timedelta(minutes=2)
        assert adapter.last_success is None
        assert adapter.consecutive_failures == 0

    def test_class_attribute_subclass_gets_isolated_budget(self) -> None:
        class DeclarativeAdapter(BaseAdapter):
            name = "gdelt_events"
            domain = Domain.GEOPOLITICAL
            grade = SourceGrade.B
            poll_interval = timedelta(minutes=15)
            budget = AdapterBudget(daily_limit=100)
            _known_lag = timedelta(minutes=15)

            async def fetch(self) -> list[RawEvent]:
                return []

            def normalise(self, raw: RawEvent) -> UnifiedEvent:
                raise NotImplementedError

        first = DeclarativeAdapter()
        second = DeclarativeAdapter()
        first.budget.record_call()

        assert first.name == "gdelt_events"
        assert first.domain is Domain.GEOPOLITICAL
        assert first.grade is SourceGrade.B
        assert first.poll_interval == timedelta(minutes=15)
        assert first._known_lag == timedelta(minutes=15)
        assert first.budget.used_today == 1
        assert second.budget.used_today == 0

    def test_missing_required_attributes_raises_type_error(self) -> None:
        class UnconfiguredAdapter(BaseAdapter):
            async def fetch(self) -> list[RawEvent]:
                return []

            def normalise(self, raw: RawEvent) -> UnifiedEvent:
                raise NotImplementedError

        with pytest.raises(TypeError, match="Missing required adapter attributes"):
            UnconfiguredAdapter()


@pytest.mark.unit
class TestBaseAdapterRuntime:
    """Validate budget gating, error isolation, backoff, freshness, and deduplication."""

    async def test_budget_exhausted_skips_fetch_and_logs_warning(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        budget = AdapterBudget(daily_limit=10, used_today=10)
        adapter = ConcreteTestAdapter(
            raw_events=[_make_raw_event()],
            budget=budget,
        )
        bus = DummyBus()

        assert adapter.budget.can_call() is False

        with caplog.at_level(logging.WARNING):
            published = await adapter.run(bus)

        assert published == []
        assert adapter.fetch_calls == 0
        assert bus.published == []
        assert adapter.budget.used_today == 10
        assert "budget exhausted, skipping" in caplog.text

    def test_exponential_backoff_progression_and_cap(self) -> None:
        adapter = ConcreteTestAdapter()
        assert adapter.consecutive_failures == 0

        assert adapter._backoff() == 30.0
        assert adapter.consecutive_failures == 1

        assert adapter._backoff() == 60.0
        assert adapter.consecutive_failures == 2

        assert adapter._backoff() == 120.0
        assert adapter.consecutive_failures == 3

        assert adapter._backoff() == 120.0
        assert adapter.consecutive_failures == 4

    async def test_adapter_error_logs_calls_backoff_and_isolates_failure(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        failing_adapter = ConcreteTestAdapter(
            name="broken_feed",
            error=AdapterError("HTTP 429 Too Many Requests", status_code=429),
        )
        healthy_adapter = ConcreteTestAdapter(
            name="healthy_feed",
            raw_events=[_make_raw_event(event_id="evt-healthy", external_id="ADV-001")],
        )
        backoff_spy = MagicMock(wraps=failing_adapter._backoff)
        failing_adapter._backoff = backoff_spy  # type: ignore[method-assign]
        bus = DummyBus()

        with caplog.at_level(logging.ERROR):
            failed_result = await failing_adapter.run(bus)
            healthy_result = await healthy_adapter.run(bus)

        assert failed_result == []
        assert failing_adapter.consecutive_failures == 1
        assert failing_adapter.last_success is None
        assert failing_adapter.budget.used_today == 1  # failed calls count toward budget
        backoff_spy.assert_called_once()
        assert "broken_feed" in caplog.text
        assert "HTTP 429 Too Many Requests" in caplog.text

        assert len(healthy_result) == 1
        assert len(bus.published) == 1
        assert bus.published[0].source == "healthy_feed"
        assert healthy_adapter.last_success is not None

    async def test_malformed_event_dropped_without_stopping_batch(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        valid_first = _make_raw_event(event_id="evt-1", external_id="CVE-2024-0001")
        malformed = _make_raw_event(
            event_id="evt-bad",
            external_id="CVE-2024-0002",
            summary="",  # Violates UnifiedEvent.summary min_length=1
        )
        valid_last = _make_raw_event(event_id="evt-3", external_id="CVE-2024-0003")

        adapter = ConcreteTestAdapter(raw_events=[valid_first, malformed, valid_last])
        bus = DummyBus()

        with caplog.at_level(logging.WARNING):
            published = await adapter.run(bus)

        assert [e.id for e in published] == ["evt-1", "evt-3"]
        assert [e.id for e in bus.published] == ["evt-1", "evt-3"]
        assert "nvd" in caplog.text
        assert adapter.budget.used_today == 1
        assert adapter.last_success is not None
        assert adapter.consecutive_failures == 0

    async def test_freshness_populated_and_resets_failure_counter(self) -> None:
        poll_interval = timedelta(minutes=20)
        known_lag = timedelta(minutes=15)
        adapter = ConcreteTestAdapter(
            raw_events=[_make_raw_event()],
            poll_interval=poll_interval,
            known_lag=known_lag,
        )
        adapter.consecutive_failures = 2
        bus: EventPublisher = DummyBus()

        before = datetime.now(UTC)
        published = await adapter.run(bus)
        after = datetime.now(UTC)

        assert len(published) == 1
        event = published[0]
        assert before <= event.freshness.fetched_at <= after
        assert event.freshness.source_lag == known_lag
        assert event.freshness.status == "live"
        assert event.freshness.next_poll == event.freshness.fetched_at + poll_interval
        assert adapter.consecutive_failures == 0
        assert adapter.last_success is not None
        assert before <= adapter.last_success <= after

    async def test_in_batch_deduplication_by_external_id(self) -> None:
        raw_batch = [
            _make_raw_event(event_id="evt-1", external_id="CVE-2024-1709"),
            _make_raw_event(event_id="evt-2", external_id="CVE-2024-1709"),
            _make_raw_event(event_id="evt-3", external_id=None),
            _make_raw_event(event_id="evt-4", external_id=None),
            _make_raw_event(event_id="evt-5", external_id="CVE-2024-1709", event_type="ADVISORY"),
        ]
        adapter = ConcreteTestAdapter(raw_events=raw_batch)
        bus = DummyBus()

        published = await adapter.run(bus)

        assert [e.id for e in published] == ["evt-1", "evt-3", "evt-4", "evt-5"]
        assert [e.id for e in bus.published] == ["evt-1", "evt-3", "evt-4", "evt-5"]

    async def test_empty_feed_logs_info_and_succeeds(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        adapter = ConcreteTestAdapter(name="cisa_kev", raw_events=[])
        bus = DummyBus()

        with caplog.at_level(logging.INFO):
            published = await adapter.run(bus)

        assert published == []
        assert adapter.budget.used_today == 1
        assert adapter.last_success is not None
        assert "0 events" in caplog.text
