"""Unit tests for EventBus ABC and InMemoryEventBus (Story 1.3, FR-02)."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from threat_horizon.engine.bus import EventBus, InMemoryEventBus
from threat_horizon.models.event import UnifiedEvent


def _make_event_dict(event_id: str = "evt-001", title: str = "Test cyber event") -> dict[str, Any]:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    return {
        "id": event_id,
        "source": "nvd",
        "source_grade": "A",
        "domain": "cyber",
        "event_type": "CVE",
        "title": title,
        "summary": "Authentication bypass vulnerability in gateway appliance.",
        "timestamp": now - timedelta(minutes=30),
        "ingested_at": now,
        "freshness": {
            "fetched_at": now,
            "source_lag": timedelta(minutes=15),
            "status": "live",
            "next_poll": now + timedelta(minutes=15),
        },
    }


def _make_event(event_id: str = "evt-001", title: str = "Test cyber event") -> UnifiedEvent:
    return UnifiedEvent(**_make_event_dict(event_id=event_id, title=title))


@pytest.mark.unit
class TestEventBusABC:
    """Verify EventBus abstract base contract."""

    def test_event_bus_cannot_be_instantiated_directly(self) -> None:
        with pytest.raises(TypeError):
            EventBus()  # type: ignore[abstract]

    def test_in_memory_bus_implements_event_bus(self) -> None:
        bus = InMemoryEventBus()
        assert isinstance(bus, EventBus)


@pytest.mark.unit
class TestInMemoryEventBus:
    """Verify publish/subscribe, validation rejection, ordering, and fault isolation."""

    async def test_publish_valid_unified_event_received_within_5s(self) -> None:
        bus = InMemoryEventBus()
        received: list[UnifiedEvent] = []

        async def subscriber(event: UnifiedEvent) -> None:
            received.append(event)

        bus.subscribe(subscriber)
        event = _make_event("evt-100")

        published = await asyncio.wait_for(bus.publish(event), timeout=5.0)

        assert published is True
        assert received == [event]
        assert bus.dead_letter == []

    async def test_publish_valid_event_dict_validates_and_delivers_model(self) -> None:
        bus = InMemoryEventBus()
        received: list[UnifiedEvent] = []

        def sync_subscriber(event: UnifiedEvent) -> None:
            received.append(event)

        bus.subscribe(sync_subscriber)
        payload = _make_event_dict("evt-dict-1")

        published = await bus.publish(payload)

        assert published is True
        assert len(received) == 1
        assert isinstance(received[0], UnifiedEvent)
        assert received[0].id == "evt-dict-1"
        assert bus.dead_letter == []

    async def test_invalid_event_dict_rejected_logged_and_bus_continues(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        bus = InMemoryEventBus()
        received: list[UnifiedEvent] = []

        async def subscriber(event: UnifiedEvent) -> None:
            received.append(event)

        bus.subscribe(subscriber)

        invalid_payload: dict[str, Any] = {"id": "bad-evt", "title": "Missing required fields"}

        with caplog.at_level(logging.WARNING):
            rejected = await bus.publish(invalid_payload)

        assert rejected is False
        assert received == []
        assert len(bus.dead_letter) == 1
        recorded_payload, error_reason = bus.dead_letter[0]
        assert recorded_payload == invalid_payload
        assert "source" in error_reason
        assert any(record.levelno >= logging.WARNING for record in caplog.records)

        # Bus continues operating normally for subsequent valid events
        valid_event = _make_event("evt-after-invalid")
        accepted = await bus.publish(valid_event)

        assert accepted is True
        assert received == [valid_event]
        assert len(bus.dead_letter) == 1

    async def test_mutated_invalid_unified_event_rejected(self) -> None:
        bus = InMemoryEventBus()
        received: list[UnifiedEvent] = []
        bus.subscribe(received.append)

        corrupted = _make_event("evt-corrupted")
        corrupted.summary = ""

        accepted = await bus.publish(corrupted)

        assert accepted is False
        assert received == []
        assert len(bus.dead_letter) == 1

    async def test_multiple_events_delivered_to_all_subscribers_in_order(self) -> None:
        bus = InMemoryEventBus()
        sub_one_ids: list[str] = []
        sub_two_ids: list[str] = []
        call_trace: list[tuple[str, str]] = []

        async def sub_one(event: UnifiedEvent) -> None:
            await asyncio.sleep(0)
            sub_one_ids.append(event.id)
            call_trace.append(("sub_one", event.id))

        def sub_two(event: UnifiedEvent) -> None:
            sub_two_ids.append(event.id)
            call_trace.append(("sub_two", event.id))

        bus.subscribe(sub_one)
        bus.subscribe(sub_two)

        events = [_make_event(f"evt-{idx}", title=f"Event {idx}") for idx in range(5)]
        for event in events:
            assert await bus.publish(event) is True

        expected_ids = ["evt-0", "evt-1", "evt-2", "evt-3", "evt-4"]
        assert sub_one_ids == expected_ids
        assert sub_two_ids == expected_ids
        assert call_trace == [
            (sub_name, f"evt-{idx}") for idx in range(5) for sub_name in ("sub_one", "sub_two")
        ]

    async def test_subscriber_exception_isolated_from_other_subscribers(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        bus = InMemoryEventBus()
        healthy_before: list[str] = []
        healthy_after: list[str] = []

        def first_subscriber(event: UnifiedEvent) -> None:
            healthy_before.append(event.id)

        async def failing_async_subscriber(event: UnifiedEvent) -> None:
            raise RuntimeError(f"downstream failure on {event.id}")

        def failing_sync_subscriber(event: UnifiedEvent) -> None:
            raise ValueError(f"sync failure on {event.id}")

        async def last_subscriber(event: UnifiedEvent) -> None:
            healthy_after.append(event.id)

        bus.subscribe(first_subscriber)
        bus.subscribe(failing_async_subscriber)
        bus.subscribe(failing_sync_subscriber)
        bus.subscribe(last_subscriber)

        with caplog.at_level(logging.ERROR):
            first_ok = await bus.publish(_make_event("evt-iso-1"))
            second_ok = await bus.publish(_make_event("evt-iso-2"))

        assert first_ok is True
        assert second_ok is True
        assert healthy_before == ["evt-iso-1", "evt-iso-2"]
        assert healthy_after == ["evt-iso-1", "evt-iso-2"]
        assert len(caplog.records) >= 4
