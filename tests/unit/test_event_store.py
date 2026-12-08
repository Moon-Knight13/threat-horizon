"""Unit tests for EventStore ABC and InMemoryEventStore (Story 1.4, FR-03)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from threat_horizon.engine.store import EventStore, InMemoryEventStore
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import EventFreshness, EventMetadata, UnifiedEvent

BASE_TIME = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


def _make_event(
    *,
    event_id: str = "evt-001",
    source: str = "nvd",
    source_grade: SourceGrade = SourceGrade.A,
    domain: Domain = Domain.CYBER,
    event_type: str = "CVE",
    timestamp: datetime = BASE_TIME,
    external_id: str | None = "CVE-2026-0001",
) -> UnifiedEvent:
    """Build a valid UnifiedEvent for store testing."""
    return UnifiedEvent(
        id=event_id,
        source=source,
        source_grade=source_grade,
        domain=domain,
        event_type=event_type,
        title=f"Event {event_id}",
        summary=f"Summary for {event_id}",
        timestamp=timestamp,
        ingested_at=BASE_TIME,
        freshness=EventFreshness(
            fetched_at=BASE_TIME,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=BASE_TIME + timedelta(minutes=15),
        ),
        metadata=EventMetadata(external_id=external_id),
    )


@pytest.mark.unit
class TestEventStoreABC:
    """Verify EventStore abstract base class contract."""

    def test_cannot_instantiate_abc_directly(self) -> None:
        with pytest.raises(TypeError):
            EventStore()  # type: ignore[abstract]

    def test_in_memory_store_is_event_store_subclass(self) -> None:
        store = InMemoryEventStore()
        assert isinstance(store, EventStore)


@pytest.mark.unit
class TestInMemoryEventStoreInsertAndGet:
    """Verify insert, get_by_id, and deduplication behaviour."""

    async def test_insert_and_get_by_id_returns_persisted_event(self) -> None:
        store = InMemoryEventStore()
        event = _make_event(event_id="evt-100", external_id="CVE-2026-0100")

        inserted = await store.insert(event)
        retrieved = await store.get_by_id("evt-100")

        assert inserted is True
        assert retrieved == event

    async def test_get_by_id_missing_returns_none(self) -> None:
        store = InMemoryEventStore()
        await store.insert(_make_event(event_id="evt-exists"))

        result = await store.get_by_id("evt-missing")

        assert result is None

    async def test_duplicate_event_id_is_rejected(self) -> None:
        store = InMemoryEventStore()
        first = _make_event(event_id="evt-dup", external_id="CVE-2026-0001")
        second = _make_event(
            event_id="evt-dup",
            source="cisa_kev",
            external_id="CVE-2026-0002",
        )

        assert await store.insert(first) is True
        assert await store.insert(second) is False
        assert await store.count() == 1
        assert await store.get_by_id("evt-dup") == first

    async def test_deduplication_by_source_event_type_and_external_id(self) -> None:
        store = InMemoryEventStore()
        original = _make_event(
            event_id="evt-1",
            source="nvd",
            event_type="CVE",
            external_id="CVE-2024-1709",
        )
        duplicate = _make_event(
            event_id="evt-2",
            source="nvd",
            event_type="CVE",
            external_id="CVE-2024-1709",
        )

        assert await store.insert(original) is True
        assert await store.insert(duplicate) is False
        assert await store.count() == 1
        assert await store.get_by_id("evt-1") == original
        assert await store.get_by_id("evt-2") is None

    async def test_same_external_id_from_different_source_or_type_is_stored(self) -> None:
        store = InMemoryEventStore()
        nvd_event = _make_event(
            event_id="evt-nvd",
            source="nvd",
            event_type="CVE",
            external_id="CVE-2024-1709",
        )
        kev_event = _make_event(
            event_id="evt-kev",
            source="cisa_kev",
            event_type="CVE",
            external_id="CVE-2024-1709",
        )
        advisory_event = _make_event(
            event_id="evt-adv",
            source="nvd",
            event_type="advisory",
            external_id="CVE-2024-1709",
        )

        assert await store.insert(nvd_event) is True
        assert await store.insert(kev_event) is True
        assert await store.insert(advisory_event) is True
        assert await store.count() == 3

    async def test_events_without_external_id_only_deduplicate_by_event_id(self) -> None:
        store = InMemoryEventStore()
        first = _make_event(event_id="evt-no-ext-1", external_id=None)
        second = _make_event(event_id="evt-no-ext-2", external_id=None)

        assert await store.insert(first) is True
        assert await store.insert(second) is True
        assert await store.count() == 2


@pytest.mark.unit
class TestInMemoryEventStoreQueryAndCount:
    """Verify domain/source/since filtering, ordering, pagination, and count."""

    async def test_query_100_events_across_3_domains_returns_limited_sorted_cyber(self) -> None:
        store = InMemoryEventStore()
        domains = [Domain.CYBER, Domain.GEOPOLITICAL, Domain.FINANCIAL]

        for i in range(100):
            domain = domains[i % 3]
            event = _make_event(
                event_id=f"evt-{i:03d}",
                domain=domain,
                timestamp=BASE_TIME + timedelta(minutes=i),
                external_id=f"EXT-{i:03d}",
            )
            assert await store.insert(event) is True

        results_str = await store.query(domain="cyber", limit=10)
        results_enum = await store.query(domain=Domain.CYBER, limit=10)

        assert len(results_str) == 10
        assert results_str == results_enum
        assert all(e.domain is Domain.CYBER for e in results_str)
        timestamps = [e.timestamp for e in results_str]
        assert timestamps == sorted(timestamps, reverse=True)
        # Highest cyber index < 100 with i % 3 == 0 is 99
        assert results_str[0].id == "evt-099"
        assert results_str[1].id == "evt-096"

    async def test_query_pagination_offset_and_limit(self) -> None:
        store = InMemoryEventStore()
        for i in range(25):
            await store.insert(
                _make_event(
                    event_id=f"evt-{i:02d}",
                    timestamp=BASE_TIME + timedelta(minutes=i),
                    external_id=f"EXT-{i:02d}",
                )
            )

        page_1 = await store.query(limit=10, offset=0)
        page_2 = await store.query(limit=10, offset=10)
        page_3 = await store.query(limit=10, offset=20)
        page_empty = await store.query(limit=10, offset=30)

        assert len(page_1) == 10
        assert len(page_2) == 10
        assert len(page_3) == 5
        assert page_empty == []

        combined_ids = [e.id for e in (*page_1, *page_2, *page_3)]
        expected_ids = [f"evt-{i:02d}" for i in range(24, -1, -1)]
        assert combined_ids == expected_ids

    async def test_query_filters_by_source_and_since(self) -> None:
        store = InMemoryEventStore()
        t0 = BASE_TIME
        t1 = BASE_TIME + timedelta(hours=1)
        t2 = BASE_TIME + timedelta(hours=2)

        await store.insert(_make_event(event_id="e1", source="nvd", timestamp=t0, external_id="1"))
        await store.insert(_make_event(event_id="e2", source="nvd", timestamp=t1, external_id="2"))
        await store.insert(
            _make_event(event_id="e3", source="gdelt", timestamp=t2, external_id="3")
        )
        await store.insert(_make_event(event_id="e4", source="nvd", timestamp=t2, external_id="4"))

        nvd_since_t1 = await store.query(source="nvd", since=t1)
        assert [e.id for e in nvd_since_t1] == ["e4", "e2"]

        all_since_t2 = await store.query(since=t2)
        assert {e.id for e in all_since_t2} == {"e3", "e4"}

    async def test_count_total_and_by_domain(self) -> None:
        store = InMemoryEventStore()
        assert await store.count() == 0

        await store.insert(_make_event(event_id="c1", domain=Domain.CYBER, external_id="C1"))
        await store.insert(_make_event(event_id="c2", domain=Domain.CYBER, external_id="C2"))
        await store.insert(_make_event(event_id="g1", domain=Domain.GOVERNMENT, external_id="G1"))

        assert await store.count() == 3
        assert await store.count(domain=Domain.CYBER) == 2
        assert await store.count(domain="cyber") == 2
        assert await store.count(domain=Domain.GOVERNMENT) == 1
        assert await store.count(domain=Domain.SOCIAL) == 0

    async def test_query_zero_limit_and_negative_bounds(self) -> None:
        store = InMemoryEventStore()
        await store.insert(_make_event(event_id="e1", external_id="E1"))

        assert await store.query(limit=0) == []

        with pytest.raises(ValueError, match="limit must be non-negative"):
            await store.query(limit=-1)

        with pytest.raises(ValueError, match="offset must be non-negative"):
            await store.query(offset=-1)
