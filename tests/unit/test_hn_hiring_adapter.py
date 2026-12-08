"""Unit tests for HNHiringAdapter (Story 2.6, FR-16)."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from threat_horizon.adapters.base import AdapterError, RawEvent
from threat_horizon.adapters.hn_hiring import HNHiringAdapter
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


class DummyBus:
    """In-memory EventPublisher implementation for unit testing."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


def _make_algolia_client(
    search_payload: dict[str, Any],
    item_payload: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
    call_counter: list[str] | None = None,
) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if call_counter is not None:
            call_counter.append(str(request.url))
        if status_code != 200:
            return httpx.Response(status_code=status_code, json={"error": "upstream error"})
        url = str(request.url)
        if "/search_by_date" in url:
            return httpx.Response(
                status_code=200,
                content=json.dumps(search_payload).encode("utf-8"),
                headers={"content-type": "application/json"},
            )
        if "/items/" in url and item_payload is not None:
            return httpx.Response(
                status_code=200,
                content=json.dumps(item_payload).encode("utf-8"),
                headers={"content-type": "application/json"},
            )
        return httpx.Response(status_code=404, json={"error": "not found"})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.mark.unit
class TestHNHiringAdapterConfig:
    """Verify HNHiringAdapter metadata and defaults."""

    def test_default_attributes(self) -> None:
        adapter = HNHiringAdapter()
        assert adapter.name == "hn_whos_hiring"
        assert adapter.domain == Domain.CAREER
        assert adapter.grade == SourceGrade.C
        assert adapter.poll_interval == timedelta(hours=24)


@pytest.mark.unit
class TestHNHiringAdapterFetch:
    """Verify thread discovery, caching, and missing-thread handling."""

    async def test_fetch_parses_current_month_thread_and_caches(self) -> None:
        fixed_now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        search_payload = {
            "hits": [
                {
                    "objectID": "42300001",
                    "title": "Ask HN: Who is hiring? (December 2026)",
                    "author": "whoishiring",
                }
            ]
        }
        item_payload = {
            "id": 42300001,
            "children": [
                {
                    "id": 42300112,
                    "text": (
                        "Aegis Cyber Defence | Threat Intelligence Engineer | London / Remote<p>"
                        "Building detection pipelines with Python, FastAPI, and PostgreSQL."
                    ),
                    "created_at": "2026-12-07T16:00:00.000Z",
                },
                {
                    "id": 42300113,
                    "text": "",  # deleted/empty comment should be skipped
                },
            ],
        }
        calls: list[str] = []
        async with _make_algolia_client(
            search_payload, item_payload, call_counter=calls
        ) as client:
            adapter = HNHiringAdapter(client=client, clock=lambda: fixed_now)
            first = await adapter.fetch()
            second = await adapter.fetch()

        assert len(first) == 1
        assert first[0]["id"] == 42300112
        assert second == first
        # Second fetch in the same month must return cached results without HTTP calls.
        assert len(calls) == 2

    async def test_fetch_refetches_when_month_changes(self) -> None:
        current_now = [datetime(2026, 12, 8, 12, 0, tzinfo=UTC)]
        search_payload_dec = {
            "hits": [{"objectID": "100", "title": "Ask HN: Who is hiring? (December 2026)"}]
        }
        item_payload_dec = {
            "id": 100,
            "children": [{"id": 101, "text": "Acme | Security Engineer | Remote\nPython & Linux"}],
        }
        calls: list[str] = []
        async with _make_algolia_client(
            search_payload_dec, item_payload_dec, call_counter=calls
        ) as client:
            adapter = HNHiringAdapter(client=client, clock=lambda: current_now[0])
            await adapter.fetch()
            assert len(calls) == 2

            # Advance clock to next month -> cache invalidates and re-fetches
            current_now[0] = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
            await adapter.fetch()
            assert len(calls) == 3  # search ran again (no Jan thread in mock -> 0 items)

    async def test_fetch_thread_not_found_returns_empty_and_logs(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        fixed_now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        search_payload = {
            "hits": [{"objectID": "41900001", "title": "Ask HN: Who is hiring? (November 2026)"}]
        }
        async with _make_algolia_client(search_payload) as client:
            adapter = HNHiringAdapter(client=client, clock=lambda: fixed_now)
            with caplog.at_level(logging.INFO):
                records = await adapter.fetch()

        assert records == []
        assert "thread not found" in caplog.text.lower()

    async def test_fetch_http_error_raises_adapter_error(self) -> None:
        fixed_now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        async with _make_algolia_client({}, status_code=503) as client:
            adapter = HNHiringAdapter(client=client, clock=lambda: fixed_now)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()

        assert exc_info.value.status_code == 503
        assert exc_info.value.retryable is True


@pytest.mark.unit
class TestHNHiringAdapterNormalise:
    """Verify UnifiedEvent normalisation and company/role/skills extraction."""

    def test_normalise_extracts_company_role_and_skills(self) -> None:
        adapter = HNHiringAdapter()
        raw: RawEvent = {
            "id": 42300112,
            "text": (
                "Aegis Cyber Defence | Threat Intelligence Engineer | London / Remote<p>"
                "We use Python, FastAPI, PostgreSQL, and Docker for threat detection."
            ),
            "created_at": "2026-12-07T16:00:00Z",
        }

        event = adapter.normalise(raw)

        assert event.source == "hn_whos_hiring"
        assert event.source_grade == SourceGrade.C
        assert event.domain == Domain.CAREER
        assert event.event_type == "job_posting"
        assert event.metadata.external_id == "hn-hire-42300112"
        assert event.metadata.company == "Aegis Cyber Defence"
        assert event.metadata.role == "Threat Intelligence Engineer"
        assert {"python", "fastapi", "postgresql", "docker"}.issubset(
            set(event.metadata.skills)
        )
        assert event.url == "https://news.ycombinator.com/item?id=42300112"

        org_entities = [e for e in event.entities if e.type == "org"]
        assert len(org_entities) == 1
        assert org_entities[0].value == "Aegis Cyber Defence"

        tech_values = {e.value for e in event.entities if e.type == "technology"}
        assert {"python", "fastapi", "postgresql", "docker"}.issubset(tech_values)

    def test_normalise_missing_text_raises_value_error(self) -> None:
        adapter = HNHiringAdapter()
        with pytest.raises(ValueError, match="text"):
            adapter.normalise({"id": 123, "text": "   "})

    async def test_run_publishes_events_to_bus(self) -> None:
        fixed_now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        search_payload = {
            "hits": [{"objectID": "42300001", "title": "Ask HN: Who is hiring? (December 2026)"}]
        }
        item_payload = {
            "id": 42300001,
            "children": [
                {
                    "id": 42300112,
                    "text": "NorthSea | Security Engineer | Remote<p>Python, Linux, Kubernetes.",
                    "created_at": "2026-12-07T16:00:00Z",
                }
            ],
        }
        bus = DummyBus()
        async with _make_algolia_client(search_payload, item_payload) as client:
            adapter = HNHiringAdapter(client=client, clock=lambda: fixed_now)
            published = await adapter.run(bus)

        assert len(published) == 1
        assert len(bus.published) == 1
        assert bus.published[0].domain == Domain.CAREER
        assert bus.published[0].source_grade == SourceGrade.C
