"""Unit tests for HackerNewsAdapter (Story 2.5, FR-15)."""

from __future__ import annotations

import logging
from typing import Any

import httpx
import pytest

from threat_horizon.adapters.base import AdapterBudget, AdapterError
from threat_horizon.adapters.social.hackernews import HackerNewsAdapter
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


class DummyBus:
    """In-memory EventPublisher for adapter unit tests."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


def _sample_hn_story(
    story_id: int = 39440101,
    title: str = "ConnectWise ScreenConnect CVE-2024-1709 exploited",
    score: int = 482,
    url: str | None = "https://example.com/screenconnect",
    by: str = "security_researcher_99",
    time: int = 1765111200,
    text: str | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": story_id,
        "type": "story",
        "by": by,
        "title": title,
        "score": score,
        "time": time,
        "descendants": 42,
    }
    if url is not None:
        item["url"] = url
    if text is not None:
        item["text"] = text
    return item


def _make_mock_client(handler: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.mark.unit
class TestHackerNewsAdapterFetchAndNormalise:
    """Acceptance criteria tests for HackerNews Adapter."""

    async def test_fetches_top_stories_and_strips_user_profile_data(self) -> None:
        stories = {
            101: _sample_hn_story(story_id=101, by="alice_sec", score=250),
            102: _sample_hn_story(
                story_id=102,
                title="Ask HN: Best open-source SIEM for homelab?",
                score=110,
                url=None,
                by="bob_ops",
                text="Looking for lightweight options.",
            ),
        }

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path.endswith("/topstories.json"):
                return httpx.Response(200, json=[101, 102])
            for sid, payload in stories.items():
                if path.endswith(f"/item/{sid}.json"):
                    return httpx.Response(200, json=payload)
            return httpx.Response(404)

        async with _make_mock_client(handler) as client:
            adapter = HackerNewsAdapter(client=client, max_stories=10)
            bus = DummyBus()
            events = await adapter.run(bus)

        assert len(events) == 2
        assert len(bus.published) == 2

        first = events[0]
        assert isinstance(first, UnifiedEvent)
        assert first.source == "hackernews"
        assert first.domain == Domain.SOCIAL
        assert first.source_grade == SourceGrade.C
        assert first.event_type == "social_post"
        assert first.title == "ConnectWise ScreenConnect CVE-2024-1709 exploited"
        assert first.url == "https://example.com/screenconnect"
        assert first.metadata.score == 250
        assert first.metadata.external_id == "101"
        assert "by" not in first.raw_data

        second = events[1]
        assert second.url == "https://news.ycombinator.com/item?id=102"
        assert second.summary == "Looking for lightweight options."
        assert "by" not in second.raw_data

    async def test_both_feeds_deduplicates_story_ids(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path.endswith("/topstories.json"):
                return httpx.Response(200, json=[1, 2])
            if path.endswith("/newstories.json"):
                return httpx.Response(200, json=[2, 3])
            for sid in (1, 2, 3):
                if path.endswith(f"/item/{sid}.json"):
                    return httpx.Response(200, json=_sample_hn_story(story_id=sid))
            return httpx.Response(404)

        async with _make_mock_client(handler) as client:
            adapter = HackerNewsAdapter(client=client, feed="both", max_stories=10)
            events = await adapter.run(DummyBus())

        ids = [e.metadata.external_id for e in events]
        assert ids == ["1", "2", "3"]

    async def test_empty_story_list_logs_zero_events(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[])

        caplog.set_level(logging.INFO)
        async with _make_mock_client(handler) as client:
            adapter = HackerNewsAdapter(client=client)
            events = await adapter.run(DummyBus())

        assert events == []
        assert any("0 events" in rec.message for rec in caplog.records)

    async def test_malformed_or_deleted_items_dropped_valid_published(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path.endswith("/topstories.json"):
                return httpx.Response(200, json=[1, 2, 3])
            if path.endswith("/item/1.json"):
                return httpx.Response(200, json={"id": 1, "deleted": True})
            if path.endswith("/item/2.json"):
                return httpx.Response(200, json={"id": 2, "title": ""})
            if path.endswith("/item/3.json"):
                return httpx.Response(200, json=_sample_hn_story(story_id=3))
            return httpx.Response(404)

        caplog.set_level(logging.WARNING)
        async with _make_mock_client(handler) as client:
            adapter = HackerNewsAdapter(client=client)
            bus = DummyBus()
            events = await adapter.run(bus)

        assert len(events) == 1
        assert events[0].metadata.external_id == "3"
        assert any("dropping malformed event" in rec.message for rec in caplog.records)

    def test_summary_truncated_to_500_chars(self) -> None:
        adapter = HackerNewsAdapter()
        raw = _sample_hn_story(text="X" * 700)
        event = adapter.normalise(raw)

        assert len(event.summary) <= 500
        assert event.summary.endswith("...")
        assert "by" not in event.raw_data


@pytest.mark.unit
class TestHackerNewsAdapterErrorHandling:
    """HTTP error handling, timeouts, and budget enforcement."""

    async def test_http_429_triggers_backoff(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(429, text="rate limited")

        async with _make_mock_client(handler) as client:
            adapter = HackerNewsAdapter(client=client, retry_delay=0.0)
            events = await adapter.run(DummyBus())

        assert events == []
        assert adapter.consecutive_failures == 1

    async def test_http_5xx_retries_once_then_succeeds(self) -> None:
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            if request.url.path.endswith("/topstories.json"):
                attempts += 1
                if attempts == 1:
                    return httpx.Response(503)
                return httpx.Response(200, json=[10])
            if request.url.path.endswith("/item/10.json"):
                return httpx.Response(200, json=_sample_hn_story(story_id=10))
            return httpx.Response(404)

        async with _make_mock_client(handler) as client:
            adapter = HackerNewsAdapter(client=client, retry_delay=0.0)
            events = await adapter.run(DummyBus())

        assert attempts == 2
        assert len(events) == 1

    async def test_timeout_raises_retryable_adapter_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timeout", request=request)

        async with _make_mock_client(handler) as client:
            adapter = HackerNewsAdapter(client=client, retry_delay=0.0)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()

        assert exc_info.value.retryable is True

    async def test_budget_exhausted_skips_fetch(self) -> None:
        called = False

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(200, json=[])

        budget = AdapterBudget(daily_limit=1, used_today=1)
        async with _make_mock_client(handler) as client:
            adapter = HackerNewsAdapter(client=client, budget=budget)
            events = await adapter.run(DummyBus())

        assert events == []
        assert called is False
