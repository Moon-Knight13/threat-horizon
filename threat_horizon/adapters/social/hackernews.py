"""HackerNews Firebase API adapter (Story 2.5, FR-15, NFR-05)."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import httpx

from threat_horizon.adapters.base import AdapterBudget, AdapterError, BaseAdapter, RawEvent
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import EventFreshness, EventMetadata, UnifiedEvent

logger = logging.getLogger(__name__)

HN_BASE_URL = "https://hacker-news.firebaseio.com/v0"
HN_ITEM_WEB_URL = "https://news.ycombinator.com/item?id={item_id}"
MAX_SUMMARY_LENGTH = 500
_PII_FIELDS = frozenset({"by"})


def _truncate_summary(text: str, limit: int = MAX_SUMMARY_LENGTH) -> str:
    """Collapse whitespace and truncate text to UnifiedEvent.summary max length."""
    cleaned = " ".join(text.split())
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 3].rstrip()}..."


def _strip_user_profile_fields(raw: dict[str, Any]) -> dict[str, Any]:
    """Remove author/user profile fields to satisfy NFR-05 (zero PII)."""
    return {k: v for k, v in raw.items() if k not in _PII_FIELDS}


class HackerNewsAdapter(BaseAdapter):
    """Adapter for the HackerNews Firebase API (top/new stories)."""

    name: str = "hackernews"
    domain: Domain = Domain.SOCIAL
    grade: SourceGrade = SourceGrade.C
    poll_interval: timedelta = timedelta(minutes=15)
    budget: AdapterBudget = AdapterBudget(daily_limit=None, rate_limit=1.0)
    _known_lag: timedelta = timedelta(minutes=5)

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        base_url: str = HN_BASE_URL,
        feed: Literal["top", "new", "both"] = "top",
        max_stories: int = 30,
        poll_interval: timedelta | None = None,
        timeout: float = 15.0,
        retry_delay: float = 10.0,
        budget: AdapterBudget | None = None,
    ) -> None:
        super().__init__(poll_interval=poll_interval, budget=budget)
        self._client = client
        self._base_url = base_url.rstrip("/")
        self._feed = feed
        self._max_stories = max_stories
        self._timeout = timeout
        self._retry_delay = retry_delay

    async def fetch(self) -> list[RawEvent]:
        """Fetch top/new HackerNews story items without user profile fields."""
        if self._client is not None:
            return await self._fetch_with_client(self._client)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            return await self._fetch_with_client(client)

    async def _fetch_with_client(self, client: httpx.AsyncClient) -> list[RawEvent]:
        endpoints = self._feed_endpoints()
        seen_ids: set[int] = set()
        story_ids: list[int] = []

        for endpoint in endpoints:
            ids = await self._fetch_story_ids(client, endpoint)
            for story_id in ids:
                if story_id not in seen_ids:
                    seen_ids.add(story_id)
                    story_ids.append(story_id)
                if len(story_ids) >= self._max_stories:
                    break
            if len(story_ids) >= self._max_stories:
                break

        if not story_ids:
            return []

        semaphore = asyncio.Semaphore(10)

        async def _get_item(sid: int) -> RawEvent | None:
            async with semaphore:
                return await self._fetch_item(client, sid)

        items = await asyncio.gather(*(_get_item(sid) for sid in story_ids))
        return [item for item in items if item is not None]

    def _feed_endpoints(self) -> list[str]:
        if self._feed == "top":
            return ["topstories.json"]
        if self._feed == "new":
            return ["newstories.json"]
        return ["topstories.json", "newstories.json"]

    async def _fetch_story_ids(
        self, client: httpx.AsyncClient, endpoint: str
    ) -> list[int]:
        url = f"{self._base_url}/{endpoint}"
        response = await self._request_with_5xx_retry(client, url)
        self._raise_for_status(response, url)

        try:
            payload = response.json()
        except ValueError as exc:
            raise AdapterError(f"HN returned invalid JSON: {exc}", retryable=False) from exc

        if not isinstance(payload, list):
            raise AdapterError("HN story list response must be a JSON array", retryable=False)

        return [item for item in payload if isinstance(item, int)]

    async def _fetch_item(self, client: httpx.AsyncClient, story_id: int) -> RawEvent | None:
        url = f"{self._base_url}/item/{story_id}.json"
        try:
            response = await client.get(url, timeout=self._timeout)
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            logger.warning("%s: failed to fetch item %d: %s", self.name, story_id, exc)
            return None

        if response.status_code >= 400:
            logger.warning(
                "%s: item %d returned HTTP %d", self.name, story_id, response.status_code
            )
            return None

        try:
            item = response.json()
        except ValueError:
            logger.warning("%s: item %d returned invalid JSON", self.name, story_id)
            return None

        if not isinstance(item, dict):
            return None
        return _strip_user_profile_fields(item)

    async def _request_with_5xx_retry(
        self, client: httpx.AsyncClient, url: str
    ) -> httpx.Response:
        response = await self._request_once(client, url)
        if response.status_code >= 500:
            logger.warning(
                "%s: upstream returned %d, retrying once in %.1fs",
                self.name,
                response.status_code,
                self._retry_delay,
            )
            if self._retry_delay > 0:
                await asyncio.sleep(self._retry_delay)
            response = await self._request_once(client, url)
        return response

    async def _request_once(self, client: httpx.AsyncClient, url: str) -> httpx.Response:
        try:
            return await client.get(url, timeout=self._timeout)
        except httpx.TimeoutException as exc:
            raise AdapterError(f"HN request timed out: {exc}", retryable=True) from exc
        except httpx.RequestError as exc:
            raise AdapterError(f"HN request error: {exc}", retryable=True) from exc

    def _raise_for_status(self, response: httpx.Response, url: str) -> None:
        if response.status_code == 429:
            raise AdapterError(
                f"HN rate limit exceeded (HTTP 429) for {url}",
                status_code=429,
                retryable=True,
            )
        if response.status_code >= 500:
            raise AdapterError(
                f"HN server error (HTTP {response.status_code}) for {url}",
                status_code=response.status_code,
                retryable=True,
            )
        if response.status_code >= 400:
            raise AdapterError(
                f"HN client error (HTTP {response.status_code}) for {url}",
                status_code=response.status_code,
                retryable=False,
            )

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        """Transform a raw HackerNews item into a UnifiedEvent without PII."""
        if raw.get("deleted") or raw.get("dead"):
            msg = "Skipping deleted or dead HN item"
            raise ValueError(msg)

        item_id = raw.get("id")
        if not isinstance(item_id, (int, str)) or not str(item_id).strip():
            msg = "Missing or invalid HN item 'id'"
            raise ValueError(msg)
        ext_id = str(item_id).strip()

        raw_title = raw.get("title")
        if not isinstance(raw_title, str) or not raw_title.strip():
            msg = f"Missing or empty 'title' for HN item {ext_id}"
            raise ValueError(msg)
        title = " ".join(raw_title.split())

        raw_text = raw.get("text")
        summary_source = (
            raw_text.strip()
            if isinstance(raw_text, str) and raw_text.strip()
            else title
        )
        summary = _truncate_summary(summary_source)

        raw_url = raw.get("url")
        url = (
            raw_url.strip()
            if isinstance(raw_url, str) and raw_url.strip()
            else HN_ITEM_WEB_URL.format(item_id=ext_id)
        )

        raw_score = raw.get("score")
        score = int(raw_score) if isinstance(raw_score, (int, float)) else 0

        raw_time = raw.get("time")
        now = datetime.now(UTC)
        timestamp = (
            datetime.fromtimestamp(int(raw_time), tz=UTC)
            if isinstance(raw_time, (int, float))
            else now
        )

        return UnifiedEvent(
            id=str(uuid.uuid4()),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type="social_post",
            title=title,
            summary=summary,
            url=url,
            entities=[],
            timestamp=timestamp,
            ingested_at=now,
            freshness=EventFreshness(
                fetched_at=now,
                source_lag=self._known_lag,
                status="live",
                next_poll=now + self.poll_interval,
            ),
            raw_data=_strip_user_profile_fields(raw),
            metadata=EventMetadata(
                external_id=ext_id,
                score=score,
            ),
        )
