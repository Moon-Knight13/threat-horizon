"""Gov CERT RSS/Atom adapter for 5 national CERTs (Story 2.8, FR-18)."""

from __future__ import annotations

import asyncio
import html
import logging
import re
import uuid
from calendar import timegm
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import feedparser  # type: ignore[import-untyped]
import httpx

from threat_horizon.adapters.base import AdapterBudget, BaseAdapter, RawEvent
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    UnifiedEvent,
)

logger = logging.getLogger(__name__)

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")
_CERT_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")


@dataclass(frozen=True)
class CERTFeedConfig:
    """Configuration for a single national CERT RSS/Atom feed."""

    cert_id: str
    name: str
    country_code: str
    url: str


DEFAULT_CERT_FEEDS: tuple[CERTFeedConfig, ...] = (
    CERTFeedConfig(
        cert_id="cisa",
        name="CISA",
        country_code="US",
        url="https://www.cisa.gov/cybersecurity-advisories/all.xml",
    ),
    CERTFeedConfig(
        cert_id="ncsc",
        name="NCSC",
        country_code="GB",
        url="https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
    ),
    CERTFeedConfig(
        cert_id="acsc",
        name="ACSC",
        country_code="AU",
        url="https://www.cyber.gov.au/rss/advisories",
    ),
    CERTFeedConfig(
        cert_id="anssi",
        name="ANSSI",
        country_code="FR",
        url="https://www.cert.ssi.gouv.fr/feed/",
    ),
    CERTFeedConfig(
        cert_id="bsi",
        name="BSI",
        country_code="DE",
        url="https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed.xml",
    ),
)

DEFENCE_GOV_FEEDS: tuple[CERTFeedConfig, ...] = (
    CERTFeedConfig(
        cert_id="uk_mod",
        name="UK Ministry of Defence",
        country_code="GB",
        url="https://www.gov.uk/government/organisations/ministry-of-defence.atom",
    ),
    CERTFeedConfig(
        cert_id="uk_fcdo",
        name="UK Foreign, Commonwealth & Development Office",
        country_code="GB",
        url="https://www.gov.uk/government/organisations/foreign-commonwealth-development-office.atom",
    ),
    CERTFeedConfig(
        cert_id="nato_news",
        name="NATO News",
        country_code="INT",
        url="https://www.nato.int/cps/en/natohq/news.rss",
    ),
)

ALL_GOV_FEEDS: tuple[CERTFeedConfig, ...] = (*DEFAULT_CERT_FEEDS, *DEFENCE_GOV_FEEDS)


def _strip_html(text: str) -> str:
    """Remove HTML tags, unescape entities, and collapse whitespace."""
    unescaped = html.unescape(text)
    stripped = _HTML_TAG_RE.sub(" ", unescaped)
    return _WHITESPACE_RE.sub(" ", stripped).strip()


def _parse_entry_timestamp(entry: Any) -> datetime:
    """Extract a UTC-aware datetime from a feedparser entry."""
    for field in ("published_parsed", "updated_parsed"):
        parsed_struct = entry.get(field)
        if parsed_struct is not None:
            return datetime.fromtimestamp(timegm(parsed_struct), tz=UTC)
    return datetime.now(UTC)


class GovCERTAdapter(BaseAdapter):
    """Fetches government security advisories independently from 5 national CERT feeds."""

    name = "gov_cert"
    domain = Domain.GOVERNMENT
    grade = SourceGrade.A
    poll_interval = timedelta(minutes=15)
    budget = AdapterBudget(daily_limit=None, rate_limit=1.0)
    _known_lag = timedelta(minutes=5)

    def __init__(
        self,
        feeds: list[CERTFeedConfig] | tuple[CERTFeedConfig, ...] | None = None,
        client: httpx.AsyncClient | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        super().__init__()
        self.feeds: tuple[CERTFeedConfig, ...] = (
            tuple(feeds) if feeds is not None else DEFAULT_CERT_FEEDS
        )
        self._client = client
        self._timeout_seconds = timeout_seconds
        self.feed_errors: dict[str, str] = {}

    async def _fetch_single_feed(
        self,
        client: httpx.AsyncClient,
        feed: CERTFeedConfig,
    ) -> list[RawEvent]:
        """Fetch and parse one CERT feed; failures are isolated and logged."""
        try:
            response = await client.get(feed.url, timeout=self._timeout_seconds)
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            msg = f"HTTP {exc.response.status_code} from {feed.url}"
            logger.error("%s (%s): fetch failed: %s", self.name, feed.cert_id, msg)
            self.feed_errors[feed.cert_id] = msg
            return []
        except httpx.HTTPError as exc:
            msg = f"HTTP error fetching {feed.url}: {exc}"
            logger.error("%s (%s): fetch failed: %s", self.name, feed.cert_id, msg)
            self.feed_errors[feed.cert_id] = msg
            return []

        parsed = feedparser.parse(response.text)
        entries = list(parsed.get("entries", []))
        if not entries:
            logger.info("%s (%s): fetched 0 events", self.name, feed.cert_id)
            return []

        raw_events: list[RawEvent] = []
        for entry in entries:
            entry_id = str(entry.get("id") or entry.get("link") or entry.get("title") or "")
            raw_events.append(
                {
                    "cert_id": feed.cert_id,
                    "cert_name": feed.name,
                    "country_code": feed.country_code,
                    "entry_id": entry_id,
                    "title": str(entry.get("title") or "").strip(),
                    "summary": str(entry.get("summary") or entry.get("description") or "").strip(),
                    "link": entry.get("link"),
                    "published_at": _parse_entry_timestamp(entry),
                    "raw_entry": dict(entry),
                }
            )
        return raw_events

    async def fetch(self) -> list[RawEvent]:
        """Fetch all configured CERT feeds concurrently with per-feed isolation."""
        self.feed_errors = {}
        owns_client = self._client is None
        client = (
            self._client
            if self._client is not None
            else httpx.AsyncClient(follow_redirects=True)
        )
        try:
            results = await asyncio.gather(
                *(self._fetch_single_feed(client, feed) for feed in self.feeds)
            )
        finally:
            if owns_client:
                await client.aclose()

        combined: list[RawEvent] = []
        for feed_events in results:
            combined.extend(feed_events)
        return combined

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        """Convert a parsed CERT feed item into a UnifiedEvent."""
        cert_id = str(raw["cert_id"])
        cert_name = str(raw["cert_name"])
        country_code = str(raw["country_code"])
        entry_id = str(raw.get("entry_id") or "")
        title = str(raw.get("title") or "").strip() or f"{cert_name} Security Advisory"
        raw_summary = str(raw.get("summary") or "").strip()
        clean_summary = _strip_html(raw_summary) or title
        summary = clean_summary[:497] + "..." if len(clean_summary) > 500 else clean_summary

        link_val = raw.get("link")
        url = str(link_val) if link_val else None

        published_at = raw.get("published_at")
        timestamp = (
            published_at
            if isinstance(published_at, datetime)
            else datetime.now(UTC)
        )
        now = datetime.now(UTC)

        external_id = f"{cert_id}:{entry_id or title}"
        event_id = str(uuid.uuid5(_CERT_NAMESPACE, external_id))

        return UnifiedEvent(
            id=event_id,
            source=f"{self.name}_{cert_id}",
            source_grade=self.grade,
            domain=self.domain,
            event_type="advisory",
            title=title,
            summary=summary,
            url=url,
            entities=[
                Entity(type="country", value=country_code, confidence=1.0, source=self.name),
                Entity(type="organization", value=cert_name, confidence=1.0, source=self.name),
            ],
            timestamp=timestamp,
            ingested_at=now,
            freshness=EventFreshness(
                fetched_at=now,
                source_lag=self._known_lag,
                status="live",
                next_poll=now + self.poll_interval,
            ),
            raw_data=dict(raw),
            metadata=EventMetadata(
                external_id=external_id,
                country_code=country_code,
                tags={"cert": cert_id, "cert_name": cert_name},
            ),
        )
