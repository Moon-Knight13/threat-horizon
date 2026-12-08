"""Arbeitnow REST API adapter for structured career signals (Story 2.7, FR-17)."""

from __future__ import annotations

import html
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from threat_horizon.adapters.base import AdapterBudget, AdapterError, BaseAdapter, RawEvent
from threat_horizon.engine.enrichment.keywords import extract_sectors
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    UnifiedEvent,
)

ARBEITNOW_API_URL = "https://www.arbeitnow.com/api/job-board-api"

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")
_MAX_SUMMARY_LEN = 500


def _strip_html(text: str) -> str:
    """Strip HTML tags, unescape entities, and collapse whitespace."""
    if not text:
        return ""
    unescaped = html.unescape(text)
    no_tags = _HTML_TAG_RE.sub(" ", unescaped)
    return _WHITESPACE_RE.sub(" ", no_tags).strip()


def _parse_skills(raw_tags: Any) -> list[str]:
    """Normalise job tags into a deduplicated lowercase list of skill strings."""
    if not isinstance(raw_tags, list):
        return []
    seen: set[str] = set()
    skills: list[str] = []
    for item in raw_tags:
        tag = str(item).strip().lower()
        if tag and tag not in seen:
            seen.add(tag)
            skills.append(tag)
    return skills


def _parse_timestamp(raw_created_at: Any) -> datetime:
    """Parse Arbeitnow Unix timestamp (seconds) or ISO string as UTC datetime."""
    if isinstance(raw_created_at, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw_created_at), tz=UTC)
        except (OSError, OverflowError, ValueError):
            pass
    if isinstance(raw_created_at, str) and raw_created_at.strip():
        try:
            dt = datetime.fromisoformat(raw_created_at.strip().replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def _build_summary(description: str, title: str, company: str, skills: list[str]) -> str:
    """Construct a concise summary (<= 500 chars) from cleaned description or posting fields."""
    cleaned = _strip_html(description)
    if not cleaned:
        parts = [title]
        if company:
            parts.append(f"at {company}")
        if skills:
            parts.append(f"({', '.join(skills[:8])})")
        cleaned = " ".join(parts)

    if len(cleaned) > _MAX_SUMMARY_LEN:
        return cleaned[: _MAX_SUMMARY_LEN - 3] + "..."
    return cleaned


class ArbeitnowAdapter(BaseAdapter):
    """Adapter ingesting job postings from the Arbeitnow public REST API."""

    name = "arbeitnow"
    domain = Domain.CAREER
    grade = SourceGrade.B
    poll_interval = timedelta(hours=1)
    _known_lag = timedelta(minutes=15)
    budget = AdapterBudget(daily_limit=48, rate_limit=1.0)

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        api_url: str = ARBEITNOW_API_URL,
        max_records: int = 100,
        timeout: float = 30.0,
        budget: AdapterBudget | None = None,
    ) -> None:
        super().__init__(budget=budget)
        self._client = client
        self._api_url = api_url
        self._max_records = max_records
        self._timeout = timeout

    async def _fetch_with_client(self, client: httpx.AsyncClient) -> list[RawEvent]:
        """Fetch and validate Arbeitnow job postings using the given HTTP client."""
        try:
            response = await client.get(self._api_url)
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            raise AdapterError(
                f"Arbeitnow HTTP {status} for {self._api_url}",
                status_code=status,
                retryable=status >= 500 or status == 429,
            ) from exc
        except httpx.HTTPError as exc:
            raise AdapterError(f"Arbeitnow request failed: {exc}") from exc

        try:
            payload = response.json()
        except ValueError as exc:
            raise AdapterError(f"Arbeitnow returned invalid JSON: {exc}") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
            raise AdapterError("Arbeitnow response schema unexpected: missing 'data' list")

        records: list[RawEvent] = []
        for item in payload["data"]:
            if isinstance(item, dict):
                records.append(item)
                if len(records) >= self._max_records:
                    break
        return records

    async def fetch(self) -> list[RawEvent]:
        """Fetch recent job postings from Arbeitnow REST API."""
        if self._client is not None:
            return await self._fetch_with_client(self._client)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            return await self._fetch_with_client(client)

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        """Normalise an Arbeitnow posting dict into a UnifiedEvent."""
        slug = str(raw.get("slug") or "").strip()
        if not slug:
            raise ValueError("Missing required slug in Arbeitnow posting")

        title = str(raw.get("title") or "").strip()
        if not title:
            raise ValueError("Missing required title in Arbeitnow posting")

        company = str(raw.get("company_name") or "").strip() or None
        raw_url = str(raw.get("url") or "").strip()
        url = raw_url if raw_url.startswith(("http://", "https://")) else None
        skills = _parse_skills(raw.get("tags"))
        summary = _build_summary(
            str(raw.get("description") or ""),
            title,
            company or "",
            skills,
        )

        sector_entities = extract_sectors(f"{title} {' '.join(skills)} {summary}")
        sector = sector_entities[0].value if sector_entities else "general"

        entities: list[Entity] = []
        entities.append(Entity(type="sector", value=sector, confidence=0.85, source=self.name))
        if company:
            entities.append(Entity(type="org", value=company, confidence=0.9, source=self.name))
        for skill in skills[:10]:
            entities.append(
                Entity(type="technology", value=skill, confidence=0.85, source=self.name)
            )

        now = datetime.now(UTC)
        safe_raw: dict[str, Any] = {
            k: raw[k]
            for k in ("slug", "company_name", "title", "remote", "tags", "job_types", "location")
            if k in raw
        }

        return UnifiedEvent(
            id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"arbeitnow:{slug}")),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type="job_posting",
            title=title,
            summary=summary,
            url=url,
            entities=entities,
            location=None,
            timestamp=_parse_timestamp(raw.get("created_at")),
            ingested_at=now,
            freshness=EventFreshness(
                fetched_at=now,
                source_lag=self._known_lag,
                status="live",
                next_poll=now + self.poll_interval,
            ),
            raw_data=safe_raw,
            metadata=EventMetadata(
                external_id=slug,
                skills=skills,
                sector=sector,
                company=company,
                role=title,
            ),
        )
