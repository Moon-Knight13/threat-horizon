"""HackerNews 'Who is Hiring' monthly thread adapter (Story 2.6, FR-16)."""

from __future__ import annotations

import html
import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import NAMESPACE_URL, uuid5

import httpx

from threat_horizon.adapters.base import AdapterBudget, AdapterError, BaseAdapter, RawEvent
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    UnifiedEvent,
)

logger = logging.getLogger(__name__)

DEFAULT_ALGOLIA_BASE_URL = "https://hn.algolia.com/api/v1"
_TAG_BREAK_RE = re.compile(r"<\s*(?:p|br)\s*/?\s*>", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")

KNOWN_SKILLS: tuple[str, ...] = (
    "python",
    "fastapi",
    "django",
    "flask",
    "rust",
    "golang",
    "go",
    "typescript",
    "javascript",
    "react",
    "node.js",
    "java",
    "kotlin",
    "c++",
    "c#",
    "sql",
    "postgresql",
    "postgres",
    "mysql",
    "redis",
    "docker",
    "kubernetes",
    "terraform",
    "aws",
    "gcp",
    "azure",
    "linux",
    "devops",
    "devsecops",
    "security engineer",
    "threat intelligence",
    "incident response",
    "appsec",
    "cybersecurity",
    "machine learning",
    "llm",
    "ai",
)


def _strip_html(raw_html: str) -> str:
    """Convert HN HTML comment text into clean plain text."""
    with_breaks = _TAG_BREAK_RE.sub("\n", raw_html)
    no_tags = _HTML_TAG_RE.sub("", with_breaks)
    unescaped = html.unescape(no_tags)
    lines = [line.strip() for line in unescaped.splitlines() if line.strip()]
    return "\n".join(lines)


def _extract_company_and_role(plain_text: str) -> tuple[str | None, str | None]:
    """Parse company and role from the pipe-delimited first line of a hiring comment."""
    first_line = plain_text.splitlines()[0] if plain_text else ""
    parts = [part.strip() for part in first_line.split("|") if part.strip()]
    if len(parts) >= 2:
        return parts[0][:120], parts[1][:120]
    if len(parts) == 1:
        return parts[0][:120], None
    return None, None


def _extract_skills(plain_text: str) -> list[str]:
    """Extract known technology and security skills from comment text."""
    lowered = plain_text.lower()
    found: list[str] = []
    for skill in KNOWN_SKILLS:
        if skill in ("c++", "c#"):
            if skill in lowered:
                found.append(skill)
        else:
            pattern = rf"(?<![a-z0-9]){re.escape(skill)}(?![a-z0-9])"
            if re.search(pattern, lowered):
                found.append(skill)
    return found


def _truncate_summary(text: str, limit: int = 500) -> str:
    """Truncate summary text to fit UnifiedEvent.summary max_length."""
    single_line = " ".join(text.split())
    if len(single_line) <= limit:
        return single_line
    return f"{single_line[: limit - 3]}..."


def _parse_timestamp(raw: RawEvent, fallback: datetime) -> datetime:
    """Parse created_at ISO timestamp or created_at_i epoch into UTC datetime."""
    created_at = raw.get("created_at")
    if isinstance(created_at, str) and created_at.strip():
        try:
            parsed = datetime.fromisoformat(created_at.strip())
            return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
        except ValueError:
            pass
    epoch = raw.get("created_at_i") or raw.get("time")
    if isinstance(epoch, (int, float)):
        return datetime.fromtimestamp(float(epoch), tz=UTC)
    return fallback


class HNHiringAdapter(BaseAdapter):
    """Adapter for monthly HackerNews 'Ask HN: Who is hiring?' threads."""

    name = "hn_whos_hiring"
    domain = Domain.CAREER
    grade = SourceGrade.C
    poll_interval = timedelta(hours=24)
    budget = AdapterBudget(daily_limit=None, rate_limit=1.0, cost_per_call=0.0)
    _known_lag = timedelta(minutes=30)

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_ALGOLIA_BASE_URL,
        timeout: float = 30.0,
        client: httpx.AsyncClient | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        super().__init__()
        self.base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._client = client
        self._clock = clock if clock is not None else lambda: datetime.now(UTC)
        self._cached_month: str | None = None
        self._cached_records: list[RawEvent] = []

    async def fetch(self) -> list[RawEvent]:
        """Fetch and cache the current month's HN Who's Hiring top-level comments."""
        now = self._clock()
        month_key = now.strftime("%Y-%m")
        if self._cached_month == month_key:
            return list(self._cached_records)

        story_id = await self._find_current_month_thread(now)
        if story_id is None:
            logger.info("%s: current month thread not found (%s)", self.name, month_key)
            return []

        item_payload = await self._get_json(f"{self.base_url}/items/{story_id}")
        children = item_payload.get("children")
        if not isinstance(children, list):
            return []

        records: list[RawEvent] = []
        for child in children:
            if not isinstance(child, dict):
                continue
            text = child.get("text")
            if isinstance(text, str) and text.strip():
                record = dict(child)
                record["thread_month"] = month_key
                records.append(record)

        self._cached_month = month_key
        self._cached_records = list(records)
        return records

    async def _find_current_month_thread(self, now: datetime) -> str | None:
        month_label = now.strftime("%B %Y")
        payload = await self._get_json(
            f"{self.base_url}/search_by_date",
            params={
                "query": f"Who is hiring? ({month_label})",
                "tags": "story,author_whoishiring",
                "hitsPerPage": 5,
            },
        )
        hits = payload.get("hits")
        if not isinstance(hits, list):
            return None

        target = month_label.lower()
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            title = str(hit.get("title") or "").lower()
            if "who is hiring" in title and target in title:
                object_id = hit.get("objectID")
                if object_id is not None:
                    return str(object_id)
        return None

    async def _get_json(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            if self._client is not None:
                response = await self._client.get(url, params=params, timeout=self._timeout)
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    response = await client.get(url, params=params)
        except httpx.TimeoutException as exc:
            raise AdapterError(f"HN Hiring request timed out: {exc}", retryable=True) from exc
        except httpx.RequestError as exc:
            raise AdapterError(f"HN Hiring request failed: {exc}", retryable=True) from exc

        if response.status_code == 429:
            raise AdapterError("HN Hiring rate limited (429)", status_code=429, retryable=True)
        if response.status_code >= 500:
            raise AdapterError(
                f"HN Hiring server error ({response.status_code})",
                status_code=response.status_code,
                retryable=True,
            )
        if response.status_code >= 400:
            raise AdapterError(
                f"HN Hiring client error ({response.status_code})",
                status_code=response.status_code,
                retryable=False,
            )

        try:
            data = response.json()
        except ValueError as exc:
            raise AdapterError(f"HN Hiring invalid JSON: {exc}", retryable=False) from exc

        if not isinstance(data, dict):
            raise AdapterError("HN Hiring unexpected non-object JSON response", retryable=False)
        return data

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        """Transform a raw HN Who's Hiring comment into a UnifiedEvent."""
        item_id = raw.get("id") or raw.get("objectID")
        if item_id is None or not str(item_id).strip():
            msg = "Missing required 'id' field in HN Hiring comment"
            raise ValueError(msg)
        item_id_str = str(item_id).strip()

        raw_text = raw.get("text")
        if not isinstance(raw_text, str) or not raw_text.strip():
            msg = "Missing required 'text' field in HN Hiring comment"
            raise ValueError(msg)

        plain_text = _strip_html(raw_text)
        if not plain_text:
            msg = "Empty 'text' content after HTML stripping"
            raise ValueError(msg)

        company, role = _extract_company_and_role(plain_text)
        skills = _extract_skills(plain_text)

        if company and role:
            title = f"{company} — {role}"
        elif company:
            title = company
        else:
            title = plain_text.splitlines()[0][:120]

        now = self._clock()
        timestamp = _parse_timestamp(raw, fallback=now)

        entities: list[Entity] = []
        if company:
            entities.append(Entity(type="org", value=company, confidence=0.9, source=self.name))
        for skill in skills:
            entities.append(
                Entity(type="technology", value=skill, confidence=0.85, source=self.name)
            )

        return UnifiedEvent(
            id=str(uuid5(NAMESPACE_URL, f"hn_whos_hiring:{item_id_str}")),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type="job_posting",
            title=title,
            summary=_truncate_summary(plain_text),
            url=f"https://news.ycombinator.com/item?id={item_id_str}",
            entities=entities,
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
                external_id=f"hn-hire-{item_id_str}",
                skills=skills,
                company=company,
                role=role,
            ),
        )
