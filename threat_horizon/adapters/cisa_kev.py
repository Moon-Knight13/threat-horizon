"""CISA Known Exploited Vulnerabilities (KEV) adapter (Story 2.2, FR-12)."""

from __future__ import annotations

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

DEFAULT_KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
DEFAULT_KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def _parse_kev_date(date_str: Any, fallback: datetime) -> datetime:
    """Parse a CISA KEV YYYY-MM-DD date string into a UTC-aware datetime."""
    if not isinstance(date_str, str) or not date_str.strip():
        return fallback
    try:
        return datetime.strptime(date_str.strip(), "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        return fallback


def _truncate_summary(text: str, limit: int = 500) -> str:
    """Truncate summary text to fit UnifiedEvent.summary max_length."""
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 3]}..."


class CISAKEVAdapter(BaseAdapter):
    """Adapter for the CISA Known Exploited Vulnerabilities (KEV) JSON catalog."""

    name = "cisa_kev"
    domain = Domain.CYBER
    grade = SourceGrade.A
    poll_interval = timedelta(minutes=5)
    budget = AdapterBudget(daily_limit=None, rate_limit=1.0, cost_per_call=0.0)
    _known_lag = timedelta(minutes=5)

    def __init__(
        self,
        *,
        feed_url: str = DEFAULT_KEV_FEED_URL,
        timeout: float = 30.0,
        client: httpx.AsyncClient | None = None,
        max_records: int | None = None,
    ) -> None:
        super().__init__()
        self.feed_url = feed_url
        self._timeout = timeout
        self._client = client
        self._max_records = max_records

    async def fetch(self) -> list[RawEvent]:
        """Fetch the current CISA KEV catalog and return raw vulnerability entries."""
        response = await self._get_feed_response()

        if response.status_code == 429:
            raise AdapterError("CISA KEV rate limited (429)", status_code=429, retryable=True)
        if response.status_code >= 500:
            raise AdapterError(
                f"CISA KEV server error ({response.status_code})",
                status_code=response.status_code,
                retryable=True,
            )
        if response.status_code >= 400:
            raise AdapterError(
                f"CISA KEV client error ({response.status_code})",
                status_code=response.status_code,
                retryable=False,
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise AdapterError(f"CISA KEV invalid JSON response: {exc}", retryable=False) from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
            raise AdapterError(
                "CISA KEV response missing 'vulnerabilities' list",
                retryable=False,
            )

        records = [item for item in payload["vulnerabilities"] if isinstance(item, dict)]
        records.sort(key=lambda item: str(item.get("dateAdded") or ""), reverse=True)
        if self._max_records is not None:
            return records[: self._max_records]
        return records

    async def _get_feed_response(self) -> httpx.Response:
        try:
            if self._client is not None:
                return await self._client.get(self.feed_url, timeout=self._timeout)
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                return await client.get(self.feed_url)
        except httpx.TimeoutException as exc:
            raise AdapterError(f"CISA KEV request timed out: {exc}", retryable=True) from exc
        except httpx.RequestError as exc:
            raise AdapterError(f"CISA KEV request failed: {exc}", retryable=True) from exc

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        """Transform a raw CISA KEV vulnerability entry into a UnifiedEvent."""
        cve_id = str(raw.get("cveID", "")).strip()
        if not cve_id:
            msg = "Missing required 'cveID' field in CISA KEV record"
            raise ValueError(msg)

        vuln_name = str(raw.get("vulnerabilityName") or "").strip()
        title = f"{cve_id}: {vuln_name}" if vuln_name else f"CISA KEV: {cve_id}"

        raw_desc = str(raw.get("shortDescription") or "").strip()
        summary = _truncate_summary(raw_desc if raw_desc else title)

        now = datetime.now(UTC)
        timestamp = _parse_kev_date(raw.get("dateAdded"), fallback=now)

        entities = self._extract_entities(cve_id, raw)
        tags = self._extract_tags(raw)

        return UnifiedEvent(
            id=str(uuid5(NAMESPACE_URL, f"cisa_kev:{cve_id}")),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type="KEV",
            title=title,
            summary=summary,
            url=DEFAULT_KEV_CATALOG_URL,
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
                external_id=f"KEV-{cve_id}",
                kev_listed=True,
                tags=tags,
            ),
        )

    def _extract_entities(self, cve_id: str, raw: RawEvent) -> list[Entity]:
        entities = [Entity(type="cve", value=cve_id, confidence=1.0, source=self.name)]
        vendor = str(raw.get("vendorProject") or "").strip()
        if vendor:
            entities.append(Entity(type="org", value=vendor, confidence=1.0, source=self.name))
        product = str(raw.get("product") or "").strip()
        if product:
            entities.append(Entity(type="product", value=product, confidence=1.0, source=self.name))
        return entities

    @staticmethod
    def _extract_tags(raw: RawEvent) -> dict[str, str]:
        tags: dict[str, str] = {}
        for key in ("knownRansomwareCampaignUse", "dueDate", "vendorProject", "product"):
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                tags[key] = val.strip()
        return tags
