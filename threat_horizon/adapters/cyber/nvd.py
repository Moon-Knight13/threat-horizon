"""NVD/CVE 2.0 intelligence adapter (Story 2.1, FR-11)."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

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

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve_id}"
MAX_SUMMARY_LENGTH = 500


def _format_nvd_timestamp(dt: datetime) -> str:
    """Format a datetime in the ISO-8601 UTC format expected by NVD API v2.0."""
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_nvd_timestamp(value: Any) -> datetime:
    """Parse an NVD ISO-8601 timestamp into a timezone-aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        msg = f"Invalid NVD timestamp: {value!r}"
        raise ValueError(msg)
    normalized = value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _truncate_summary(text: str, limit: int = MAX_SUMMARY_LENGTH) -> str:
    """Truncate text to fit UnifiedEvent.summary max length."""
    cleaned = " ".join(text.split())
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 3].rstrip()}..."


def _extract_description(cve: dict[str, Any]) -> str:
    """Extract the English description (or first available) from an NVD CVE record."""
    descriptions = cve.get("descriptions")
    if not isinstance(descriptions, list) or not descriptions:
        msg = "Missing or empty 'descriptions' list"
        raise ValueError(msg)

    fallback: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            continue
        value = item.get("value")
        if not isinstance(value, str) or not value.strip():
            continue
        if item.get("lang") == "en":
            return value.strip()
        if fallback is None:
            fallback = value.strip()

    if fallback is None:
        msg = "No valid description text found"
        raise ValueError(msg)
    return fallback


def _extract_cvss_score(metrics: Any) -> float | None:
    """Extract baseScore from NVD metrics, preferring CVSS v3.1 > v3.0 > v2."""
    if not isinstance(metrics, dict):
        return None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_list = metrics.get(key)
        if not isinstance(metric_list, list) or not metric_list:
            continue
        first = metric_list[0]
        if not isinstance(first, dict):
            continue
        cvss_data = first.get("cvssData")
        if not isinstance(cvss_data, dict):
            continue
        score = cvss_data.get("baseScore")
        if isinstance(score, (int, float)) and 0.0 <= float(score) <= 10.0:
            return float(score)
    return None


class NVDAdapter(BaseAdapter):
    """Adapter for the NIST National Vulnerability Database (NVD) CVE 2.0 API."""

    name: str = "nvd"
    domain: Domain = Domain.CYBER
    grade: SourceGrade = SourceGrade.A
    poll_interval: timedelta = timedelta(minutes=15)
    budget: AdapterBudget = AdapterBudget(daily_limit=None, rate_limit=0.2)
    _known_lag: timedelta = timedelta(minutes=15)

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        base_url: str = NVD_API_URL,
        poll_interval: timedelta | None = None,
        lookback: timedelta | None = None,
        results_per_page: int = 200,
        timeout: float = 30.0,
        retry_delay: float = 10.0,
        budget: AdapterBudget | None = None,
    ) -> None:
        super().__init__(poll_interval=poll_interval, budget=budget)
        self._client = client
        self._base_url = base_url
        self._lookback = lookback if lookback is not None else self.poll_interval
        self._results_per_page = results_per_page
        self._timeout = timeout
        self._retry_delay = retry_delay

    async def fetch(self) -> list[RawEvent]:
        """Fetch CVEs modified within the configured lookback window."""
        end_dt = datetime.now(UTC)
        start_dt = end_dt - self._lookback
        params: dict[str, str | int] = {
            "lastModStartDate": _format_nvd_timestamp(start_dt),
            "lastModEndDate": _format_nvd_timestamp(end_dt),
            "resultsPerPage": self._results_per_page,
        }

        if self._client is not None:
            return await self._fetch_with_client(self._client, params)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            return await self._fetch_with_client(client, params)

    async def _fetch_with_client(
        self,
        client: httpx.AsyncClient,
        params: dict[str, str | int],
    ) -> list[RawEvent]:
        """Perform HTTP GET with 5xx single retry and structured AdapterError mapping."""
        response = await self._request_once(client, params)
        if response.status_code >= 500:
            logger.warning(
                "%s: upstream returned %d, retrying once in %.1fs",
                self.name,
                response.status_code,
                self._retry_delay,
            )
            if self._retry_delay > 0:
                await asyncio.sleep(self._retry_delay)
            response = await self._request_once(client, params)

        if response.status_code == 429:
            raise AdapterError(
                "NVD rate limit exceeded (HTTP 429)",
                status_code=429,
                retryable=True,
            )
        if response.status_code >= 500:
            raise AdapterError(
                f"NVD server error (HTTP {response.status_code})",
                status_code=response.status_code,
                retryable=True,
            )
        if response.status_code >= 400:
            raise AdapterError(
                f"NVD client error (HTTP {response.status_code})",
                status_code=response.status_code,
                retryable=False,
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise AdapterError(f"NVD returned invalid JSON: {exc}", retryable=False) from exc

        if not isinstance(payload, dict):
            raise AdapterError("NVD response root must be a JSON object", retryable=False)

        vulnerabilities = payload.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise AdapterError("NVD response missing 'vulnerabilities' list", retryable=False)

        return [item for item in vulnerabilities if isinstance(item, dict)]

    async def _request_once(
        self,
        client: httpx.AsyncClient,
        params: dict[str, str | int],
    ) -> httpx.Response:
        """Execute a single GET request, translating transport errors to AdapterError."""
        try:
            return await client.get(self._base_url, params=params, timeout=self._timeout)
        except httpx.TimeoutException as exc:
            raise AdapterError(f"NVD request timed out: {exc}", retryable=True) from exc
        except httpx.RequestError as exc:
            raise AdapterError(f"NVD request error: {exc}", retryable=True) from exc

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        """Transform a raw NVD vulnerability record into a validated UnifiedEvent."""
        cve = raw.get("cve")
        if not isinstance(cve, dict):
            msg = "Missing or invalid 'cve' object in NVD record"
            raise ValueError(msg)

        cve_id = cve.get("id")
        if not isinstance(cve_id, str) or not cve_id.strip():
            msg = "Missing or empty 'cve.id'"
            raise ValueError(msg)
        cve_id = cve_id.strip()

        description = _extract_description(cve)
        summary = _truncate_summary(description)
        title = f"{cve_id}: {_truncate_summary(description, limit=120)}"

        ts_raw = cve.get("lastModified") or cve.get("published")
        timestamp = _parse_nvd_timestamp(ts_raw)
        now = datetime.now(UTC)

        cvss_score = _extract_cvss_score(cve.get("metrics"))
        tags: dict[str, str] = {}
        vuln_status = cve.get("vulnStatus")
        if isinstance(vuln_status, str) and vuln_status.strip():
            tags["vuln_status"] = vuln_status.strip()

        return UnifiedEvent(
            id=str(uuid.uuid4()),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type="CVE",
            title=title,
            summary=summary,
            url=NVD_DETAIL_URL.format(cve_id=cve_id),
            entities=[
                Entity(
                    type="cve",
                    value=cve_id,
                    confidence=1.0,
                    source=self.name,
                )
            ],
            timestamp=timestamp,
            ingested_at=now,
            freshness=EventFreshness(
                fetched_at=now,
                source_lag=self._known_lag,
                status="live",
                next_poll=now + self.poll_interval,
            ),
            raw_data=raw,
            metadata=EventMetadata(
                external_id=cve_id,
                cvss_score=cvss_score,
                tags=tags,
            ),
        )
