"""GDELT 2.0 Events adapter for geopolitical cooperation/conflict ingestion (Story 2.3, FR-13)."""

from __future__ import annotations

import csv
import io
import logging
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from threat_horizon.adapters.base import AdapterBudget, AdapterError, BaseAdapter, RawEvent
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    GeoPoint,
    UnifiedEvent,
)

logger = logging.getLogger(__name__)

GDELT_LASTUPDATE_URL = "https://data.gdeltproject.org/gdeltv2/lastupdate.txt"
GDELT_MIN_COLUMNS = 61
MAX_SUMMARY_LENGTH = 500

# GDELT 2.0 Events CSV column indices (0-based, 61 columns total)
_COL_MAP: dict[str, int] = {
    "GLOBALEVENTID": 0,
    "SQLDATE": 1,
    "Actor1Code": 5,
    "Actor1Name": 6,
    "Actor1CountryCode": 7,
    "Actor2Code": 15,
    "Actor2Name": 16,
    "Actor2CountryCode": 17,
    "EventCode": 26,
    "EventBaseCode": 27,
    "EventRootCode": 28,
    "QuadClass": 29,
    "GoldsteinScale": 30,
    "NumMentions": 31,
    "NumSources": 32,
    "NumArticles": 33,
    "AvgTone": 34,
    "ActionGeo_FullName": 52,
    "ActionGeo_CountryCode": 53,
    "ActionGeo_Lat": 56,
    "ActionGeo_Long": 57,
    "DATEADDED": 59,
    "SOURCEURL": 60,
}


def _parse_optional_float(value: Any) -> float | None:
    """Parse a float value if present and non-empty, else return None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def _parse_gdelt_timestamp(raw: RawEvent) -> datetime:
    """Parse GDELT DATEADDED (YYYYMMDDHHMMSS) or SQLDATE (YYYYMMDD) into UTC datetime."""
    date_added = str(raw.get("DATEADDED") or "").strip()
    if len(date_added) == 14:
        try:
            return datetime.strptime(date_added, "%Y%m%d%H%M%S").replace(tzinfo=UTC)
        except ValueError:
            pass

    sql_date = str(raw.get("SQLDATE") or "").strip()
    if len(sql_date) == 8:
        try:
            return datetime.strptime(sql_date, "%Y%m%d").replace(tzinfo=UTC)
        except ValueError:
            pass

    return datetime.now(UTC)


def _extract_export_url(lastupdate_text: str) -> str | None:
    """Find the .export.CSV.zip URL from GDELT lastupdate.txt content."""
    for line in lastupdate_text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[2].lower().endswith(".export.csv.zip"):
            return parts[2]
    return None


class GDELTEventsAdapter(BaseAdapter):
    """Adapter for the GDELT 2.0 Events 15-minute export feed."""

    name = "gdelt_events"
    domain = Domain.GEOPOLITICAL
    grade = SourceGrade.B
    poll_interval = timedelta(minutes=15)
    _known_lag = timedelta(minutes=15)

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        lastupdate_url: str = GDELT_LASTUPDATE_URL,
        max_events: int | None = None,
        timeout_seconds: float = 30.0,
        budget: AdapterBudget | None = None,
    ) -> None:
        super().__init__(budget=budget)
        self._client = client
        self._lastupdate_url = lastupdate_url
        self._max_events = max_events
        self._timeout_seconds = timeout_seconds

    async def _get(self, url: str) -> httpx.Response:
        """Perform an HTTP GET with uniform error wrapping into AdapterError."""
        try:
            if self._client is not None:
                response = await self._client.get(url, timeout=self._timeout_seconds)
            else:
                async with httpx.AsyncClient(
                    timeout=self._timeout_seconds,
                    follow_redirects=True,
                ) as client:
                    response = await client.get(url)
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            retryable = status == 429 or status >= 500
            raise AdapterError(
                f"GDELT HTTP error {status} fetching {url}",
                status_code=status,
                retryable=retryable,
            ) from exc
        except httpx.RequestError as exc:
            raise AdapterError(
                f"GDELT request failed for {url}: {exc}",
                retryable=True,
            ) from exc

    async def fetch(self) -> list[RawEvent]:
        """Fetch latest GDELT 2.0 Events CSV zip and parse valid rows into RawEvents."""
        lastupdate_resp = await self._get(self._lastupdate_url)
        export_url = _extract_export_url(lastupdate_resp.text)
        if export_url is None:
            raise AdapterError(
                "GDELT lastupdate.txt did not contain an export.CSV.zip URL",
                retryable=True,
            )

        zip_resp = await self._get(export_url)
        csv_text = self._extract_csv_from_zip(zip_resp.content)
        return self._parse_csv(csv_text)

    def _extract_csv_from_zip(self, content: bytes) -> str:
        """Extract the first CSV payload from a GDELT export zip archive."""
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                names = zf.namelist()
                if not names:
                    raise AdapterError("GDELT export zip archive is empty", retryable=True)
                with zf.open(names[0]) as csv_file:
                    return csv_file.read().decode("utf-8", errors="replace")
        except zipfile.BadZipFile as exc:
            raise AdapterError(f"GDELT export archive is not a valid zip: {exc}") from exc

    def _parse_csv(self, csv_text: str) -> list[RawEvent]:
        """Parse tab-separated GDELT rows, skipping malformed entries with a warning."""
        rows: list[RawEvent] = []
        reader = csv.reader(io.StringIO(csv_text), delimiter="\t")

        for line_num, cols in enumerate(reader, start=1):
            if not cols:
                continue
            if len(cols) < GDELT_MIN_COLUMNS:
                logger.warning(
                    "%s: skipping malformed row %d (expected >= %d columns, got %d)",
                    self.name,
                    line_num,
                    GDELT_MIN_COLUMNS,
                    len(cols),
                )
                continue

            record: RawEvent = {field: cols[idx].strip() for field, idx in _COL_MAP.items()}
            if (
                not record["GLOBALEVENTID"]
                or not record["EventCode"]
                or _parse_optional_float(record["GoldsteinScale"]) is None
            ):
                logger.warning(
                    "%s: skipping malformed row %d (missing ID, EventCode, or GoldsteinScale)",
                    self.name,
                    line_num,
                )
                continue

            rows.append(record)
            if self._max_events is not None and len(rows) >= self._max_events:
                break

        return rows

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        """Normalise a parsed GDELT Events record into a UnifiedEvent."""
        event_id = str(raw.get("GLOBALEVENTID") or "").strip()
        cameo_code = str(raw.get("EventCode") or "").strip()
        goldstein = _parse_optional_float(raw.get("GoldsteinScale"))

        if not event_id or not cameo_code or goldstein is None:
            msg = "Missing required GDELT field (GLOBALEVENTID, EventCode, or GoldsteinScale)"
            raise ValueError(msg)

        tone = _parse_optional_float(raw.get("AvgTone"))
        action_country = str(raw.get("ActionGeo_CountryCode") or "").strip().upper()
        actor1_country = str(raw.get("Actor1CountryCode") or "").strip().upper()
        actor2_country = str(raw.get("Actor2CountryCode") or "").strip().upper()
        primary_country = action_country or actor1_country or actor2_country or None

        entities: list[Entity] = []
        seen_countries: set[str] = set()
        for code in (action_country, actor1_country, actor2_country):
            if code and code not in seen_countries:
                seen_countries.add(code)
                entities.append(
                    Entity(
                        type="country",
                        value=code,
                        confidence=1.0,
                        source=self.name,
                    )
                )

        location = self._build_geopoint(raw, primary_country)
        actor1_label = (
            str(raw.get("Actor1Name") or raw.get("Actor1Code") or "UNKNOWN").strip() or "UNKNOWN"
        )
        actor2_label = (
            str(raw.get("Actor2Name") or raw.get("Actor2Code") or "UNKNOWN").strip() or "UNKNOWN"
        )
        geo_label = str(raw.get("ActionGeo_FullName") or primary_country or "Global").strip()

        title = f"GDELT CAMEO {cameo_code}: {actor1_label} -> {actor2_label}"
        raw_summary = (
            f"GDELT CAMEO {cameo_code} event (Goldstein {goldstein:+.1f}) "
            f"in {geo_label} involving {actor1_label} and {actor2_label}."
        )
        summary = (
            raw_summary[: MAX_SUMMARY_LENGTH - 3] + "..."
            if len(raw_summary) > MAX_SUMMARY_LENGTH
            else raw_summary
        )

        source_url = str(raw.get("SOURCEURL") or "").strip() or None
        now = datetime.now(UTC)

        return UnifiedEvent(
            id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"gdelt_events:{event_id}")),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type="gdelt_event",
            title=title,
            summary=summary,
            url=source_url,
            entities=entities,
            location=location,
            timestamp=_parse_gdelt_timestamp(raw),
            ingested_at=now,
            freshness=EventFreshness(
                fetched_at=now,
                source_lag=self._known_lag,
                status="live",
                next_poll=now + self.poll_interval,
            ),
            raw_data=dict(raw),
            frameworks=[],
            metadata=EventMetadata(
                external_id=event_id,
                goldstein_scale=goldstein,
                cameo_code=cameo_code,
                country_code=primary_country,
                tone=tone,
            ),
        )

    @staticmethod
    def _build_geopoint(raw: RawEvent, country_code: str | None) -> GeoPoint | None:
        """Build a GeoPoint from ActionGeo coordinates if valid."""
        lat = _parse_optional_float(raw.get("ActionGeo_Lat"))
        lon = _parse_optional_float(raw.get("ActionGeo_Long"))
        if lat is None or lon is None:
            return None
        if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
            return None
        label = str(raw.get("ActionGeo_FullName") or "").strip() or None
        return GeoPoint(
            lat=lat,
            lon=lon,
            country_code=country_code,
            label=label,
        )
