"""GDELT Global Knowledge Graph (GKG v2) adapter for info ops narratives (Story 2.4, FR-14)."""

from __future__ import annotations

import io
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

GDELT_LASTUPDATE_URL = "https://data.gdeltproject.org/gdeltv2/lastupdate.txt"

_COL_RECORD_ID = 0
_COL_DATE = 1
_COL_SOURCE_NAME = 3
_COL_DOC_ID = 4
_COL_THEMES = 7
_COL_V2_THEMES = 8
_COL_V2_LOCATIONS = 10
_COL_V2_ORGANIZATIONS = 14
_COL_V2_TONE = 15
_MIN_GKG_COLUMNS = 16

_SAFE_RAW_KEYS = (
    "GKGRECORDID",
    "DATE",
    "SourceCommonName",
    "DocumentIdentifier",
    "Themes",
    "V2Themes",
    "V2Locations",
    "V2Organizations",
    "V2Tone",
)

_MAX_SUMMARY_LEN = 500


def _extract_gkg_zip_url(lastupdate_text: str) -> str:
    """Extract the GKG v2 CSV zip URL from GDELT lastupdate.txt content."""
    for line in lastupdate_text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and "gkg.csv.zip" in parts[2].lower():
            return parts[2]
    raise AdapterError("GKG feed URL (gkg.csv.zip) not found in GDELT lastupdate.txt")


def _parse_gkg_csv(zip_bytes: bytes, max_records: int) -> list[RawEvent]:
    """Extract and parse GKG v2 tab-delimited rows from a zip archive without PII or quotes."""
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            names = zf.namelist()
            if not names:
                raise AdapterError("GDELT GKG zip archive is empty")
            csv_name = next((n for n in names if n.lower().endswith(".csv")), names[0])
            raw_text = zf.read(csv_name).decode("utf-8", errors="replace")
    except zipfile.BadZipFile as exc:
        raise AdapterError(f"Invalid GDELT GKG zip archive: {exc}") from exc

    records: list[RawEvent] = []
    for line in raw_text.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) < _MIN_GKG_COLUMNS:
            continue
        record_id = cols[_COL_RECORD_ID].strip()
        if not record_id:
            continue

        records.append(
            {
                "GKGRECORDID": record_id,
                "DATE": cols[_COL_DATE].strip(),
                "SourceCommonName": cols[_COL_SOURCE_NAME].strip(),
                "DocumentIdentifier": cols[_COL_DOC_ID].strip(),
                "Themes": cols[_COL_THEMES].strip(),
                "V2Themes": cols[_COL_V2_THEMES].strip(),
                "V2Locations": cols[_COL_V2_LOCATIONS].strip(),
                "V2Organizations": cols[_COL_V2_ORGANIZATIONS].strip(),
                "V2Tone": cols[_COL_V2_TONE].strip(),
            }
        )
        if len(records) >= max_records:
            break

    return records


def _parse_themes(raw: RawEvent) -> list[str]:
    """Parse deduplicated GKG theme identifiers from V2Themes or Themes."""
    raw_themes = str(raw.get("V2Themes") or raw.get("Themes") or "").strip()
    if not raw_themes:
        return []
    seen: set[str] = set()
    themes: list[str] = []
    for item in raw_themes.split(";"):
        theme = item.split(",", 1)[0].strip()
        if theme and theme not in seen:
            seen.add(theme)
            themes.append(theme)
    return themes


def _parse_tone(raw: RawEvent) -> float:
    """Parse the primary sentiment tone score (float) from V2Tone."""
    v2_tone = str(raw.get("V2Tone") or "").strip()
    if v2_tone:
        first_val = v2_tone.split(",", 1)[0].strip()
        try:
            return float(first_val)
        except ValueError:
            pass
    tone_val = raw.get("tone")
    if isinstance(tone_val, (int, float)):
        return float(tone_val)
    return 0.0


def _parse_location(raw: RawEvent) -> tuple[GeoPoint | None, str | None]:
    """Parse the first valid GeoPoint and country code from V2Locations."""
    v2_locations = str(raw.get("V2Locations") or "").strip()
    if not v2_locations:
        return None, None

    first_country: str | None = None
    for entry in v2_locations.split(";"):
        parts = entry.split("#")
        if len(parts) < 7:
            continue
        country_code = parts[2].strip() or None
        if first_country is None and country_code is not None:
            first_country = country_code
        label = parts[1].strip() or None
        try:
            lat = float(parts[5])
            lon = float(parts[6])
            return GeoPoint(lat=lat, lon=lon, country_code=country_code, label=label), country_code
        except ValueError:
            continue

    return None, first_country


def _parse_organizations(raw: RawEvent) -> list[str]:
    """Parse deduplicated organization names from V2Organizations."""
    raw_orgs = str(raw.get("V2Organizations") or "").strip()
    if not raw_orgs:
        return []
    seen: set[str] = set()
    orgs: list[str] = []
    for item in raw_orgs.split(";"):
        org = item.split(",", 1)[0].strip()
        if org and org not in seen:
            seen.add(org)
            orgs.append(org)
    return orgs


def _parse_timestamp(raw: RawEvent) -> datetime:
    """Parse GDELT YYYYMMDDHHMMSS timestamp as UTC datetime."""
    date_str = str(raw.get("DATE") or "").strip()
    if date_str:
        try:
            return datetime.strptime(date_str[:14], "%Y%m%d%H%M%S").replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def _build_summary(themes: list[str], tone: float, source_name: str) -> str:
    """Construct a copyright-safe summary (<= 500 chars) from themes, tone, and source."""
    theme_text = ", ".join(themes[:10]) if themes else "none"
    src_part = f" | Source: {source_name}" if source_name else ""
    summary = f"GDELT GKG themes: {theme_text} | Tone: {tone:.2f}{src_part}"
    if len(summary) > _MAX_SUMMARY_LEN:
        return summary[: _MAX_SUMMARY_LEN - 3] + "..."
    return summary


class GDELTGKGAdapter(BaseAdapter):
    """Adapter ingesting GDELT GKG v2 narrative themes and tone scores."""

    name = "gdelt_gkg"
    domain = Domain.INFO_OPS
    grade = SourceGrade.B
    poll_interval = timedelta(minutes=15)
    _known_lag = timedelta(minutes=15)
    budget = AdapterBudget(daily_limit=200, rate_limit=1.0)

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        lastupdate_url: str = GDELT_LASTUPDATE_URL,
        max_records: int = 100,
        timeout: float = 30.0,
        budget: AdapterBudget | None = None,
    ) -> None:
        super().__init__(budget=budget)
        self._client = client
        self._lastupdate_url = lastupdate_url
        self._max_records = max_records
        self._timeout = timeout

    async def _get_bytes(self, client: httpx.AsyncClient, url: str) -> bytes:
        """Fetch URL bytes, translating HTTP errors into AdapterError."""
        try:
            response = await client.get(url)
            response.raise_for_status()
            return response.content
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            raise AdapterError(
                f"GDELT GKG HTTP {status} for {url}",
                status_code=status,
                retryable=status >= 500 or status == 429,
            ) from exc
        except httpx.HTTPError as exc:
            raise AdapterError(f"GDELT GKG request failed for {url}: {exc}") from exc

    async def _fetch_with_client(self, client: httpx.AsyncClient) -> list[RawEvent]:
        """Download lastupdate.txt and the latest GKG zip using the given HTTP client."""
        lastupdate_bytes = await self._get_bytes(client, self._lastupdate_url)
        gkg_url = _extract_gkg_zip_url(lastupdate_bytes.decode("utf-8", errors="replace"))
        zip_bytes = await self._get_bytes(client, gkg_url)
        return _parse_gkg_csv(zip_bytes, self._max_records)

    async def fetch(self) -> list[RawEvent]:
        """Fetch the latest GDELT GKG v2 CSV zip and return parsed raw records."""
        if self._client is not None:
            return await self._fetch_with_client(self._client)

        async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=True) as client:
            return await self._fetch_with_client(client)

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        """Normalise a GKG v2 record into a UnifiedEvent without article text or PII."""
        record_id = str(raw.get("GKGRECORDID") or "").strip()
        if not record_id:
            raise ValueError("Missing required GKGRECORDID in GKG record")

        themes = _parse_themes(raw)
        tone = _parse_tone(raw)
        location, country_code = _parse_location(raw)
        orgs = _parse_organizations(raw)
        source_name = str(raw.get("SourceCommonName") or "").strip()
        doc_id = str(raw.get("DocumentIdentifier") or "").strip()
        url = doc_id if doc_id.startswith(("http://", "https://")) else None

        entities: list[Entity] = []
        if country_code:
            entities.append(
                Entity(type="country", value=country_code, confidence=0.9, source=self.name)
            )
        for org in orgs[:10]:
            entities.append(Entity(type="org", value=org, confidence=0.8, source=self.name))

        top_themes = ", ".join(themes[:3]) if themes else "Narrative Signal"
        title_prefix = f"GDELT GKG ({source_name})" if source_name else "GDELT GKG"
        title = f"{title_prefix}: {top_themes}"[:200]
        summary = _build_summary(themes, tone, source_name)

        now = datetime.now(UTC)
        safe_raw: dict[str, Any] = {k: raw[k] for k in _SAFE_RAW_KEYS if k in raw}

        return UnifiedEvent(
            id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"gdelt_gkg:{record_id}")),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type="gkg_narrative",
            title=title,
            summary=summary,
            url=url,
            entities=entities,
            location=location,
            timestamp=_parse_timestamp(raw),
            ingested_at=now,
            freshness=EventFreshness(
                fetched_at=now,
                source_lag=self._known_lag,
                status="live",
                next_poll=now + self.poll_interval,
            ),
            raw_data=safe_raw,
            metadata=EventMetadata(
                external_id=record_id,
                themes=themes,
                tone=tone,
                country_code=country_code,
            ),
        )
