"""Unit tests for GDELT GKG adapter (Story 2.4, FR-14)."""

from __future__ import annotations

import io
import zipfile
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from threat_horizon.adapters.base import AdapterError, RawEvent
from threat_horizon.adapters.info_ops.gdelt_gkg import GDELTGKGAdapter
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


class DummyBus:
    """In-memory EventPublisher for testing adapter.run()."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


def _build_gkg_row(
    gkg_record_id: str = "20261207130000-101",
    date_str: str = "20261207130000",
    source_name: str = "reuters.com",
    doc_url: str = "https://www.reuters.com/technology/cyber-narrative-101",
    v2_themes: str = "CYBER_ATTACK,12;WB_1406_HEALTHCARE,45;RANSOMWARE,88",
    v2_locations: str = "1#United States#US#US##38.9072#-77.0369#US#10",
    persons: str = "John Doe;Jane Smith",
    v2_persons: str = "John Doe,15;Jane Smith,90",
    v2_orgs: str = "ConnectWise,25;ALPHV,60",
    v2_tone: str = "-6.4,1.2,7.6,8.8,12.5,0.4,350",
    quotations: str = "Full copyrighted quotation from the article body.",
    all_names: str = "John Doe,15;ConnectWise,25",
    extras: str = "<PAGE_TITLE>Healthcare Outage Linked to Ransomware</PAGE_TITLE>",
) -> str:
    """Build a 27-column tab-delimited GDELT GKG 2.0 row."""
    cols = [""] * 27
    cols[0] = gkg_record_id
    cols[1] = date_str
    cols[2] = "1"
    cols[3] = source_name
    cols[4] = doc_url
    cols[7] = "CYBER_ATTACK;RANSOMWARE"
    cols[8] = v2_themes
    cols[10] = v2_locations
    cols[11] = persons
    cols[12] = v2_persons
    cols[14] = v2_orgs
    cols[15] = v2_tone
    cols[22] = quotations
    cols[23] = all_names
    cols[26] = extras
    return "\t".join(cols)


def _zip_csv_bytes(rows: list[str], filename: str = "20261207130000.gkg.csv") -> bytes:
    """Compress GKG CSV rows into an in-memory zip archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, "\n".join(rows) + "\n")
    return buf.getvalue()


def _mock_transport(
    lastupdate_text: str,
    zip_bytes: bytes | None = None,
    *,
    lastupdate_status: int = 200,
    zip_status: int = 200,
) -> httpx.MockTransport:
    """Create an httpx.MockTransport serving lastupdate.txt and the GKG zip."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("lastupdate.txt"):
            return httpx.Response(lastupdate_status, text=lastupdate_text)
        if "gkg.csv.zip" in url:
            if zip_status >= 400:
                return httpx.Response(zip_status, text="Upstream error")
            return httpx.Response(zip_status, content=zip_bytes or b"")
        return httpx.Response(404, text="Not found")

    return httpx.MockTransport(handler)


@pytest.mark.unit
class TestGDELTGKGAdapterMetadata:
    """Verify GDELTGKGAdapter class attributes and BaseAdapter contract."""

    def test_adapter_defaults(self) -> None:
        adapter = GDELTGKGAdapter()
        assert adapter.name == "gdelt_gkg"
        assert adapter.domain == Domain.INFO_OPS
        assert adapter.grade == SourceGrade.B
        assert adapter.poll_interval == timedelta(minutes=15)


@pytest.mark.unit
class TestGDELTGKGFetch:
    """Verify fetch() downloads, unzips, and parses GKG v2 records safely."""

    async def test_fetch_parses_gkg_zip_and_strips_pii_and_quotes(self) -> None:
        row1 = _build_gkg_row(gkg_record_id="20261207130000-101")
        row2 = _build_gkg_row(
            gkg_record_id="20261207130000-102",
            source_name="bbc.co.uk",
            v2_themes="DISINFORMATION,5;ENERGY_INFRASTRUCTURE,30",
            v2_tone="-7.8,0.5,8.3,8.8,10.0,0.2,400",
        )
        zip_bytes = _zip_csv_bytes([row1, row2])
        lastupdate = (
            "12345 abc http://data.gdeltproject.org/gdeltv2/20261207130000.export.CSV.zip\n"
            "23456 def http://data.gdeltproject.org/gdeltv2/20261207130000.mentions.CSV.zip\n"
            "34567 ghi http://data.gdeltproject.org/gdeltv2/20261207130000.gkg.csv.zip\n"
        )
        async with httpx.AsyncClient(transport=_mock_transport(lastupdate, zip_bytes)) as client:
            adapter = GDELTGKGAdapter(client=client)
            records = await adapter.fetch()

        assert len(records) == 2
        assert records[0]["GKGRECORDID"] == "20261207130000-101"
        assert records[1]["GKGRECORDID"] == "20261207130000-102"
        for rec in records:
            assert "Quotations" not in rec
            assert "Persons" not in rec
            assert "V2Persons" not in rec
            assert "AllNames" not in rec

    async def test_fetch_respects_max_records(self) -> None:
        rows = [_build_gkg_row(gkg_record_id=f"20261207130000-{i}") for i in range(5)]
        zip_bytes = _zip_csv_bytes(rows)
        lastupdate = "34567 ghi http://data.gdeltproject.org/gdeltv2/20261207130000.gkg.csv.zip\n"
        async with httpx.AsyncClient(transport=_mock_transport(lastupdate, zip_bytes)) as client:
            adapter = GDELTGKGAdapter(client=client, max_records=2)
            records = await adapter.fetch()

        assert len(records) == 2

    async def test_fetch_raises_adapter_error_on_http_failure(self) -> None:
        async with httpx.AsyncClient(
            transport=_mock_transport("", lastupdate_status=503)
        ) as client:
            adapter = GDELTGKGAdapter(client=client)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()
        assert exc_info.value.status_code == 503

    async def test_fetch_raises_adapter_error_when_gkg_url_missing(self) -> None:
        lastupdate = "12345 abc http://data.gdeltproject.org/gdeltv2/20261207130000.export.CSV.zip\n"
        async with httpx.AsyncClient(transport=_mock_transport(lastupdate)) as client:
            adapter = GDELTGKGAdapter(client=client)
            with pytest.raises(AdapterError, match="gkg.csv.zip"):
                await adapter.fetch()

    async def test_fetch_raises_adapter_error_on_corrupt_zip(self) -> None:
        lastupdate = "34567 ghi http://data.gdeltproject.org/gdeltv2/20261207130000.gkg.csv.zip\n"
        async with httpx.AsyncClient(
            transport=_mock_transport(lastupdate, b"not-a-zip")
        ) as client:
            adapter = GDELTGKGAdapter(client=client)
            with pytest.raises(AdapterError, match="zip"):
                await adapter.fetch()


@pytest.mark.unit
class TestGDELTGKGNormalise:
    """Verify normalise() produces compliant UnifiedEvents without article text or PII."""

    def test_normalise_valid_gkg_record(self) -> None:
        adapter = GDELTGKGAdapter()
        raw: RawEvent = {
            "GKGRECORDID": "20261207130000-101",
            "DATE": "20261207130000",
            "SourceCommonName": "reuters.com",
            "DocumentIdentifier": "https://www.reuters.com/technology/cyber-101",
            "V2Themes": "CYBER_ATTACK,10;WB_1406_HEALTHCARE,40;CYBER_ATTACK,95;RANSOMWARE,120",
            "V2Locations": "1#United States#US#US##38.9072#-77.0369#US#10",
            "V2Organizations": "ConnectWise,20;ALPHV,50",
            "V2Tone": "-6.4,1.2,7.6,8.8,12.5,0.4,350",
        }

        event = adapter.normalise(raw)

        assert event.source == "gdelt_gkg"
        assert event.domain == Domain.INFO_OPS
        assert event.source_grade == SourceGrade.B
        assert event.event_type == "gkg_narrative"
        assert event.url == "https://www.reuters.com/technology/cyber-101"
        assert event.metadata.external_id == "20261207130000-101"
        assert event.metadata.themes == ["CYBER_ATTACK", "WB_1406_HEALTHCARE", "RANSOMWARE"]
        assert isinstance(event.metadata.tone, float)
        assert event.metadata.tone == pytest.approx(-6.4)
        assert event.metadata.country_code == "US"
        assert len(event.summary) > 0
        assert len(event.summary) <= 500
        assert event.timestamp == datetime(2026, 12, 7, 13, 0, 0, tzinfo=UTC)
        assert event.location is not None
        assert event.location.lat == pytest.approx(38.9072)
        assert event.location.lon == pytest.approx(-77.0369)
        assert event.location.country_code == "US"

        entity_values = {(e.type, e.value) for e in event.entities}
        assert ("country", "US") in entity_values
        assert ("org", "ConnectWise") in entity_values

    def test_normalise_strips_article_text_and_pii(self) -> None:
        """Given a GKG record with article text, only themes + tone + summary are stored."""
        adapter = GDELTGKGAdapter()
        secret_article = "COPYRIGHTED FULL ARTICLE BODY DO NOT STORE THIS TEXT " * 20
        raw: RawEvent = {
            "GKGRECORDID": "20261207181000-202",
            "DATE": "20261207181000",
            "SourceCommonName": "example-news.org",
            "DocumentIdentifier": "https://example-news.org/story",
            "V2Themes": "DISINFORMATION,10;ENERGY_INFRASTRUCTURE,40",
            "V2Tone": "-7.8,0.5,8.3,8.8,10.0,0.2,400",
            "article_text": secret_article,
            "text": secret_article,
            "body": secret_article,
            "content": secret_article,
            "Quotations": secret_article,
            "Persons": "John Doe;Jane Smith",
            "V2Persons": "John Doe,10;Jane Smith,20",
            "AllNames": "John Doe,10",
        }

        event = adapter.normalise(raw)

        assert len(event.summary) <= 500
        assert "COPYRIGHTED FULL ARTICLE BODY" not in event.summary
        assert "COPYRIGHTED FULL ARTICLE BODY" not in event.title
        for forbidden_key in (
            "article_text",
            "text",
            "body",
            "content",
            "Quotations",
            "Persons",
            "V2Persons",
            "AllNames",
        ):
            assert forbidden_key not in event.raw_data
        assert all(e.type != "person" for e in event.entities)
        assert "John Doe" not in str(event.entities)

    def test_normalise_truncates_summary_to_500_chars(self) -> None:
        adapter = GDELTGKGAdapter()
        many_themes = ";".join(f"VERY_LONG_THEME_NAME_NUMBER_{i},{i * 10}" for i in range(40))
        raw: RawEvent = {
            "GKGRECORDID": "20261207190000-303",
            "DATE": "20261207190000",
            "SourceCommonName": "longsource.example.com",
            "V2Themes": many_themes,
            "V2Tone": "1.5,3.0,1.5,4.5,5.0,0.1,200",
        }

        event = adapter.normalise(raw)

        assert 1 <= len(event.summary) <= 500

    def test_normalise_handles_missing_location_and_non_http_url(self) -> None:
        adapter = GDELTGKGAdapter()
        raw: RawEvent = {
            "GKGRECORDID": "20261207190000-304",
            "DATE": "20261207190000",
            "SourceCommonName": "offline-citation",
            "DocumentIdentifier": "DOI:10.1000/xyz123",
            "V2Themes": "CYBER_ATTACK,5",
            "V2Tone": "0.0,0.0,0.0,0.0,0.0,0.0,100",
        }

        event = adapter.normalise(raw)

        assert event.location is None
        assert event.url is None

    def test_normalise_rejects_missing_record_id(self) -> None:
        adapter = GDELTGKGAdapter()
        with pytest.raises(ValueError, match="GKGRECORDID"):
            adapter.normalise({"DATE": "20261207190000", "V2Tone": "0.0"})


@pytest.mark.unit
class TestGDELTGKGRunLifecycle:
    """Verify end-to-end BaseAdapter.run() with GDELTGKGAdapter."""

    async def test_run_publishes_deduplicated_events(self) -> None:
        row1 = _build_gkg_row(gkg_record_id="20261207130000-101")
        row_dup = _build_gkg_row(gkg_record_id="20261207130000-101")
        zip_bytes = _zip_csv_bytes([row1, row_dup])
        lastupdate = "34567 ghi http://data.gdeltproject.org/gdeltv2/20261207130000.gkg.csv.zip\n"

        bus = DummyBus()
        async with httpx.AsyncClient(transport=_mock_transport(lastupdate, zip_bytes)) as client:
            adapter = GDELTGKGAdapter(client=client)
            published = await adapter.run(bus)

        assert len(published) == 1
        assert len(bus.published) == 1
        assert bus.published[0].freshness.status == "live"
        assert adapter.last_success is not None
        assert adapter.consecutive_failures == 0
