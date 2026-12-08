"""Unit tests for GDELTEventsAdapter (Story 2.3, FR-13)."""

from __future__ import annotations

import io
import logging
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from threat_horizon.adapters.base import AdapterError, BaseAdapter
from threat_horizon.adapters.geopolitical.gdelt_events import (
    GDELT_LASTUPDATE_URL,
    GDELTEventsAdapter,
)
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


def _make_gdelt_row(
    *,
    global_event_id: str = "1149002101",
    sqldate: str = "20261207",
    actor1_code: str = "UKR",
    actor1_name: str = "UKRAINE",
    actor1_country: str = "UKR",
    actor2_code: str = "EUR",
    actor2_name: str = "EUROPE",
    actor2_country: str = "EUR",
    event_code: str = "042",
    goldstein_scale: str = "7.0",
    avg_tone: str = "2.5",
    action_geo_fullname: str = "Kyiv, Ukraine",
    action_geo_country: str = "UP",
    action_geo_lat: str = "50.4501",
    action_geo_long: str = "30.5234",
    date_added: str = "20261207101500",
    source_url: str = "https://www.entsoe.eu/news/grid-synchronisation-update/",
) -> str:
    """Build a valid 61-column tab-separated GDELT 2.0 Events CSV row."""
    cols = [""] * 61
    cols[0] = global_event_id
    cols[1] = sqldate
    cols[2] = sqldate[:6]
    cols[3] = sqldate[:4]
    cols[5] = actor1_code
    cols[6] = actor1_name
    cols[7] = actor1_country
    cols[15] = actor2_code
    cols[16] = actor2_name
    cols[17] = actor2_country
    cols[26] = event_code
    cols[27] = event_code[:2]
    cols[28] = event_code[:2]
    cols[30] = goldstein_scale
    cols[34] = avg_tone
    cols[52] = action_geo_fullname
    cols[53] = action_geo_country
    cols[56] = action_geo_lat
    cols[57] = action_geo_long
    cols[59] = date_added
    cols[60] = source_url
    return "\t".join(cols)


def _zip_csv_bytes(csv_text: str, filename: str = "20261207101500.export.CSV") -> bytes:
    """Compress CSV text into an in-memory zip archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, csv_text.encode("utf-8"))
    return buf.getvalue()


class DummyBus:
    """In-memory EventPublisher for testing adapter.run()."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


def _mock_transport(
    lastupdate_text: str,
    zip_bytes: bytes,
    *,
    lastupdate_status: int = 200,
    zip_status: int = 200,
) -> httpx.MockTransport:
    """Create an httpx.MockTransport serving lastupdate.txt and export.CSV.zip."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == GDELT_LASTUPDATE_URL:
            return httpx.Response(lastupdate_status, text=lastupdate_text)
        if url.endswith(".export.CSV.zip"):
            return httpx.Response(zip_status, content=zip_bytes)
        return httpx.Response(404, text="Not Found")

    return httpx.MockTransport(handler)


SAMPLE_LASTUPDATE = (
    "12345 abcdef0123456789 http://data.gdeltproject.org/gdeltv2/20261207101500.export.CSV.zip\n"
    "23456 abcdef0123456789 http://data.gdeltproject.org/gdeltv2/20261207101500.mentions.CSV.zip\n"
    "34567 abcdef0123456789 http://data.gdeltproject.org/gdeltv2/20261207101500.gkg.csv.zip\n"
)


class TestGDELTEventsAdapterMetadata:
    def test_inherits_base_adapter_with_expected_defaults(self) -> None:
        adapter = GDELTEventsAdapter()
        assert isinstance(adapter, BaseAdapter)
        assert adapter.name == "gdelt_events"
        assert adapter.domain == Domain.GEOPOLITICAL
        assert adapter.grade == SourceGrade.B
        assert adapter.poll_interval == timedelta(minutes=15)
        assert adapter._known_lag == timedelta(minutes=15)


class TestGDELTEventsFetchAndNormalise:
    async def test_fetch_parses_zip_csv_and_run_publishes_valid_events(self) -> None:
        csv_text = "\n".join(
            [
                _make_gdelt_row(
                    global_event_id="1149002101",
                    event_code="042",
                    goldstein_scale="7.0",
                    action_geo_country="UP",
                    actor1_country="UKR",
                    actor2_country="GBR",
                ),
                _make_gdelt_row(
                    global_event_id="1149002103",
                    event_code="190",
                    goldstein_scale="-8.0",
                    avg_tone="-6.2",
                    action_geo_country="UP",
                    action_geo_fullname="Kharkiv, Ukraine",
                    action_geo_lat="49.9935",
                    action_geo_long="36.2304",
                    actor1_country="RUS",
                    actor2_country="UKR",
                ),
            ]
        )
        transport = _mock_transport(SAMPLE_LASTUPDATE, _zip_csv_bytes(csv_text))
        async with httpx.AsyncClient(transport=transport) as client:
            adapter = GDELTEventsAdapter(client=client)
            bus = DummyBus()
            events = await adapter.run(bus)

        assert len(events) == 2
        assert len(bus.published) == 2

        first = events[0]
        assert first.domain == Domain.GEOPOLITICAL
        assert first.source_grade == SourceGrade.B
        assert first.source == "gdelt_events"
        assert first.event_type == "gdelt_event"
        assert first.metadata.goldstein_scale == pytest.approx(7.0)
        assert first.metadata.cameo_code == "042"
        assert first.metadata.country_code == "UP"
        assert first.metadata.external_id == "1149002101"
        assert first.freshness.source_lag == timedelta(minutes=15)
        assert first.freshness.status == "live"
        assert first.location is not None
        assert first.location.lat == pytest.approx(50.4501)
        assert first.location.lon == pytest.approx(30.5234)

        country_entities = [e.value for e in first.entities if e.type == "country"]
        assert "UP" in country_entities
        assert "UKR" in country_entities
        assert "GBR" in country_entities

        second = events[1]
        assert second.metadata.goldstein_scale == pytest.approx(-8.0)
        assert second.metadata.cameo_code == "190"
        assert second.metadata.tone == pytest.approx(-6.2)

    async def test_malformed_csv_rows_are_skipped_with_warning_log(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        bad_short_row = "1149009999\t20261207\tnot_enough_columns"
        bad_goldstein_row = _make_gdelt_row(
            global_event_id="1149009998",
            goldstein_scale="not_a_float",
        )
        good_row = _make_gdelt_row(global_event_id="1149002101")
        csv_text = "\n".join([bad_short_row, bad_goldstein_row, good_row])

        transport = _mock_transport(SAMPLE_LASTUPDATE, _zip_csv_bytes(csv_text))
        with caplog.at_level(logging.WARNING):
            async with httpx.AsyncClient(transport=transport) as client:
                adapter = GDELTEventsAdapter(client=client)
                raw_events = await adapter.fetch()

        assert len(raw_events) == 1
        assert raw_events[0]["GLOBALEVENTID"] == "1149002101"
        assert any("skipping malformed" in rec.message.lower() for rec in caplog.records)

    def test_normalise_sets_15_min_source_lag_and_truncates_summary(self) -> None:
        adapter = GDELTEventsAdapter()
        raw: dict[str, Any] = {
            "GLOBALEVENTID": "1149002101",
            "SQLDATE": "20261207",
            "DATEADDED": "20261207101500",
            "Actor1Code": "UKR",
            "Actor1Name": "A" * 300,
            "Actor1CountryCode": "UKR",
            "Actor2Code": "RUS",
            "Actor2Name": "B" * 300,
            "Actor2CountryCode": "RUS",
            "EventCode": "190",
            "GoldsteinScale": "-9.5",
            "AvgTone": "-4.1",
            "ActionGeo_FullName": "C" * 300,
            "ActionGeo_CountryCode": "UP",
            "ActionGeo_Lat": "50.45",
            "ActionGeo_Long": "30.52",
            "SOURCEURL": "",
        }
        event = adapter.normalise(raw)
        assert isinstance(event, UnifiedEvent)
        assert event.freshness.source_lag == timedelta(minutes=15)
        assert len(event.summary) <= 500
        assert event.url is None
        assert event.timestamp == datetime(2026, 12, 7, 10, 15, 0, tzinfo=UTC)

    def test_normalise_raises_on_missing_required_fields(self) -> None:
        adapter = GDELTEventsAdapter()
        with pytest.raises(ValueError, match="Missing required GDELT field"):
            adapter.normalise({"GLOBALEVENTID": "123"})

    async def test_fetch_raises_adapter_error_on_http_failure(self) -> None:
        transport = _mock_transport(
            SAMPLE_LASTUPDATE,
            b"",
            lastupdate_status=503,
        )
        async with httpx.AsyncClient(transport=transport) as client:
            adapter = GDELTEventsAdapter(client=client)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()
        assert exc_info.value.status_code == 503
        assert exc_info.value.retryable is True

    async def test_fetch_raises_adapter_error_when_export_url_missing(self) -> None:
        transport = _mock_transport("12345 abc http://example.com/only_gkg.gkg.csv.zip\n", b"")
        async with httpx.AsyncClient(transport=transport) as client:
            adapter = GDELTEventsAdapter(client=client)
            with pytest.raises(AdapterError, match="export.CSV.zip"):
                await adapter.fetch()

    async def test_fetch_raises_adapter_error_on_corrupt_zip(self) -> None:
        transport = _mock_transport(SAMPLE_LASTUPDATE, b"not-a-valid-zip")
        async with httpx.AsyncClient(transport=transport) as client:
            adapter = GDELTEventsAdapter(client=client)
            with pytest.raises(AdapterError, match="zip"):
                await adapter.fetch()
