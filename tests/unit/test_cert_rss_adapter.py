"""Unit tests for GovCERTAdapter (Story 2.8, FR-18)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

import httpx
import pytest

from threat_horizon.adapters.government.cert_rss import (
    DEFAULT_CERT_FEEDS,
    CERTFeedConfig,
    GovCERTAdapter,
)
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


class DummyBus:
    """In-memory EventPublisher for testing adapter.run()."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


def _rss_xml(cert_name: str, items: list[tuple[str, str, str, str]]) -> str:
    """Build a minimal valid RSS 2.0 XML document."""
    item_xml = "\n".join(
        f"""
        <item>
          <guid>{guid}</guid>
          <title>{title}</title>
          <link>{link}</link>
          <description>{desc}</description>
          <pubDate>Mon, 08 Dec 2026 10:00:00 GMT</pubDate>
        </item>
        """
        for guid, title, link, desc in items
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>{cert_name} Advisories</title>
    <link>https://example.gov/advisories</link>
    <description>{cert_name} security feed</description>
    {item_xml}
  </channel>
</rss>
"""


def _atom_xml(cert_name: str, entries: list[tuple[str, str, str, str]]) -> str:
    """Build a minimal valid Atom 1.0 XML document."""
    entry_xml = "\n".join(
        f"""
        <entry>
          <id>{eid}</id>
          <title>{title}</title>
          <link href="{link}" />
          <summary>{desc}</summary>
          <updated>2026-12-08T10:00:00Z</updated>
        </entry>
        """
        for eid, title, link, desc in entries
    )
    return f"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>{cert_name}</title>
  {entry_xml}
</feed>
"""


@pytest.mark.unit
def test_default_feeds_include_all_five_national_certs() -> None:
    """Default configuration includes CISA, NCSC, ACSC, ANSSI, and BSI."""
    cert_ids = {f.cert_id for f in DEFAULT_CERT_FEEDS}
    assert cert_ids == {"cisa", "ncsc", "acsc", "anssi", "bsi"}
    countries = {f.country_code for f in DEFAULT_CERT_FEEDS}
    assert countries == {"US", "GB", "AU", "FR", "DE"}


@pytest.mark.unit
async def test_fetches_all_five_feeds_independently() -> None:
    """All 5 CERT feeds produce UnifiedEvents with government domain, grade A, and country."""
    feed_payloads = {
        "cisa": _rss_xml(
            "CISA",
            [("cisa-1", "CISA Advisory AA26-001", "https://cisa.gov/1", "<p>Critical RCE</p>")],
        ),
        "ncsc": _rss_xml(
            "NCSC",
            [("ncsc-1", "NCSC Alert UK-01", "https://ncsc.gov.uk/1", "Phishing campaign")],
        ),
        "acsc": _atom_xml(
            "ACSC",
            [("acsc-1", "ACSC Advisory AU-01", "https://cyber.gov.au/1", "VPN flaw")],
        ),
        "anssi": _rss_xml(
            "ANSSI",
            [("anssi-1", "CERTFR-2026-ALE-001", "https://cert.ssi.gouv.fr/1", "Kernel vuln")],
        ),
        "bsi": _rss_xml(
            "BSI",
            [("bsi-1", "BSI-CS-2026-001", "https://bsi.bund.de/1", "Firewall advisory")],
        ),
    }

    url_to_cert = {f.url: f.cert_id for f in DEFAULT_CERT_FEEDS}

    def handler(request: httpx.Request) -> httpx.Response:
        cert_id = url_to_cert[str(request.url)]
        return httpx.Response(200, text=feed_payloads[cert_id])

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    adapter = GovCERTAdapter(client=client)
    bus = DummyBus()

    events = await adapter.run(bus)
    await client.aclose()

    assert len(events) == 5
    assert len(bus.published) == 5

    found_countries: set[str] = set()
    for event in events:
        assert event.domain == Domain.GOVERNMENT
        assert event.source_grade == SourceGrade.A
        assert event.event_type == "advisory"
        country_entities = [e for e in event.entities if e.type == "country"]
        assert len(country_entities) == 1
        found_countries.add(country_entities[0].value)

    assert found_countries == {"US", "GB", "AU", "FR", "DE"}


@pytest.mark.unit
async def test_failed_feed_isolated_from_other_four(caplog: pytest.LogCaptureFixture) -> None:
    """If ANSSI returns 503, the other 4 feeds still return normally and error is logged."""
    url_to_feed = {f.url: f for f in DEFAULT_CERT_FEEDS}

    def handler(request: httpx.Request) -> httpx.Response:
        feed = url_to_feed[str(request.url)]
        if feed.cert_id == "anssi":
            return httpx.Response(503, text="Service Unavailable")
        return httpx.Response(
            200,
            text=_rss_xml(
                feed.name,
                [
                    (
                        f"{feed.cert_id}-1",
                        f"{feed.name} Advisory",
                        f"https://example.gov/{feed.cert_id}",
                        "Alert",
                    )
                ],
            ),
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    adapter = GovCERTAdapter(client=client)
    bus = DummyBus()

    with caplog.at_level(logging.ERROR):
        events = await adapter.run(bus)

    await client.aclose()

    assert len(events) == 4
    countries = {e.value for ev in events for e in ev.entities if e.type == "country"}
    assert countries == {"US", "GB", "AU", "DE"}
    assert "anssi" in adapter.feed_errors
    assert any("anssi" in rec.message.lower() for rec in caplog.records)


@pytest.mark.unit
async def test_network_timeout_isolated_per_feed(caplog: pytest.LogCaptureFixture) -> None:
    """A timeout on one feed does not crash or block the remaining feeds."""
    url_to_feed = {f.url: f for f in DEFAULT_CERT_FEEDS}

    def handler(request: httpx.Request) -> httpx.Response:
        feed = url_to_feed[str(request.url)]
        if feed.cert_id == "bsi":
            raise httpx.ReadTimeout("timed out")
        return httpx.Response(
            200,
            text=_rss_xml(
                feed.name,
                [
                    (
                        f"{feed.cert_id}-1",
                        f"{feed.name} Advisory",
                        f"https://example.gov/{feed.cert_id}",
                        "Alert",
                    )
                ],
            ),
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    adapter = GovCERTAdapter(client=client)
    bus = DummyBus()

    with caplog.at_level(logging.ERROR):
        events = await adapter.run(bus)

    await client.aclose()

    assert len(events) == 4
    assert "bsi" in adapter.feed_errors


@pytest.mark.unit
async def test_empty_feed_logs_zero_events_without_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A feed returning 0 entries logs '0 events' at INFO level, not an error."""
    feeds = [
        CERTFeedConfig(
            cert_id="cisa",
            name="CISA",
            country_code="US",
            url="https://example.gov/cisa.xml",
        )
    ]

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=_rss_xml("CISA", []))

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    adapter = GovCERTAdapter(feeds=feeds, client=client)
    bus = DummyBus()

    with caplog.at_level(logging.INFO):
        events = await adapter.run(bus)

    await client.aclose()

    assert events == []
    assert adapter.feed_errors == {}
    info_msgs = [r.message for r in caplog.records if r.levelno == logging.INFO]
    assert any("0 events" in msg for msg in info_msgs)
    error_msgs = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert error_msgs == []


@pytest.mark.unit
def test_normalise_truncates_long_html_summary() -> None:
    """HTML tags are stripped and summary is capped at 500 characters."""
    adapter = GovCERTAdapter()
    long_body = "<p>" + ("A" * 600) + "</p>"
    raw = {
        "cert_id": "cisa",
        "cert_name": "CISA",
        "country_code": "US",
        "entry_id": "cisa-long-1",
        "title": "Long Advisory",
        "summary": long_body,
        "link": "https://www.cisa.gov/advisory/1",
        "published_at": datetime(2026, 12, 8, 12, 0, tzinfo=UTC),
    }

    event = adapter.normalise(raw)
    assert len(event.summary) <= 500
    assert "<p>" not in event.summary
    assert event.domain == Domain.GOVERNMENT
    assert event.source_grade == SourceGrade.A
