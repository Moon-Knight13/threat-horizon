"""Unit tests for CISAKEVAdapter (Story 2.2, FR-12)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from threat_horizon.adapters.base import AdapterError, RawEvent
from threat_horizon.adapters.cisa_kev import CISAKEVAdapter
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


class DummyBus:
    """In-memory EventPublisher implementation for unit testing."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


def _sample_kev_record(**overrides: Any) -> RawEvent:
    record: RawEvent = {
        "cveID": "CVE-2024-1709",
        "vendorProject": "ConnectWise",
        "product": "ScreenConnect",
        "vulnerabilityName": "ConnectWise ScreenConnect Authentication Bypass Vulnerability",
        "dateAdded": "2024-02-22",
        "shortDescription": (
            "ConnectWise ScreenConnect contains an authentication bypass vulnerability "
            "that allows an attacker to create an administrator account."
        ),
        "requiredAction": "Apply mitigations per vendor instructions or discontinue use.",
        "dueDate": "2024-02-29",
        "knownRansomwareCampaignUse": "Known",
        "notes": "https://www.connectwise.com/company/trust/security-bulletins",
    }
    record.update(overrides)
    return record


def _make_mock_client(
    status_code: int = 200,
    payload: Any = None,
    *,
    raise_exc: Exception | None = None,
) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if raise_exc is not None:
            raise raise_exc
        if isinstance(payload, str):
            return httpx.Response(status_code=status_code, text=payload)
        return httpx.Response(
            status_code=status_code,
            content=json.dumps(payload).encode("utf-8"),
            headers={"content-type": "application/json"},
        )

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.mark.unit
class TestCISAKEVAdapterConfig:
    """Verify CISAKEVAdapter metadata and defaults."""

    def test_default_attributes(self) -> None:
        adapter = CISAKEVAdapter()
        assert adapter.name == "cisa_kev"
        assert adapter.domain == Domain.CYBER
        assert adapter.grade == SourceGrade.A
        assert adapter.poll_interval == timedelta(minutes=5)


@pytest.mark.unit
class TestCISAKEVAdapterFetch:
    """Verify HTTP fetching and error handling with mocked transport."""

    async def test_fetch_returns_vulnerabilities_list(self) -> None:
        catalog = {
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": "2024.02.22",
            "count": 2,
            "vulnerabilities": [
                _sample_kev_record(cveID="CVE-2024-1709"),
                _sample_kev_record(cveID="CVE-2024-3400", vendorProject="Palo Alto Networks"),
            ],
        }
        async with _make_mock_client(200, catalog) as client:
            adapter = CISAKEVAdapter(client=client)
            records = await adapter.fetch()

        assert len(records) == 2
        assert records[0]["cveID"] == "CVE-2024-1709"
        assert records[1]["cveID"] == "CVE-2024-3400"

    async def test_fetch_empty_catalog_returns_empty_list(self) -> None:
        catalog = {"catalogVersion": "2024.02.22", "count": 0, "vulnerabilities": []}
        async with _make_mock_client(200, catalog) as client:
            adapter = CISAKEVAdapter(client=client)
            records = await adapter.fetch()

        assert records == []

    async def test_fetch_rate_limit_429_raises_retryable_adapter_error(self) -> None:
        async with _make_mock_client(429, {"error": "rate limited"}) as client:
            adapter = CISAKEVAdapter(client=client)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()

        assert exc_info.value.status_code == 429
        assert exc_info.value.retryable is True

    async def test_fetch_server_error_5xx_raises_retryable_adapter_error(self) -> None:
        async with _make_mock_client(503, {"error": "unavailable"}) as client:
            adapter = CISAKEVAdapter(client=client)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()

        assert exc_info.value.status_code == 503
        assert exc_info.value.retryable is True

    async def test_fetch_timeout_raises_retryable_adapter_error(self) -> None:
        timeout_exc = httpx.ReadTimeout("timed out")
        async with _make_mock_client(raise_exc=timeout_exc) as client:
            adapter = CISAKEVAdapter(client=client)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()

        assert exc_info.value.retryable is True

    async def test_fetch_invalid_json_raises_non_retryable_adapter_error(self) -> None:
        async with _make_mock_client(200, "not-valid-json") as client:
            adapter = CISAKEVAdapter(client=client)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()

        assert exc_info.value.retryable is False


@pytest.mark.unit
class TestCISAKEVAdapterNormalise:
    """Verify UnifiedEvent normalisation, entities, and metadata."""

    def test_normalise_valid_record(self) -> None:
        adapter = CISAKEVAdapter()
        raw = _sample_kev_record()

        event = adapter.normalise(raw)

        assert event.source == "cisa_kev"
        assert event.source_grade == SourceGrade.A
        assert event.domain == Domain.CYBER
        assert event.event_type == "KEV"
        assert "CVE-2024-1709" in event.title
        assert event.metadata.kev_listed is True
        assert event.metadata.external_id == "KEV-CVE-2024-1709"
        assert event.timestamp == datetime(2024, 2, 22, 0, 0, tzinfo=UTC)

        cve_entities = [e for e in event.entities if e.type == "cve"]
        assert len(cve_entities) == 1
        assert cve_entities[0].value == "CVE-2024-1709"

        org_entities = [e for e in event.entities if e.type == "org"]
        assert len(org_entities) == 1
        assert org_entities[0].value == "ConnectWise"

    def test_normalise_truncates_long_summary_to_500_chars(self) -> None:
        adapter = CISAKEVAdapter()
        raw = _sample_kev_record(shortDescription="A" * 650)

        event = adapter.normalise(raw)

        assert len(event.summary) == 500
        assert event.summary.endswith("...")

    def test_normalise_missing_cve_id_raises_value_error(self) -> None:
        adapter = CISAKEVAdapter()
        raw = _sample_kev_record(cveID="")

        with pytest.raises(ValueError, match="cveID"):
            adapter.normalise(raw)

    async def test_run_publishes_valid_events_and_skips_malformed(self) -> None:
        catalog = {
            "vulnerabilities": [
                _sample_kev_record(cveID="CVE-2024-1709"),
                {"vendorProject": "Broken"},  # missing cveID
                _sample_kev_record(cveID="CVE-2024-1709"),  # duplicate
            ]
        }
        bus = DummyBus()
        async with _make_mock_client(200, catalog) as client:
            adapter = CISAKEVAdapter(client=client)
            published = await adapter.run(bus)

        assert len(published) == 1
        assert len(bus.published) == 1
        assert bus.published[0].metadata.kev_listed is True
        assert bus.published[0].entities[0].value == "CVE-2024-1709"
        assert adapter.last_success is not None
        assert adapter.consecutive_failures == 0
