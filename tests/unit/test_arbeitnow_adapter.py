"""Unit tests for Arbeitnow REST API adapter (Story 2.7, FR-17)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from threat_horizon.adapters.base import AdapterError, RawEvent
from threat_horizon.adapters.career.arbeitnow import ArbeitnowAdapter
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


class DummyBus:
    """In-memory EventPublisher for testing adapter.run()."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


def _sample_posting(
    slug: str = "senior-incident-response-engineer-healthcare-001",
    company_name: str = "MedShield Health Systems",
    title: str = "Senior Incident Response Engineer — Healthcare SOC",
    description: str = "<p>Seeking ransomware <b>incident response</b> and Python skills.</p>",
    remote: bool = True,
    url: str = "https://www.arbeitnow.com/jobs/companies/medshield/ir-engineer",
    tags: list[str] | None = None,
    job_types: list[str] | None = None,
    location: str = "London, GB",
    created_at: int = 1796734855,
) -> dict[str, Any]:
    return {
        "slug": slug,
        "company_name": company_name,
        "title": title,
        "description": description,
        "remote": remote,
        "url": url,
        "tags": tags if tags is not None else ["Incident Response", "Python", "Linux"],
        "job_types": job_types if job_types is not None else ["full-time"],
        "location": location,
        "created_at": created_at,
    }


def _mock_transport(
    payload: Any = None,
    *,
    status_code: int = 200,
    raw_text: str | None = None,
    raise_connect_error: bool = False,
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if raise_connect_error:
            raise httpx.ConnectError("Connection refused", request=request)
        if raw_text is not None:
            return httpx.Response(status_code, text=raw_text)
        return httpx.Response(status_code, json=payload)

    return httpx.MockTransport(handler)


@pytest.mark.unit
class TestArbeitnowAdapterMetadata:
    """Verify ArbeitnowAdapter class attributes and BaseAdapter contract."""

    def test_adapter_defaults(self) -> None:
        adapter = ArbeitnowAdapter()
        assert adapter.name == "arbeitnow"
        assert adapter.domain == Domain.CAREER
        assert adapter.grade == SourceGrade.B
        assert adapter.poll_interval == timedelta(hours=1)


@pytest.mark.unit
class TestArbeitnowFetch:
    """Verify fetch() handles valid payloads, limits, and error conditions."""

    async def test_fetch_returns_postings_from_data_list(self) -> None:
        payload = {"data": [_sample_posting(), _sample_posting(slug="second-job-002")]}
        async with httpx.AsyncClient(transport=_mock_transport(payload)) as client:
            adapter = ArbeitnowAdapter(client=client)
            records = await adapter.fetch()

        assert len(records) == 2
        assert records[0]["slug"] == "senior-incident-response-engineer-healthcare-001"
        assert records[1]["slug"] == "second-job-002"

    async def test_fetch_respects_max_records(self) -> None:
        payload = {"data": [_sample_posting(slug=f"job-{i}") for i in range(5)]}
        async with httpx.AsyncClient(transport=_mock_transport(payload)) as client:
            adapter = ArbeitnowAdapter(client=client, max_records=2)
            records = await adapter.fetch()

        assert len(records) == 2

    async def test_fetch_raises_adapter_error_on_http_500(self) -> None:
        async with httpx.AsyncClient(
            transport=_mock_transport({"error": "down"}, status_code=503)
        ) as client:
            adapter = ArbeitnowAdapter(client=client)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()
        assert exc_info.value.status_code == 503

    async def test_fetch_raises_adapter_error_on_unexpected_schema(self) -> None:
        async with httpx.AsyncClient(
            transport=_mock_transport({"unexpected": "shape"})
        ) as client:
            adapter = ArbeitnowAdapter(client=client)
            with pytest.raises(AdapterError, match="schema"):
                await adapter.fetch()

    async def test_fetch_raises_adapter_error_on_invalid_json(self) -> None:
        async with httpx.AsyncClient(
            transport=_mock_transport(raw_text="not-json{{{")
        ) as client:
            adapter = ArbeitnowAdapter(client=client)
            with pytest.raises(AdapterError, match="JSON"):
                await adapter.fetch()


@pytest.mark.unit
class TestArbeitnowNormalise:
    """Verify normalise() produces valid career UnifiedEvents."""

    def test_normalise_valid_posting(self) -> None:
        adapter = ArbeitnowAdapter()
        raw: RawEvent = _sample_posting()

        event = adapter.normalise(raw)

        assert event.source == "arbeitnow"
        assert event.domain == Domain.CAREER
        assert event.source_grade == SourceGrade.B
        assert event.event_type == "job_posting"
        assert event.title == "Senior Incident Response Engineer — Healthcare SOC"
        assert event.url == "https://www.arbeitnow.com/jobs/companies/medshield/ir-engineer"
        assert event.metadata.external_id == "senior-incident-response-engineer-healthcare-001"
        assert event.metadata.skills == ["incident response", "python", "linux"]
        assert event.metadata.sector == "healthcare"
        assert event.metadata.company == "MedShield Health Systems"
        assert event.metadata.role == "Senior Incident Response Engineer — Healthcare SOC"
        assert "<p>" not in event.summary
        assert "<b>" not in event.summary
        assert 1 <= len(event.summary) <= 500
        assert event.timestamp == datetime.fromtimestamp(1796734855, tz=UTC)

        entity_pairs = {(e.type, e.value) for e in event.entities}
        assert ("org", "MedShield Health Systems") in entity_pairs
        assert ("sector", "healthcare") in entity_pairs
        assert ("technology", "python") in entity_pairs

    def test_normalise_falls_back_to_general_sector_and_truncates_summary(self) -> None:
        adapter = ArbeitnowAdapter()
        long_desc = "<p>" + ("Detailed job description text. " * 40) + "</p>"
        raw: RawEvent = _sample_posting(
            slug="office-coordinator-003",
            title="Office Coordinator",
            description=long_desc,
            tags=["Scheduling", "Operations"],
        )

        event = adapter.normalise(raw)

        assert event.metadata.sector == "general"
        assert event.metadata.skills == ["scheduling", "operations"]
        assert 1 <= len(event.summary) <= 500

    def test_normalise_rejects_missing_slug_or_title(self) -> None:
        adapter = ArbeitnowAdapter()
        with pytest.raises(ValueError, match="slug"):
            adapter.normalise({"title": "Engineer"})
        with pytest.raises(ValueError, match="title"):
            adapter.normalise({"slug": "abc-123"})


@pytest.mark.unit
class TestArbeitnowRunLifecycle:
    """Verify BaseAdapter.run() error isolation and publishing."""

    async def test_run_publishes_deduplicated_events(self) -> None:
        payload = {
            "data": [
                _sample_posting(slug="job-1"),
                _sample_posting(slug="job-1"),
            ]
        }
        bus = DummyBus()
        async with httpx.AsyncClient(transport=_mock_transport(payload)) as client:
            adapter = ArbeitnowAdapter(client=client)
            published = await adapter.run(bus)

        assert len(published) == 1
        assert len(bus.published) == 1
        assert adapter.last_success is not None

    async def test_run_logs_error_and_returns_empty_on_unreachable_endpoint(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        bus = DummyBus()
        with caplog.at_level(logging.ERROR):
            async with httpx.AsyncClient(
                transport=_mock_transport(raise_connect_error=True)
            ) as client:
                adapter = ArbeitnowAdapter(client=client)
                published = await adapter.run(bus)

        assert published == []
        assert bus.published == []
        assert adapter.consecutive_failures == 1
        assert any("arbeitnow" in rec.message for rec in caplog.records)
