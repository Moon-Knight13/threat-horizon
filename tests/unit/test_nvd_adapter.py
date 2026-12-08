"""Unit tests for NVDAdapter (Story 2.1, FR-11)."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

import httpx
import pytest

from threat_horizon.adapters.base import AdapterBudget, AdapterError
from threat_horizon.adapters.cyber.nvd import NVDAdapter
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


class DummyBus:
    """In-memory EventPublisher for adapter unit tests."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


def _sample_nvd_cve(
    cve_id: str = "CVE-2024-1709",
    description: str = (
        "Critical authentication bypass vulnerability in ConnectWise ScreenConnect "
        "23.9.7 and prior allows unauthenticated remote code execution."
    ),
    base_score: float = 10.0,
    last_modified: str = "2026-12-07T09:00:00.000",
) -> dict[str, Any]:
    return {
        "cve": {
            "id": cve_id,
            "sourceIdentifier": "cve@mitre.org",
            "published": "2024-02-20T01:15:08.000",
            "lastModified": last_modified,
            "vulnStatus": "Analyzed",
            "descriptions": [
                {"lang": "es", "value": "Descripcion en espanol"},
                {"lang": "en", "value": description},
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": base_score,
                            "baseSeverity": "CRITICAL",
                        },
                    }
                ]
            },
            "weaknesses": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "description": [{"lang": "en", "value": "CWE-288"}],
                }
            ],
        }
    }


def _make_mock_client(
    handler: Any,
) -> httpx.AsyncClient:
    transport = httpx.MockTransport(handler)
    return httpx.AsyncClient(transport=transport)


@pytest.mark.unit
class TestNVDAdapterFetchAndNormalise:
    """Acceptance criteria tests for NVD/CVE Adapter."""

    async def test_polls_with_last_modified_window_and_returns_valid_events(self) -> None:
        captured_params: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured_params.update(dict(request.url.params))
            return httpx.Response(
                200,
                json={
                    "resultsPerPage": 1,
                    "startIndex": 0,
                    "totalResults": 1,
                    "vulnerabilities": [_sample_nvd_cve()],
                },
            )

        async with _make_mock_client(handler) as client:
            adapter = NVDAdapter(client=client, poll_interval=timedelta(minutes=15))
            bus = DummyBus()
            events = await adapter.run(bus)

        assert "lastModStartDate" in captured_params
        assert "lastModEndDate" in captured_params
        assert len(events) == 1
        assert len(bus.published) == 1

        event = events[0]
        assert isinstance(event, UnifiedEvent)
        assert event.source == "nvd"
        assert event.domain == Domain.CYBER
        assert event.source_grade == SourceGrade.A
        assert event.event_type == "CVE"
        assert event.url == "https://nvd.nist.gov/vuln/detail/CVE-2024-1709"
        assert event.metadata.external_id == "CVE-2024-1709"
        assert event.metadata.cvss_score == 10.0
        assert any(e.type == "cve" and e.value == "CVE-2024-1709" for e in event.entities)
        assert event.timestamp.tzinfo is not None

    async def test_empty_response_logs_zero_events_and_returns_empty_list(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "resultsPerPage": 0,
                    "startIndex": 0,
                    "totalResults": 0,
                    "vulnerabilities": [],
                },
            )

        caplog.set_level(logging.INFO)
        async with _make_mock_client(handler) as client:
            adapter = NVDAdapter(client=client)
            bus = DummyBus()
            events = await adapter.run(bus)

        assert events == []
        assert bus.published == []
        assert adapter.consecutive_failures == 0
        assert adapter.last_success is not None
        assert any("0 events" in rec.message for rec in caplog.records)

    async def test_malformed_cve_dropped_with_log_valid_events_still_published(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        malformed_cve = {"cve": {"id": "", "descriptions": []}}
        valid_cve = _sample_nvd_cve(cve_id="CVE-2024-3400", base_score=9.8)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "resultsPerPage": 2,
                    "startIndex": 0,
                    "totalResults": 2,
                    "vulnerabilities": [malformed_cve, valid_cve],
                },
            )

        caplog.set_level(logging.WARNING)
        async with _make_mock_client(handler) as client:
            adapter = NVDAdapter(client=client)
            bus = DummyBus()
            events = await adapter.run(bus)

        assert len(events) == 1
        assert len(bus.published) == 1
        assert events[0].metadata.external_id == "CVE-2024-3400"
        assert any("dropping malformed event" in rec.message for rec in caplog.records)

    def test_summary_truncated_to_500_chars(self) -> None:
        long_desc = "A" * 650
        raw = _sample_nvd_cve(description=long_desc)
        adapter = NVDAdapter()
        event = adapter.normalise(raw)

        assert len(event.summary) <= 500
        assert event.summary.endswith("...")

    def test_cvss_v30_and_v2_fallbacks(self) -> None:
        raw_v30: dict[str, Any] = {
            "cve": {
                "id": "CVE-2020-0001",
                "published": "2020-01-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "Test v30 vulnerability."}],
                "metrics": {
                    "cvssMetricV30": [{"cvssData": {"baseScore": 7.5}}],
                },
            }
        }
        raw_v2: dict[str, Any] = {
            "cve": {
                "id": "CVE-2019-0002",
                "published": "2019-01-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "Test v2 vulnerability."}],
                "metrics": {
                    "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}],
                },
            }
        }
        adapter = NVDAdapter()
        assert adapter.normalise(raw_v30).metadata.cvss_score == 7.5
        assert adapter.normalise(raw_v2).metadata.cvss_score == 5.0


@pytest.mark.unit
class TestNVDAdapterErrorHandling:
    """HTTP error handling, rate limits, timeouts, and budget isolation."""

    async def test_http_429_triggers_backoff_and_returns_empty(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(429, text="rate limit exceeded")

        async with _make_mock_client(handler) as client:
            adapter = NVDAdapter(client=client, retry_delay=0.0)
            bus = DummyBus()
            events = await adapter.run(bus)

        assert events == []
        assert adapter.consecutive_failures == 1
        assert adapter.next_retry_delay == 30.0

    async def test_http_5xx_retries_once_then_succeeds(self) -> None:
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return httpx.Response(503, text="service unavailable")
            return httpx.Response(
                200,
                json={"vulnerabilities": [_sample_nvd_cve()]},
            )

        async with _make_mock_client(handler) as client:
            adapter = NVDAdapter(client=client, retry_delay=0.0)
            bus = DummyBus()
            events = await adapter.run(bus)

        assert attempts == 2
        assert len(events) == 1
        assert adapter.consecutive_failures == 0

    async def test_http_5xx_twice_raises_adapter_error_in_fetch(self) -> None:
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            return httpx.Response(502, text="bad gateway")

        async with _make_mock_client(handler) as client:
            adapter = NVDAdapter(client=client, retry_delay=0.0)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()

        assert attempts == 2
        assert exc_info.value.status_code == 502
        assert exc_info.value.retryable is True

    async def test_timeout_raises_retryable_adapter_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out", request=request)

        async with _make_mock_client(handler) as client:
            adapter = NVDAdapter(client=client, retry_delay=0.0)
            with pytest.raises(AdapterError) as exc_info:
                await adapter.fetch()

        assert exc_info.value.retryable is True

    async def test_invalid_json_payload_raises_adapter_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"not-json")

        async with _make_mock_client(handler) as client:
            adapter = NVDAdapter(client=client, retry_delay=0.0)
            with pytest.raises(AdapterError):
                await adapter.fetch()

    async def test_budget_exhaustion_prevents_http_call(self) -> None:
        called = False

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(200, json={"vulnerabilities": []})

        budget = AdapterBudget(daily_limit=1, used_today=1)
        async with _make_mock_client(handler) as client:
            adapter = NVDAdapter(client=client, budget=budget)
            bus = DummyBus()
            events = await adapter.run(bus)

        assert events == []
        assert called is False
