"""Unit tests for broadened multi-domain live data sources (Issue #94)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from threat_horizon.adapters.base import BaseAdapter, RawEvent
from threat_horizon.adapters.cisa_kev import CISAKEVAdapter
from threat_horizon.adapters.government.cert_rss import ALL_GOV_FEEDS, DEFAULT_CERT_FEEDS
from threat_horizon.adapters.registry import get_all_adapters, run_all_adapters
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import EventFreshness, UnifiedEvent


class DummyBus:
    """In-memory EventPublisher for testing."""

    def __init__(self) -> None:
        self.published: list[UnifiedEvent] = []

    async def publish(self, event: UnifiedEvent) -> None:
        self.published.append(event)


class DomainStubAdapter(BaseAdapter):
    """Stub adapter emitting one event for a specified domain."""

    def __init__(self, name: str, domain: Domain, grade: SourceGrade) -> None:
        super().__init__(
            name=name,
            domain=domain,
            grade=grade,
            poll_interval=timedelta(minutes=15),
        )

    async def fetch(self) -> list[RawEvent]:
        return [{"id": f"{self.name}-1", "title": f"Event from {self.name}"}]

    def normalise(self, raw: RawEvent) -> UnifiedEvent:
        now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        return UnifiedEvent(
            id=str(raw["id"]),
            source=self.name,
            source_grade=self.grade,
            domain=self.domain,
            event_type="TEST",
            title=str(raw["title"]),
            summary="Multi-domain test event",
            timestamp=now,
            ingested_at=now,
            freshness=EventFreshness(
                fetched_at=now,
                source_lag=timedelta(0),
                status="live",
                next_poll=now + self.poll_interval,
            ),
        )


@pytest.mark.unit
class TestBroadenedLiveSources:
    """Verify balanced multi-domain adapter configuration and KEV recency cap."""

    async def test_kev_adapter_sorts_newest_first_and_respects_max_records(self) -> None:
        catalog: dict[str, Any] = {
            "vulnerabilities": [
                {"cveID": "CVE-2021-0001", "dateAdded": "2021-11-03"},
                {"cveID": "CVE-2026-9999", "dateAdded": "2026-12-01"},
                {"cveID": "CVE-2024-1709", "dateAdded": "2024-02-22"},
            ]
        }

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                content=json.dumps(catalog).encode("utf-8"),
                headers={"content-type": "application/json"},
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = CISAKEVAdapter(client=client, max_records=2)
            records = await adapter.fetch()

        assert [r["cveID"] for r in records] == ["CVE-2026-9999", "CVE-2024-1709"]

    def test_all_gov_feeds_extends_default_cert_feeds_with_defence_sources(self) -> None:
        assert len(ALL_GOV_FEEDS) > len(DEFAULT_CERT_FEEDS)
        feed_ids = {f.cert_id for f in ALL_GOV_FEEDS}
        assert {"cisa", "ncsc", "acsc", "anssi", "bsi"}.issubset(feed_ids)
        assert len(feed_ids) >= 7

    def test_get_all_adapters_balances_cyber_and_non_cyber_limits(self) -> None:
        adapters = get_all_adapters()
        by_name = {a.name: a for a in adapters}

        assert set(by_name) == {
            "nvd",
            "cisa_kev",
            "gdelt_events",
            "gdelt_gkg",
            "hackernews",
            "hn_whos_hiring",
            "arbeitnow",
            "gov_cert",
        }
        # Cyber adapters are bounded so they do not drown out geopolitical/info_ops/gov.
        assert getattr(by_name["cisa_kev"], "_max_records", None) == 100
        assert getattr(by_name["nvd"], "_results_per_page", None) == 100
        assert getattr(by_name["gdelt_events"], "_max_events", None) == 150
        assert getattr(by_name["gdelt_gkg"], "_max_records", None) == 150
        assert len(getattr(by_name["gov_cert"], "feeds", ())) == len(ALL_GOV_FEEDS)

    async def test_batch_run_result_reports_multi_domain_counts(self) -> None:
        bus = DummyBus()
        stubs = [
            DomainStubAdapter("nvd", Domain.CYBER, SourceGrade.A),
            DomainStubAdapter("gdelt_events", Domain.GEOPOLITICAL, SourceGrade.B),
            DomainStubAdapter("gdelt_gkg", Domain.INFO_OPS, SourceGrade.B),
            DomainStubAdapter("gov_cert", Domain.GOVERNMENT, SourceGrade.A),
        ]

        result = await run_all_adapters(bus, adapters=stubs)

        assert len(result.domain_counts) == 4
        assert result.domain_counts == {
            "cyber": 1,
            "geopolitical": 1,
            "info_ops": 1,
            "government": 1,
        }
