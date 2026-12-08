"""Live integration test for Arbeitnow REST API adapter (Story 2.7, FR-17)."""

from __future__ import annotations

import os

import pytest

from threat_horizon.adapters.career.arbeitnow import ArbeitnowAdapter
from threat_horizon.models.enums import Domain, SourceGrade


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("THREAT_HORIZON_LIVE_TESTS"),
    reason="Live network tests require THREAT_HORIZON_LIVE_TESTS=1",
)
async def test_arbeitnow_live_fetch_and_normalise() -> None:
    """Fetch real Arbeitnow job postings and verify UnifiedEvent normalisation."""
    adapter = ArbeitnowAdapter(max_records=5)
    raw_records = await adapter.fetch()

    assert len(raw_records) >= 1
    events = [adapter.normalise(rec) for rec in raw_records]
    for event in events:
        assert event.domain == Domain.CAREER
        assert event.source_grade == SourceGrade.B
        assert event.title
        assert event.metadata.sector is not None
        assert len(event.summary) <= 500
