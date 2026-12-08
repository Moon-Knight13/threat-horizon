"""Live integration tests for GovCERTAdapter (opt-in via THREAT_HORIZON_LIVE_TESTS=1)."""

from __future__ import annotations

import os

import pytest

from threat_horizon.adapters.government.cert_rss import GovCERTAdapter
from threat_horizon.models.enums import Domain, SourceGrade


@pytest.mark.integration
@pytest.mark.skipif(
    os.getenv("THREAT_HORIZON_LIVE_TESTS") != "1",
    reason="Live CERT RSS tests require THREAT_HORIZON_LIVE_TESTS=1",
)
async def test_live_cert_rss_fetch() -> None:
    """Verify GovCERTAdapter can fetch and normalise live CERT feeds."""
    adapter = GovCERTAdapter()
    raw_events = await adapter.fetch()
    assert isinstance(raw_events, list)
    for raw in raw_events[:5]:
        event = adapter.normalise(raw)
        assert event.domain == Domain.GOVERNMENT
        assert event.source_grade == SourceGrade.A
