"""Live integration test for NVDAdapter (Story 2.1, FR-11)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from threat_horizon.adapters.cyber.nvd import NVDAdapter
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


@pytest.mark.integration
async def test_nvd_live_fetch_and_normalise() -> None:
    """Verify live NVD API v2.0 returns records that normalise to UnifiedEvent."""
    adapter = NVDAdapter(lookback=timedelta(hours=24), results_per_page=10)
    raw_events = await adapter.fetch()

    assert isinstance(raw_events, list)
    for raw in raw_events[:5]:
        event = adapter.normalise(raw)
        assert isinstance(event, UnifiedEvent)
        assert event.domain == Domain.CYBER
        assert event.source_grade == SourceGrade.A
        assert any(entity.type == "cve" for entity in event.entities)
