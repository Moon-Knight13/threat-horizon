"""Live integration test for GDELT GKG adapter (Story 2.4, FR-14)."""

from __future__ import annotations

import os

import pytest

from threat_horizon.adapters.info_ops.gdelt_gkg import GDELTGKGAdapter
from threat_horizon.models.enums import Domain, SourceGrade


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("THREAT_HORIZON_LIVE_TESTS"),
    reason="Live network tests require THREAT_HORIZON_LIVE_TESTS=1",
)
async def test_gdelt_gkg_live_fetch_and_normalise() -> None:
    """Fetch real GDELT GKG records and verify UnifiedEvent normalisation."""
    adapter = GDELTGKGAdapter(max_records=5)
    raw_records = await adapter.fetch()

    assert len(raw_records) >= 1
    events = [adapter.normalise(rec) for rec in raw_records]
    for event in events:
        assert event.domain == Domain.INFO_OPS
        assert event.source_grade == SourceGrade.B
        assert len(event.summary) <= 500
        assert isinstance(event.metadata.tone, float)
