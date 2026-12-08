"""Live integration test for HackerNewsAdapter (Story 2.5, FR-15)."""

from __future__ import annotations

import pytest

from threat_horizon.adapters.social.hackernews import HackerNewsAdapter
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import UnifiedEvent


@pytest.mark.integration
async def test_hackernews_live_fetch_and_normalise() -> None:
    """Verify live HN Firebase API returns stories that normalise cleanly."""
    adapter = HackerNewsAdapter(max_stories=5)
    raw_events = await adapter.fetch()

    assert len(raw_events) > 0
    for raw in raw_events:
        assert "by" not in raw
        event = adapter.normalise(raw)
        assert isinstance(event, UnifiedEvent)
        assert event.domain == Domain.SOCIAL
        assert event.source_grade == SourceGrade.C
        assert event.metadata.score is not None
        assert event.url is not None
