"""Unit tests for Map View component (Story 7.2, FR-30)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from threat_horizon.dashboard.components.map_view import (
    DOMAIN_COLORS,
    build_map_markers,
    build_pydeck_deck,
    get_domain_color,
    load_fixture_events,
    render_map,
)
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import EventFreshness, GeoPoint, UnifiedEvent

NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


def _make_event(
    event_id: str,
    *,
    domain: Domain = Domain.CYBER,
    location: GeoPoint | None = None,
) -> UnifiedEvent:
    return UnifiedEvent(
        id=event_id,
        source="test_adapter",
        source_grade=SourceGrade.B,
        domain=domain,
        event_type="advisory",
        title=f"Event {event_id}",
        summary=f"Summary for {event_id}.",
        location=location,
        timestamp=NOW,
        ingested_at=NOW,
        freshness=EventFreshness(
            fetched_at=NOW,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=NOW + timedelta(minutes=15),
        ),
    )


@dataclass
class FakeStreamlit:
    """Minimal Streamlit stub recording pydeck_chart and info calls."""

    charts: list[Any] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)

    def pydeck_chart(self, deck: Any, **kwargs: Any) -> None:
        self.charts.append(deck)

    def info(self, body: str) -> None:
        self.infos.append(body)


class TestDomainColorsAndMarkers:
    def test_every_domain_has_distinct_rgba_color(self) -> None:
        for domain in Domain:
            assert domain in DOMAIN_COLORS
            color = get_domain_color(domain)
            assert len(color) == 4
            assert all(0 <= c <= 255 for c in color)

        # Cyber is blue-dominant, geopolitical is orange/red-dominant
        cyber = get_domain_color(Domain.CYBER)
        geo = get_domain_color(Domain.GEOPOLITICAL)
        assert cyber[2] > cyber[0]
        assert geo[0] > geo[2]

    def test_build_map_markers_excludes_null_locations_without_crash(self) -> None:
        events = [
            _make_event(
                "evt-1",
                domain=Domain.CYBER,
                location=GeoPoint(lat=51.5074, lon=-0.1278, country_code="GB", label="London"),
            ),
            _make_event("evt-no-loc", domain=Domain.INFO_OPS, location=None),
            _make_event(
                "evt-2",
                domain=Domain.GEOPOLITICAL,
                location=GeoPoint(lat=50.4501, lon=30.5234, country_code="UA", label="Kyiv"),
            ),
        ]

        markers = build_map_markers(events)
        assert len(markers) == 2
        assert [m["event_id"] for m in markers] == ["evt-1", "evt-2"]
        assert markers[0]["color"] == get_domain_color(Domain.CYBER)
        assert markers[1]["color"] == get_domain_color(Domain.GEOPOLITICAL)
        assert markers[0]["lat"] == 51.5074
        assert markers[0]["lon"] == -0.1278


class TestRenderMap:
    def test_render_map_calls_pydeck_chart_for_geolocated_events(self) -> None:
        st = FakeStreamlit()
        events = [
            _make_event(
                "evt-1",
                domain=Domain.CYBER,
                location=GeoPoint(lat=38.9072, lon=-77.0369, country_code="US", label="DC"),
            ),
            _make_event("evt-2", domain=Domain.SOCIAL, location=None),
        ]

        markers = render_map(events, st_module=st)
        assert len(markers) == 1
        assert len(st.charts) == 1
        deck = build_pydeck_deck(markers)
        assert len(deck.layers) == 1

    def test_render_map_empty_events_shows_info_without_crash(self) -> None:
        st = FakeStreamlit()
        markers = render_map([_make_event("evt-none", location=None)], st_module=st)
        assert markers == []
        assert st.charts == []
        assert len(st.infos) == 1

    def test_render_map_fixture_mode_loads_sample_events_with_locations(self) -> None:
        st = FakeStreamlit()
        sample_events = load_fixture_events()
        assert len(sample_events) > 0
        assert any(e.location is not None for e in sample_events)

        markers = render_map(None, st_module=st, use_fixtures=True)
        assert len(markers) > 0
        assert len(st.charts) == 1
