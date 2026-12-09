"""Unit tests for Map View component (Story 7.2, FR-30)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from threat_horizon.dashboard.components.map_view import (
    DOMAIN_COLORS,
    THEATRE_VIEWPORTS,
    build_cluster_hotspots,
    build_map_markers,
    build_pydeck_deck,
    get_domain_color,
    load_fixture_events,
    render_domain_legend,
    render_map,
)
from threat_horizon.models.cluster import GraboWarning, ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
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
    """Minimal Streamlit stub recording pydeck_chart, info, and markdown calls."""

    charts: list[Any] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    markdowns: list[str] = field(default_factory=list)

    def pydeck_chart(self, deck: Any, **kwargs: Any) -> None:
        self.charts.append(deck)

    def info(self, body: str) -> None:
        self.infos.append(body)

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)


def _make_cluster(
    cluster_id: str,
    event_ids: list[str],
    *,
    confidence: float = 0.75,
    firing_iw_count: int = 1,
    decayed_iw_count: int = 0,
    warning_level: WarningLevel = WarningLevel.ELEVATED,
    domains: list[Domain] | None = None,
) -> ThreatCluster:
    warnings = [
        GraboWarning(
            indicator_id=f"IW-{i}",
            domain="cyber",
            description="Test indicator",
            level=warning_level,
            weight=1.0,
            status="firing",
            fired_at=NOW,
        )
        for i in range(firing_iw_count)
    ] + [
        GraboWarning(
            indicator_id=f"IW-DECAY-{i}",
            domain="cyber",
            description="Decayed indicator",
            level=WarningLevel.ROUTINE,
            weight=0.5,
            status="decayed",
            fired_at=NOW,
        )
        for i in range(decayed_iw_count)
    ]
    return ThreatCluster(
        id=cluster_id,
        events=event_ids,
        domains=domains or [Domain.CYBER, Domain.GEOPOLITICAL],
        triangulation=TriangulationScore(
            source_independence=0.8,
            domain_spread=0.7,
            temporal_coherence=0.8,
            contradiction_bonus=0.0,
            grade_weight=0.8,
            confidence=confidence,
            importance="high" if confidence >= 0.7 else "routine",
        ),
        warnings=warnings,
        warning_level=warning_level,
        created_at=NOW,
        updated_at=NOW,
    )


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


class TestCartoDarkStyleAndHotspots:
    def test_build_pydeck_deck_uses_carto_dark_matter_without_mapbox(self) -> None:
        markers = build_map_markers(
            [
                _make_event(
                    "evt-1",
                    domain=Domain.CYBER,
                    location=GeoPoint(lat=51.5, lon=-0.12, country_code="GB", label="London"),
                )
            ]
        )
        deck = build_pydeck_deck(markers)
        deck_json = deck.to_json()
        assert '"mapProvider": "carto"' in deck_json
        assert "dark-matter" in deck_json

    def test_build_cluster_hotspots_scales_by_confidence_and_firing_iw(self) -> None:
        events = [
            _make_event(
                "evt-a",
                domain=Domain.CYBER,
                location=GeoPoint(lat=50.0, lon=10.0, country_code="DE", label="DE"),
            ),
            _make_event(
                "evt-b",
                domain=Domain.GEOPOLITICAL,
                location=GeoPoint(lat=52.0, lon=14.0, country_code="PL", label="PL"),
            ),
            _make_event("evt-noloc", domain=Domain.INFO_OPS, location=None),
        ]
        low_cluster = _make_cluster(
            "clu-low",
            ["evt-a"],
            confidence=0.25,
            firing_iw_count=0,
            decayed_iw_count=2,
            warning_level=WarningLevel.ROUTINE,
        )
        high_cluster = _make_cluster(
            "clu-high",
            ["evt-a", "evt-b"],
            confidence=0.90,
            firing_iw_count=3,
            warning_level=WarningLevel.CRITICAL,
        )
        noloc_cluster = _make_cluster("clu-noloc", ["evt-noloc"])

        hotspots = build_cluster_hotspots([low_cluster, high_cluster, noloc_cluster], events)
        assert len(hotspots) == 2

        by_id = {h["cluster_id"]: h for h in hotspots}
        assert by_id["clu-low"]["firing_iw_count"] == 0
        assert by_id["clu-high"]["firing_iw_count"] == 3
        assert by_id["clu-high"]["radius"] > by_id["clu-low"]["radius"]
        assert by_id["clu-high"]["lat"] == 51.0
        assert by_id["clu-high"]["lon"] == 12.0

    def test_render_map_with_clusters_and_theatre_centering(self) -> None:
        st = FakeStreamlit()
        events = [
            _make_event(
                "evt-1",
                domain=Domain.CYBER,
                location=GeoPoint(lat=51.5074, lon=-0.1278, country_code="GB", label="London"),
            ),
            _make_event(
                "evt-2",
                domain=Domain.GEOPOLITICAL,
                location=GeoPoint(lat=59.4370, lon=24.7536, country_code="EE", label="Tallinn"),
            ),
        ]
        clusters = [
            _make_cluster("clu-1", ["evt-1", "evt-2"], confidence=0.85, firing_iw_count=2),
        ]

        markers = render_map(
            events,
            clusters=clusters,
            theatre="Europe / NATO East",
            st_module=st,
        )
        assert len(markers) == 2
        assert len(st.charts) == 1
        deck = st.charts[0]
        assert len(deck.layers) == 2  # hotspot layer + event marker layer
        expected_lat, expected_lon, expected_zoom = THEATRE_VIEWPORTS["Europe / NATO East"]
        assert deck.initial_view_state.latitude == expected_lat
        assert deck.initial_view_state.longitude == expected_lon
        assert deck.initial_view_state.zoom == expected_zoom
        assert len(st.markdowns) == 1  # domain legend rendered alongside map


class TestDomainLegend:
    def test_render_domain_legend_renders_all_domains(self) -> None:
        st = FakeStreamlit()
        render_domain_legend(st_module=st)
        assert len(st.markdowns) == 1
        html = st.markdowns[0]
        for domain in Domain:
            label = domain.value.replace("_", " ").title()
            assert label in html
            r, g, b, _ = DOMAIN_COLORS[domain]
            assert f"rgb({r}, {g}, {b})" in html

    def test_render_domain_legend_supports_filtered_domains(self) -> None:
        st = FakeStreamlit()
        render_domain_legend(st_module=st, domains=[Domain.CYBER, Domain.INFO_OPS])
        assert len(st.markdowns) == 1
        html = st.markdowns[0]
        assert "Cyber" in html
        assert "Info Ops" in html
        assert "Career" not in html
