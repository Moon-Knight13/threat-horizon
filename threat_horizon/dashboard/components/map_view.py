"""Geographic map view component with domain-coloured event markers (Story 7.2, FR-30)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pydeck as pdk  # type: ignore[import-untyped]

from threat_horizon.models.enums import Domain
from threat_horizon.models.event import UnifiedEvent

DOMAIN_COLORS: dict[Domain, tuple[int, int, int, int]] = {
    Domain.CYBER: (59, 130, 246, 200),          # Blue
    Domain.GEOPOLITICAL: (249, 115, 22, 200),   # Orange
    Domain.INFO_OPS: (168, 85, 247, 200),       # Purple
    Domain.FINANCIAL: (34, 197, 94, 200),       # Green
    Domain.SOCIAL: (236, 72, 153, 200),         # Pink
    Domain.GOVERNMENT: (234, 179, 8, 200),      # Amber
    Domain.CAREER: (6, 182, 212, 200),          # Cyan
}

_DEFAULT_COLOR: tuple[int, int, int, int] = (148, 163, 184, 200)
_DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parents[3] / "tests" / "fixtures"


def get_domain_color(domain: Domain | str) -> list[int]:
    """Return an RGBA [r, g, b, a] color list for a given intelligence domain."""
    try:
        resolved = domain if isinstance(domain, Domain) else Domain(domain)
        rgba = DOMAIN_COLORS.get(resolved, _DEFAULT_COLOR)
    except ValueError:
        rgba = _DEFAULT_COLOR
    return list(rgba)


def build_map_markers(events: Sequence[UnifiedEvent]) -> list[dict[str, Any]]:
    """Convert geolocated UnifiedEvents into pydeck marker records, skipping null locations."""
    markers: list[dict[str, Any]] = []
    for event in events:
        if event.location is None:
            continue
        markers.append(
            {
                "event_id": event.id,
                "title": event.title,
                "domain": event.domain.value,
                "source": event.source,
                "lat": event.location.lat,
                "lon": event.location.lon,
                "color": get_domain_color(event.domain),
                "label": event.location.label or event.location.country_code or event.title,
            }
        )
    return markers


def load_fixture_events(fixtures_dir: Path | None = None) -> list[UnifiedEvent]:
    """Load sample UnifiedEvents from tests/fixtures/events_*.json for fixture/mock mode."""
    target_dir = fixtures_dir or _DEFAULT_FIXTURES_DIR
    if not target_dir.exists():
        return []

    events: list[UnifiedEvent] = []
    for path in sorted(target_dir.glob("events_*.json")):
        raw_items = json.loads(path.read_text(encoding="utf-8"))
        for item in raw_items:
            events.append(UnifiedEvent.model_validate(item))
    return events


def build_pydeck_deck(markers: Sequence[Mapping[str, Any]]) -> pdk.Deck:
    """Build a pydeck.Deck with a ScatterplotLayer for the provided markers."""
    if markers:
        avg_lat = sum(float(m["lat"]) for m in markers) / len(markers)
        avg_lon = sum(float(m["lon"]) for m in markers) / len(markers)
    else:
        avg_lat = 20.0
        avg_lon = 0.0

    layer = pdk.Layer(
        "ScatterplotLayer",
        data=list(markers),
        get_position=["lon", "lat"],
        get_fill_color="color",
        get_radius=60000,
        radius_min_pixels=5,
        radius_max_pixels=20,
        pickable=True,
    )
    view_state = pdk.ViewState(
        latitude=avg_lat,
        longitude=avg_lon,
        zoom=1.5,
        pitch=0,
    )
    return pdk.Deck(
        layers=[layer],
        initial_view_state=view_state,
        tooltip={"text": "{title}\nDomain: {domain}\nLocation: {label}"},
    )


def render_map(
    events: Sequence[UnifiedEvent] | None = None,
    *,
    st_module: Any = None,
    use_fixtures: bool = False,
    fixtures_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Render the interactive event map via Streamlit pydeck_chart."""
    if st_module is None:
        import streamlit as st
    else:
        st = st_module

    source_events = (
        load_fixture_events(fixtures_dir)
        if use_fixtures or events is None
        else list(events)
    )
    markers = build_map_markers(source_events)

    if not markers:
        st.info("No geolocated events to display.")
        return []

    deck = build_pydeck_deck(markers)
    st.pydeck_chart(deck, use_container_width=True)
    return markers
