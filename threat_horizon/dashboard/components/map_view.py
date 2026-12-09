"""Geographic map view component with Carto dark style, cluster hotspots, and domain legend."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pydeck as pdk  # type: ignore[import-untyped]

from threat_horizon.models.cluster import ThreatCluster
from threat_horizon.models.enums import Domain, WarningLevel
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

THEATRE_VIEWPORTS: dict[str, tuple[float, float, float]] = {
    "UK / Homeland": (54.5, -2.5, 4.5),
    "Europe / NATO East": (52.0, 21.0, 3.8),
    "North America / Transatlantic": (42.0, -75.0, 3.2),
}

_HOTSPOT_COLORS: dict[WarningLevel, tuple[list[int], list[int]]] = {
    WarningLevel.CRITICAL: ([239, 68, 68, 95], [248, 113, 113, 220]),
    WarningLevel.HIGH: ([249, 115, 22, 95], [251, 146, 60, 220]),
    WarningLevel.ELEVATED: ([234, 179, 8, 90], [250, 204, 21, 220]),
    WarningLevel.ROUTINE: ([59, 130, 246, 80], [96, 165, 250, 200]),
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


def build_cluster_hotspots(
    clusters: Sequence[ThreatCluster],
    events: Sequence[UnifiedEvent],
) -> list[dict[str, Any]]:
    """Build centroid hotspot records for clusters with at least one geolocated event."""
    geolocated_by_id = {e.id: e for e in events if e.location is not None}
    hotspots: list[dict[str, Any]] = []

    for cluster in clusters:
        loc_events = [
            geolocated_by_id[eid]
            for eid in cluster.events
            if eid in geolocated_by_id
        ]
        if not loc_events:
            continue

        avg_lat = sum(
            e.location.lat for e in loc_events if e.location is not None
        ) / len(loc_events)
        avg_lon = sum(
            e.location.lon for e in loc_events if e.location is not None
        ) / len(loc_events)
        confidence = cluster.triangulation.confidence
        firing_iw_count = sum(1 for w in cluster.warnings if w.status == "firing")
        radius = int(60000 + confidence * 120000 + firing_iw_count * 40000)
        fill_color, line_color = _HOTSPOT_COLORS.get(
            cluster.warning_level,
            _HOTSPOT_COLORS[WarningLevel.ROUTINE],
        )

        hotspots.append(
            {
                "cluster_id": cluster.id,
                "title": f"Cluster {cluster.id} ({round(confidence * 100)}%)",
                "domain": ", ".join(d.value for d in cluster.domains),
                "label": f"{firing_iw_count} firing I&W | {len(cluster.events)} events",
                "lat": avg_lat,
                "lon": avg_lon,
                "confidence": confidence,
                "confidence_pct": round(confidence * 100),
                "firing_iw_count": firing_iw_count,
                "warning_level": cluster.warning_level.value,
                "event_count": len(cluster.events),
                "radius": radius,
                "color": fill_color,
                "line_color": line_color,
            }
        )

    return hotspots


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


def _resolve_view_state(
    markers: Sequence[Mapping[str, Any]],
    hotspots: Sequence[Mapping[str, Any]],
    theatre: str | None,
) -> pdk.ViewState:
    """Compute initial ViewState from theatre selection or data centroid."""
    if theatre and theatre.strip() in THEATRE_VIEWPORTS:
        lat, lon, zoom = THEATRE_VIEWPORTS[theatre.strip()]
        return pdk.ViewState(latitude=lat, longitude=lon, zoom=zoom, pitch=0)

    points = markers or hotspots
    if points:
        avg_lat = sum(float(p["lat"]) for p in points) / len(points)
        avg_lon = sum(float(p["lon"]) for p in points) / len(points)
    else:
        avg_lat = 20.0
        avg_lon = 0.0

    return pdk.ViewState(latitude=avg_lat, longitude=avg_lon, zoom=1.5, pitch=0)


def build_pydeck_deck(
    markers: Sequence[Mapping[str, Any]],
    hotspots: Sequence[Mapping[str, Any]] | None = None,
    *,
    theatre: str | None = None,
) -> pdk.Deck:
    """Build a keyless Carto dark-matter pydeck.Deck with hotspot and marker layers."""
    hotspot_list = list(hotspots) if hotspots else []
    marker_list = list(markers)
    layers: list[pdk.Layer] = []

    if hotspot_list:
        layers.append(
            pdk.Layer(
                "ScatterplotLayer",
                data=hotspot_list,
                get_position=["lon", "lat"],
                get_fill_color="color",
                get_line_color="line_color",
                get_radius="radius",
                stroked=True,
                filled=True,
                line_width_min_pixels=2,
                radius_min_pixels=12,
                radius_max_pixels=48,
                pickable=True,
            )
        )

    if marker_list or not hotspot_list:
        layers.append(
            pdk.Layer(
                "ScatterplotLayer",
                data=marker_list,
                get_position=["lon", "lat"],
                get_fill_color="color",
                get_radius=60000,
                radius_min_pixels=5,
                radius_max_pixels=20,
                pickable=True,
            )
        )

    view_state = _resolve_view_state(marker_list, hotspot_list, theatre)
    return pdk.Deck(
        layers=layers,
        initial_view_state=view_state,
        map_provider="carto",
        map_style="dark",
        tooltip={"text": "{title}\nDomain: {domain}\nLocation: {label}"},
    )


def render_domain_legend(
    st_module: Any = None,
    *,
    domains: Sequence[Domain] | None = None,
) -> None:
    """Render an inline domain colour badge legend so map colours are readable without hover."""
    if st_module is None:
        import streamlit as st
    else:
        st = st_module

    if not hasattr(st, "markdown"):
        return

    target_domains = list(domains) if domains is not None else list(Domain)
    badges: list[str] = []
    for domain in target_domains:
        r, g, b, _ = DOMAIN_COLORS.get(domain, _DEFAULT_COLOR)
        label = domain.value.replace("_", " ").title()
        badges.append(
            f'<span style="display:inline-flex;align-items:center;gap:6px;'
            f'padding:2px 8px;border-radius:999px;background:rgba(15,23,42,0.75);'
            f'border:1px solid rgba(148,163,184,0.25);font-size:0.78rem;color:#e2e8f0;">'
            f'<span style="width:9px;height:9px;border-radius:50%;'
            f'background:rgb({r}, {g}, {b});display:inline-block;"></span>'
            f'{label}</span>'
        )

    html = (
        '<div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:6px;margin-bottom:8px;">'
        + "".join(badges)
        + "</div>"
    )
    st.markdown(html, unsafe_allow_html=True)


def render_map(
    events: Sequence[UnifiedEvent] | None = None,
    clusters: Sequence[ThreatCluster] | None = None,
    *,
    theatre: str | None = None,
    st_module: Any = None,
    use_fixtures: bool = False,
    fixtures_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Render the interactive Carto dark map with cluster hotspots and domain legend."""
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
    hotspots = build_cluster_hotspots(clusters, source_events) if clusters else []

    if not markers and not hotspots:
        st.info("No geolocated events to display.")
        return []

    deck = build_pydeck_deck(markers, hotspots=hotspots, theatre=theatre)
    st.pydeck_chart(deck, use_container_width=True)
    render_domain_legend(st_module=st)
    return markers
