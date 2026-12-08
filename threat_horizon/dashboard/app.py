"""Streamlit entry point and three-space URL query-param routing (Story 7.1)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

import httpx

from threat_horizon.dashboard.data import load_dashboard_data
from threat_horizon.dashboard.spaces import render_space
from threat_horizon.dashboard.theme import (
    SPACE_THEMES,
    SpaceName,
    get_theme,
    render_theme_css,
    resolve_space,
)


def get_space_from_query_params(query_params: Mapping[str, Any] | None) -> SpaceName:
    """Extract and resolve the `space` URL query parameter, defaulting to personal."""
    if query_params is None:
        return SpaceName.PERSONAL
    return resolve_space(query_params.get("space"))


def trigger_live_refresh(
    api_url: str | None = None,
    *,
    timeout: float = 60.0,
) -> dict[str, Any] | None:
    """Trigger POST /refresh on the FastAPI backend to ingest fresh live OSINT."""
    base_url = (api_url if api_url is not None else os.environ.get("API_URL", "")).strip()
    if not base_url:
        return None
    try:
        response = httpx.post(f"{base_url.rstrip('/')}/refresh", timeout=timeout)
        response.raise_for_status()
        payload = response.json()
        return payload if isinstance(payload, dict) else None
    except (httpx.HTTPError, ValueError):
        return None


def _render_sidebar_status(
    st: Any,
    *,
    is_live: bool,
    api_url: str,
) -> bool:
    """Render data source mode badge and live OSINT refresh button in sidebar."""
    badge_html = (
        '<span class="th-badge th-badge-live">Data Source: Live API</span>'
        if is_live
        else '<span class="th-badge th-badge-fixture">Data Source: Fixture Fallback</span>'
    )
    if hasattr(st.sidebar, "markdown"):
        st.sidebar.markdown(badge_html, unsafe_allow_html=True)
    else:
        st.sidebar.caption("Data Source: Live API" if is_live else "Data Source: Fixture Fallback")

    if not hasattr(st.sidebar, "button"):
        return False

    if not api_url:
        st.sidebar.caption("Set API_URL to enable live OSINT refresh.")
        return False

    if st.sidebar.button("Refresh Live OSINT"):
        result = trigger_live_refresh(api_url)
        if result is not None:
            ingested = result.get("events_ingested", 0)
            clusters = result.get("cluster_count", 0)
            st.sidebar.caption(f"Refreshed: {ingested} events, {clusters} clusters.")
            return True
        st.sidebar.caption("Refresh failed — check API connectivity.")
    return False


def main(st_module: Any = None, data: dict[str, Any] | None = None) -> SpaceName:
    """Run the Threat Horizon Streamlit dashboard shell."""
    if st_module is None:
        import streamlit as st
    else:
        st = st_module

    st.set_page_config(page_title="Threat Horizon", layout="wide")

    space = get_space_from_query_params(getattr(st, "query_params", None))
    theme = get_theme(space)

    st.sidebar.title("Threat Horizon")
    st.sidebar.caption(f"Active space: {theme.label} ({theme.accent_name})")
    space_options = [s.value for s in SpaceName]
    selected_label = st.sidebar.radio(
        "Perspective",
        space_options,
        index=space_options.index(space.value),
        format_func=lambda val: SPACE_THEMES[SpaceName(val)].label,
    )
    selected_space = resolve_space(selected_label)
    if selected_space != space:
        if hasattr(st, "query_params"):
            st.query_params["space"] = selected_space.value
        space = selected_space
        theme = SPACE_THEMES[space]

    st.markdown(render_theme_css(theme), unsafe_allow_html=True)

    api_url = os.environ.get("API_URL", "").strip()
    resolved_data = (
        data
        if data is not None
        else (load_dashboard_data() if hasattr(st, "pydeck_chart") else None)
    )
    is_live = (
        bool(resolved_data.get("is_live")) if isinstance(resolved_data, dict) else bool(api_url)
    )

    refreshed = _render_sidebar_status(st, is_live=is_live, api_url=api_url)
    if refreshed and data is None and hasattr(st, "pydeck_chart"):
        resolved_data = load_dashboard_data()

    render_space(space, st_module=st, data=resolved_data)
    return space


if __name__ == "__main__":
    main()
