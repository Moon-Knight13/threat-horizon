"""Streamlit entry point and three-space URL query-param routing (Story 7.1)."""

from __future__ import annotations

import importlib.metadata
import os
from collections.abc import Mapping
from typing import Any

import httpx

from threat_horizon.dashboard.components.feedback import render_feedback_widget
from threat_horizon.dashboard.components.qr_share import render_qr_share_widget
from threat_horizon.dashboard.data import load_dashboard_data
from threat_horizon.dashboard.spaces import render_space
from threat_horizon.dashboard.theme import (
    SPACE_THEMES,
    SpaceName,
    get_theme,
    render_theme_css,
    resolve_space,
)

_FEED_MODE_LABELS: dict[str, str] = {
    "live": "Live Operations (NOW)",
    "replay": "Historical Replay (Golden Thread Exercise)",
}
_GITHUB_REPO_URL = "https://github.com/Moon-Knight13/threat-horizon"


def get_app_version() -> str:
    """Resolve deployed version from env vars or installed package metadata."""
    env_version = (
        os.environ.get("THREAT_HORIZON_VERSION", "")
        or os.environ.get("APP_VERSION", "")
    ).strip()
    if env_version:
        return env_version
    try:
        return f"v{importlib.metadata.version('threat-horizon')}"
    except importlib.metadata.PackageNotFoundError:
        return "dev"


def _resolve_api_url(api_url: str | None = None) -> str:
    """Resolve API base URL from explicit arg, THREAT_HORIZON_API_URL, or API_URL."""
    if api_url is not None:
        return api_url.strip()
    return (
        os.environ.get("THREAT_HORIZON_API_URL", "")
        or os.environ.get("API_URL", "")
    ).strip()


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
    base_url = _resolve_api_url(api_url)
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
    feed_mode: str = "live",
) -> bool:
    """Render data source mode badge and live OSINT refresh button in sidebar."""
    if feed_mode == "replay":
        badge_html = (
            '<span class="th-badge th-badge-fixture">'
            "Data Source: Historical Replay (Simulated)"
            "</span>"
        )
        caption_text = "Data Source: Historical Replay (Simulated)"
    elif is_live:
        badge_html = '<span class="th-badge th-badge-live">Data Source: Live API</span>'
        caption_text = "Data Source: Live API"
    else:
        badge_html = '<span class="th-badge th-badge-fixture">Data Source: Fixture Fallback</span>'
        caption_text = "Data Source: Fixture Fallback"

    if hasattr(st.sidebar, "markdown"):
        st.sidebar.markdown(badge_html, unsafe_allow_html=True)
    else:
        st.sidebar.caption(caption_text)

    if feed_mode == "replay":
        return False

    if not hasattr(st.sidebar, "button"):
        return False

    if not api_url:
        st.sidebar.caption("Set THREAT_HORIZON_API_URL or API_URL to enable live OSINT refresh.")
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


def _render_sidebar_footer(st: Any) -> None:
    """Render deployed version tag and GitHub repository link in the sidebar."""
    version = get_app_version()
    if hasattr(st.sidebar, "markdown"):
        st.sidebar.markdown("---")
    st.sidebar.caption(f"Version: {version}")
    if hasattr(st.sidebar, "markdown"):
        st.sidebar.markdown(f"[GitHub Repository]({_GITHUB_REPO_URL})")
    else:
        st.sidebar.caption(f"GitHub: {_GITHUB_REPO_URL}")


def _resolve_initial_feed_mode(st: Any) -> str:
    """Determine initial feed_mode ('live' or 'replay') from session_state or query_params."""
    session_state = getattr(st, "session_state", None)
    if isinstance(session_state, Mapping):
        stored = session_state.get("feed_mode")
        if stored in {"live", "replay"}:
            return str(stored)
    query_params = getattr(st, "query_params", None)
    if isinstance(query_params, Mapping):
        param_mode = query_params.get("mode")
        if param_mode in {"live", "replay"}:
            return str(param_mode)
    return "live"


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

    feed_mode = _resolve_initial_feed_mode(st)
    feed_options = ["live", "replay"]
    selected_feed = st.sidebar.radio(
        "Feed Mode",
        feed_options,
        index=feed_options.index(feed_mode),
        format_func=lambda val: _FEED_MODE_LABELS[val],
    )
    if selected_feed in {"live", "replay"}:
        feed_mode = str(selected_feed)

    st.markdown(render_theme_css(theme), unsafe_allow_html=True)

    if feed_mode == "live" and hasattr(st, "button"):
        if st.button("Run Historical Replay (Golden Thread)"):
            feed_mode = "replay"
    elif feed_mode == "replay" and hasattr(st, "button"):
        if st.button("Return to Live Operations (NOW)"):
            feed_mode = "live"

    session_state = getattr(st, "session_state", None)
    if isinstance(session_state, dict):
        session_state["feed_mode"] = feed_mode

    if feed_mode == "replay" and hasattr(st, "warning"):
        st.warning("EXERCISE MODE: HISTORICAL REPLAY (NOT LIVE 2026 TRAFFIC)")

    api_url = _resolve_api_url()
    resolved_data = (
        data
        if data is not None
        else (load_dashboard_data(feed_mode=feed_mode) if hasattr(st, "pydeck_chart") else None)
    )
    is_live = (
        bool(resolved_data.get("is_live"))
        if isinstance(resolved_data, dict)
        else (bool(api_url) and feed_mode == "live")
    )

    refreshed = _render_sidebar_status(
        st,
        is_live=is_live,
        api_url=api_url,
        feed_mode=feed_mode,
    )
    if refreshed and data is None and hasattr(st, "pydeck_chart"):
        resolved_data = load_dashboard_data(feed_mode=feed_mode)

    replay_step: str | None = None
    if feed_mode == "replay" and isinstance(session_state, Mapping):
        raw_step = session_state.get("th_v2_replay_step")
        if raw_step is not None:
            replay_step = str(raw_step)

    render_qr_share_widget(
        space=space.value,
        st_module=st,
    )

    render_feedback_widget(
        space=space.value,
        feed_mode=feed_mode,
        version=get_app_version(),
        replay_step=replay_step,
        st_module=st,
    )

    _render_sidebar_footer(st)

    render_space(space, st_module=st, data=resolved_data)
    return space


if __name__ == "__main__":
    main()
