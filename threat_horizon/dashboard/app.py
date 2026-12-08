"""Streamlit entry point and three-space URL query-param routing (Story 7.1)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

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


def main(st_module: Any = None, data: dict[str, Any] | None = None) -> SpaceName:
    """Run the Threat Horizon Streamlit dashboard shell."""
    if st_module is None:
        import streamlit as st
    else:
        st = st_module

    st.set_page_config(page_title="Threat Horizon", layout="wide")

    space = get_space_from_query_params(getattr(st, "query_params", None))
    theme = get_theme(space)
    st.markdown(render_theme_css(theme), unsafe_allow_html=True)

    st.sidebar.title("Threat Horizon")
    st.sidebar.caption(f"Active space: {theme.label} ({theme.accent_name})")
    space_options = [s.value for s in SpaceName]
    selected_label = st.sidebar.radio(
        "Perspective",
        space_options,
        index=space_options.index(space.value),
    )
    selected_space = resolve_space(selected_label)
    if selected_space != space and hasattr(st, "query_params"):
        st.query_params["space"] = selected_space.value
        space = selected_space
        theme = SPACE_THEMES[space]

    resolved_data = (
        data
        if data is not None
        else (load_dashboard_data() if hasattr(st, "pydeck_chart") else None)
    )
    render_space(space, st_module=st, data=resolved_data)
    return space


if __name__ == "__main__":
    main()
