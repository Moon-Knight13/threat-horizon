"""Three-space layout renderers for Personal, Business, and Defence views (Story 7.1)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from threat_horizon.dashboard.theme import SpaceName, SpaceTheme, get_theme


def _resolve_st(st_module: Any) -> Any:
    """Return injected Streamlit-compatible module or lazily import streamlit."""
    if st_module is not None:
        return st_module
    import streamlit as st

    return st


def _supports(st: Any, *attrs: str) -> bool:
    """Return True when the Streamlit module/stub supports all given methods."""
    return all(hasattr(st, attr) for attr in attrs)


def _render_space_header(st: Any, theme: SpaceTheme) -> None:
    """Render shared space header and metric strip."""
    st.title(f"Threat Horizon — {theme.label} Space")
    st.markdown(
        f'<div class="th-space-banner">'
        f"<strong>Value Metric:</strong> {theme.value_metric} | "
        f"<strong>Cluster Ranking:</strong> {theme.cluster_ranking} | "
        f"<strong>Accent:</strong> {theme.accent_name} ({theme.accent_hex})"
        f"</div>",
        unsafe_allow_html=True,
    )


def _render_overview_map(st: Any, payload: dict[str, Any]) -> None:
    """Render geolocated event map when pydeck_chart is supported."""
    if not _supports(st, "pydeck_chart"):
        return
    from threat_horizon.dashboard.components.map_view import render_map

    events = payload.get("events")
    render_map(events, st_module=st, use_fixtures=events is None)


def _render_clusters_tab(st: Any, space: SpaceName, payload: dict[str, Any]) -> None:
    """Render ranked cluster table when dataframe is supported."""
    if not _supports(st, "dataframe"):
        return
    from threat_horizon.dashboard.components.cluster_panel import render_cluster_panel

    clusters = payload.get("clusters") or []
    render_cluster_panel(clusters, space=space, st_module=st)


def _render_iw_tab(st: Any, payload: dict[str, Any]) -> None:
    """Render Grabo I&W domain warning panel when warning/success are supported."""
    if not _supports(st, "warning", "success"):
        return
    from threat_horizon.dashboard.components.iw_panel import render_iw_panel

    render_iw_panel(payload.get("warnings"), st_module=st)


def _render_sources_section(st: Any, payload: dict[str, Any]) -> None:
    """Render Data Sources & Lineage when rich widgets are supported."""
    if not _supports(st, "dataframe", "success", "info", "expander"):
        return
    from threat_horizon.dashboard.components.intel_views import render_sources_panel

    render_sources_panel(
        payload.get("source_summary"),
        is_live=bool(payload.get("is_live", False)),
        st_module=st,
    )


def _render_triangulation_section(st: Any, payload: dict[str, Any]) -> None:
    """Render Triangulation & Contradictions when rich widgets are supported."""
    if not _supports(st, "dataframe", "warning", "info", "expander"):
        return
    from threat_horizon.dashboard.components.intel_views import render_triangulation_panel

    render_triangulation_panel(payload.get("clusters") or [], st_module=st)


def _render_narratives_section(st: Any, payload: dict[str, Any]) -> None:
    """Render Narratives & Longitudinal Timeline when rich widgets are supported."""
    if not _supports(st, "dataframe", "button", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.intel_views import render_narratives_timeline

    render_narratives_timeline(
        payload.get("narratives") or [],
        payload.get("events") or [],
        st_module=st,
    )


def _render_countermeasures_section(st: Any, payload: dict[str, Any]) -> None:
    """Render D3FEND + DISARM Blue countermeasure cards when rich widgets are supported."""
    if not _supports(st, "expander", "button", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.intel_views import render_countermeasures_panel

    render_countermeasures_panel(payload.get("countermeasures") or [], st_module=st)


def _render_executive_signal_section(st: Any, payload: dict[str, Any]) -> None:
    """Render Noise-to-Signal executive strip when rich widgets are supported."""
    if not _supports(st, "expander", "warning", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.brief_views import render_executive_signal

    render_executive_signal(payload, st_module=st)


def _render_triangulation_proofs_section(st: Any, payload: dict[str, Any]) -> None:
    """Render triangulation proof cards when rich widgets are supported."""
    if not _supports(st, "expander", "warning", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.brief_views import (
        render_triangulation_proof_cards,
    )

    render_triangulation_proof_cards(payload.get("triangulation_proofs"), st_module=st)


def _render_iw_evidence_section(st: Any, payload: dict[str, Any]) -> None:
    """Render Grabo I&W evidence chain when rich widgets are supported."""
    if not _supports(st, "expander", "warning", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.brief_views import render_iw_evidence_chain

    render_iw_evidence_chain(
        payload.get("iw_evidence"),
        payload.get("warnings"),
        st_module=st,
    )


def _render_commander_brief_section(st: Any, payload: dict[str, Any]) -> None:
    """Render 30-second Commander Brief when rich widgets are supported."""
    if not _supports(st, "expander", "warning", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.brief_views import render_commander_brief

    render_commander_brief(payload, st_module=st)


def _render_operational_actions_section(st: Any, payload: dict[str, Any]) -> None:
    """Render plain-English operational actions when rich widgets are supported."""
    if not _supports(st, "expander", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.brief_views import render_operational_actions

    render_operational_actions(payload.get("countermeasures") or [], st_module=st)


def personal_space(st_module: Any = None, data: dict[str, Any] | None = None) -> SpaceTheme:
    """Render the Personal space layout (FR-33, cyan accent)."""
    st = _resolve_st(st_module)
    theme = get_theme(SpaceName.PERSONAL)
    _render_space_header(st, theme)

    payload = data or {}
    tab_overview, tab_clusters, tab_iw, tab_detail, tab_actions = st.tabs(list(theme.pages))

    with tab_overview:
        st.subheader("Morning Brief & Today's Actions")
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Relevant Clusters", payload.get("relevant_clusters", 0))
        with col2:
            st.metric("Homelab CVEs", payload.get("homelab_cves", 0))
        _render_executive_signal_section(st, payload)
        _render_triangulation_proofs_section(st, payload)
        _render_overview_map(st, payload)
        _render_sources_section(st, payload)

    with tab_clusters:
        st.subheader("Clusters Ranked by Personal Relevance")
        st.caption("Ordered by overlap with ~/.threat-horizon/profile.yaml.")
        _render_clusters_tab(st, SpaceName.PERSONAL, payload)
        _render_triangulation_section(st, payload)

    with tab_iw:
        st.subheader("Domain Warning Levels")
        st.caption("6 Grabo intelligence domains + cross-domain escalation status.")
        _render_iw_tab(st, payload)

    with tab_detail:
        st.subheader("Career Signals & Homelab CVEs")
        if _supports(st, "warning", "success", "checkbox"):
            from threat_horizon.dashboard.components.personal_view import (
                render_personal_space_content,
            )

            render_personal_space_content(
                relevance=payload.get("relevance"),
                career_result=payload.get("career_result"),
                clusters=payload.get("clusters") or (),
                st_module=st,
            )
        else:
            st.info("Skill demand trends and homelab stack vulnerability matches appear here.")
        _render_narratives_section(st, payload)

    with tab_actions:
        st.subheader("CV Steering & Patch Priorities")
        st.caption("Concrete next steps tailored to your personal profile.")
        _render_countermeasures_section(st, payload)

    return theme


def business_space(st_module: Any = None, data: dict[str, Any] | None = None) -> SpaceTheme:
    """Render the Business space layout (FR-34 skeletal, purple accent)."""
    st = _resolve_st(st_module)
    theme = get_theme(SpaceName.BUSINESS)
    _render_space_header(st, theme)

    payload = data or {}
    tab_overview, tab_clusters, tab_iw, tab_detail, tab_actions = st.tabs(list(theme.pages))

    with tab_overview:
        st.subheader("Financial Exposure Summary (£)")
        st.metric("Estimated Exposure (GBP)", payload.get("exposure_gbp", "£0"))
        _render_executive_signal_section(st, payload)
        _render_triangulation_proofs_section(st, payload)
        _render_overview_map(st, payload)
        _render_sources_section(st, payload)

    with tab_clusters:
        st.subheader("Clusters Ranked by £ Impact")
        st.caption("Estimated from event type × sector × severity.")
        _render_clusters_tab(st, SpaceName.BUSINESS, payload)
        _render_triangulation_section(st, payload)

    with tab_iw:
        st.subheader("£ Exposure per Domain")
        st.caption("Domain warning levels mapped to financial risk exposure.")
        _render_iw_tab(st, payload)

    with tab_detail:
        st.subheader("Cost / Benefit Countermeasures")
        st.info("Remediation cost vs. risk reduction breakdown.")
        _render_narratives_section(st, payload)

    with tab_actions:
        st.subheader("Remediation ROI Cards")
        st.caption("Prioritised by exposure / remediation ROI.")
        _render_countermeasures_section(st, payload)

    return theme


def defence_space(st_module: Any = None, data: dict[str, Any] | None = None) -> SpaceTheme:
    """Render the Defence space layout (FR-34 skeletal, red accent)."""
    st = _resolve_st(st_module)
    theme = get_theme(SpaceName.DEFENCE)
    _render_space_header(st, theme)

    payload = data or {}
    tab_overview, tab_clusters, tab_iw, tab_detail, tab_actions = st.tabs(list(theme.pages))

    with tab_overview:
        st.subheader("Operational Picture & Map View")
        _render_commander_brief_section(st, payload)
        st.metric("Imposed Cost Index", payload.get("imposed_cost", "0"))
        _render_executive_signal_section(st, payload)
        _render_triangulation_proofs_section(st, payload)
        _render_overview_map(st, payload)
        _render_sources_section(st, payload)

    with tab_clusters:
        st.subheader("Clusters Ranked by Strategic Risk")
        st.caption("Ranked by strategic risk and attribution confidence.")
        _render_clusters_tab(st, SpaceName.DEFENCE, payload)
        _render_triangulation_section(st, payload)

    with tab_iw:
        st.subheader("Grabo I&W Firing Indicators")
        st.caption("Active indicator IDs and cross-domain escalation posture.")
        _render_iw_tab(st, payload)
        _render_iw_evidence_section(st, payload)

    with tab_detail:
        st.subheader("Attribution & Imposed Cost")
        st.info("Campaign complexity heuristics and adversary re-tooling cost.")
        _render_narratives_section(st, payload)

    with tab_actions:
        st.subheader("Operational Actions & Defensive Posture")
        st.caption("Plain-English operational actions prioritised by mission impact.")
        _render_operational_actions_section(st, payload)
        _render_countermeasures_section(st, payload)

    return theme


_SPACE_RENDERERS: dict[SpaceName, Callable[..., SpaceTheme]] = {
    SpaceName.PERSONAL: personal_space,
    SpaceName.BUSINESS: business_space,
    SpaceName.DEFENCE: defence_space,
}


def render_space(
    space: SpaceName,
    st_module: Any = None,
    data: dict[str, Any] | None = None,
) -> SpaceTheme:
    """Dispatch rendering to the requested space layout."""
    renderer = _SPACE_RENDERERS[space]
    return renderer(st_module=st_module, data=data)
