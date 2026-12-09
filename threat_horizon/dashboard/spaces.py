"""Three-space layout renderers for Personal, Business, and Defence views (Story 7.1)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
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


def _render_space_header(
    st: Any,
    theme: SpaceTheme,
    payload: Mapping[str, Any] | None = None,
) -> None:
    """Render shared space header, operational posture strip, and replay banner."""
    st.title(f"Threat Horizon — {theme.label} Space")
    data = payload or {}
    warnings = data.get("warnings") or {}
    posture = str(warnings.get("overall_level", "ROUTINE")).upper()
    active_sources = len(data.get("source_summary") or ())
    st.markdown(
        f'<div class="th-space-banner">'
        f"<strong>Focus:</strong> {theme.value_metric} | "
        f"<strong>Ranking:</strong> {theme.cluster_ranking} | "
        f"<strong>Posture:</strong> {posture} | "
        f"<strong>Active Sources:</strong> {active_sources}"
        f"</div>",
        unsafe_allow_html=True,
    )
    if str(data.get("feed_mode", "live")).lower() == "replay":
        st.warning("EXERCISE MODE: HISTORICAL REPLAY (NOT LIVE 2026 TRAFFIC)")


def _render_overview_map(
    st: Any,
    payload: dict[str, Any],
    *,
    clusters: Sequence[Any] | None = None,
    theatre: str | None = None,
) -> None:
    """Render geolocated event map when pydeck_chart is supported."""
    if not _supports(st, "pydeck_chart"):
        return
    from threat_horizon.dashboard.components.map_view import render_map

    events = payload.get("events")
    render_map(
        events,
        clusters=clusters,
        theatre=theatre,
        st_module=st,
        use_fixtures=events is None,
    )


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


def _render_executive_signal_section(
    st: Any,
    payload: dict[str, Any],
    *,
    show_escalation_banner: bool = True,
) -> None:
    """Render Noise-to-Signal executive strip when rich widgets are supported."""
    if not _supports(st, "expander", "warning", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.brief_views import render_executive_signal

    render_executive_signal(
        payload,
        show_escalation_banner=show_escalation_banner,
        st_module=st,
    )


def _render_triangulation_proofs_section(
    st: Any,
    payload: dict[str, Any],
    *,
    max_primary: int | None = None,
    clusters_by_id: Mapping[str, Any] | None = None,
    events: Sequence[Any] | None = None,
) -> None:
    """Render triangulation proof cards when rich widgets are supported."""
    if not _supports(st, "expander", "warning", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.brief_views import (
        render_triangulation_proof_cards,
    )

    render_triangulation_proof_cards(
        payload.get("triangulation_proofs"),
        max_primary=max_primary,
        clusters_by_id=clusters_by_id,
        events=events,
        st_module=st,
    )


def _cluster_id(cluster: Any) -> str:
    if isinstance(cluster, Mapping):
        return str(cluster.get("id", ""))
    return str(getattr(cluster, "id", ""))


def _cluster_label(cluster: Any) -> str:
    cid = _cluster_id(cluster)
    entities = (
        cluster.get("entities")
        if isinstance(cluster, Mapping)
        else getattr(cluster, "entities", None)
    ) or ()
    names = [
        str(e.get("value", "") if isinstance(e, Mapping) else getattr(e, "value", ""))
        for e in list(entities)[:3]
    ]
    entity_str = ", ".join(n for n in names if n)
    return f"{cid} — {entity_str}" if entity_str else cid


def _render_detail_drilldown(
    st: Any,
    payload: Mapping[str, Any],
    *,
    key_prefix: str,
) -> None:
    """Render per-cluster selector + analyst drill-down in Detail tabs."""
    if not _supports(st, "expander", "markdown", "caption"):
        return
    from threat_horizon.dashboard.components.cluster_panel import render_cluster_drilldown

    clusters = list(payload.get("clusters") or ())
    events = list(payload.get("events") or ())
    if not clusters:
        render_cluster_drilldown(None, events, st_module=st)
        return

    selected_cluster = clusters[0]
    if _supports(st, "selectbox"):
        labels = [_cluster_label(c) for c in clusters]
        chosen = st.selectbox(
            "Inspect Cluster Lineage & Evidence",
            labels,
            key=f"{key_prefix}_detail_cluster_select",
        )
        if chosen in labels:
            selected_cluster = clusters[labels.index(chosen)]

    render_cluster_drilldown(selected_cluster, events, st_module=st)


def _order_proofs_by_clusters(
    proofs: Sequence[Mapping[str, Any]],
    ordered_clusters: Sequence[Any],
) -> list[Mapping[str, Any]]:
    """Reorder triangulation proof cards to match prioritised cluster order."""
    if not proofs or not ordered_clusters:
        return list(proofs)
    rank = {_cluster_id(c): idx for idx, c in enumerate(ordered_clusters) if _cluster_id(c)}
    return sorted(
        proofs,
        key=lambda p: rank.get(str(p.get("cluster_id", "")), len(rank)),
    )


def _render_iw_evidence_section(st: Any, payload: dict[str, Any]) -> None:
    """Render Grabo I&W evidence chain when rich widgets are supported."""
    if not _supports(st, "expander", "warning", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.brief_views import render_iw_evidence_chain

    render_iw_evidence_chain(
        payload.get("iw_evidence"),
        payload.get("warnings"),
        show_escalation_banner=False,
        st_module=st,
    )


def _render_commander_brief_section(st: Any, payload: dict[str, Any]) -> None:
    """Render 30-second Commander Brief when rich widgets are supported."""
    if not _supports(st, "expander", "warning", "info", "markdown"):
        return
    from threat_horizon.dashboard.components.brief_views import render_commander_brief

    render_commander_brief(payload, st_module=st)


def personal_space(st_module: Any = None, data: dict[str, Any] | None = None) -> SpaceTheme:
    """Render the Personal space layout (FR-33, cyan accent)."""
    st = _resolve_st(st_module)
    theme = get_theme(SpaceName.PERSONAL)
    payload = data or {}
    _render_space_header(st, theme, payload)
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
            col1, col2 = st.columns(2)
            with col1:
                st.metric("Relevant Clusters", payload.get("relevant_clusters", 0))
            with col2:
                st.metric("Homelab CVEs", payload.get("homelab_cves", 0))
        _render_detail_drilldown(st, payload, key_prefix="personal")
        _render_narratives_section(st, payload)

    with tab_actions:
        st.subheader("CV Steering & Patch Priorities")
        st.caption("Concrete next steps tailored to your personal profile.")
        _render_countermeasures_section(st, payload)

    return theme


def business_space(st_module: Any = None, data: dict[str, Any] | None = None) -> SpaceTheme:
    """Render the Business space layout (FR-34, purple accent)."""
    st = _resolve_st(st_module)
    theme = get_theme(SpaceName.BUSINESS)
    payload = data or {}
    _render_space_header(st, theme, payload)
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
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Estimated Exposure (GBP)", payload.get("exposure_gbp", "£0"))
        with col2:
            st.metric("Correlated Clusters", len(payload.get("clusters") or ()))
        with col3:
            st.metric("Mapped Countermeasures", len(payload.get("countermeasures") or ()))
        _render_detail_drilldown(st, payload, key_prefix="business")
        _render_narratives_section(st, payload)

    with tab_actions:
        st.subheader("Remediation ROI Cards")
        st.caption("Prioritised by exposure / remediation ROI.")
        _render_countermeasures_section(st, payload)

    return theme


def defence_space(st_module: Any = None, data: dict[str, Any] | None = None) -> SpaceTheme:
    """Render the Defence flagship Commander loop (red accent)."""
    from threat_horizon.dashboard.components.commander_focus import (
        STRATEGIC_AIMS,
        THEATRES,
        prioritise_clusters_for_aim,
    )

    st = _resolve_st(st_module)
    theme = get_theme(SpaceName.DEFENCE)
    payload = data or {}
    _render_space_header(st, theme, payload)
    tab_overview, tab_clusters, tab_iw, tab_detail, tab_actions = st.tabs(list(theme.pages))

    clusters = list(payload.get("clusters") or ())
    events = list(payload.get("events") or ())
    selected_theatre = "All Theatres"
    selected_aim = "All-Domain Readiness"

    with tab_overview:
        st.subheader("Operational Picture & Map View")
        if _supports(st, "selectbox"):
            col_t, col_a = st.columns(2)
            with col_t:
                selected_theatre = str(
                    st.selectbox(
                        "Area of Interest (Theatre)",
                        list(THEATRES.keys()),
                        key="defence_theatre_select",
                    )
                )
            with col_a:
                selected_aim = str(
                    st.selectbox(
                        "Strategic Aim",
                        list(STRATEGIC_AIMS.keys()),
                        key="defence_aim_select",
                    )
                )

        aim_result = prioritise_clusters_for_aim(
            clusters,
            theatre=selected_theatre,
            aim=selected_aim,
            events=events,
        )
        if aim_result.fallback_notice:
            st.info(aim_result.fallback_notice)

        ordered_proofs = _order_proofs_by_clusters(
            list(payload.get("triangulation_proofs") or ()),
            aim_result.ordered_clusters,
        )
        focused_payload = {
            **payload,
            "clusters": aim_result.ordered_clusters,
            "triangulation_proofs": ordered_proofs,
        }
        clusters_by_id = {
            _cluster_id(c): c for c in aim_result.ordered_clusters if _cluster_id(c)
        }

        _render_overview_map(
            st,
            payload,
            clusters=aim_result.ordered_clusters,
            theatre=selected_theatre,
        )
        _render_commander_brief_section(st, focused_payload)
        st.metric("Imposed Cost Index", payload.get("imposed_cost", "0"))
        _render_executive_signal_section(st, focused_payload, show_escalation_banner=False)
        _render_triangulation_proofs_section(
            st,
            focused_payload,
            max_primary=3,
            clusters_by_id=clusters_by_id,
            events=events,
        )
        _render_sources_section(st, payload)

    with tab_clusters:
        st.subheader("Clusters Ranked by Strategic Risk")
        st.caption("Ranked by strategic risk and attribution confidence.")
        _render_clusters_tab(st, SpaceName.DEFENCE, focused_payload)
        _render_triangulation_section(st, focused_payload)

    with tab_iw:
        st.subheader("Grabo I&W Firing Indicators")
        st.caption("Active indicator IDs and cross-domain escalation posture.")
        _render_iw_tab(st, payload)
        _render_iw_evidence_section(st, payload)

    with tab_detail:
        st.subheader("Attribution & Imposed Cost")
        st.metric("Imposed Cost Index", payload.get("imposed_cost", "0"))
        _render_detail_drilldown(st, focused_payload, key_prefix="defence")
        _render_narratives_section(st, payload)

    with tab_actions:
        st.subheader("Operational Actions & Defensive Posture")
        st.caption("Plain-English operational actions prioritised by mission impact.")
        if _supports(st, "expander", "button", "info", "markdown"):
            from threat_horizon.dashboard.components.action_loop import render_action_loop

            render_action_loop(
                aim_result.ordered_clusters,
                payload.get("countermeasures") or [],
                feed_mode=str(payload.get("feed_mode", "live")),
                st_module=st,
            )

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
