"""Rich intelligence dashboard components: sources, triangulation, narratives, countermeasures."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, MutableMapping, Sequence
from typing import Any

from threat_horizon.engine.countermeasures import CountermeasureCard
from threat_horizon.engine.narratives import NarrativeSuggestion
from threat_horizon.models.cluster import ThreatCluster
from threat_horizon.models.event import UnifiedEvent


def _resolve_st(st_module: Any) -> Any:
    """Return injected Streamlit-compatible module or lazily import streamlit."""
    if st_module is not None:
        return st_module
    import streamlit as st

    return st


def _ensure_session_state(st: Any) -> MutableMapping[str, Any]:
    """Return st.session_state, initializing a dict fallback for minimal test stubs."""
    state = getattr(st, "session_state", None)
    if state is None:
        state = {}
        st.session_state = state
    if isinstance(state, MutableMapping):
        return state
    return {}


def _normalise_source_rows(
    source_summary: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None,
    *,
    default_origin: str = "fixture",
) -> list[dict[str, Any]]:
    if not source_summary:
        return []
    if isinstance(source_summary, Mapping):
        rows: list[dict[str, Any]] = []
        for source_name, details in source_summary.items():
            if isinstance(details, Mapping):
                sample_urls = details.get("sample_urls") or []
                raw_url = details.get("raw_url") or (sample_urls[0] if sample_urls else "")
                rows.append(
                    {
                        "source": str(details.get("source", source_name)),
                        "domain": str(details.get("domain", "unknown")),
                        "grade": str(details.get("grade", details.get("source_grade", "?"))),
                        "count": int(details.get("count", details.get("event_count", 0))),
                        "origin": str(details.get("origin", default_origin)),
                        "latest_timestamp": str(details.get("latest_timestamp", "")),
                        "raw_url": str(raw_url or ""),
                    }
                )
        return rows

    rows_list: list[dict[str, Any]] = []
    for item in source_summary:
        sample_urls = item.get("sample_urls") or []
        raw_url = item.get("raw_url") or (sample_urls[0] if sample_urls else "")
        rows_list.append(
            {
                "source": str(item.get("source", "unknown")),
                "domain": str(item.get("domain", "unknown")),
                "grade": str(item.get("grade", item.get("source_grade", "?"))),
                "count": int(item.get("count", item.get("event_count", 0))),
                "origin": str(item.get("origin", default_origin)),
                "latest_timestamp": str(item.get("latest_timestamp", "")),
                "raw_url": str(raw_url or ""),
            }
        )
    return rows_list


def render_sources_panel(
    source_summary: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None,
    *,
    is_live: bool = False,
    st_module: Any = None,
) -> list[dict[str, Any]]:
    """Display active OSINT data sources, domains, source grades (A/B/C), and lineage."""
    st = _resolve_st(st_module)
    st.subheader("OSINT Data Sources & Lineage")
    if is_live:
        st.success("Source Mode: LIVE OSINT Feeds")
    else:
        st.info("Source Mode: FIXTURE / Demo Data")

    default_origin = "live" if is_live else "fixture"
    rows = _normalise_source_rows(source_summary, default_origin=default_origin)
    if not rows:
        st.info("No source telemetry available yet.")
        return []

    st.dataframe(rows, use_container_width=True, hide_index=True)
    return rows


def _extract_triangulation_fields(
    cluster: ThreatCluster | Mapping[str, Any],
) -> dict[str, Any]:
    if isinstance(cluster, Mapping):
        tri = cluster.get("triangulation") or {}
        if isinstance(tri, Mapping):
            source_ind = float(tri.get("source_independence", 0.0))
            domain_spread = float(tri.get("domain_spread", 0.0))
            contradiction = float(tri.get("contradiction_bonus", 0.0))
            confidence = float(tri.get("confidence", 0.0))
            analyst_review = bool(tri.get("analyst_review", False))
        else:
            source_ind = float(getattr(tri, "source_independence", 0.0))
            domain_spread = float(getattr(tri, "domain_spread", 0.0))
            contradiction = float(getattr(tri, "contradiction_bonus", 0.0))
            confidence = float(getattr(tri, "confidence", 0.0))
            analyst_review = bool(getattr(tri, "analyst_review", False))
        cluster_id = str(cluster.get("id", "cluster"))
        raw_url = str(cluster.get("raw_url") or "")
        if not raw_url:
            urls = cluster.get("source_urls") or []
            raw_url = str(urls[0]) if urls else ""
    else:
        cluster_id = cluster.id
        source_ind = float(cluster.triangulation.source_independence)
        domain_spread = float(cluster.triangulation.domain_spread)
        contradiction = float(cluster.triangulation.contradiction_bonus)
        confidence = float(cluster.triangulation.confidence)
        analyst_review = bool(cluster.triangulation.analyst_review)
        raw_url = ""

    return {
        "id": cluster_id,
        "confidence": round(confidence, 3),
        "source_independence": round(source_ind, 3),
        "domain_spread": round(domain_spread, 3),
        "contradiction_bonus": round(contradiction, 3),
        "analyst_review": analyst_review,
        "raw_url": raw_url,
    }


def render_triangulation_panel(
    clusters: Sequence[ThreatCluster | Mapping[str, Any]],
    *,
    st_module: Any = None,
) -> dict[str, Any]:
    """Display corroborated vs single-source clusters and contradiction/review alerts."""
    st = _resolve_st(st_module)
    st.subheader("Triangulation & Contradiction Analysis")

    if not clusters:
        st.info("No clusters available for triangulation analysis.")
        return {
            "total": 0,
            "corroborated": 0,
            "single_source": 0,
            "analyst_review_count": 0,
        }

    rows = [_extract_triangulation_fields(c) for c in clusters]
    corroborated = sum(1 for r in rows if r["source_independence"] > 0.0)
    single_source = len(rows) - corroborated
    analyst_review_count = sum(1 for r in rows if r["analyst_review"])

    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Corroborated Clusters", corroborated)
    with col2:
        st.metric("Single-Source Clusters", single_source)
    with col3:
        st.metric("Analyst Review Alerts", analyst_review_count)

    if analyst_review_count > 0:
        st.warning(
            f"{analyst_review_count} cluster(s) flagged for analyst review due to "
            "opposing signals / source contradictions."
        )

    st.dataframe(rows, use_container_width=True, hide_index=True)
    return {
        "total": len(rows),
        "corroborated": corroborated,
        "single_source": single_source,
        "analyst_review_count": analyst_review_count,
    }


def render_narratives_timeline(
    narratives: Sequence[NarrativeSuggestion | Mapping[str, Any]],
    events: Sequence[UnifiedEvent | Mapping[str, Any]],
    *,
    st_module: Any = None,
) -> dict[str, Any]:
    """Display ranked narrative suggestions with Pin buttons and an event timeline."""
    st = _resolve_st(st_module)
    st.subheader("Suggested Narratives & Longitudinal Timeline")

    session_state = _ensure_session_state(st)
    pinned_store = session_state.get("th_pinned_narratives")
    if not isinstance(pinned_store, list):
        pinned_store = []
        session_state["th_pinned_narratives"] = pinned_store

    if not narratives:
        st.info("No narrative suggestions available yet.")
    else:
        for item in narratives:
            if isinstance(item, Mapping):
                cluster_id = str(item.get("cluster_id", ""))
                title = str(item.get("title", cluster_id))
                impact = float(item.get("impact_score", 0.0))
                reason = str(item.get("reason", ""))
            else:
                cluster_id = item.cluster_id
                title = item.title
                impact = item.impact_score
                reason = item.reason

            col_info, col_btn = st.columns([4, 1])
            with col_info:
                st.markdown(f"**{title}** — Impact `{impact:.2f}` ({reason})")
            with col_btn:
                if st.button("Pin / Track", key=f"pin_narrative_{cluster_id}"):
                    if cluster_id and cluster_id not in pinned_store:
                        pinned_store.append(cluster_id)
                if cluster_id in pinned_store:
                    st.success("Pinned / Tracking")

    timeline_rows: list[dict[str, Any]] = []
    domain_counts: Counter[str] = Counter()
    for ev in events:
        if isinstance(ev, Mapping):
            ts = str(ev.get("timestamp", ""))
            domain = str(ev.get("domain", "unknown"))
            source = str(ev.get("source", "unknown"))
            title = str(ev.get("title", ""))
        else:
            ts = ev.timestamp.isoformat()
            domain = ev.domain.value
            source = ev.source
            title = ev.title
        domain_counts[domain] += 1
        timeline_rows.append(
            {
                "timestamp": ts,
                "domain": domain,
                "source": source,
                "title": title,
            }
        )

    timeline_rows.sort(key=lambda r: r["timestamp"], reverse=True)
    if timeline_rows:
        if hasattr(st, "bar_chart"):
            st.bar_chart(dict(domain_counts))
        st.dataframe(timeline_rows, use_container_width=True, hide_index=True)
    else:
        st.info("No timeline events recorded yet.")

    return {
        "pinned_cluster_ids": list(pinned_store),
        "timeline_count": len(timeline_rows),
    }


def render_countermeasures_panel(
    countermeasures: Sequence[CountermeasureCard | Mapping[str, Any]],
    *,
    st_module: Any = None,
) -> list[str]:
    """Display D3FEND + DISARM Blue countermeasure cards with 'Mark Applied' buttons."""
    st = _resolve_st(st_module)
    st.subheader("Defensive Countermeasures (D3FEND & DISARM Blue)")

    if not countermeasures:
        st.info("No countermeasures mapped for current clusters.")
        return []

    session_state = _ensure_session_state(st)
    applied_store = session_state.get("th_applied_countermeasures")
    if not isinstance(applied_store, list):
        applied_store = []
        session_state["th_applied_countermeasures"] = applied_store

    for idx, card in enumerate(countermeasures):
        if isinstance(card, Mapping):
            cm_id = str(card.get("id", f"cm-{idx}"))
            framework = str(card.get("framework", "D3FEND"))
            title = str(card.get("title", cm_id))
            priority = str(card.get("priority", "medium"))
            tactic = str(card.get("tactic", ""))
            tech_id = str(card.get("source_technique_id", ""))
            description = str(card.get("description", ""))
            steps = list(card.get("action_steps") or [])
        else:
            cm_id = card.id
            framework = card.framework
            title = card.title
            priority = card.priority
            tactic = card.tactic
            tech_id = card.source_technique_id
            description = card.description
            steps = list(card.action_steps)

        header = f"[{framework}] {cm_id}: {title} ({priority.upper()})"
        with st.expander(header):
            st.caption(f"Tactic: {tactic} | Mapped from: {tech_id}")
            st.markdown(description)
            for step in steps:
                st.markdown(f"- {step}")
            if st.button("Mark Applied", key=f"apply_cm_{cm_id}_{idx}"):
                if cm_id and cm_id not in applied_store:
                    applied_store.append(cm_id)
            if cm_id in applied_store:
                st.success("Applied")

    return list(applied_store)
