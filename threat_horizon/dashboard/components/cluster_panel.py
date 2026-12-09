"""Cluster list ranking and dataframe rendering component (Story 7.3, FR-31)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from threat_horizon.dashboard.theme import SpaceName, resolve_space
from threat_horizon.models.cluster import PersonalRelevance, ThreatCluster
from threat_horizon.models.event import UnifiedEvent


def _resolve_st(st_module: Any) -> Any:
    if st_module is not None:
        return st_module
    import streamlit as st

    return st


def compute_relevance_score(cluster: ThreatCluster | Mapping[str, Any]) -> float:
    """Compute a 0.0-1.0 personal relevance score for a cluster."""
    if isinstance(cluster, Mapping):
        explicit = cluster.get("relevance")
        if isinstance(explicit, (int, float)):
            return max(0.0, min(1.0, float(explicit)))
        personal_raw = cluster.get("personal")
        if personal_raw is None:
            return 0.0
        personal = (
            personal_raw
            if isinstance(personal_raw, PersonalRelevance)
            else PersonalRelevance.model_validate(personal_raw)
        )
    else:
        personal_obj = cluster.personal
        if personal_obj is None:
            return 0.0
        personal = personal_obj

    score = 0.0
    score += 0.15 * min(len(personal.affected_sectors), 2)
    score += 0.15 * min(len(personal.affected_skills), 2)
    score += 0.10 * min(len(personal.tech_exposure), 2)
    score += 0.10 * min(len(personal.action_items), 2)
    if personal.homelab_risk:
        score += 0.25
    if personal.career_signal:
        score += 0.20
    return round(min(1.0, score), 3)


def _cluster_title(cluster: ThreatCluster | Mapping[str, Any]) -> str:
    if isinstance(cluster, Mapping):
        title = cluster.get("title")
        if isinstance(title, str) and title.strip():
            return title.strip()
        entities = cluster.get("entities") or []
        values = [
            str(e.get("value") if isinstance(e, Mapping) else getattr(e, "value", "")).strip()
            for e in entities
        ]
        non_empty = [v for v in values if v][:2]
        return " / ".join(non_empty) if non_empty else str(cluster.get("id", "cluster"))

    entity_values = [e.value for e in cluster.entities[:2] if e.value]
    return " / ".join(entity_values) if entity_values else cluster.id


def _cluster_to_row(cluster: ThreatCluster | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(cluster, Mapping):
        cluster_id = str(cluster.get("id", ""))
        raw_domains = cluster.get("domains") or []
        domains_str = ", ".join(
            getattr(d, "value", str(d)) for d in raw_domains
        )
        triangulation = cluster.get("triangulation") or {}
        confidence = float(
            triangulation.get("confidence", cluster.get("confidence", 0.0))
            if isinstance(triangulation, Mapping)
            else getattr(triangulation, "confidence", 0.0)
        )
        warning_level = getattr(
            cluster.get("warning_level", "ROUTINE"),
            "value",
            str(cluster.get("warning_level", "ROUTINE")),
        )
    else:
        cluster_id = cluster.id
        domains_str = ", ".join(d.value for d in cluster.domains)
        confidence = float(cluster.triangulation.confidence)
        warning_level = cluster.warning_level.value

    return {
        "id": cluster_id,
        "title": _cluster_title(cluster),
        "domains": domains_str,
        "confidence": round(confidence, 3),
        "relevance": compute_relevance_score(cluster),
        "warning_level": warning_level,
    }


def rank_clusters(
    clusters: Sequence[ThreatCluster | Mapping[str, Any]],
    space: SpaceName | str = SpaceName.PERSONAL,
) -> list[dict[str, Any]]:
    """Rank clusters by personal relevance (Personal) or confidence (Business/Defence)."""
    resolved_space = space if isinstance(space, SpaceName) else resolve_space(space)
    rows = [_cluster_to_row(c) for c in clusters]
    if resolved_space == SpaceName.PERSONAL:
        return sorted(rows, key=lambda r: (r["relevance"], r["confidence"]), reverse=True)
    return sorted(rows, key=lambda r: (r["confidence"], r["relevance"]), reverse=True)


def render_cluster_panel(
    clusters: Sequence[ThreatCluster | Mapping[str, Any]],
    *,
    space: SpaceName | str = SpaceName.PERSONAL,
    st_module: Any = None,
) -> list[dict[str, Any]]:
    """Render ranked clusters as a Streamlit dataframe or an awaiting-cycle banner."""
    st = _resolve_st(st_module)
    if not clusters:
        st.info("Awaiting first correlation cycle...")
        return []

    resolved_space = space if isinstance(space, SpaceName) else resolve_space(space)
    ranked = rank_clusters(clusters, space=resolved_space)

    if resolved_space == SpaceName.PERSONAL:
        column_order: tuple[str, ...] = (
            "title",
            "domains",
            "warning_level",
            "confidence",
            "relevance",
        )
    else:
        column_order = ("title", "domains", "warning_level", "confidence")

    df_kwargs: dict[str, Any] = {
        "column_order": column_order,
        "use_container_width": True,
        "hide_index": True,
    }
    column_config_mod = getattr(st, "column_config", None)
    if column_config_mod is not None and hasattr(column_config_mod, "ProgressColumn"):
        display_rows = [
            {**row, "confidence": round(row["confidence"] * 100, 1)} for row in ranked
        ]
        df_kwargs["column_config"] = {
            "confidence": column_config_mod.ProgressColumn(
                "Confidence",
                min_value=0,
                max_value=100,
                format="%.0f%%",
            ),
        }
    else:
        display_rows = [
            {**row, "confidence": f"{round(row['confidence'] * 100)}%"} for row in ranked
        ]

    st.dataframe(display_rows, **df_kwargs)
    return ranked


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    """Read an attribute or mapping key uniformly."""
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _enum_str(value: Any, default: str = "") -> str:
    """Return string representation for an enum or scalar value."""
    if value is None:
        return default
    return str(getattr(value, "value", value))


def render_cluster_drilldown(
    cluster: ThreatCluster | Mapping[str, Any] | None,
    events: Sequence[UnifiedEvent | Mapping[str, Any]],
    *,
    st_module: Any = None,
) -> dict[str, Any]:
    """Render analyst drill-down showing constituent events, entities, tags, and URLs."""
    st = _resolve_st(st_module)
    if cluster is None:
        st.info("Select a cluster to inspect its constituent events, entities, and source URLs.")
        return {}

    row = _cluster_to_row(cluster)
    cluster_event_ids = {str(eid) for eid in (_get_field(cluster, "events") or [])}
    matched_events = [
        evt for evt in events if str(_get_field(evt, "id", "")) in cluster_event_ids
    ]

    st.subheader(f"Cluster Drill-Down: {row['title']}")
    st.caption(
        f"Warning Level: {row['warning_level']} · "
        f"Confidence: {round(row['confidence'] * 100)}% · "
        f"Domains: {row['domains'] or 'unknown'} · "
        f"Events: {len(matched_events)}"
    )

    unique_entities: list[tuple[str, str]] = []
    seen_entities: set[tuple[str, str]] = set()
    raw_entity_lists = [_get_field(cluster, "entities") or []] + [
        _get_field(evt, "entities") or [] for evt in matched_events
    ]
    for entity_list in raw_entity_lists:
        for ent in entity_list:
            etype = str(_get_field(ent, "type", "")).strip()
            evalue = str(_get_field(ent, "value", "")).strip()
            if evalue and (etype, evalue) not in seen_entities:
                seen_entities.add((etype, evalue))
                unique_entities.append((etype, evalue))

    formatted_entities = [
        f"{etype}: {evalue}" if etype else evalue for etype, evalue in unique_entities
    ]
    if formatted_entities:
        st.markdown("**Entities:** " + " · ".join(f"`{item}`" for item in formatted_entities))
    else:
        st.caption("No entities extracted.")

    unique_frameworks: list[tuple[str, str, str | None]] = []
    seen_frameworks: set[tuple[str, str]] = set()
    for evt in matched_events:
        for fw in _get_field(evt, "frameworks") or []:
            fw_name = str(_get_field(fw, "framework", "")).strip()
            tech_id = str(_get_field(fw, "technique_id", "")).strip()
            tech_name = _get_field(fw, "technique_name")
            if fw_name and tech_id and (fw_name, tech_id) not in seen_frameworks:
                seen_frameworks.add((fw_name, tech_id))
                unique_frameworks.append(
                    (fw_name, tech_id, str(tech_name).strip() if tech_name else None)
                )

    formatted_frameworks = [
        f"{fw} {tid}" + (f" — {tname}" if tname else "")
        for fw, tid, tname in unique_frameworks
    ]
    if formatted_frameworks:
        st.markdown(
            "**ATT&CK / DISARM Tags:** "
            + " · ".join(f"`{tag}`" for tag in formatted_frameworks)
        )
    else:
        st.caption("No framework tags mapped.")

    urls: list[str] = []
    if not matched_events:
        st.info("No constituent events available for this cluster.")
    else:
        st.markdown("**Constituent Events & Source Lineage**")
        for evt in matched_events:
            grade = _enum_str(_get_field(evt, "source_grade", "C"), "C").upper()
            source = str(_get_field(evt, "source", "unknown"))
            domain = _enum_str(_get_field(evt, "domain", "unknown"), "unknown")
            evt_title = str(_get_field(evt, "title", "Untitled Event"))
            summary = str(_get_field(evt, "summary", "")).strip()
            url = _get_field(evt, "url")
            if isinstance(url, str) and url.strip():
                clean_url = url.strip()
                urls.append(clean_url)
                link_part = f" — [Source Link]({clean_url})"
            else:
                link_part = ""
            st.markdown(f"- **[{grade}]** **{source}** ({domain}): {evt_title}{link_part}")
            if summary:
                st.caption(summary)

    return {
        "cluster_id": row["id"],
        "title": row["title"],
        "event_count": len(matched_events),
        "entities": formatted_entities,
        "frameworks": formatted_frameworks,
        "urls": urls,
    }
