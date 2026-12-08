"""Cluster list ranking and dataframe rendering component (Story 7.3, FR-31)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from threat_horizon.dashboard.theme import SpaceName, resolve_space
from threat_horizon.models.cluster import PersonalRelevance, ThreatCluster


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

    ranked = rank_clusters(clusters, space=space)
    st.dataframe(
        ranked,
        column_order=("title", "domains", "confidence", "relevance"),
        use_container_width=True,
        hide_index=True,
    )
    return ranked
