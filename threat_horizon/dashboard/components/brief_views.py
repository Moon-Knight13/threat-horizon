"""Executive signal, triangulation proof cards, and I&W evidence UI components."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from html import escape
from typing import Any


def _resolve_st(st_module: Any) -> Any:
    """Return injected Streamlit-compatible module or lazily import streamlit."""
    if st_module is not None:
        return st_module
    import streamlit as st

    return st


def render_executive_signal(
    data: Mapping[str, Any] | None,
    *,
    st_module: Any = None,
) -> dict[str, Any]:
    """Render the Noise-to-Signal executive strip and cross-domain escalation alert."""
    st = _resolve_st(st_module)
    payload = data or {}

    noise = payload.get("noise_reduction") or {}
    raw_events = int(noise.get("raw_events", len(payload.get("events") or ())))
    total_clusters = int(noise.get("total_clusters", len(payload.get("clusters") or ())))
    corroborated_clusters = int(noise.get("corroborated_clusters", 0))

    source_summary = payload.get("source_summary") or []
    active_sources = len(source_summary)

    warnings = payload.get("warnings") or {}
    escalated = bool(warnings.get("cross_domain_escalation", False))
    overall_level = str(warnings.get("overall_level", "ROUTINE"))

    st.markdown(
        '<div class="th-signal-strip">'
        f"<strong>Noise-to-Signal:</strong> {raw_events:,} raw OSINT events "
        f"&rarr; {total_clusters:,} correlated clusters "
        f"&rarr; <strong>{corroborated_clusters:,} corroborated signals</strong> "
        f"across {active_sources} active source(s)."
        "</div>",
        unsafe_allow_html=True,
    )

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Raw OSINT Events", f"{raw_events:,}")
    with col2:
        st.metric("Correlated Clusters", f"{total_clusters:,}")
    with col3:
        st.metric("Corroborated Signals", f"{corroborated_clusters:,}")
    with col4:
        st.metric("Active Sources", active_sources)

    if escalated:
        st.warning(
            f"Cross-Domain Escalation Active — Overall Posture: {overall_level} "
            "(3+ intelligence domains at ELEVATED or higher)"
        )
    else:
        st.info(f"Overall Intelligence Posture: {overall_level}")

    return {
        "raw_events": raw_events,
        "total_clusters": total_clusters,
        "corroborated_clusters": corroborated_clusters,
        "active_sources": active_sources,
        "cross_domain_escalation": escalated,
        "overall_level": overall_level,
    }


def _render_grade_pills_html(pills: Sequence[Mapping[str, Any]]) -> str:
    """Build HTML pills showing domain, source, grade badge, and event count."""
    parts: list[str] = []
    for pill in pills:
        domain = escape(str(pill.get("domain", "unknown")))
        source = escape(str(pill.get("source", "")))
        grade = str(pill.get("grade", "C")).strip().upper()
        grade_class = f"grade-{grade.lower()}" if grade in {"A", "B", "C"} else "grade-c"
        count = int(pill.get("count", 1))
        label = (
            f"{domain} · {source} [{grade}] ({count})"
            if source
            else f"{domain} [{grade}] ({count})"
        )
        parts.append(f'<span class="th-grade-badge {grade_class}">{label}</span>')
    return " ".join(parts)


def render_triangulation_proof_cards(
    proofs: Sequence[Mapping[str, Any]] | None,
    *,
    show_single_source: bool = False,
    st_module: Any = None,
) -> list[Mapping[str, Any]]:
    """Render triangulation proof cards with confidence, grade pills, breakdown, and lineage."""
    st = _resolve_st(st_module)
    st.subheader("Triangulation Proof Cards")

    if not proofs:
        st.info("No triangulation proof cards available yet.")
        return []

    corroborated = [p for p in proofs if p.get("is_corroborated", True)]
    if show_single_source:
        visible = list(proofs)
    elif corroborated:
        visible = corroborated
    else:
        visible = list(proofs)
        st.caption("Showing single-source clusters (awaiting multi-source corroboration).")

    for idx, proof in enumerate(visible):
        title = escape(str(proof.get("title", proof.get("cluster_id", f"Cluster {idx + 1}"))))
        confidence_pct = int(proof.get("confidence_pct", 0))
        pills = proof.get("domain_grade_pills") or []
        pills_html = _render_grade_pills_html(pills)

        st.markdown(
            f'<div class="th-proof-card">'
            f"<div><strong>{title}</strong> — Confidence: <strong>{confidence_pct}%</strong></div>"
            f'<div style="margin-top: 0.4rem;">{pills_html}</div>'
            f"</div>",
            unsafe_allow_html=True,
        )

        breakdown = proof.get("breakdown") or {}
        st.caption(
            "Why Trust This (Triangulation Breakdown): "
            f"Independence (35%): {float(breakdown.get('independence', 0.0)):.2f} | "
            f"Domain Spread (30%): {float(breakdown.get('domain_spread', 0.0)):.2f} | "
            f"Temporal (25%): {float(breakdown.get('temporal', 0.0)):.2f} | "
            f"Contradiction (10%): {float(breakdown.get('contradiction', 0.0)):.2f}"
        )

        shared_entities = [str(e) for e in (proof.get("shared_entities") or []) if e]
        if shared_entities:
            st.markdown(f"**Shared Entity / CVE Bridge:** `{', '.join(shared_entities)}`")

        if proof.get("contradiction_flag") or proof.get("analyst_review"):
            st.warning("Contradiction / Analyst Review Flagged — opposing signals detected.")

        urls: list[str] = []
        seen_urls: set[str] = set()
        for pill in pills:
            for raw_url in pill.get("urls") or ():
                url_str = str(raw_url).strip()
                if url_str and url_str not in seen_urls:
                    seen_urls.add(url_str)
                    urls.append(url_str)

        with st.expander(f"Source Lineage URLs ({len(urls)})"):
            if urls:
                for url in urls:
                    st.markdown(f"- [{url}]({url})")
            else:
                st.caption("No external source URLs recorded for this cluster.")

    return visible


def render_iw_evidence_chain(
    iw_evidence: Sequence[Mapping[str, Any]] | None,
    warnings: Mapping[str, Any] | None = None,
    *,
    st_module: Any = None,
) -> list[Mapping[str, Any]]:
    """Render firing Grabo I&W indicators linked to supporting clusters and source URLs."""
    st = _resolve_st(st_module)
    st.subheader("Grabo I&W Evidence Chain")

    if warnings and warnings.get("cross_domain_escalation"):
        overall = warnings.get("overall_level", "HIGH")
        st.warning(f"Cross-Domain Escalation Active ({overall})")

    if not iw_evidence:
        st.info("No firing Grabo I&W indicators with cluster evidence.")
        return []

    items = list(iw_evidence)
    for item in items:
        ind_id = str(item.get("id", "I&W"))
        domain = str(item.get("domain", "unknown")).upper()
        description = str(item.get("description", ""))
        weight = float(item.get("weight", 0.0))
        status = str(item.get("status", "firing"))
        cluster_ids = [str(cid) for cid in (item.get("evidence_cluster_ids") or [])]
        evidence_urls = [str(u) for u in (item.get("evidence_urls") or []) if u]

        header = f"[{domain}] {ind_id}: {description} (weight={weight:.2f}, status={status})"
        with st.expander(header):
            if cluster_ids:
                st.markdown(f"**Supporting Clusters:** `{', '.join(cluster_ids)}`")
            if evidence_urls:
                for url in evidence_urls:
                    st.markdown(f"- [{url}]({url})")
            else:
                st.caption("No source URLs attached to this indicator.")

    return items
