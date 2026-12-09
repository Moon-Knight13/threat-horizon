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
    show_escalation_banner: bool = True,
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

    if show_escalation_banner:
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


def _origin_badge(origin: str | None, *, is_live: bool = False) -> str:
    """Return a transparent provenance label: LIVE OSINT vs SIMULATED OPERATIONAL FEED."""
    norm = (origin or "").strip().lower()
    if norm == "live" or (not norm and is_live):
        return "LIVE OSINT"
    if norm in {"simulated", "mock_operational", "demo"}:
        return "SIMULATED OPERATIONAL FEED"
    return "SIMULATED OPERATIONAL FEED"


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


def _render_proof_card(
    st: Any,
    proof: Mapping[str, Any],
    idx: int,
    *,
    clusters_by_id: Mapping[str, Any] | None = None,
    events: Sequence[Any] | None = None,
) -> None:
    """Render a single triangulation proof card with optional inline analyst drill-down."""
    title = escape(str(proof.get("title", proof.get("cluster_id", f"Cluster {idx + 1}"))))
    confidence_pct = int(proof.get("confidence_pct", 0))
    origin_label = _origin_badge(proof.get("origin"))
    pills = proof.get("domain_grade_pills") or []
    pills_html = _render_grade_pills_html(pills)

    st.markdown(
        f'<div class="th-proof-card">'
        f"<div><strong>{title}</strong> — Confidence: <strong>{confidence_pct}%</strong> "
        f"· <code>{origin_label}</code></div>"
        f'<div style="margin-top: 0.4rem;">{pills_html}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )
    st.markdown(f"**So What?** {build_so_what_summary(proof)}")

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

    cluster_id = str(proof.get("cluster_id", ""))
    linked_cluster = clusters_by_id.get(cluster_id) if clusters_by_id else None
    expander_label = (
        f"Drill Down: Lineage & Evidence ({len(urls)} URLs)"
        if linked_cluster is not None
        else f"Source Lineage URLs ({len(urls)})"
    )
    with st.expander(expander_label):
        if linked_cluster is not None and events is not None:
            from threat_horizon.dashboard.components.cluster_panel import (
                render_cluster_drilldown,
            )

            render_cluster_drilldown(linked_cluster, events, st_module=st)
        elif urls:
            for url in urls:
                st.markdown(f"- [{url}]({url})")
        else:
            st.caption("No external source URLs recorded for this cluster.")


def render_triangulation_proof_cards(
    proofs: Sequence[Mapping[str, Any]] | None,
    *,
    show_single_source: bool = False,
    max_primary: int | None = None,
    clusters_by_id: Mapping[str, Any] | None = None,
    events: Sequence[Any] | None = None,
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

    primary = visible[:max_primary] if max_primary is not None else visible
    remaining = visible[max_primary:] if max_primary is not None else []

    for idx, proof in enumerate(primary):
        _render_proof_card(
            st,
            proof,
            idx,
            clusters_by_id=clusters_by_id,
            events=events,
        )

    if remaining:
        with st.expander(f"Remaining Threat Signals ({len(remaining)})"):
            for rem in remaining:
                rem_title = str(rem.get("title", rem.get("cluster_id", "Cluster")))
                rem_conf = int(rem.get("confidence_pct", 0))
                rem_origin = _origin_badge(rem.get("origin"))
                st.markdown(
                    f"- **{rem_title}** ({rem_conf}% · `{rem_origin}`): "
                    f"{build_so_what_summary(rem)}"
                )

    return primary


def render_iw_evidence_chain(
    iw_evidence: Sequence[Mapping[str, Any]] | None,
    warnings: Mapping[str, Any] | None = None,
    *,
    show_escalation_banner: bool = True,
    st_module: Any = None,
) -> list[Mapping[str, Any]]:
    """Render firing Grabo I&W indicators linked to supporting clusters and source URLs."""
    st = _resolve_st(st_module)
    st.subheader("Grabo I&W Evidence Chain")

    if show_escalation_banner and warnings and warnings.get("cross_domain_escalation"):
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


def _severity_from_confidence(confidence_pct: int) -> str:
    if confidence_pct >= 75:
        return "HIGH"
    if confidence_pct >= 50:
        return "ELEVATED"
    return "ROUTINE"


def build_so_what_summary(proof: Mapping[str, Any]) -> str:
    """Translate a technical cluster proof into a plain-English operational 'So What?'."""
    confidence_pct = int(proof.get("confidence_pct", 0))
    severity = _severity_from_confidence(confidence_pct)
    pills = proof.get("domain_grade_pills") or []
    domains = sorted({str(p.get("domain", "")).strip() for p in pills if p.get("domain")})
    source_count = sum(int(p.get("count", 1)) for p in pills) or 1

    raw_entities = [
        str(e).strip()
        for e in (proof.get("shared_entities") or [])
        if str(e).strip() and not str(e).strip().upper().startswith("CVE-")
    ]
    focus_area = ", ".join(raw_entities[:3]) if raw_entities else (
        ", ".join(domains[:2]) if domains else "core operations"
    )
    domain_phrase = " and ".join(domains[:2]) if domains else "multi-domain"

    if proof.get("contradiction_flag") or proof.get("analyst_review"):
        posture_action = (
            "Conflicting reports detected — task watch officers to verify before escalating."
        )
    elif severity == "HIGH":
        posture_action = (
            "Immediate readiness check recommended: harden exposed capabilities "
            "and brief leadership."
        )
    elif severity == "ELEVATED":
        posture_action = (
            "Maintain heightened watch and review defensive posture for affected capabilities."
        )
    else:
        posture_action = "Monitor routinely; no immediate operational posture change required."

    return (
        f"{severity}: {source_count} report(s) across {domain_phrase} channels indicate "
        f"potential impact on {focus_area}. {posture_action}"
    )


def render_commander_brief(
    data: Mapping[str, Any] | None,
    *,
    st_module: Any = None,
) -> dict[str, Any]:
    """Render a 30-second plain-English Commander Brief leading with mission impact."""
    st = _resolve_st(st_module)
    payload = data or {}
    st.subheader("30-Second Commander Brief — Mission Impact & Posture")

    warnings = payload.get("warnings") or {}
    posture = str(warnings.get("overall_level", "ROUTINE")).upper()
    escalated = bool(warnings.get("cross_domain_escalation", False))

    source_summary = payload.get("source_summary") or ()
    origins = {str(s.get("origin", "")).lower() for s in source_summary if isinstance(s, Mapping)}
    has_live = "live" in origins or bool(payload.get("is_live"))
    has_sim = bool(origins & {"simulated", "mock_operational", "demo", "fixture"}) or not has_live
    if has_live and has_sim:
        provenance_banner = "LIVE OSINT + SIMULATED OPERATIONAL FEED"
    elif has_live:
        provenance_banner = "LIVE OSINT"
    else:
        provenance_banner = "SIMULATED OPERATIONAL FEED"
    st.caption(f"Data Provenance: {provenance_banner}")

    proofs = list(payload.get("triangulation_proofs") or ())
    corroborated = [p for p in proofs if p.get("is_corroborated", True)]

    if escalated:
        st.warning(
            f"Recommended Posture: {posture} — Cross-domain activity detected across 3+ "
            "intelligence domains. Focus leadership attention on corroborated threats below."
        )
    else:
        st.info(
            f"Recommended Posture: {posture} — No cross-domain escalation active. "
            "Continue standard operational monitoring."
        )

    top_items = (corroborated or proofs)[:3]
    if not top_items:
        st.caption("No priority operational threats require commander action right now.")
    else:
        for idx, proof in enumerate(top_items, start=1):
            st.markdown(f"**Priority {idx} — So What?** {build_so_what_summary(proof)}")

    return {
        "posture": posture,
        "escalated": escalated,
        "corroborated_count": len(corroborated),
        "priority_count": len(top_items),
    }


def render_operational_actions(
    countermeasures: Sequence[Mapping[str, Any] | Any] | None,
    *,
    st_module: Any = None,
) -> list[str]:
    """Render recommended actions in plain operational language for commanders."""
    st = _resolve_st(st_module)
    st.subheader("Recommended Operational Actions")

    if not countermeasures:
        st.info("No immediate operational actions required.")
        return []

    rendered_titles: list[str] = []
    for card in countermeasures:
        if isinstance(card, Mapping):
            title = str(card.get("title", "Operational Action"))
            priority = str(card.get("priority", "medium")).upper()
            description = str(card.get("description", ""))
            steps = [str(s) for s in (card.get("action_steps") or ())]
        else:
            title = str(getattr(card, "title", "Operational Action"))
            priority = str(getattr(card, "priority", "medium")).upper()
            description = str(getattr(card, "description", ""))
            steps = [str(s) for s in (getattr(card, "action_steps", ()) or ())]

        rendered_titles.append(title)
        with st.expander(f"[{priority}] {title}"):
            if description:
                st.markdown(description)
            for step in steps:
                st.markdown(f"- **Order:** {step}")

    return rendered_titles
