"""Grabo I&W domain warning levels and operational interpretation panel (Story 7.3, #97)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from threat_horizon.models.enums import Domain, WarningLevel

IW_DOMAINS: tuple[Domain, ...] = (
    Domain.CYBER,
    Domain.INFO_OPS,
    Domain.FINANCIAL,
    Domain.GEOPOLITICAL,
    Domain.SOCIAL,
    Domain.GOVERNMENT,
)

_LEVEL_ORDER: dict[WarningLevel, int] = {
    WarningLevel.ROUTINE: 0,
    WarningLevel.ELEVATED: 1,
    WarningLevel.HIGH: 2,
    WarningLevel.CRITICAL: 3,
}

_DOMAIN_LABELS: dict[Domain, str] = {
    Domain.CYBER: "Cyber",
    Domain.INFO_OPS: "Info Ops",
    Domain.FINANCIAL: "Financial",
    Domain.GEOPOLITICAL: "Geopolitical",
    Domain.SOCIAL: "Social",
    Domain.GOVERNMENT: "Government",
}

_DOMAIN_GUIDANCE: dict[Domain, dict[WarningLevel, tuple[str, str, str]]] = {
    Domain.CYBER: {
        WarningLevel.ROUTINE: (
            "Normal vulnerability disclosure and background scanning across monitored networks.",
            "No immediate operational disruption to mission systems expected.",
            "Maintain routine patch cadence and standard SOC watch.",
        ),
        WarningLevel.ELEVATED: (
            "Increased probing or high-severity vulnerability disclosures "
            "affecting core infrastructure.",
            "Elevated risk of opportunistic exploitation against unpatched edge or OT assets.",
            "Prioritise CISA KEV / edge-appliance patching and tighten perimeter telemetry.",
        ),
        WarningLevel.HIGH: (
            "Active exploitation or coordinated intrusion indicators observed "
            "across multiple sources.",
            "High likelihood of targeted disruption or credential compromise within 24-72 hours.",
            "Brief J2/SOC lead; enforce emergency patch window and verify immutable backups.",
        ),
        WarningLevel.CRITICAL: (
            "Imminent or ongoing destructive cyber campaign against critical "
            "or defence infrastructure.",
            "Direct threat to command-and-control availability and logistics continuity.",
            "Activate cyber incident response posture, isolate affected enclaves, "
            "and brief command.",
        ),
    },
    Domain.INFO_OPS: {
        WarningLevel.ROUTINE: (
            "Standard state-media messaging with no coordinated narrative surge detected.",
            "Public information environment remains stable without acute manipulation.",
            "Continue baseline GDELT tone and narrative monitoring.",
        ),
        WarningLevel.ELEVATED: (
            "Measurable negative tone shift and coordinated narrative framing "
            "across monitored outlets.",
            "Adversary may be shaping public perception ahead of diplomatic or operational moves.",
            "Alert strategic communications; prepare factual pre-bunking talking points.",
        ),
        WarningLevel.HIGH: (
            "Synchronised disinformation or false-flag provocation claims amplifying rapidly.",
            "High risk of misattribution, public confusion, or manufactured pretext "
            "for escalation.",
            "Deploy DISARM Blue counter-narratives and coordinate verified messaging "
            "with partners.",
        ),
        WarningLevel.CRITICAL: (
            "Full-spectrum information campaign paired with platform disruption or spoofed alerts.",
            "Severe risk of panic narratives or impaired public emergency communications.",
            "Issue authoritative multi-channel advisories immediately and brief senior leadership.",
        ),
    },
    Domain.FINANCIAL: {
        WarningLevel.ROUTINE: (
            "Trade, sanctions, and strategic commodity flows operating within normal bounds.",
            "No acute economic coercion or supply-chain shock signalled.",
            "Maintain routine monitoring of export controls and energy supply feeds.",
        ),
        WarningLevel.ELEVATED: (
            "Emerging sanctions, export-control, or energy supply disruption signals detected.",
            "Potential second-order cost or lead-time pressure on defence and critical logistics.",
            "Review supplier exposure in affected sectors and flag logistics dependencies.",
        ),
        WarningLevel.HIGH: (
            "Broadening financial restrictions, capital controls, or strategic "
            "commodity disruptions.",
            "Substantial risk of supply-chain bottlenecks and market volatility "
            "impacting readiness.",
            "Convene supply-chain resilience review and activate alternate sourcing plans.",
        ),
        WarningLevel.CRITICAL: (
            "Severe economic warfare indicators: clearing restrictions, rationing, "
            "or asset freezes.",
            "Immediate threat to critical supply continuity and allied financial stability.",
            "Escalate to national resilience leads; execute contingency procurement protocols.",
        ),
    },
    Domain.GEOPOLITICAL: {
        WarningLevel.ROUTINE: (
            "Diplomatic channels and treaty posture remain within normal peacetime parameters.",
            "No imminent state-level crisis escalation indicated by diplomatic reporting.",
            "Maintain standard diplomatic and border-posture watch.",
        ),
        WarningLevel.ELEVATED: (
            "Unscheduled security sessions, summit cancellations, or heightened "
            "diplomatic friction.",
            "Early warning of deteriorating bilateral relations and potential crisis posturing.",
            "Increase watch-desk reporting frequency and review regional contingency plans.",
        ),
        WarningLevel.HIGH: (
            "Evacuation advisories, treaty suspensions, or emergency alliance "
            "consultations underway.",
            "High probability of near-term political-military escalation or border restrictions.",
            "Brief command staff on regional posture; verify personnel accountability and comms.",
        ),
        WarningLevel.CRITICAL: (
            "Emergency powers, mobilisation decrees, or formal ultimatums reported.",
            "Strategic crisis imminent or underway with direct implications for force readiness.",
            "Transition watch to crisis battle-rhythm and brief senior leadership immediately.",
        ),
    },
    Domain.SOCIAL: {
        WarningLevel.ROUTINE: (
            "Civil preparedness and public-alert indicators remain at baseline levels.",
            "No abnormal civilian disruption or emergency mobilisation observed.",
            "Continue routine open-source civil-preparedness monitoring.",
        ),
        WarningLevel.ELEVATED: (
            "Unscheduled civil-defence drills or localised public-safety disruptions reported.",
            "Indicates authorities or populations are preparing for heightened contingency risk.",
            "Monitor regional civil-alert channels and assess local infrastructure dependencies.",
        ),
        WarningLevel.HIGH: (
            "Regional evacuation orders, airspace restrictions, or medical surge "
            "preparations active.",
            "Civilian movement and transport corridors may constrain operational "
            "freedom of action.",
            "Coordinate civil-military liaison and update transit/logistics routing.",
        ),
        WarningLevel.CRITICAL: (
            "Widespread civilian evacuations, curfews, or national civil-defence activation.",
            "Severe humanitarian and infrastructure strain across the area of interest.",
            "Activate full civil-contingency support and brief upward on operational impact.",
        ),
    },
    Domain.GOVERNMENT: {
        WarningLevel.ROUTINE: (
            "National CERTs and government ministries issuing routine security guidance only.",
            "No extraordinary statutory or inter-agency threat advisories active.",
            "Review routine CERT bulletins during standard daily intelligence cycle.",
        ),
        WarningLevel.ELEVATED: (
            "Authoritative CERT advisories highlight active targeting of government "
            "or key sectors.",
            "Confirmed state-level or critical-sector threat validated by Grade-A sources.",
            "Cross-check advisory IOCs/CVEs against internal estate and brief security leads.",
        ),
        WarningLevel.HIGH: (
            "Multiple national CERTs issuing coordinated emergency directives on active campaigns.",
            "High-confidence strategic warning of cross-border threat activity.",
            "Enforce mandatory CERT mitigation timelines and escalate compliance status upward.",
        ),
        WarningLevel.CRITICAL: (
            "Emergency government security decrees or multi-CERT critical infrastructure alerts.",
            "Authoritative confirmation of severe national-security threat requiring "
            "immediate action.",
            "Execute emergency directive compliance and provide hourly status to command.",
        ),
    },
}


def _resolve_st(st_module: Any) -> Any:
    if st_module is not None:
        return st_module
    import streamlit as st

    return st


def _parse_level(raw_level: Any) -> WarningLevel:
    if isinstance(raw_level, WarningLevel):
        return raw_level
    if isinstance(raw_level, str):
        try:
            return WarningLevel(raw_level.strip().upper())
        except ValueError:
            pass
    return WarningLevel.ROUTINE


def _normalise_domain_map(warnings: Any) -> tuple[dict[str, Mapping[str, Any]], bool | None]:
    if not warnings:
        return {}, None

    explicit_escalation: bool | None = None
    if isinstance(warnings, Mapping):
        if "cross_domain_escalation" in warnings:
            explicit_escalation = bool(warnings["cross_domain_escalation"])
        raw_domains = warnings.get("domains", warnings)
        if isinstance(raw_domains, Mapping):
            return {
                str(k).lower(): v
                for k, v in raw_domains.items()
                if isinstance(v, Mapping)
            }, explicit_escalation

    if isinstance(warnings, Sequence) and not isinstance(warnings, (str, bytes)):
        domain_map: dict[str, Mapping[str, Any]] = {}
        for item in warnings:
            if isinstance(item, Mapping) and "domain" in item:
                domain_map[str(item["domain"]).lower()] = item
        return domain_map, explicit_escalation

    return {}, explicit_escalation


def _format_delta(firing_count: int, prev_count: int | None) -> str:
    if prev_count is None:
        return f"{firing_count} firing"
    diff = firing_count - prev_count
    if diff > 0:
        return f"+{diff} firing"
    if diff < 0:
        return f"{diff} firing"
    return "0 change"


def _build_trend_summary(firing_count: int, prev_count: int | None) -> str:
    """Produce plain-English trend text with percentage change when prior count exists."""
    if prev_count is None:
        return f"{firing_count} indicator(s) currently active."
    if prev_count == 0:
        if firing_count > 0:
            return f"New activation (0 -> {firing_count} indicators) since last cycle."
        return "Steady at 0 active indicators."
    pct = round(((firing_count - prev_count) / prev_count) * 100)
    if pct > 0:
        return f"Risen {pct}% ({prev_count} -> {firing_count} indicators) — accelerating activity."
    if pct < 0:
        return f"Down {abs(pct)}% ({prev_count} -> {firing_count} indicators) — pressure easing."
    return f"Steady at {firing_count} indicators (0% change)."


def interpret_domain_warning(
    domain: Domain,
    level: WarningLevel,
    *,
    firing_count: int = 0,
    prev_count: int | None = None,
    custom_summary: str | None = None,
) -> dict[str, Any]:
    """Generate commander-ready operational interpretation for one I&W domain."""
    summary_body, so_what, recommended_action = _DOMAIN_GUIDANCE[domain][level]
    base_summary = custom_summary.strip() if custom_summary else summary_body
    operational_summary = f"{level.value} — {base_summary} ({firing_count} indicator(s) active)."
    trend_summary = _build_trend_summary(firing_count, prev_count)

    threshold_alert: str | None = None
    if _LEVEL_ORDER[level] >= _LEVEL_ORDER[WarningLevel.ELEVATED]:
        label = _DOMAIN_LABELS[domain]
        threshold_alert = (
            f"{label} reached {level.value}: {base_summary} "
            f"So what: {so_what} Recommended action: {recommended_action}"
        )

    return {
        "operational_summary": operational_summary,
        "trend_summary": trend_summary,
        "so_what": so_what,
        "recommended_action": recommended_action,
        "threshold_alert": threshold_alert,
    }


def build_commander_brief_summary(
    metrics: Sequence[Mapping[str, Any]],
    escalated: bool,
    overall: WarningLevel,
) -> dict[str, Any]:
    """Synthesise an upward-briefing summary across all 6 I&W domains."""
    priority_domains = [
        str(m["label"])
        for m in metrics
        if _LEVEL_ORDER[_parse_level(m.get("level"))] >= _LEVEL_ORDER[WarningLevel.ELEVATED]
    ]
    recommended_actions: list[str] = []
    for m in metrics:
        if _LEVEL_ORDER[_parse_level(m.get("level"))] >= _LEVEL_ORDER[WarningLevel.ELEVATED]:
            action = str(m.get("recommended_action", "")).strip()
            if action and action not in recommended_actions:
                recommended_actions.append(action)

    if escalated:
        headline = (
            f"Cross-domain escalation active ({overall.value}) across "
            f"{len(priority_domains)} domains ({', '.join(priority_domains)}) — "
            "brief command and execute priority mitigations."
        )
    elif priority_domains:
        headline = (
            f"Overall posture {overall.value}; elevated activity concentrated in "
            f"{', '.join(priority_domains)}."
        )
    else:
        headline = "All 6 Grabo I&W domains at ROUTINE — maintain standard watch."

    return {
        "posture": overall.value,
        "headline": headline,
        "priority_domains": priority_domains,
        "recommended_actions": recommended_actions,
    }


def build_domain_metrics(
    warnings: Any,
    *,
    previous_counts: Mapping[str, int] | None = None,
) -> tuple[list[dict[str, Any]], bool, WarningLevel]:
    """Build 6-domain metric summaries with operational interpretation and escalation."""
    domain_map, explicit_escalation = _normalise_domain_map(warnings)

    metrics: list[dict[str, Any]] = []
    elevated_or_higher = 0
    highest_level = WarningLevel.ROUTINE

    for domain in IW_DOMAINS:
        entry = domain_map.get(domain.value, {})
        level = _parse_level(entry.get("level"))
        firing_count = int(entry.get("firing_count", 0))
        prev_count = previous_counts.get(domain.value) if previous_counts else None
        custom_summary = (
            str(entry["summary"]) if entry.get("summary") else None
        )

        if _LEVEL_ORDER[level] >= _LEVEL_ORDER[WarningLevel.ELEVATED]:
            elevated_or_higher += 1
        if _LEVEL_ORDER[level] > _LEVEL_ORDER[highest_level]:
            highest_level = level

        interpretation = interpret_domain_warning(
            domain,
            level,
            firing_count=firing_count,
            prev_count=prev_count,
            custom_summary=custom_summary,
        )

        metrics.append(
            {
                "domain": domain.value,
                "label": _DOMAIN_LABELS[domain],
                "level": level.value,
                "firing_count": firing_count,
                "delta": _format_delta(firing_count, prev_count),
                **interpretation,
            }
        )

    escalated = (
        explicit_escalation if explicit_escalation is not None else elevated_or_higher >= 3
    )
    overall = highest_level
    if escalated and _LEVEL_ORDER[overall] < _LEVEL_ORDER[WarningLevel.HIGH]:
        overall = WarningLevel.HIGH

    return metrics, escalated, overall


def render_iw_panel(
    warnings: Any = None,
    *,
    previous_counts: Mapping[str, int] | None = None,
    st_module: Any = None,
) -> dict[str, Any]:
    """Render 6 Grabo domain metrics, operational interpretation, and threshold alerts."""
    st = _resolve_st(st_module)
    if not warnings:
        st.info("Awaiting first correlation cycle...")
        return {
            "metrics": [],
            "cross_domain_escalation": False,
            "overall_level": WarningLevel.ROUTINE.value,
            "commander_brief": {
                "posture": WarningLevel.ROUTINE.value,
                "headline": "Awaiting first correlation cycle.",
                "priority_domains": [],
                "recommended_actions": [],
            },
        }

    metrics, escalated, overall = build_domain_metrics(
        warnings,
        previous_counts=previous_counts,
    )
    commander_brief = build_commander_brief_summary(metrics, escalated, overall)

    if escalated:
        st.warning(
            f"Cross-Domain Escalation Active — Overall Posture: {overall.value} "
            "(3+ domains at ELEVATED or higher)"
        )
    else:
        st.success(f"Normal Cross-Domain Posture — Overall: {overall.value}")

    if hasattr(st, "markdown"):
        st.markdown(f"**Commander Takeaway:** {commander_brief['headline']}")

    cols = st.columns(3)
    for idx, item in enumerate(metrics):
        with cols[idx % 3]:
            st.metric(
                label=f"{item['label']} ({item['firing_count']} firing)",
                value=item["level"],
                delta=item["delta"],
            )
            if hasattr(st, "caption"):
                st.caption(f"{item['operational_summary']} | {item['trend_summary']}")
            if item["threshold_alert"] and hasattr(st, "markdown"):
                st.markdown(
                    f"- **So what:** {item['so_what']}\n"
                    f"- **Recommended action:** {item['recommended_action']}"
                )

    return {
        "metrics": metrics,
        "cross_domain_escalation": escalated,
        "overall_level": overall.value,
        "commander_brief": commander_brief,
    }
