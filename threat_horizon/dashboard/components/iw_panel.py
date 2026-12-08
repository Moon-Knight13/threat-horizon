"""Grabo I&W domain warning levels and cross-domain escalation panel (Story 7.3, FR-32)."""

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


def build_domain_metrics(
    warnings: Any,
    *,
    previous_counts: Mapping[str, int] | None = None,
) -> tuple[list[dict[str, Any]], bool, WarningLevel]:
    """Build 6-domain metric summaries and evaluate cross-domain escalation."""
    domain_map, explicit_escalation = _normalise_domain_map(warnings)

    metrics: list[dict[str, Any]] = []
    elevated_or_higher = 0
    highest_level = WarningLevel.ROUTINE

    for domain in IW_DOMAINS:
        entry = domain_map.get(domain.value, {})
        level = _parse_level(entry.get("level"))
        firing_count = int(entry.get("firing_count", 0))
        prev_count = previous_counts.get(domain.value) if previous_counts else None

        if _LEVEL_ORDER[level] >= _LEVEL_ORDER[WarningLevel.ELEVATED]:
            elevated_or_higher += 1
        if _LEVEL_ORDER[level] > _LEVEL_ORDER[highest_level]:
            highest_level = level

        metrics.append(
            {
                "domain": domain.value,
                "label": _DOMAIN_LABELS[domain],
                "level": level.value,
                "firing_count": firing_count,
                "delta": _format_delta(firing_count, prev_count),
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
    """Render 6 Grabo domain warning metrics and cross-domain escalation badge."""
    st = _resolve_st(st_module)
    if not warnings:
        st.info("Awaiting first correlation cycle...")
        return {
            "metrics": [],
            "cross_domain_escalation": False,
            "overall_level": WarningLevel.ROUTINE.value,
        }

    metrics, escalated, overall = build_domain_metrics(
        warnings,
        previous_counts=previous_counts,
    )

    if escalated:
        st.warning(
            f"Cross-Domain Escalation Active — Overall Posture: {overall.value} "
            "(3+ domains at ELEVATED or higher)"
        )
    else:
        st.success(f"Normal Cross-Domain Posture — Overall: {overall.value}")

    cols = st.columns(3)
    for idx, item in enumerate(metrics):
        with cols[idx % 3]:
            st.metric(
                label=f"{item['label']} ({item['firing_count']} firing)",
                value=item["level"],
                delta=item["delta"],
            )

    return {
        "metrics": metrics,
        "cross_domain_escalation": escalated,
        "overall_level": overall.value,
    }
