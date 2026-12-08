"""Personal space dashboard components: career signals, homelab CVEs, and actions (FR-33)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

from threat_horizon.dashboard.spaces import _resolve_st
from threat_horizon.models.cluster import PersonalRelevance, ThreatCluster
from threat_horizon.relevance.career import CareerSignalResult, TrendValue
from threat_horizon.relevance.first_run import PROFILE_EXAMPLE_LINK, PROFILE_MISSING_MESSAGE

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


class CareerSignalCard(BaseModel):
    """Structured metric card data for a single skill demand trend."""

    skill: str = Field(..., min_length=1)
    demand_pct: float
    trend_arrow: Literal["▲", "▼", "—"]


class HomelabCVEAlert(BaseModel):
    """Homelab vulnerability alert extracted from personal relevance data."""

    cve_id: str = Field(..., min_length=1)
    product: str = Field(..., min_length=1)
    message: str = Field(..., min_length=1)


class ActionItemEntry(BaseModel):
    """Actionable checklist entry for the personal morning brief."""

    text: str = Field(..., min_length=1)
    completed: bool = False


def extract_career_cards(
    career_result: CareerSignalResult | None = None,
    *,
    skill_trends: Mapping[str, TrendValue] | None = None,
) -> list[CareerSignalCard]:
    """Extract numeric skill demand trends into CareerSignalCard models."""
    trends: Mapping[str, TrendValue] = {}
    if skill_trends is not None:
        trends = skill_trends
    elif career_result is not None:
        trends = career_result.skill_trends

    cards: list[CareerSignalCard] = []
    for skill, value in trends.items():
        if not isinstance(value, (int, float)):
            continue
        pct = float(value)
        arrow: Literal["▲", "▼", "—"] = "▲" if pct > 0 else ("▼" if pct < 0 else "—")
        cards.append(CareerSignalCard(skill=skill, demand_pct=pct, trend_arrow=arrow))
    return cards


def _alert_from_relevance(
    rel: PersonalRelevance,
    fallback_cves: Sequence[str] = (),
) -> HomelabCVEAlert | None:
    """Build a HomelabCVEAlert from a PersonalRelevance record if homelab_risk is set."""
    if not rel.homelab_risk:
        return None
    match = _CVE_RE.search(rel.homelab_risk)
    cve_id = match.group(0).upper() if match else (fallback_cves[0] if fallback_cves else "CVE")
    product = rel.tech_exposure[0] if rel.tech_exposure else "homelab stack"
    return HomelabCVEAlert(cve_id=cve_id, product=product, message=rel.homelab_risk)


def extract_homelab_alerts(
    relevance: PersonalRelevance | None = None,
    clusters: Sequence[ThreatCluster] = (),
) -> list[HomelabCVEAlert]:
    """Collect deduplicated homelab CVE alerts from relevance and cluster data."""
    seen: set[tuple[str, str]] = set()
    alerts: list[HomelabCVEAlert] = []

    if relevance is not None:
        alert = _alert_from_relevance(relevance)
        if alert is not None:
            key = (alert.cve_id, alert.message)
            seen.add(key)
            alerts.append(alert)

    for cluster in clusters:
        if cluster.personal is None:
            continue
        cluster_cves = [
            e.value.upper() for e in cluster.entities if e.type.strip().lower() == "cve"
        ]
        alert = _alert_from_relevance(cluster.personal, fallback_cves=cluster_cves)
        if alert is not None:
            key = (alert.cve_id, alert.message)
            if key not in seen:
                seen.add(key)
                alerts.append(alert)

    return alerts


def extract_action_items(
    relevance: PersonalRelevance | None = None,
    clusters: Sequence[ThreatCluster] = (),
) -> list[ActionItemEntry]:
    """Collect deduplicated action checklist items from relevance and clusters."""
    seen: set[str] = set()
    items: list[ActionItemEntry] = []

    sources: list[PersonalRelevance] = []
    if relevance is not None:
        sources.append(relevance)
    for cluster in clusters:
        if cluster.personal is not None:
            sources.append(cluster.personal)

    for rel in sources:
        for raw_item in rel.action_items:
            cleaned = raw_item.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                items.append(ActionItemEntry(text=cleaned))

    return items


def render_profile_setup_prompt(st_module: Any = None) -> None:
    """Render first-run setup guidance when no local profile.yaml is configured."""
    st = _resolve_st(st_module)
    st.info(PROFILE_MISSING_MESSAGE)
    st.markdown(
        f"Copy [`{PROFILE_EXAMPLE_LINK}`]({PROFILE_EXAMPLE_LINK}) to "
        "`~/.threat-horizon/profile.yaml` to enable career signals, homelab CVE alerts, "
        "and personalised action items."
    )


def render_career_signals(
    cards: Sequence[CareerSignalCard],
    st_module: Any = None,
) -> None:
    """Render career demand trends as Streamlit st.metric cards."""
    st = _resolve_st(st_module)
    st.subheader("Career Signals")
    if not cards:
        st.caption("No career demand signals meet the minimum sample threshold yet.")
        return

    cols = st.columns(min(len(cards), 3))
    for idx, card in enumerate(cards):
        with cols[idx % len(cols)]:
            st.metric(
                label=card.skill,
                value=f"{card.trend_arrow} {abs(card.demand_pct):.1f}%",
                delta=f"{card.trend_arrow} {card.demand_pct:+.1f}%",
            )


def render_homelab_cves(
    alerts: Sequence[HomelabCVEAlert],
    st_module: Any = None,
) -> None:
    """Render homelab CVE matches as Streamlit st.warning cards."""
    st = _resolve_st(st_module)
    st.subheader("Homelab CVEs")
    if not alerts:
        st.success("No homelab CVEs affecting your stack.")
        return

    for alert in alerts:
        st.warning(f"{alert.cve_id} ({alert.product}): {alert.message}")


def render_action_checklist(
    actions: Sequence[ActionItemEntry],
    st_module: Any = None,
) -> None:
    """Render today's prioritised actions as an interactive Streamlit checklist."""
    st = _resolve_st(st_module)
    st.subheader("Today's Actions")
    if not actions:
        st.caption("No action items queued for today.")
        return

    for idx, item in enumerate(actions):
        st.checkbox(item.text, value=item.completed, key=f"personal_action_{idx}")


def render_personal_space_content(
    relevance: PersonalRelevance | None = None,
    *,
    career_result: CareerSignalResult | None = None,
    clusters: Sequence[ThreatCluster] = (),
    st_module: Any = None,
) -> bool:
    """Render polished Personal Space panels or a profile setup prompt if unconfigured."""
    st = _resolve_st(st_module)
    has_cluster_personal = any(c.personal is not None for c in clusters)
    if relevance is None and career_result is None and not has_cluster_personal:
        render_profile_setup_prompt(st)
        return False

    cards = extract_career_cards(career_result)
    alerts = extract_homelab_alerts(relevance, clusters=clusters)
    actions = extract_action_items(relevance, clusters=clusters)

    render_career_signals(cards, st_module=st)
    render_homelab_cves(alerts, st_module=st)
    render_action_checklist(actions, st_module=st)
    return True
