"""Grabo I&W evaluation engine producing domain warning levels (Story 4.2 / FR-23)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from threat_horizon.engine.iw.indicators import (
    IndicatorCatalog,
    IndicatorDefinition,
    is_decayed,
    load_catalog,
)
from threat_horizon.models.cluster import GraboWarning, ThreatCluster
from threat_horizon.models.enums import Domain, WarningLevel
from threat_horizon.models.event import UnifiedEvent

CROSS_DOMAIN_ESCALATION_THRESHOLD = 3

_DOMAIN_TO_GRABO: dict[Domain, tuple[str, ...]] = {
    Domain.CYBER: ("cyber", "critical_infrastructure"),
    Domain.GEOPOLITICAL: ("political",),
    Domain.INFO_OPS: ("information",),
    Domain.SOCIAL: ("information",),
    Domain.FINANCIAL: ("economic",),
    Domain.CAREER: ("economic",),
    Domain.GOVERNMENT: ("civil_defense", "political"),
}

_ELEVATED_LEVELS = frozenset(
    {WarningLevel.ELEVATED, WarningLevel.HIGH, WarningLevel.CRITICAL}
)


class IWEvaluationResult(BaseModel):
    """Cycle-level I&W evaluation summary across all 6 Grabo domains."""

    domain_warning_levels: dict[str, WarningLevel] = Field(default_factory=dict)
    firing_indicator_ids: list[str] = Field(default_factory=list)
    cross_domain_escalation: bool = False
    overall_level: WarningLevel = WarningLevel.ROUTINE
    warnings_by_cluster: dict[str, list[GraboWarning]] = Field(default_factory=dict)


def _normalize_ts(ts: datetime) -> datetime:
    """Ensure datetime is timezone-aware (defaulting naive timestamps to UTC)."""
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)


def _weight_to_level(total_weight: float) -> WarningLevel:
    """Map summed firing indicator weights to a Grabo WarningLevel."""
    if total_weight >= 2.5:
        return WarningLevel.CRITICAL
    if total_weight >= 1.5:
        return WarningLevel.HIGH
    if total_weight >= 0.5:
        return WarningLevel.ELEVATED
    return WarningLevel.ROUTINE


def _max_level(levels: Sequence[WarningLevel]) -> WarningLevel:
    """Return the highest WarningLevel among a sequence."""
    order = {
        WarningLevel.ROUTINE: 0,
        WarningLevel.ELEVATED: 1,
        WarningLevel.HIGH: 2,
        WarningLevel.CRITICAL: 3,
    }
    if not levels:
        return WarningLevel.ROUTINE
    return max(levels, key=lambda lvl: order[lvl])


def _event_matches_indicator(event: UnifiedEvent, indicator: IndicatorDefinition) -> bool:
    """Return True if an event provides evidence for an observable indicator."""
    tagged_id = event.metadata.tags.get("indicator_id") or event.raw_data.get("indicator_id")
    if tagged_id and str(tagged_id).strip().upper() == indicator.id.upper():
        return True

    mapped_domains = _DOMAIN_TO_GRABO.get(event.domain, ())
    if indicator.domain not in mapped_domains:
        return False

    source_lower = event.source.strip().lower()
    if indicator.data_sources and source_lower in {s.lower() for s in indicator.data_sources}:
        return True

    return not indicator.data_sources


def _threshold_met(
    matching_events: Sequence[UnifiedEvent],
    indicator: IndicatorDefinition,
) -> bool:
    """Evaluate whether matching events satisfy the indicator threshold."""
    if not matching_events:
        return False

    metric = indicator.threshold.metric
    target = indicator.threshold.value
    if metric is None or target is None:
        return len(matching_events) >= 1

    if metric == "cvss_score":
        scores = [
            ev.metadata.cvss_score for ev in matching_events if ev.metadata.cvss_score is not None
        ]
        return bool(scores) and max(scores) >= target

    if metric == "kev_count":
        kev_count = sum(1 for ev in matching_events if ev.metadata.kev_listed)
        return kev_count >= target

    if metric in {"event_count", "event_count_72h"}:
        return len(matching_events) >= 1 and (
            len(matching_events) >= target
            or any(
                (ev.metadata.tags.get("indicator_id") or ev.raw_data.get("indicator_id"))
                == indicator.id
                for ev in matching_events
            )
        )

    return len(matching_events) >= 1


def evaluate_iw(
    cluster: ThreatCluster,
    events: Sequence[UnifiedEvent] | None = None,
    *,
    catalog: IndicatorCatalog | None = None,
    now: datetime | None = None,
) -> tuple[list[GraboWarning], WarningLevel]:
    """Evaluate a single ThreatCluster against observable Grabo I&W indicators."""
    resolved_catalog = catalog if catalog is not None else load_catalog()
    eval_now = _normalize_ts(now if now is not None else datetime.now(UTC))

    cluster_event_ids = set(cluster.events)
    cluster_events = (
        [ev for ev in events if not cluster_event_ids or ev.id in cluster_event_ids]
        if events is not None
        else []
    )

    existing_by_id: dict[str, GraboWarning] = {w.indicator_id: w for w in cluster.warnings}
    updated_by_id: dict[str, GraboWarning] = {}

    for ind_id, existing in existing_by_id.items():
        if existing.status == "firing" and is_decayed(existing, eval_now):
            updated_by_id[ind_id] = existing.model_copy(update={"status": "decayed"})
        else:
            updated_by_id[ind_id] = existing.model_copy()

    for indicator in resolved_catalog.observable_indicators():
        matching = [ev for ev in cluster_events if _event_matches_indicator(ev, indicator)]
        if not _threshold_met(matching, indicator):
            continue

        latest_ts = max(_normalize_ts(ev.timestamp) for ev in matching)
        evidence_ids = [ev.id for ev in matching]
        prev = updated_by_id.get(indicator.id)

        if prev is not None:
            merged_evidence = list(dict.fromkeys([*prev.evidence_event_ids, *evidence_ids]))
            if prev.status == "decayed" and latest_ts > _normalize_ts(prev.fired_at):
                updated_by_id[indicator.id] = prev.model_copy(
                    update={
                        "status": "firing",
                        "fired_at": latest_ts,
                        "evidence_event_ids": merged_evidence,
                    }
                )
            else:
                updated_by_id[indicator.id] = prev.model_copy(
                    update={"evidence_event_ids": merged_evidence}
                )
        else:
            updated_by_id[indicator.id] = GraboWarning(
                indicator_id=indicator.id,
                domain=indicator.domain,
                description=indicator.description,
                level=_weight_to_level(indicator.weight),
                weight=indicator.weight,
                status="firing",
                fired_at=latest_ts,
                decay_hours=indicator.decay_hours,
                evidence_event_ids=evidence_ids,
            )

    warnings = list(updated_by_id.values())
    firing_weight = sum(w.weight for w in warnings if w.status == "firing")
    cluster_level = _weight_to_level(firing_weight)
    return warnings, cluster_level


def evaluate_iw_cycle(
    clusters: Sequence[ThreatCluster],
    events: Sequence[UnifiedEvent] | None = None,
    *,
    catalog: IndicatorCatalog | None = None,
    catalog_path: Path | str | None = None,
    now: datetime | None = None,
) -> IWEvaluationResult:
    """Run a full I&W evaluation cycle, loading the catalog once at cycle start."""
    resolved_catalog = catalog if catalog is not None else load_catalog(catalog_path)
    eval_now = _normalize_ts(now if now is not None else datetime.now(UTC))

    domain_weights: dict[str, float] = defaultdict(float)
    firing_ids: list[str] = []
    warnings_by_cluster: dict[str, list[GraboWarning]] = {}

    for cluster in clusters:
        cluster_warnings, _ = evaluate_iw(
            cluster,
            events,
            catalog=resolved_catalog,
            now=eval_now,
        )
        warnings_by_cluster[cluster.id] = cluster_warnings
        for warning in cluster_warnings:
            if warning.status == "firing":
                domain_weights[warning.domain] += warning.weight
                firing_ids.append(warning.indicator_id)

    domain_levels: dict[str, WarningLevel] = {
        domain: _weight_to_level(domain_weights.get(domain, 0.0))
        for domain in resolved_catalog.domains
    }
    elevated_count = sum(1 for lvl in domain_levels.values() if lvl in _ELEVATED_LEVELS)
    cross_domain = elevated_count >= CROSS_DOMAIN_ESCALATION_THRESHOLD
    overall = _max_level(list(domain_levels.values()))

    return IWEvaluationResult(
        domain_warning_levels=domain_levels,
        firing_indicator_ids=list(dict.fromkeys(firing_ids)),
        cross_domain_escalation=cross_domain,
        overall_level=overall,
        warnings_by_cluster=warnings_by_cluster,
    )


__all__ = [
    "CROSS_DOMAIN_ESCALATION_THRESHOLD",
    "IWEvaluationResult",
    "evaluate_iw",
    "evaluate_iw_cycle",
]
