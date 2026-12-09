"""Pre-seeded multi-domain threat scenario runner for live judge demos (Issue #95)."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

from pydantic import BaseModel, Field

from threat_horizon.engine.countermeasures import (
    CountermeasureCard,
    recommend_countermeasures_for_cluster,
)
from threat_horizon.engine.paths import resolve_data_path
from threat_horizon.engine.runner import PipelineCycleResult, run_pipeline_cycle
from threat_horizon.models.enums import WarningLevel
from threat_horizon.models.event import UnifiedEvent


def _resolve_default_scenario_path() -> Path:
    """Resolve the judge demo scenario JSON across editable and installed layouts."""
    return resolve_data_path(
        "scenarios",
        "judge_demo_scenario.json",
        anchor=Path(__file__),
        parents_up=2,
    )


DEFAULT_SCENARIO_PATH = _resolve_default_scenario_path()


class DemoStageSummary(BaseModel):
    """Progressive escalation snapshot at a point in the 48-hour demo timeline."""

    stage: int = Field(..., ge=1)
    label: str = Field(..., min_length=1)
    hours_elapsed: int = Field(..., ge=0)
    event_count: int = Field(..., ge=0)
    cluster_count: int = Field(..., ge=0)
    max_confidence: float = Field(..., ge=0.0, le=1.0)
    overall_warning: WarningLevel
    cross_domain_escalation: bool
    operational_summary: str = Field(..., min_length=1)


class DemoScenarioResult(BaseModel):
    """Complete pre-seeded scenario output for executive / judge demonstrations."""

    scenario_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    events: list[UnifiedEvent] = Field(default_factory=list)
    stages: list[DemoStageSummary] = Field(default_factory=list)
    cycle_result: PipelineCycleResult
    operational_summary: str = Field(..., min_length=1)
    countermeasures: list[CountermeasureCard] = Field(default_factory=list)
    time_saved_note: str = Field(..., min_length=1)


def _tag_simulated(event: UnifiedEvent) -> UnifiedEvent:
    """Ensure every pre-seeded demo event is explicitly tagged as simulated."""
    tags = dict(event.metadata.tags)
    tags.setdefault("origin", "simulated")
    tags.setdefault("feed_mode", "mock_operational")
    raw_data = dict(event.raw_data)
    raw_data.setdefault("origin", "simulated")
    metadata = event.metadata.model_copy(update={"tags": tags})
    return event.model_copy(update={"metadata": metadata, "raw_data": raw_data})


def _default_scenario_target() -> Path:
    """Return DEFAULT_SCENARIO_PATH if present, else re-resolve against cwd or /app/data."""
    return (
        DEFAULT_SCENARIO_PATH
        if DEFAULT_SCENARIO_PATH.exists()
        else _resolve_default_scenario_path()
    )


def load_demo_scenario(path: Path | str | None = None) -> list[UnifiedEvent]:
    """Load and validate events from the pre-seeded judge demo scenario JSON."""
    target = Path(path) if path is not None else _default_scenario_target()
    raw = json.loads(target.read_text(encoding="utf-8"))
    raw_events = raw.get("events", raw) if isinstance(raw, dict) else raw
    return [_tag_simulated(UnifiedEvent.model_validate(item)) for item in raw_events]


async def run_demo_scenario(path: Path | str | None = None) -> DemoScenarioResult:
    """Execute the 48h pre-seeded scenario across 3 progressive escalation stages."""
    target = Path(path) if path is not None else _default_scenario_target()
    raw = json.loads(target.read_text(encoding="utf-8"))
    scenario_id = str(raw.get("scenario_id", "judge-demo-scenario"))
    title = str(raw.get("title", "Multi-Domain Threat Escalation Demo"))
    description = str(raw.get("description", ""))

    events = sorted(
        [_tag_simulated(UnifiedEvent.model_validate(item)) for item in raw.get("events", [])],
        key=lambda ev: ev.timestamp,
    )
    if not events:
        msg = f"No events found in demo scenario at {target}"
        raise ValueError(msg)

    t0 = events[0].timestamp
    stage_specs = (
        (
            1,
            "Stage 1 — Single-Domain Geopolitical Tension (Low Confidence)",
            6,
            "Initial diplomatic friction detected; single-domain confidence remains low.",
        ),
        (
            2,
            "Stage 2 — Cyber Corroboration (Triangulation Rises)",
            18,
            "NVD vulnerability corroborates logistics targeting; confidence climbs.",
        ),
        (
            3,
            "Stage 3 — Cross-Domain Escalation (KEV, CERT, Info Ops, Social & Financial)",
            48,
            "Recommend elevated cyber defence posture for logistics networks.",
        ),
    )

    stages: list[DemoStageSummary] = []
    final_cycle: PipelineCycleResult | None = None

    for stage_num, label, hours, summary_text in stage_specs:
        cutoff = t0 + timedelta(hours=hours)
        stage_events = [ev for ev in events if ev.timestamp <= cutoff]
        cycle = await run_pipeline_cycle(stage_events, now=cutoff)
        final_cycle = cycle
        max_conf = max(
            (c.triangulation.confidence for c in cycle.clusters),
            default=0.0,
        )
        stages.append(
            DemoStageSummary(
                stage=stage_num,
                label=label,
                hours_elapsed=hours,
                event_count=len(stage_events),
                cluster_count=len(cycle.clusters),
                max_confidence=max_conf,
                overall_warning=cycle.iw_result.overall_level,
                cross_domain_escalation=cycle.iw_result.cross_domain_escalation,
                operational_summary=summary_text,
            )
        )

    assert final_cycle is not None
    seen_cards: set[tuple[str, str]] = set()
    countermeasures: list[CountermeasureCard] = []
    for cluster in final_cycle.clusters:
        for card in recommend_countermeasures_for_cluster(cluster, events):
            key = (card.id, card.source_technique_id)
            if key not in seen_cards:
                seen_cards.add(key)
                countermeasures.append(card)

    domains_count = len({ev.domain for ev in events})
    sources_count = len({ev.source for ev in events})
    operational_summary = (
        "Recommend elevated cyber defence posture for logistics networks — "
        f"corroborated across {sources_count} sources and {domains_count} domains "
        f"(overall posture: {final_cycle.iw_result.overall_level.value})."
    )
    time_saved_note = (
        f"Automated correlation across {sources_count} sources and {domains_count} domains "
        "in 6 hours vs. 2-3 days manual analysis."
    )

    return DemoScenarioResult(
        scenario_id=scenario_id,
        title=title,
        description=description,
        events=events,
        stages=stages,
        cycle_result=final_cycle,
        operational_summary=operational_summary,
        countermeasures=countermeasures,
        time_saved_note=time_saved_note,
    )


__all__ = [
    "DEFAULT_SCENARIO_PATH",
    "DemoScenarioResult",
    "DemoStageSummary",
    "load_demo_scenario",
    "run_demo_scenario",
]
