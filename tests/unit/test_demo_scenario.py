"""Unit tests for the pre-seeded multi-domain judge demo scenario (Issue #95)."""

from __future__ import annotations

import pytest

from threat_horizon.engine.demo import (
    DEFAULT_SCENARIO_PATH,
    DemoScenarioResult,
    load_demo_scenario,
    run_demo_scenario,
)
from threat_horizon.models.enums import WarningLevel


class TestDemoScenarioLoader:
    """Tests for loading and validating data/scenarios/judge_demo_scenario.json."""

    def test_loads_valid_multi_domain_scenario_events(self) -> None:
        assert DEFAULT_SCENARIO_PATH.is_file()
        events = load_demo_scenario()
        assert len(events) >= 8

        domains = {ev.domain.value for ev in events}
        assert len(domains) >= 5
        assert {"geopolitical", "cyber", "info_ops", "social", "financial"}.issubset(domains)

        timestamps = [ev.timestamp for ev in events]
        span_hours = (max(timestamps) - min(timestamps)).total_seconds() / 3600.0
        assert 24.0 <= span_hours <= 72.0
        assert all(ev.metadata.tags.get("origin") == "simulated" for ev in events)
        assert all(ev.raw_data.get("origin") == "simulated" for ev in events)


class TestRunDemoScenario:
    """Tests for progressive escalation, triangulation climb, I&W, and summary."""

    @pytest.mark.asyncio
    async def test_run_demo_scenario_escalates_across_stages(self) -> None:
        result = await run_demo_scenario()
        assert isinstance(result, DemoScenarioResult)
        assert len(result.stages) == 3

        stage1, stage2, stage3 = result.stages
        # Confidence climbs as more domains corroborate
        assert stage2.max_confidence >= stage1.max_confidence
        assert stage3.max_confidence >= stage2.max_confidence
        assert stage3.max_confidence >= 0.5

        # Cross-domain escalation fires by final stage
        assert stage3.cross_domain_escalation is True
        assert stage3.overall_warning in {WarningLevel.HIGH, WarningLevel.CRITICAL}

        # Plain-English operational summary and countermeasures populated
        assert "logistics networks" in result.operational_summary.lower()
        assert len(result.countermeasures) >= 1
        assert "6 hours" in result.time_saved_note


class TestGoldenThreadHistoricalAndSnapshots:
    """Tests for historical hybrid-precursor events and T-48h/T-0/T+24h snapshots."""

    def test_scenario_includes_historical_hybrid_precursors_and_narrative_snapshots(self) -> None:
        import json

        raw = json.loads(DEFAULT_SCENARIO_PATH.read_text(encoding="utf-8"))
        events = load_demo_scenario()
        assert len(events) >= 10

        combined_text = " ".join(f"{ev.title} {ev.summary}".lower() for ev in events)
        assert "estonia" in combined_text or "bronze soldier" in combined_text
        assert "ukraine" in combined_text or "wiper" in combined_text

        snapshots = raw.get("narrative_snapshots", [])
        assert len(snapshots) == 3
        assert [s["phase"] for s in snapshots] == ["T-48h", "T-0", "T+24h"]
        for snap in snapshots:
            assert snap["origin"] == "simulated"
            assert snap["provenance_badge"] == "SIMULATED EXERCISE HISTORY"
            assert isinstance(snap["tone"], (int, float))
            assert isinstance(snap["volume"], int)
            assert isinstance(snap["iw_firing_count"], int)
            assert isinstance(snap["narrative"], str)
            assert snap["narrative"]
