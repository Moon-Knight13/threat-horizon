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
