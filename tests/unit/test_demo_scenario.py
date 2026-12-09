"""Unit tests for the pre-seeded multi-domain judge demo scenario (Issue #95)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from threat_horizon.engine import demo as demo_mod
from threat_horizon.engine.demo import (
    DEFAULT_SCENARIO_PATH,
    DemoScenarioResult,
    load_demo_scenario,
    run_demo_scenario,
)
from threat_horizon.engine.enrichment import keywords as keywords_mod
from threat_horizon.engine.iw import indicators as indicators_mod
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


class TestInstalledDataPathFallback:
    """Verify data/ resolution when package lives in site-packages and data/ is in CWD or /app."""

    def test_load_demo_scenario_falls_back_to_cwd_data(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cwd_scenario = tmp_path / "data" / "scenarios" / "judge_demo_scenario.json"
        cwd_scenario.parent.mkdir(parents=True)
        shutil.copy2(DEFAULT_SCENARIO_PATH, cwd_scenario)

        fake_file = tmp_path / "site-packages" / "threat_horizon" / "engine" / "demo.py"
        fake_file.parent.mkdir(parents=True)
        monkeypatch.setattr(demo_mod, "__file__", str(fake_file))
        monkeypatch.setattr(
            demo_mod,
            "DEFAULT_SCENARIO_PATH",
            tmp_path / "site-packages" / "data" / "scenarios" / "judge_demo_scenario.json",
        )
        monkeypatch.chdir(tmp_path)

        events = load_demo_scenario()
        assert len(events) >= 8

    def test_load_catalog_falls_back_to_cwd_data(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cwd_catalog = tmp_path / "data" / "indicators" / "grabo_iw.json"
        cwd_catalog.parent.mkdir(parents=True)
        shutil.copy2(indicators_mod.DEFAULT_CATALOG_PATH, cwd_catalog)

        fake_file = (
            tmp_path / "site-packages" / "threat_horizon" / "engine" / "iw" / "indicators.py"
        )
        fake_file.parent.mkdir(parents=True)
        monkeypatch.setattr(indicators_mod, "__file__", str(fake_file))
        monkeypatch.setattr(
            indicators_mod,
            "DEFAULT_CATALOG_PATH",
            tmp_path / "site-packages" / "data" / "indicators" / "grabo_iw.json",
        )
        monkeypatch.chdir(tmp_path)

        catalog = indicators_mod.load_catalog()
        assert len(catalog.indicators) > 0

    def test_frameworks_dir_falls_back_to_cwd_data(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        real_frameworks = keywords_mod.FRAMEWORKS_DIR
        cwd_frameworks = tmp_path / "data" / "frameworks"
        cwd_frameworks.mkdir(parents=True)
        shutil.copy2(real_frameworks / "org_names.json", cwd_frameworks / "org_names.json")
        shutil.copy2(
            real_frameworks / "sector_keywords.json",
            cwd_frameworks / "sector_keywords.json",
        )

        fake_file = (
            tmp_path
            / "site-packages"
            / "threat_horizon"
            / "engine"
            / "enrichment"
            / "keywords.py"
        )
        fake_file.parent.mkdir(parents=True)
        monkeypatch.setattr(keywords_mod, "__file__", str(fake_file))
        monkeypatch.setattr(
            keywords_mod,
            "FRAMEWORKS_DIR",
            tmp_path / "site-packages" / "data" / "frameworks",
        )
        monkeypatch.chdir(tmp_path)

        keywords_mod._load_org_matcher.cache_clear()
        keywords_mod._load_sector_matcher.cache_clear()
        try:
            org_pattern, org_mapping = keywords_mod._load_org_matcher()
            sector_pattern, sector_mapping = keywords_mod._load_sector_matcher()
            assert org_pattern is not None
            assert len(org_mapping) > 0
            assert sector_pattern is not None
            assert len(sector_mapping) > 0
        finally:
            keywords_mod._load_org_matcher.cache_clear()
            keywords_mod._load_sector_matcher.cache_clear()

    def test_resolve_data_path_falls_back_to_app_data_and_repo_candidate(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from threat_horizon.engine import paths as paths_mod

        fake_file = tmp_path / "site-packages" / "threat_horizon" / "engine" / "demo.py"
        fake_file.parent.mkdir(parents=True)
        empty_cwd = tmp_path / "empty_cwd"
        empty_cwd.mkdir()
        monkeypatch.chdir(empty_cwd)

        fake_app_data = tmp_path / "app" / "data"
        app_scenario = fake_app_data / "scenarios" / "judge_demo_scenario.json"
        app_scenario.parent.mkdir(parents=True)
        shutil.copy2(DEFAULT_SCENARIO_PATH, app_scenario)
        monkeypatch.setattr(paths_mod, "_DOCKER_DATA_DIR", fake_app_data)

        resolved = paths_mod.resolve_data_path(
            "scenarios",
            "judge_demo_scenario.json",
            anchor=fake_file,
            parents_up=2,
        )
        assert resolved == app_scenario

        # When none exist, returns candidate (a) so errors remain clear.
        app_scenario.unlink()
        fallback = paths_mod.resolve_data_path(
            "scenarios",
            "judge_demo_scenario.json",
            anchor=fake_file,
            parents_up=2,
        )
        assert fallback == (
            fake_file.resolve().parents[2] / "data" / "scenarios" / "judge_demo_scenario.json"
        )
