"""Unit tests for closed-loop action persistence & Did It Move tracker (US-V2-04)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from threat_horizon.dashboard.components.action_loop import (
    EXERCISE_TIMELINE_STEPS,
    SESSION_CM_STORE_KEY,
    SESSION_REPLAY_STEP_KEY,
    SESSION_TRACKER_KEY,
    render_action_loop,
)
from threat_horizon.engine.countermeasure_log import InMemoryCountermeasureLogStore
from threat_horizon.engine.countermeasures import CountermeasureCard
from threat_horizon.engine.narratives import NarrativeSnapshot, NarrativeTracker
from threat_horizon.models.cluster import (
    GraboWarning,
    ThreatCluster,
    TriangulationScore,
)
from threat_horizon.models.enums import Domain, WarningLevel
from threat_horizon.models.event import Entity


class _FakeContext:
    """No-op context manager for columns and expanders."""

    def __enter__(self) -> _FakeContext:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@dataclass
class FakeActionStreamlit:
    """Streamlit stub supporting session_state, buttons, select_slider, and metrics."""

    session_state: dict[str, Any] = field(default_factory=dict)
    clicked_buttons: set[str] = field(default_factory=set)
    selected_timeline_step: str | None = None

    subheaders: list[str] = field(default_factory=list)
    markdowns: list[str] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    successes: list[str] = field(default_factory=list)
    captions: list[str] = field(default_factory=list)
    metrics: list[tuple[str, Any, Any]] = field(default_factory=list)
    expanders: list[str] = field(default_factory=list)
    buttons: list[str] = field(default_factory=list)
    slided_options: list[tuple[str, list[str]]] = field(default_factory=list)

    def subheader(self, body: str) -> None:
        self.subheaders.append(body)

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)

    def info(self, body: str) -> None:
        self.infos.append(body)

    def warning(self, body: str) -> None:
        self.warnings.append(body)

    def success(self, body: str) -> None:
        self.successes.append(body)

    def caption(self, body: str) -> None:
        self.captions.append(body)

    def metric(self, label: str, value: Any, delta: Any = None, **kwargs: Any) -> None:
        self.metrics.append((label, value, delta))

    def columns(self, spec: int | list[int]) -> list[_FakeContext]:
        count = spec if isinstance(spec, int) else len(spec)
        return [_FakeContext() for _ in range(count)]

    def expander(self, label: str, **kwargs: Any) -> _FakeContext:
        self.expanders.append(label)
        return _FakeContext()

    def button(self, label: str, *, key: str | None = None, **kwargs: Any) -> bool:
        self.buttons.append(label)
        return label in self.clicked_buttons or (key is not None and key in self.clicked_buttons)

    def select_slider(
        self,
        label: str,
        options: list[str],
        value: str | None = None,
        **kwargs: Any,
    ) -> str:
        self.slided_options.append((label, list(options)))
        if self.selected_timeline_step is not None and self.selected_timeline_step in options:
            return self.selected_timeline_step
        return value if value is not None else options[0]


def _make_cluster(
    cluster_id: str = "cluster-alpha",
    *,
    confidence: float = 0.82,
    contradiction_bonus: float = 0.45,
    iw_count: int = 2,
) -> ThreatCluster:
    now = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)
    warnings = [
        GraboWarning(
            indicator_id=f"IW-{idx}",
            domain="cyber",
            description="Active exploitation and info ops",
            level=WarningLevel.HIGH,
            weight=0.8,
            status="firing",
            fired_at=now,
        )
        for idx in range(iw_count)
    ]
    return ThreatCluster(
        id=cluster_id,
        events=["ev-1", "ev-2", "ev-3", "ev-4"],
        entities=[Entity(value="Baltic Corridor", type="location")],
        domains=[Domain.CYBER, Domain.INFO_OPS, Domain.GEOPOLITICAL],
        triangulation=TriangulationScore(
            source_independence=0.8,
            domain_spread=0.75,
            temporal_coherence=0.9,
            contradiction_bonus=contradiction_bonus,
            grade_weight=0.85,
            confidence=confidence,
            importance="high",
            analyst_review=False,
        ),
        warnings=warnings,
        warning_level=WarningLevel.HIGH,
        created_at=now - timedelta(hours=48),
        updated_at=now,
    )


def _make_countermeasure(
    cm_id: str = "D3-SPA",
    framework: str = "D3FEND",
    title: str = "Software Patching & Application Hardening",
) -> CountermeasureCard:
    return CountermeasureCard(
        id=cm_id,
        framework=framework,  # type: ignore[arg-type]
        title=title,
        description="Patch exposed edge infrastructure and restrict admin ports.",
        source_technique_id="T1190",
        source_framework="ATT&CK",
        tactic="Harden",
        priority="high",
        action_steps=["Apply vendor patch.", "Restrict admin access."],
    )


class TestActionLoopLiveMode:
    """Verify live-mode action ordering, baseline capture, and simulated outcome."""

    def test_empty_inputs_render_cleanly_and_init_stores(self) -> None:
        st = FakeActionStreamlit()
        result = render_action_loop([], [], feed_mode="live", st_module=st)

        assert result["feed_mode"] == "live"
        assert result["ordered_action_ids"] == []
        assert result["pinned_cluster_ids"] == []
        assert isinstance(st.session_state[SESSION_CM_STORE_KEY], InMemoryCountermeasureLogStore)
        assert isinstance(st.session_state[SESSION_TRACKER_KEY], NarrativeTracker)
        assert not st.slided_options
        assert st.infos

    def test_order_action_captures_baseline_and_awaits_next_cycle(self) -> None:
        st = FakeActionStreamlit(clicked_buttons={"Order / Mark Applied"})
        cluster = _make_cluster()
        card = _make_countermeasure()

        result = render_action_loop([cluster], [card], feed_mode="live", st_module=st)

        assert len(result["ordered_action_ids"]) == 1
        assert cluster.id in result["pinned_cluster_ids"]
        assert any(
            "Action Ordered — Tracking Baseline Captured (awaiting next OSINT cycle)" in msg
            for msg in st.infos
        )
        assert "Simulate +1 Cycle Outcome" in st.buttons

        tracker: NarrativeTracker = st.session_state[SESSION_TRACKER_KEY]
        pinned = tracker.get_pinned(cluster.id)
        assert pinned is not None
        assert len(pinned.snapshots) == 1

    def test_persisted_applied_action_survives_rerender(self) -> None:
        st = FakeActionStreamlit(clicked_buttons={"Order / Mark Applied"})
        cluster = _make_cluster()
        card = _make_countermeasure()
        render_action_loop([cluster], [card], feed_mode="live", st_module=st)

        # Second render without clicking any button
        st.clicked_buttons.clear()
        st.buttons.clear()
        st.successes.clear()
        result = render_action_loop([cluster], [card], feed_mode="live", st_module=st)

        assert len(result["ordered_action_ids"]) == 1
        assert any("Ordered / Applied" in s for s in st.successes)
        assert "Order / Mark Applied" not in st.buttons

    def test_simulate_plus_one_cycle_displays_simulated_delta(self) -> None:
        st = FakeActionStreamlit(clicked_buttons={"Order / Mark Applied"})
        cluster = _make_cluster()
        card = _make_countermeasure()
        render_action_loop([cluster], [card], feed_mode="live", st_module=st)

        # Now click the Simulate +1 Cycle Outcome button
        st.clicked_buttons = {"Simulate +1 Cycle Outcome"}
        st.metrics.clear()
        st.captions.clear()
        result = render_action_loop([cluster], [card], feed_mode="live", st_module=st)

        reports = result["effectiveness_reports"]
        assert len(reports) == 1
        assert reports[0].status in {"effective", "mixed", "ineffective"}
        assert any("SIMULATED" in c.upper() for c in st.captions)
        metric_labels = {label for label, _, _ in st.metrics}
        expected_labels = {
            "Tone Delta",
            "Volume Delta",
            "Contradiction Delta",
            "I&W Firing Delta",
        }
        assert expected_labels <= metric_labels


class TestActionLoopReplayAndPreSeeded:
    """Verify pre-seeded effectiveness deltas and 3-step Exercise Timeline scrubber."""

    def test_pre_seeded_snapshots_compute_real_delta_with_historical_replay_badge(self) -> None:
        st = FakeActionStreamlit()
        cluster = _make_cluster("cluster-estonia")
        card = _make_countermeasure("DISARM-B1", "DISARM Blue", "Pre-bunk narrative")

        applied_at = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)
        store = InMemoryCountermeasureLogStore()
        entry = store.log_suggested(cluster.id, card, suggested_at=applied_at - timedelta(hours=12))
        store.mark_applied(entry.id, applied_at=applied_at)

        tracker = NarrativeTracker()
        pinned = tracker.pin(cluster, pinned_at=applied_at - timedelta(hours=48))
        pinned.snapshots.extend(
            [
                NarrativeSnapshot(
                    narrative_id=pinned.id,
                    cluster_id=cluster.id,
                    cycle_at=applied_at - timedelta(hours=48),
                    mean_tone=-5.0,
                    contradiction_score=0.75,
                    article_volume=40,
                    domain_spread=3,
                    iw_firing_count=3,
                ),
                NarrativeSnapshot(
                    narrative_id=pinned.id,
                    cluster_id=cluster.id,
                    cycle_at=applied_at + timedelta(hours=24),
                    mean_tone=-2.0,
                    contradiction_score=0.30,
                    article_volume=18,
                    domain_spread=2,
                    iw_firing_count=1,
                ),
            ]
        )
        st.session_state[SESSION_CM_STORE_KEY] = store
        st.session_state[SESSION_TRACKER_KEY] = tracker

        result = render_action_loop([cluster], [card], feed_mode="replay", st_module=st)

        reports = result["effectiveness_reports"]
        assert len(reports) == 1
        assert reports[0].status == "effective"
        assert reports[0].tone_delta == 3.0
        assert reports[0].volume_delta == -22.0
        assert reports[0].iw_firing_delta == -2.0
        assert any("HISTORICAL REPLAY" in c for c in st.captions)

    def test_replay_mode_renders_three_step_scrubber_and_filters_views(self) -> None:
        cluster = _make_cluster("cluster-golden")
        card = _make_countermeasure()

        for step in EXERCISE_TIMELINE_STEPS:
            st = FakeActionStreamlit(selected_timeline_step=step)
            result = render_action_loop([cluster], [card], feed_mode="replay", st_module=st)

            assert result["timeline_step"] == step
            assert len(st.slided_options) == 1
            assert st.slided_options[0][1] == list(EXERCISE_TIMELINE_STEPS)

            if step == "T-48h Early I&W":
                assert any("T-48h" in m for m in st.markdowns + st.infos)
            elif step == "T-0 Decision Point":
                assert any("T-0" in m for m in st.markdowns + st.infos)
            elif step == "T+24h Post-Action Outcome":
                metric_labels = {label for label, _, _ in st.metrics}
                assert "I&W Firing Delta" in metric_labels

    def test_supports_dict_mappings_for_clusters_and_countermeasures(self) -> None:
        st = FakeActionStreamlit(clicked_buttons={"Order / Mark Applied"})
        cluster_dict = {
            "id": "cluster-dict-1",
            "events": ["e1", "e2"],
            "domains": ["cyber", "info_ops"],
            "triangulation": {"contradiction_bonus": 0.4, "confidence": 0.75},
            "warnings": [{"indicator_id": "IW-1", "status": "firing"}],
            "entities": [{"value": "Grid Operator"}],
        }
        cm_dict = {
            "id": "D3-NTF",
            "framework": "D3FEND",
            "title": "Network Traffic Filtering",
            "description": "Block anomalous ingress.",
            "priority": "high",
            "action_steps": ["Enable WAF rules."],
        }

        result = render_action_loop([cluster_dict], [cm_dict], feed_mode="live", st_module=st)

        assert len(result["ordered_action_ids"]) == 1
        assert "cluster-dict-1" in result["pinned_cluster_ids"]

    def test_action_loop_reads_shared_replay_step_from_session_state(self) -> None:
        st = FakeActionStreamlit()
        st.session_state[SESSION_REPLAY_STEP_KEY] = "T-0 Decision Point"
        cluster = _make_cluster("cluster-shared")
        card = _make_countermeasure()

        result = render_action_loop([cluster], [card], feed_mode="replay", st_module=st)

        assert result["timeline_step"] == "T-0 Decision Point"
        assert st.session_state[SESSION_REPLAY_STEP_KEY] == "T-0 Decision Point"
        assert any("T-0 Decision Point" in msg for msg in st.infos)
