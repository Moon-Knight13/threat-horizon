"""Unit tests for non-technical defence commander UX (Issue #93)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from threat_horizon.dashboard.components.brief_views import (
    build_so_what_summary,
    render_commander_brief,
    render_operational_actions,
    render_triangulation_proof_cards,
)
from threat_horizon.dashboard.spaces import defence_space
from threat_horizon.dashboard.theme import SpaceName


class FakeContext:
    """No-op context manager for tabs, columns, and expanders."""

    def __init__(self, on_enter: Any = None, on_exit: Any = None) -> None:
        self._on_enter = on_enter
        self._on_exit = on_exit

    def __enter__(self) -> FakeContext:
        if self._on_enter is not None:
            self._on_enter()
        return self

    def __exit__(self, *args: object) -> None:
        if self._on_exit is not None:
            self._on_exit()
        return None


@dataclass
class FakeCommanderStreamlit:
    """Streamlit stub capturing commander UX output."""

    titles: list[str] = field(default_factory=list)
    subheaders: list[str] = field(default_factory=list)
    markdowns: list[str] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    successes: list[str] = field(default_factory=list)
    captions: list[str] = field(default_factory=list)
    metrics: list[tuple[str, Any]] = field(default_factory=list)
    expanders: list[str] = field(default_factory=list)
    buttons: list[str] = field(default_factory=list)
    dataframes: list[Any] = field(default_factory=list)
    charts: list[Any] = field(default_factory=list)
    bar_charts: list[Any] = field(default_factory=list)
    current_tab: str | None = None
    warnings_by_tab: dict[str, list[str]] = field(default_factory=dict)
    session_state: dict[str, Any] = field(default_factory=dict)
    clicked_buttons: set[str] = field(default_factory=set)
    selected_radio: str | None = None

    def title(self, body: str) -> None:
        self.titles.append(body)

    def subheader(self, body: str) -> None:
        self.subheaders.append(body)

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)

    def info(self, body: str) -> None:
        self.infos.append(body)

    def warning(self, body: str) -> None:
        self.warnings.append(body)
        if self.current_tab is not None:
            self.warnings_by_tab.setdefault(self.current_tab, []).append(body)

    def success(self, body: str) -> None:
        self.successes.append(body)

    def caption(self, body: str) -> None:
        self.captions.append(body)

    def metric(self, label: str, value: Any, **kwargs: Any) -> None:
        self.metrics.append((label, value))

    def columns(self, spec: int | list[int]) -> list[FakeContext]:
        count = spec if isinstance(spec, int) else len(spec)
        return [FakeContext() for _ in range(count)]

    def tabs(self, names: list[str]) -> list[FakeContext]:
        def _make_tab(tab_name: str) -> FakeContext:
            return FakeContext(
                on_enter=lambda: setattr(self, "current_tab", tab_name),
                on_exit=lambda: setattr(self, "current_tab", None),
            )

        return [_make_tab(name) for name in names]

    def expander(self, label: str, **kwargs: Any) -> FakeContext:
        self.expanders.append(label)
        return FakeContext()

    def button(self, label: str, **kwargs: Any) -> bool:
        self.buttons.append(label)
        key = kwargs.get("key")
        return label in self.clicked_buttons or (key is not None and key in self.clicked_buttons)

    def dataframe(self, data: Any, **kwargs: Any) -> None:
        self.dataframes.append(data)

    def pydeck_chart(self, deck: Any, **kwargs: Any) -> None:
        self.charts.append(deck)

    def bar_chart(self, data: Any, **kwargs: Any) -> None:
        self.bar_charts.append(data)

    def selectbox(self, label: str, options: list[Any], **kwargs: Any) -> Any:
        return options[0] if options else None

    def radio(self, label: str, options: list[Any], **kwargs: Any) -> Any:
        if self.selected_radio is not None and self.selected_radio in options:
            return self.selected_radio
        idx = int(kwargs.get("index", 0)) if options else 0
        if options and 0 <= idx < len(options):
            return options[idx]
        return options[0] if options else None


def _sample_data() -> dict[str, Any]:
    return {
        "noise_reduction": {
            "raw_events": 120,
            "total_clusters": 18,
            "corroborated_clusters": 3,
        },
        "warnings": {
            "cross_domain_escalation": True,
            "overall_level": "HIGH",
            "domains": {
                "cyber": {"level": "HIGH", "firing_count": 2},
                "geopolitical": {"level": "ELEVATED", "firing_count": 1},
                "government": {"level": "ELEVATED", "firing_count": 1},
            },
        },
        "triangulation_proofs": [
            {
                "cluster_id": "c-logistics",
                "title": "Energy & Logistics Disruption Risk",
                "confidence_pct": 85,
                "breakdown": {
                    "independence": 0.9,
                    "domain_spread": 0.7,
                    "temporal": 0.85,
                    "contradiction": 0.2,
                },
                "domain_grade_pills": [
                    {
                        "domain": "cyber",
                        "source": "nvd",
                        "grade": "A",
                        "count": 2,
                        "urls": ["https://nvd.nist.gov/"],
                    },
                    {
                        "domain": "geopolitical",
                        "source": "gdelt_events",
                        "grade": "B",
                        "count": 2,
                        "urls": ["https://www.gdeltproject.org/"],
                    },
                ],
                "shared_entities": ["energy", "UA"],
                "contradiction_flag": False,
                "analyst_review": False,
                "is_corroborated": True,
            }
        ],
        "countermeasures": [
            {
                "id": "D3-SPA",
                "framework": "D3FEND",
                "title": "Software Patching & Application Hardening",
                "description": (
                    "Patch public-facing services and restrict exposed admin interfaces."
                ),
                "source_technique_id": "T1190",
                "source_framework": "ATT&CK",
                "tactic": "Harden",
                "priority": "high",
                "action_steps": [
                    "Apply vendor security patches to internet-facing systems.",
                    "Restrict remote administration behind VPN or zero-trust access.",
                ],
            }
        ],
    }


class TestCommanderUX:
    def test_build_so_what_summary_produces_plain_english_operational_guidance(self) -> None:
        proof = _sample_data()["triangulation_proofs"][0]
        so_what = build_so_what_summary(proof)
        assert "HIGH" in so_what
        assert "energy" in so_what
        assert "T1190" not in so_what
        assert "CVE-" not in so_what

    def test_render_commander_brief_leads_with_mission_impact_and_posture(self) -> None:
        st = FakeCommanderStreamlit()
        result = render_commander_brief(_sample_data(), st_module=st)
        assert result["posture"] == "HIGH"
        assert result["corroborated_count"] == 1
        assert any("Commander Brief" in sub for sub in st.subheaders)
        assert len(st.warnings) >= 1
        assert any("So What?" in md for md in st.markdowns)

    def test_render_operational_actions_uses_plain_language_without_jargon_headers(self) -> None:
        st = FakeCommanderStreamlit()
        cards = _sample_data()["countermeasures"]
        rendered = render_operational_actions(cards, st_module=st)
        assert len(rendered) == 1
        # Expanders lead with operational title & priority, not raw D3-SPA / T1190 codes
        assert st.expanders[0].startswith("[HIGH]")
        assert "D3-SPA" not in st.expanders[0]
        assert "T1190" not in st.expanders[0]

    def test_triangulation_proof_cards_include_so_what_guidance(self) -> None:
        st = FakeCommanderStreamlit()
        render_triangulation_proof_cards(
            _sample_data()["triangulation_proofs"],
            st_module=st,
        )
        assert any("So What?" in md for md in st.markdowns)

    def test_defence_space_renders_commander_brief_and_operational_actions(self) -> None:
        st = FakeCommanderStreamlit()
        theme = defence_space(st_module=st, data=_sample_data())
        assert theme.space == SpaceName.DEFENCE
        assert any("Commander Brief" in sub for sub in st.subheaders)
        assert any("Operational Actions" in sub for sub in st.subheaders)

    def test_provenance_badges_distinguish_live_osint_and_simulated_feed(self) -> None:
        st = FakeCommanderStreamlit()
        data = _sample_data()
        data["source_summary"] = [
            {"source": "nvd", "origin": "live"},
            {"source": "sim_feed", "origin": "simulated"},
        ]
        data["triangulation_proofs"][0]["origin"] = "live"
        render_commander_brief(data, st_module=st)
        render_triangulation_proof_cards(data["triangulation_proofs"], st_module=st)
        assert any("LIVE OSINT" in cap for cap in st.captions)
        assert any("SIMULATED OPERATIONAL FEED" in cap for cap in st.captions)
        assert any("LIVE OSINT" in md for md in st.markdowns)

    def test_defence_overview_caps_top_3_and_deduplicates_escalation(self) -> None:
        st = FakeCommanderStreamlit()
        data = _sample_data()
        proofs = []
        for idx in range(6):
            proof = dict(data["triangulation_proofs"][0])
            proof["cluster_id"] = f"c-{idx}"
            proof["title"] = f"Threat Cluster {idx}"
            proofs.append(proof)
        data["triangulation_proofs"] = proofs

        defence_space(st_module=st, data=data)

        primary_cards = [md for md in st.markdowns if "th-proof-card" in md]
        assert len(primary_cards) <= 3
        assert any("Remaining Threat Signals" in exp for exp in st.expanders)

        overview_warnings = [
            w
            for w in st.warnings_by_tab.get("Overview", [])
            if "Cross-domain" in w or "Cross-Domain" in w
        ]
        assert len(overview_warnings) == 1
        for tab_warnings in st.warnings_by_tab.values():
            tab_escalations = [
                w for w in tab_warnings if "Cross-domain" in w or "Cross-Domain" in w
            ]
            assert len(tab_escalations) <= 1

        banner_mds = [md for md in st.markdowns if "th-space-banner" in md]
        assert len(banner_mds) == 1
        assert "Accent:" not in banner_mds[0]
        assert "#" not in banner_mds[0]

    def test_defence_space_shows_exercise_banner_in_replay_mode(self) -> None:
        st = FakeCommanderStreamlit()
        data = _sample_data()
        data["feed_mode"] = "replay"

        defence_space(st_module=st, data=data)

        assert any("EXERCISE MODE: HISTORICAL REPLAY" in w for w in st.warnings)

    def test_replay_mode_renders_golden_thread_story_stepper_and_defaults_to_t48h(self) -> None:
        st = FakeCommanderStreamlit()
        data = _sample_data()
        data["feed_mode"] = "replay"

        defence_space(st_module=st, data=data)

        assert st.session_state["th_v2_replay_step"] == "T-48h Early I&W"
        all_text = "\n".join(st.markdowns + st.infos + st.subheaders + st.captions)
        assert "Golden Thread Exercise Timeline" in all_text
        assert "Advance Timeline →" in st.buttons
        assert "Reset to T-48h" in st.buttons
        assert "T-48h Early I&W" in all_text

    def test_replay_stepper_advance_and_reset_buttons_cycle_steps(self) -> None:
        data = _sample_data()
        data["feed_mode"] = "replay"

        st = FakeCommanderStreamlit(clicked_buttons={"Advance Timeline →"})
        defence_space(st_module=st, data=data)
        assert st.session_state["th_v2_replay_step"] == "T-0 Decision Point"

        st.clicked_buttons = {"Advance Timeline →"}
        defence_space(st_module=st, data=data)
        assert st.session_state["th_v2_replay_step"] == "T+24h Post-Action Outcome"

        st.clicked_buttons = {"Advance Timeline →"}
        defence_space(st_module=st, data=data)
        assert st.session_state["th_v2_replay_step"] == "T-48h Early I&W"

        st.session_state["th_v2_replay_step"] = "T+24h Post-Action Outcome"
        st.clicked_buttons = {"Reset to T-48h"}
        defence_space(st_module=st, data=data)
        assert st.session_state["th_v2_replay_step"] == "T-48h Early I&W"

    def test_replay_stepper_slices_overview_events_progressively(self, monkeypatch: Any) -> None:
        captured_event_counts: list[int] = []

        def _fake_render_map(
            events: Any,
            *,
            clusters: Any = None,
            theatre: Any = None,
            st_module: Any = None,
            use_fixtures: bool = False,
        ) -> None:
            captured_event_counts.append(len(list(events or ())))

        monkeypatch.setattr(
            "threat_horizon.dashboard.components.map_view.render_map",
            _fake_render_map,
        )

        data = _sample_data()
        data["feed_mode"] = "replay"
        data["events"] = [
            {
                "id": f"ev-{i}",
                "domain": "cyber",
                "title": f"Event {i}",
                "timestamp": f"2026-12-06T{i:02d}:00:00Z",
                "location": {"lat": 59.4, "lon": 24.7},
            }
            for i in range(10)
        ]

        for step in (
            "T-48h Early I&W",
            "T-0 Decision Point",
            "T+24h Post-Action Outcome",
        ):
            st = FakeCommanderStreamlit(
                session_state={"th_v2_replay_step": step},
            )
            defence_space(st_module=st, data=data)

        assert captured_event_counts == [4, 8, 10]

    def test_live_mode_does_not_render_replay_story_stepper(self) -> None:
        st = FakeCommanderStreamlit()
        data = _sample_data()
        data["feed_mode"] = "live"

        defence_space(st_module=st, data=data)

        all_text = "\n".join(st.markdowns + st.infos + st.subheaders + st.captions)
        assert "Golden Thread Exercise Timeline" not in all_text
        assert "Advance Timeline →" not in st.buttons
