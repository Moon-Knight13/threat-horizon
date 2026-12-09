"""Unit tests verifying rich intelligence panels wired into spaces.py."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from threat_horizon.dashboard.data import load_fixture_dashboard_data
from threat_horizon.dashboard.spaces import business_space, defence_space, personal_space


class _NoOpContext:
    def __enter__(self) -> _NoOpContext:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@dataclass
class RichFakeStreamlit:
    """Streamlit stub supporting all rich intel_views.py widgets."""

    titles: list[str] = field(default_factory=list)
    subheaders: list[str] = field(default_factory=list)
    dataframes: list[Any] = field(default_factory=list)
    expanders: list[str] = field(default_factory=list)
    buttons: list[str] = field(default_factory=list)
    bar_charts: list[Any] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    successes: list[str] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    charts: list[Any] = field(default_factory=list)
    checkboxes: list[str] = field(default_factory=list)
    markdowns: list[str] = field(default_factory=list)

    def title(self, body: str) -> None:
        self.titles.append(body)

    def subheader(self, body: str) -> None:
        self.subheaders.append(body)

    def caption(self, body: str) -> None:
        return None

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)

    def info(self, body: str) -> None:
        self.infos.append(body)

    def warning(self, body: str) -> None:
        self.warnings.append(body)

    def success(self, body: str) -> None:
        self.successes.append(body)

    def metric(self, label: str, value: Any, **kwargs: Any) -> None:
        return None

    def pydeck_chart(self, deck: Any, **kwargs: Any) -> None:
        self.charts.append(deck)

    def dataframe(self, data: Any, **kwargs: Any) -> None:
        self.dataframes.append(data)

    def bar_chart(self, data: Any, **kwargs: Any) -> None:
        self.bar_charts.append(data)

    def selectbox(self, label: str, options: list[Any], **kwargs: Any) -> Any:
        return options[0] if options else None

    def radio(self, label: str, options: list[Any], **kwargs: Any) -> Any:
        return options[0] if options else None

    def checkbox(self, label: str, **kwargs: Any) -> bool:
        self.checkboxes.append(label)
        return False

    def button(self, label: str, **kwargs: Any) -> bool:
        self.buttons.append(label)
        return False

    def expander(self, label: str, **kwargs: Any) -> _NoOpContext:
        self.expanders.append(label)
        return _NoOpContext()

    def columns(self, spec: int | list[int]) -> list[_NoOpContext]:
        count = spec if isinstance(spec, int) else len(spec)
        return [_NoOpContext() for _ in range(count)]

    def tabs(self, names: list[str]) -> list[_NoOpContext]:
        return [_NoOpContext() for _ in names]


class TestSpacesIntelWiring:
    """Verify all 4 rich intel_views panels render across all 3 spaces."""

    @pytest.mark.parametrize("renderer", [personal_space, business_space, defence_space])
    def test_all_four_intel_panels_render_in_each_space(self, renderer: Any) -> None:
        st = RichFakeStreamlit()
        payload = load_fixture_dashboard_data()

        renderer(st_module=st, data=payload)

        assert "OSINT Data Sources & Lineage" in st.subheaders
        assert "Triangulation & Contradiction Analysis" in st.subheaders
        assert "Suggested Narratives & Longitudinal Timeline" in st.subheaders
        if renderer is defence_space:
            assert "Commander Actions & 'Did It Move?' Tracker" in st.subheaders
            assert "Defensive Countermeasures (D3FEND & DISARM Blue)" not in st.subheaders
        else:
            assert "Defensive Countermeasures (D3FEND & DISARM Blue)" in st.subheaders
        assert "Triangulation Proof Cards" in st.subheaders
        assert any("th-signal-strip" in m for m in st.markdowns)
        assert len(st.expanders) >= 1
        assert len(st.bar_charts) == 1
        assert len(st.dataframes) >= 4

    def test_defence_space_renders_unified_brief_and_iw_evidence_chain(self) -> None:
        st = RichFakeStreamlit()
        payload = load_fixture_dashboard_data()

        defence_space(st_module=st, data=payload)

        assert "Triangulation Proof Cards" in st.subheaders
        assert "Grabo I&W Evidence Chain" in st.subheaders
        assert any("th-proof-card" in m for m in st.markdowns)

    def test_personal_and_business_detail_tabs_render_drilldown_without_placeholders(self) -> None:
        payload = load_fixture_dashboard_data()
        for renderer in (personal_space, business_space):
            st = RichFakeStreamlit()
            renderer(st_module=st, data=payload)
            assert any(s.startswith("Cluster Drill-Down:") for s in st.subheaders)
            assert "Remediation cost vs. risk reduction breakdown." not in st.infos

    def test_intel_views_persist_pin_and_apply_in_session_state(self) -> None:
        from threat_horizon.dashboard.components.intel_views import (
            render_countermeasures_panel,
            render_narratives_timeline,
        )

        @dataclass
        class ClickingFakeStreamlit(RichFakeStreamlit):
            session_state: dict[str, Any] = field(default_factory=dict)
            click_labels: set[str] = field(default_factory=set)

            def button(self, label: str, **kwargs: Any) -> bool:
                self.buttons.append(label)
                return label in self.click_labels

        st = ClickingFakeStreamlit(click_labels={"Pin / Track", "Mark Applied"})
        narratives = [
            {
                "cluster_id": "c-1",
                "title": "Hybrid Risk",
                "impact_score": 0.9,
                "reason": "test",
            }
        ]
        cms = [
            {
                "id": "D3-SPA",
                "framework": "D3FEND",
                "title": "Patch Edge",
                "priority": "high",
                "tactic": "Harden",
                "source_technique_id": "T1190",
                "description": "Patch it.",
                "action_steps": ["Apply patch"],
            }
        ]
        render_narratives_timeline(narratives, [], st_module=st)
        render_countermeasures_panel(cms, st_module=st)
        assert "c-1" in st.session_state["th_pinned_narratives"]
        assert "D3-SPA" in st.session_state["th_applied_countermeasures"]

        # Second rerun without clicking: persisted feedback still renders
        st.click_labels.clear()
        st.successes.clear()
        render_narratives_timeline(narratives, [], st_module=st)
        render_countermeasures_panel(cms, st_module=st)
        assert any("Pinned" in s for s in st.successes)
        assert any("Applied" in s for s in st.successes)
