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
