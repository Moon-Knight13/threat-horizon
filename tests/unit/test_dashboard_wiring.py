"""Unit tests for Dashboard Wiring across all three spaces (Story 7.x)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from threat_horizon.dashboard.app import main
from threat_horizon.dashboard.data import load_dashboard_data, load_fixture_dashboard_data
from threat_horizon.dashboard.theme import SpaceName


@dataclass
class FullFakeSidebar:
    """Streamlit sidebar stub."""

    titles: list[str] = field(default_factory=list)
    captions: list[str] = field(default_factory=list)

    def title(self, text: str) -> None:
        self.titles.append(text)

    def caption(self, text: str) -> None:
        self.captions.append(text)

    def radio(self, label: str, options: list[str], index: int = 0, **kwargs: Any) -> str:
        return options[index]


class FakeContext:
    """No-op context manager for tabs and columns."""

    def __enter__(self) -> FakeContext:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@dataclass
class FullFakeStreamlit:
    """Full Streamlit stub supporting map, dataframe, I&W, and personal components."""

    query_params: dict[str, Any] = field(default_factory=dict)
    sidebar: FullFakeSidebar = field(default_factory=FullFakeSidebar)
    titles: list[str] = field(default_factory=list)
    subheaders: list[str] = field(default_factory=list)
    charts: list[Any] = field(default_factory=list)
    dataframes: list[Any] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    successes: list[str] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    checkboxes: list[str] = field(default_factory=list)
    markdowns: list[str] = field(default_factory=list)

    def set_page_config(self, **kwargs: Any) -> None:
        return None

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)

    def title(self, body: str) -> None:
        self.titles.append(body)

    def subheader(self, body: str) -> None:
        self.subheaders.append(body)

    def caption(self, body: str) -> None:
        return None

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

    def checkbox(self, label: str, **kwargs: Any) -> bool:
        self.checkboxes.append(label)
        return False

    def columns(self, spec: int | list[int]) -> list[FakeContext]:
        count = spec if isinstance(spec, int) else len(spec)
        return [FakeContext() for _ in range(count)]

    def tabs(self, names: list[str]) -> list[FakeContext]:
        return [FakeContext() for _ in names]


class TestDashboardWiring:
    def test_load_fixture_dashboard_data_produces_events_clusters_and_warnings(self) -> None:
        data = load_fixture_dashboard_data()
        assert len(data["events"]) > 0
        assert len(data["clusters"]) > 0
        assert "domains" in data["warnings"]

    def test_load_dashboard_data_falls_back_to_fixtures_on_unreachable_api(self) -> None:
        data = load_dashboard_data(api_url="http://127.0.0.1:59999")
        assert len(data["events"]) > 0
        assert len(data["clusters"]) > 0

    @pytest.mark.parametrize("space", [SpaceName.PERSONAL, SpaceName.BUSINESS, SpaceName.DEFENCE])
    def test_all_three_spaces_render_wired_components_end_to_end(self, space: SpaceName) -> None:
        st = FullFakeStreamlit(query_params={"space": space.value})
        selected = main(st_module=st)
        assert selected == space
        assert len(st.charts) == 1
        assert len(st.dataframes) == 1
        assert len(st.warnings) + len(st.successes) >= 1
