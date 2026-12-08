"""Unit tests for dashboard sidebar perspective switcher, live refresh, and CSS polish."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from unittest.mock import patch

import httpx
import pytest

from threat_horizon.dashboard.app import main, trigger_live_refresh
from threat_horizon.dashboard.theme import SpaceName, get_theme, render_theme_css


@dataclass
class _SidebarStub:
    titles: list[str] = field(default_factory=list)
    captions: list[str] = field(default_factory=list)
    markdowns: list[str] = field(default_factory=list)
    radio_selection: str | None = None
    button_clicked: bool = False

    def title(self, text: str) -> None:
        self.titles.append(text)

    def caption(self, text: str) -> None:
        self.captions.append(text)

    def markdown(self, text: str, **kwargs: Any) -> None:
        self.markdowns.append(text)

    def radio(self, label: str, options: list[str], index: int = 0, **kwargs: Any) -> str:
        return self.radio_selection if self.radio_selection is not None else options[index]

    def button(self, label: str, **kwargs: Any) -> bool:
        return self.button_clicked


class _Ctx:
    def __enter__(self) -> _Ctx:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@dataclass
class _StStub:
    query_params: dict[str, Any] = field(default_factory=dict)
    sidebar: _SidebarStub = field(default_factory=_SidebarStub)
    markdowns: list[str] = field(default_factory=list)
    titles: list[str] = field(default_factory=list)

    def set_page_config(self, **kwargs: Any) -> None:
        return None

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)

    def title(self, body: str) -> None:
        self.titles.append(body)

    def subheader(self, body: str) -> None:
        return None

    def caption(self, body: str) -> None:
        return None

    def info(self, body: str) -> None:
        return None

    def metric(self, label: str, value: Any, **kwargs: Any) -> None:
        return None

    def columns(self, spec: int | list[int]) -> list[_Ctx]:
        count = spec if isinstance(spec, int) else len(spec)
        return [_Ctx() for _ in range(count)]

    def tabs(self, names: list[str]) -> list[_Ctx]:
        return [_Ctx() for _ in names]


@pytest.mark.unit
class TestDashboardSidebarAndTheme:
    """Verify sidebar perspective switcher, data source badge, live refresh, and CSS."""

    def test_theme_css_includes_banner_card_and_badge_classes(self) -> None:
        css = render_theme_css(get_theme(SpaceName.DEFENCE))
        assert ".th-space-banner" in css
        assert ".th-card" in css
        assert ".th-badge-live" in css
        assert ".th-badge-fixture" in css
        assert ".th-proof-card" in css
        assert ".th-grade-badge" in css
        assert ".grade-a" in css
        assert ".grade-b" in css
        assert ".grade-c" in css
        assert ".th-signal-strip" in css
        assert "#EF4444" in css

    def test_sidebar_perspective_switcher_updates_query_params(self) -> None:
        st = _StStub(
            query_params={"space": "personal"},
            sidebar=_SidebarStub(radio_selection="defence"),
        )
        selected = main(st_module=st, data={"is_live": False})

        assert selected == SpaceName.DEFENCE
        assert st.query_params["space"] == "defence"
        assert any("Fixture Fallback" in md for md in st.sidebar.markdowns)

    def test_sidebar_live_badge_and_refresh_button(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("API_URL", "https://api.example.com")
        st = _StStub(
            query_params={"space": "business"},
            sidebar=_SidebarStub(button_clicked=True),
        )
        with patch(
            "threat_horizon.dashboard.app.trigger_live_refresh",
            return_value={"events_ingested": 42, "cluster_count": 7},
        ) as mock_refresh:
            selected = main(st_module=st, data={"is_live": True})

        assert selected == SpaceName.BUSINESS
        mock_refresh.assert_called_once_with("https://api.example.com")
        assert any("Live API" in md for md in st.sidebar.markdowns)
        assert any("42 events, 7 clusters" in cap for cap in st.sidebar.captions)

    def test_trigger_live_refresh_posts_to_refresh_endpoint(self) -> None:
        mock_resp = httpx.Response(
            200,
            json={"events_ingested": 10, "cluster_count": 3},
            request=httpx.Request("POST", "https://api.example.com/refresh"),
        )
        with patch("threat_horizon.dashboard.app.httpx.post", return_value=mock_resp) as mock_post:
            result = trigger_live_refresh("https://api.example.com/")

        mock_post.assert_called_once_with("https://api.example.com/refresh", timeout=60.0)
        assert result == {"events_ingested": 10, "cluster_count": 3}

    def test_trigger_live_refresh_handles_missing_url_and_http_error(self) -> None:
        assert trigger_live_refresh("") is None
        with patch(
            "threat_horizon.dashboard.app.httpx.post",
            side_effect=httpx.ConnectError("unreachable"),
        ):
            assert trigger_live_refresh("https://api.example.com") is None
