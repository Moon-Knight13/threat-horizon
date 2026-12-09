"""Unit tests for Dashboard Shell & Three-Space Routing (Story 7.1, FR-33, FR-34)."""

from __future__ import annotations

import importlib.metadata
from dataclasses import dataclass, field
from typing import Any

import pytest

from threat_horizon.dashboard.app import get_app_version, get_space_from_query_params, main
from threat_horizon.dashboard.spaces import (
    business_space,
    defence_space,
    personal_space,
    render_space,
)
from threat_horizon.dashboard.theme import (
    DEFAULT_SPACE,
    SPACE_THEMES,
    SpaceName,
    get_theme,
    render_theme_css,
    resolve_space,
)


@dataclass
class FakeSidebar:
    """Minimal Streamlit sidebar stub for unit tests."""

    markdowns: list[str] = field(default_factory=list)
    titles: list[str] = field(default_factory=list)
    captions: list[str] = field(default_factory=list)
    radio_selection: str | None = None

    def title(self, text: str) -> None:
        self.titles.append(text)

    def markdown(self, text: str, **kwargs: Any) -> None:
        self.markdowns.append(text)

    def caption(self, text: str) -> None:
        self.captions.append(text)

    def radio(self, label: str, options: list[str], index: int = 0, **kwargs: Any) -> str:
        return self.radio_selection if self.radio_selection is not None else options[index]


class FakeContext:
    """No-op context manager for columns/tabs/containers."""

    def __enter__(self) -> FakeContext:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@dataclass
class FakeStreamlit:
    """Minimal Streamlit stub recording calls for unit assertions."""

    query_params: dict[str, Any] = field(default_factory=dict)
    sidebar: FakeSidebar = field(default_factory=FakeSidebar)
    page_configs: list[dict[str, Any]] = field(default_factory=list)
    markdowns: list[str] = field(default_factory=list)
    titles: list[str] = field(default_factory=list)
    subheaders: list[str] = field(default_factory=list)
    captions: list[str] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    metrics: list[tuple[str, Any]] = field(default_factory=list)

    def set_page_config(self, **kwargs: Any) -> None:
        self.page_configs.append(kwargs)

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)

    def title(self, body: str) -> None:
        self.titles.append(body)

    def subheader(self, body: str) -> None:
        self.subheaders.append(body)

    def caption(self, body: str) -> None:
        self.captions.append(body)

    def info(self, body: str) -> None:
        self.infos.append(body)

    def metric(self, label: str, value: Any, **kwargs: Any) -> None:
        self.metrics.append((label, value))

    def columns(self, spec: int | list[int]) -> list[FakeContext]:
        count = spec if isinstance(spec, int) else len(spec)
        return [FakeContext() for _ in range(count)]

    def tabs(self, names: list[str]) -> list[FakeContext]:
        return [FakeContext() for _ in names]


class TestSpaceThemeRouting:
    @pytest.mark.parametrize(
        ("param", "expected_space", "expected_accent"),
        [
            ("personal", SpaceName.PERSONAL, "cyan"),
            ("business", SpaceName.BUSINESS, "purple"),
            ("defence", SpaceName.DEFENCE, "red"),
            ("PERSONAL", SpaceName.PERSONAL, "cyan"),
            ("  Business  ", SpaceName.BUSINESS, "purple"),
            (None, SpaceName.PERSONAL, "cyan"),
            ("", SpaceName.PERSONAL, "cyan"),
            ("unknown", SpaceName.PERSONAL, "cyan"),
            (["defence"], SpaceName.DEFENCE, "red"),
        ],
    )
    def test_resolve_space_and_accent(
        self,
        param: str | list[str] | None,
        expected_space: SpaceName,
        expected_accent: str,
    ) -> None:
        resolved = resolve_space(param)
        assert resolved == expected_space
        theme = get_theme(resolved)
        assert theme.accent_name == expected_accent
        assert theme.accent_hex.startswith("#")

    def test_default_space_is_personal(self) -> None:
        assert DEFAULT_SPACE == SpaceName.PERSONAL
        assert set(SPACE_THEMES.keys()) == {
            SpaceName.PERSONAL,
            SpaceName.BUSINESS,
            SpaceName.DEFENCE,
        }

    def test_render_theme_css_includes_accent_hex(self) -> None:
        for space_name, theme in SPACE_THEMES.items():
            css = render_theme_css(theme)
            assert "<style>" in css
            assert theme.accent_hex in css
            assert space_name.value in css


class TestDashboardAppRouting:
    def test_query_params_personal_renders_cyan_accent(self) -> None:
        st = FakeStreamlit(query_params={"space": "personal"})
        selected = main(st_module=st)
        assert selected == SpaceName.PERSONAL
        assert any(SPACE_THEMES[SpaceName.PERSONAL].accent_hex in md for md in st.markdowns)
        assert any("Personal" in title for title in st.titles)

    def test_query_params_business_renders_purple_accent(self) -> None:
        st = FakeStreamlit(query_params={"space": "business"})
        selected = main(st_module=st)
        assert selected == SpaceName.BUSINESS
        assert any(SPACE_THEMES[SpaceName.BUSINESS].accent_hex in md for md in st.markdowns)
        assert any("Business" in title for title in st.titles)

    def test_query_params_defence_renders_red_accent(self) -> None:
        st = FakeStreamlit(query_params={"space": "defence"})
        selected = main(st_module=st)
        assert selected == SpaceName.DEFENCE
        assert any(SPACE_THEMES[SpaceName.DEFENCE].accent_hex in md for md in st.markdowns)
        assert any("Defence" in title for title in st.titles)

    def test_missing_space_param_defaults_to_personal(self) -> None:
        st = FakeStreamlit(query_params={})
        assert get_space_from_query_params(st.query_params) == SpaceName.PERSONAL
        selected = main(st_module=st)
        assert selected == SpaceName.PERSONAL
        assert any(SPACE_THEMES[SpaceName.PERSONAL].accent_hex in md for md in st.markdowns)


class TestSpaceLayouts:
    def test_personal_space_renders_expected_sections(self) -> None:
        st = FakeStreamlit()
        theme = personal_space(st_module=st)
        assert theme.space == SpaceName.PERSONAL
        assert theme.accent_name == "cyan"
        assert len(st.subheaders) >= 3

    def test_business_space_renders_expected_sections(self) -> None:
        st = FakeStreamlit()
        theme = business_space(st_module=st)
        assert theme.space == SpaceName.BUSINESS
        assert theme.accent_name == "purple"
        assert len(st.subheaders) >= 3

    def test_defence_space_renders_expected_sections(self) -> None:
        st = FakeStreamlit()
        theme = defence_space(st_module=st)
        assert theme.space == SpaceName.DEFENCE
        assert theme.accent_name == "red"
        assert len(st.subheaders) >= 3

    def test_render_space_dispatches_all_spaces(self) -> None:
        for space in SpaceName:
            st = FakeStreamlit()
            theme = render_space(space, st_module=st)
            assert theme.space == space


class TestDashboardVersionAndFooter:
    def test_get_app_version_prefers_threat_horizon_version_env(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("THREAT_HORIZON_VERSION", "v1.2.3")
        monkeypatch.setenv("APP_VERSION", "v0.0.1")
        assert get_app_version() == "v1.2.3"

    def test_get_app_version_uses_app_version_env_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("THREAT_HORIZON_VERSION", raising=False)
        monkeypatch.setenv("APP_VERSION", "v0.9.0")
        assert get_app_version() == "v0.9.0"

    def test_get_app_version_falls_back_to_package_metadata(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("THREAT_HORIZON_VERSION", raising=False)
        monkeypatch.delenv("APP_VERSION", raising=False)
        monkeypatch.setattr(importlib.metadata, "version", lambda _pkg: "0.2.2")
        assert get_app_version() == "v0.2.2"

    def test_get_app_version_handles_missing_package_metadata(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("THREAT_HORIZON_VERSION", raising=False)
        monkeypatch.delenv("APP_VERSION", raising=False)

        def _raise_not_found(_pkg: str) -> str:
            raise importlib.metadata.PackageNotFoundError(_pkg)

        monkeypatch.setattr(importlib.metadata, "version", _raise_not_found)
        assert get_app_version() == "dev"

    def test_sidebar_renders_version_tag_and_github_link(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("THREAT_HORIZON_VERSION", "v0.2.2")
        st = FakeStreamlit(query_params={"space": "personal"})
        main(st_module=st)
        sidebar_text = "\n".join(st.sidebar.captions + st.sidebar.markdowns)
        assert "v0.2.2" in sidebar_text
        assert "https://github.com/Moon-Knight13/threat-horizon" in sidebar_text
