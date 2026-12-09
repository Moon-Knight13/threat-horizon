"""Unit tests for the sidebar pop-out QR code share widget (TDD)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from threat_horizon.dashboard.components.qr_share import (
    DEFAULT_PUBLIC_URL,
    EXPLAINER_URL,
    generate_qr_svg,
    get_demo_app_url,
    render_qr_share_widget,
)


class _FakeContainer:
    """Minimal Streamlit popover/expander container stub."""

    def __init__(self, *, selected_target: str | None = None) -> None:
        self.selected_target = selected_target
        self.selectboxes: list[tuple[str, list[str], int]] = []
        self.markdowns: list[tuple[str, bool]] = []
        self.codes: list[str] = []
        self.captions: list[str] = []
        self.link_buttons: list[tuple[str, str]] = []

    def __enter__(self) -> _FakeContainer:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def selectbox(
        self,
        label: str,
        options: list[str],
        index: int = 0,
        **kwargs: Any,
    ) -> str:
        self.selectboxes.append((label, list(options), index))
        if self.selected_target and self.selected_target in options:
            return self.selected_target
        return options[index]

    def markdown(self, body: str, *, unsafe_allow_html: bool = False, **kwargs: Any) -> None:
        self.markdowns.append((body, unsafe_allow_html))

    def code(self, body: str, **kwargs: Any) -> None:
        self.codes.append(body)

    def caption(self, body: str) -> None:
        self.captions.append(body)

    def link_button(self, label: str, url: str, **kwargs: Any) -> None:
        self.link_buttons.append((label, url))


@dataclass
class _FakeSidebarWithPopover:
    container: _FakeContainer
    popover_labels: list[str] = field(default_factory=list)

    def popover(self, label: str, **kwargs: Any) -> _FakeContainer:
        self.popover_labels.append(label)
        return self.container


@dataclass
class _FakeSidebarExpanderOnly:
    container: _FakeContainer
    expander_labels: list[str] = field(default_factory=list)

    def expander(self, label: str, expanded: bool = False, **kwargs: Any) -> _FakeContainer:
        self.expander_labels.append(label)
        return self.container


@dataclass
class _FakeStreamlit:
    sidebar: Any


class TestGetDemoAppUrl:
    """Tests for get_demo_app_url."""

    def test_defaults_to_public_cloud_run_url_and_defence(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("THREAT_HORIZON_PUBLIC_URL", raising=False)
        url = get_demo_app_url()
        assert url == f"{DEFAULT_PUBLIC_URL}/?space=defence"

    def test_respects_space_and_strips_trailing_slash(self) -> None:
        url = get_demo_app_url(space="business", base_url="https://example.run.app/")
        assert url == "https://example.run.app/?space=business"

    def test_reads_env_var_when_base_url_not_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("THREAT_HORIZON_PUBLIC_URL", "https://custom-demo.example.com/")
        url = get_demo_app_url(space="personal")
        assert url == "https://custom-demo.example.com/?space=personal"


class TestGenerateQrSvg:
    """Tests for generate_qr_svg."""

    def test_returns_valid_self_contained_svg(self) -> None:
        svg = generate_qr_svg("https://threat-horizon-dashboard-qpwv4iiela-nw.a.run.app/?space=defence")
        assert "<svg" in svg
        assert "</svg>" in svg

    def test_default_scale_is_10(self) -> None:
        default_svg = generate_qr_svg("https://example.com")
        explicit_10_svg = generate_qr_svg("https://example.com", scale=10)
        smaller_svg = generate_qr_svg("https://example.com", scale=5)
        assert default_svg == explicit_10_svg
        assert default_svg != smaller_svg

    def test_scale_increases_svg_dimensions(self) -> None:
        small = generate_qr_svg("https://example.com", scale=3)
        large = generate_qr_svg("https://example.com", scale=7)
        assert small != large
        assert "<svg" in small
        assert "<svg" in large

    def test_rejects_empty_url(self) -> None:
        with pytest.raises(ValueError, match="URL must not be empty"):
            generate_qr_svg("   ")


class TestRenderQrShareWidget:
    """Tests for render_qr_share_widget."""

    def test_returns_none_when_sidebar_unavailable(self) -> None:
        st_missing = _FakeStreamlit(sidebar=None)
        assert render_qr_share_widget(st_module=st_missing) is None

        st_empty = _FakeStreamlit(sidebar=object())
        assert render_qr_share_widget(st_module=st_empty) is None

    def test_uses_popover_when_available(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("THREAT_HORIZON_PUBLIC_URL", raising=False)
        container = _FakeContainer()
        sidebar = _FakeSidebarWithPopover(container=container)
        st = _FakeStreamlit(sidebar=sidebar)

        result = render_qr_share_widget(space="business", st_module=st)

        assert sidebar.popover_labels == ["📱 Demo QR Code"]
        assert result is not None
        assert result["target"] == "Business"
        assert result["url"] == f"{DEFAULT_PUBLIC_URL}/?space=business"
        assert "<svg" in result["svg"]
        assert container.selectboxes[0][1] == ["Defence", "Business", "Personal", "Explainer"]
        assert container.selectboxes[0][2] == 1  # Business index
        assert any("<svg" in body and unsafe for body, unsafe in container.markdowns)
        assert any(
            "width: 340px" in body and "border-radius: 12px" in body
            for body, _ in container.markdowns
        )
        expected_url = f"{DEFAULT_PUBLIC_URL}/?space=business"
        assert container.codes == [expected_url]
        assert container.link_buttons == [("Open Demo Link ->", expected_url)]

    def test_uses_large_dialog_when_supported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("THREAT_HORIZON_PUBLIC_URL", raising=False)

        class _DialogStreamlit(_FakeContainer):
            def __init__(self, *, clicked: bool, selected_target: str | None = None) -> None:
                super().__init__(selected_target=selected_target)
                self.clicked = clicked
                self.dialog_calls: list[tuple[str, str | None]] = []
                self.sidebar_buttons: list[str] = []
                self.sidebar = self

            def button(self, label: str, **kwargs: Any) -> bool:
                self.sidebar_buttons.append(label)
                return self.clicked

            def dialog(self, title: str, *, width: str | None = None) -> Any:
                self.dialog_calls.append((title, width))

                def _decorator(fn: Any) -> Any:
                    return fn

                return _decorator

        st_closed = _DialogStreamlit(clicked=False)
        assert render_qr_share_widget(space="defence", st_module=st_closed) is None
        assert st_closed.sidebar_buttons == ["📱 Demo QR Code (Pop Out)"]
        assert st_closed.dialog_calls == [("📱 Scan to Open Threat Horizon", "large")]
        assert st_closed.markdowns == []

        st_open = _DialogStreamlit(clicked=True, selected_target="Personal")
        result = render_qr_share_widget(space="defence", st_module=st_open)
        assert result is not None
        assert result["target"] == "Personal"
        assert result["url"] == f"{DEFAULT_PUBLIC_URL}/?space=personal"
        assert "<svg" in result["svg"]
        assert any(
            "width: 340px" in body and "background: #ffffff" in body and unsafe
            for body, unsafe in st_open.markdowns
        )
        assert st_open.codes == [f"{DEFAULT_PUBLIC_URL}/?space=personal"]
        assert st_open.link_buttons == [
            ("Open Demo Link ->", f"{DEFAULT_PUBLIC_URL}/?space=personal")
        ]

    def test_falls_back_to_expander_when_popover_missing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("THREAT_HORIZON_PUBLIC_URL", raising=False)
        container = _FakeContainer(selected_target="Explainer")
        sidebar = _FakeSidebarExpanderOnly(container=container)
        st = _FakeStreamlit(sidebar=sidebar)

        result = render_qr_share_widget(space="defence", st_module=st)

        assert sidebar.expander_labels == ["📱 Demo QR Code"]
        assert result is not None
        assert result["target"] == "Explainer"
        assert result["url"] == EXPLAINER_URL
        assert container.codes == [EXPLAINER_URL]
        assert container.link_buttons == [("Open Demo Link ->", EXPLAINER_URL)]

    def test_link_button_falls_back_to_markdown_when_missing(self) -> None:
        class _ContainerNoLinkButton:
            def __init__(self) -> None:
                self.markdowns: list[tuple[str, bool]] = []

            def __enter__(self) -> _ContainerNoLinkButton:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def selectbox(
                self, label: str, options: list[str], index: int = 0, **kwargs: Any
            ) -> str:
                return options[index]

            def markdown(
                self, body: str, *, unsafe_allow_html: bool = False, **kwargs: Any
            ) -> None:
                self.markdowns.append((body, unsafe_allow_html))

        container = _ContainerNoLinkButton()
        sidebar = _FakeSidebarWithPopover(container=container)  # type: ignore[arg-type]
        st = _FakeStreamlit(sidebar=sidebar)

        result = render_qr_share_widget(space="personal", st_module=st)

        assert result is not None
        assert any(
            "Open Demo Link ->" in body and result["url"] in body
            for body, _ in container.markdowns
        )
