"""Unit tests for the Feedback -> GitHub Issue widget (TDD)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from threat_horizon.dashboard.components.feedback import (
    FEEDBACK_CATEGORIES,
    build_github_issue_url,
    format_feedback_body,
    render_feedback_widget,
    submit_github_issue,
)


class _FakeExpander:
    """Minimal Streamlit expander/container stub for feedback widget tests."""

    def __init__(
        self,
        *,
        category: str = "UI/UX",
        title: str = "",
        notes: str = "",
        submit_clicked: bool = False,
    ) -> None:
        self.category = category
        self.title = title
        self.notes = notes
        self.submit_clicked = submit_clicked
        self.link_buttons: list[tuple[str, str]] = []
        self.markdowns: list[str] = []
        self.captions: list[str] = []
        self.warnings: list[str] = []
        self.successes: list[str] = []
        self.errors: list[str] = []
        self.buttons: list[str] = []

    def __enter__(self) -> _FakeExpander:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def selectbox(self, label: str, options: list[str], **kwargs: Any) -> str:
        return self.category if self.category in options else options[0]

    def text_input(self, label: str, **kwargs: Any) -> str:
        return self.title

    def text_area(self, label: str, **kwargs: Any) -> str:
        return self.notes

    def button(self, label: str, **kwargs: Any) -> bool:
        self.buttons.append(label)
        return self.submit_clicked

    def link_button(self, label: str, url: str, **kwargs: Any) -> None:
        self.link_buttons.append((label, url))

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)

    def caption(self, body: str) -> None:
        self.captions.append(body)

    def warning(self, body: str) -> None:
        self.warnings.append(body)

    def success(self, body: str) -> None:
        self.successes.append(body)

    def error(self, body: str) -> None:
        self.errors.append(body)


@dataclass
class _FakeSidebar:
    expander_obj: _FakeExpander
    expander_labels: list[str] = field(default_factory=list)

    def expander(self, label: str, expanded: bool = False) -> _FakeExpander:
        self.expander_labels.append(label)
        return self.expander_obj


@dataclass
class _FakeStreamlit:
    sidebar: _FakeSidebar


class TestBuildGithubIssueUrl:
    """Tests for build_github_issue_url."""

    def test_encodes_title_body_and_labels(self) -> None:
        url = build_github_issue_url(
            "[Bug] Map zoom & pan broken",
            "Line 1\nLine 2 with spaces & symbols=1",
            labels=["feedback", "bug"],
        )
        parsed = urlparse(url)
        assert parsed.scheme == "https"
        assert parsed.netloc == "github.com"
        assert parsed.path == "/Moon-Knight13/threat-horizon/issues/new"

        qs = parse_qs(parsed.query)
        assert qs["title"] == ["[Bug] Map zoom & pan broken"]
        assert qs["body"] == ["Line 1\nLine 2 with spaces & symbols=1"]
        assert qs["labels"] == ["feedback,bug"]

    def test_omits_labels_when_none_or_empty(self) -> None:
        url_none = build_github_issue_url("Title", "Body", labels=None)
        url_empty = build_github_issue_url("Title", "Body", labels=[])
        assert "labels=" not in url_none
        assert "labels=" not in url_empty


class TestFormatFeedbackBody:
    """Tests for format_feedback_body."""

    def test_includes_category_notes_and_context_metadata(self) -> None:
        body = format_feedback_body(
            "UI/UX",
            "Timeline stepper button should be larger.",
            space="defence",
            feed_mode="replay",
            version="v0.2.4",
            replay_step="T-0",
        )
        assert "UI/UX" in body
        assert "Timeline stepper button should be larger." in body
        assert "defence" in body
        assert "replay" in body
        assert "v0.2.4" in body
        assert "T-0" in body

    def test_handles_missing_optional_metadata_cleanly(self) -> None:
        body = format_feedback_body("Bug", "")
        assert "Bug" in body
        assert "No details provided" in body


class TestSubmitGithubIssue:
    """Tests for submit_github_issue."""

    def test_returns_none_when_no_token_configured(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        result = submit_github_issue("Title", "Body", token=None)
        assert result is None

    def test_posts_to_github_api_and_returns_html_url(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured: dict[str, Any] = {}

        def fake_post(
            url: str,
            *,
            headers: dict[str, str],
            json: dict[str, Any],
            timeout: float,
        ) -> httpx.Response:
            captured["url"] = url
            captured["headers"] = headers
            captured["json"] = json
            captured["timeout"] = timeout
            return httpx.Response(
                201,
                json={"html_url": "https://github.com/Moon-Knight13/threat-horizon/issues/999"},
                request=httpx.Request("POST", url),
            )

        monkeypatch.setattr(httpx, "post", fake_post)
        created = submit_github_issue(
            "[Feature Request] Add export",
            "Body text",
            labels=["feedback", "enhancement"],
            token="ghp_test_token_value",  # noqa: S106
        )
        assert created == "https://github.com/Moon-Knight13/threat-horizon/issues/999"
        assert captured["url"] == "https://api.github.com/repos/Moon-Knight13/threat-horizon/issues"
        assert captured["headers"]["Authorization"] == "Bearer ghp_test_token_value"
        assert captured["json"]["title"] == "[Feature Request] Add export"
        assert captured["json"]["labels"] == ["feedback", "enhancement"]


class TestRenderFeedbackWidget:
    """Tests for render_feedback_widget."""

    def test_zero_secret_mode_generates_prefilled_link_when_entered(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        exp = _FakeExpander(
            category="Scenario / Data",
            title="Update Baltic cable timeline",
            notes="Add T+12h intermediate step.",
        )
        st = _FakeStreamlit(sidebar=_FakeSidebar(expander_obj=exp))

        result = render_feedback_widget(
            space="defence",
            feed_mode="replay",
            version="v0.2.4",
            replay_step="T-48h",
            st_module=st,
        )

        assert result is not None
        assert "Send Feedback / Report Issue" in st.sidebar.expander_labels
        assert len(exp.link_buttons) == 1
        label, url = exp.link_buttons[0]
        assert label == "Open Pre-Filled GitHub Issue ->"
        assert "github.com/Moon-Knight13/threat-horizon/issues/new" in url
        assert "Update+Baltic+cable+timeline" in url or "Update%20Baltic%20cable%20timeline" in url
        assert exp.buttons == []

    def test_zero_secret_mode_shows_hint_when_empty(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        exp = _FakeExpander(category=FEEDBACK_CATEGORIES[0], title="", notes="")
        st = _FakeStreamlit(sidebar=_FakeSidebar(expander_obj=exp))

        render_feedback_widget(space="personal", feed_mode="live", st_module=st)
        assert exp.link_buttons == []
        assert exp.captions

    def test_token_mode_submits_directly_and_shows_fallback_link(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_dummy_token")
        monkeypatch.setattr(
            "threat_horizon.dashboard.components.feedback.submit_github_issue",
            lambda *args, **kwargs: "https://github.com/Moon-Knight13/threat-horizon/issues/456",
        )
        exp = _FakeExpander(
            category="Bug",
            title="Broken chart tooltip",
            notes="Hovering shows undefined.",
            submit_clicked=True,
        )
        st = _FakeStreamlit(sidebar=_FakeSidebar(expander_obj=exp))

        result = render_feedback_widget(
            space="business",
            feed_mode="live",
            version="v0.2.4",
            st_module=st,
        )

        assert result is not None
        assert "Submit Issue to GitHub" in exp.buttons
        assert any("issues/456" in msg for msg in exp.successes)
        assert len(exp.link_buttons) == 1

    def test_gracefully_skips_minimal_sidebar_stubs_without_expander(self) -> None:
        class _MinimalSidebar:
            pass

        class _MinimalSt:
            sidebar = _MinimalSidebar()

        assert render_feedback_widget(st_module=_MinimalSt()) is None


class TestFeedbackAppTestE2E:
    """End-to-end Streamlit AppTest verification for Feedback -> GitHub Issue."""

    def test_apptest_fills_feedback_and_generates_encoded_github_issue_url(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from streamlit.testing.v1 import AppTest

        monkeypatch.delenv("GITHUB_TOKEN", raising=False)

        def _feedback_app() -> None:
            import streamlit as st

            from threat_horizon.dashboard.components.feedback import render_feedback_widget

            st.session_state["_test_feedback_result"] = render_feedback_widget(
                space="business",
                feed_mode="replay",
                version="0.2.6",
                replay_step="T-24h",
            )

        at = AppTest.from_function(_feedback_app)
        at.run()
        assert not at.exception

        at.sidebar.selectbox(key="th_feedback_category").select("Bug").run()
        at.sidebar.text_input(key="th_feedback_title").input("Map zoom breaks").run()
        at.sidebar.text_area(key="th_feedback_notes").input(
            "Zooming out past level 2 clips labels."
        ).run()
        assert not at.exception

        result = at.session_state["_test_feedback_result"]
        assert result is not None
        assert result["category"] == "Bug"
        assert result["has_token"] is False

        issue_url = result["issue_url"]
        assert issue_url.startswith(
            "https://github.com/Moon-Knight13/threat-horizon/issues/new?"
        )
        parsed = urlparse(issue_url)
        qs = parse_qs(parsed.query)
        assert qs["title"] == ["[Bug] Map zoom breaks"]
        assert qs["labels"] == ["feedback,bug"]
        body = qs["body"][0]
        assert "**Category:** Bug" in body
        assert "Zooming out past level 2 clips labels." in body
        assert "- **Space:** business" in body
        assert "- **Feed Mode:** replay" in body
        assert "- **Version:** 0.2.6" in body
        assert "- **Replay Step:** T-24h" in body
