"""Streamlit AppTest smoke & regression suite across all 3 spaces and feed modes."""

from __future__ import annotations

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

_APP_PATH = Path(__file__).resolve().parents[2] / "threat_horizon" / "dashboard" / "app.py"

_EXPECTED_SPACE_LABELS: dict[str, str] = {
    "personal": "Personal",
    "business": "Business",
    "defence": "Defence",
}


@pytest.fixture(autouse=True)
def _offline_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure AppTest runs deterministically against local fixtures without live API calls."""
    monkeypatch.delenv("THREAT_HORIZON_API_URL", raising=False)
    monkeypatch.delenv("API_URL", raising=False)


def _run_app(*, space: str | None = None, mode: str | None = None) -> AppTest:
    """Instantiate and run the Streamlit dashboard AppTest with optional query params."""
    at = AppTest.from_file(str(_APP_PATH), default_timeout=30)
    if space is not None:
        at.query_params["space"] = space
    if mode is not None:
        at.query_params["mode"] = mode
    at.run()
    assert not at.exception, f"Unexpected Streamlit exception(s): {[e.value for e in at.exception]}"
    return at


class TestDashboardAppTestSmoke:
    """End-to-end Streamlit AppTest smoke checks across spaces and feed modes."""

    @pytest.mark.parametrize("space", ["defence", "business", "personal"])
    @pytest.mark.parametrize("mode", ["live", "replay"])
    def test_all_spaces_and_modes_render_without_exceptions(
        self,
        space: str,
        mode: str,
    ) -> None:
        at = _run_app(space=space, mode=mode)

        sidebar_radio_labels = [r.label for r in at.sidebar.radio]
        assert "Perspective" in sidebar_radio_labels
        assert "Feed Mode" in sidebar_radio_labels

        sidebar_captions = " ".join(c.value for c in at.sidebar.caption)
        assert _EXPECTED_SPACE_LABELS[space] in sidebar_captions

        sidebar_markdown = " ".join(m.value for m in at.sidebar.markdown)
        warning_texts = [w.value for w in at.warning]
        if mode == "replay":
            assert any("EXERCISE MODE: HISTORICAL REPLAY" in w for w in warning_texts)
            assert "Historical Replay (Simulated)" in sidebar_markdown
        else:
            assert not any("EXERCISE MODE: HISTORICAL REPLAY" in w for w in warning_texts)
            assert "Fixture Fallback" in sidebar_markdown

    def test_defence_space_strategic_aim_and_theatre_controls(self) -> None:
        at = _run_app(space="defence", mode="live")

        assert len(at.selectbox) >= 2
        for box in at.selectbox[:2]:
            if len(box.options) > 1:
                box.set_value(box.options[1])
        at.run()
        assert not at.exception

    def test_defence_space_interactive_action_and_pin_buttons(self) -> None:
        at = _run_app(space="defence", mode="live")

        pin_buttons = [b for b in at.button if b.label == "Pin / Track"]
        if pin_buttons:
            pin_buttons[0].click()
            at.run()
            assert not at.exception

        order_buttons = [b for b in at.button if b.label == "Order / Mark Applied"]
        if order_buttons:
            order_buttons[0].click()
            at.run()
            assert not at.exception

    def test_mode_switch_buttons_toggle_live_and_replay(self) -> None:
        at = _run_app(space="defence", mode="live")

        feed_radio = next(r for r in at.sidebar.radio if r.label == "Feed Mode")
        feed_radio.set_value("replay")
        at.run()
        assert not at.exception
        assert any("EXERCISE MODE: HISTORICAL REPLAY" in w.value for w in at.warning)

        live_buttons = [b for b in at.button if "Return to Live Operations" in b.label]
        assert len(live_buttons) == 1
        live_buttons[0].click()
        at.run()
        assert not at.exception
        assert not any("EXERCISE MODE: HISTORICAL REPLAY" in w.value for w in at.warning)

    def test_sidebar_perspective_switches_spaces_without_key_collisions(self) -> None:
        at = _run_app(space="personal", mode="live")

        perspective_radio = next(r for r in at.sidebar.radio if r.label == "Perspective")
        perspective_radio.set_value("defence")
        at.run()
        assert not at.exception
        assert _EXPECTED_SPACE_LABELS["defence"] in " ".join(m.value for m in at.markdown)

        for target_space in ("business", "personal", "defence"):
            at.query_params["space"] = target_space
            at.run()
            assert not at.exception
            sidebar_captions = " ".join(c.value for c in at.sidebar.caption)
            assert _EXPECTED_SPACE_LABELS[target_space] in sidebar_captions
