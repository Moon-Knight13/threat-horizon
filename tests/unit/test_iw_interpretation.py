"""Unit tests for operational interpretation in the I&W panel (Issue #97)."""

from __future__ import annotations

from typing import Any

import pytest

from threat_horizon.dashboard.components.iw_panel import (
    IW_DOMAINS,
    build_commander_brief_summary,
    build_domain_metrics,
    interpret_domain_warning,
    render_iw_panel,
)
from threat_horizon.models.enums import Domain, WarningLevel


class _Ctx:
    def __enter__(self) -> _Ctx:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


class RichFakeStreamlit:
    """Streamlit stub capturing metrics, alerts, captions, and markdown."""

    def __init__(self) -> None:
        self.infos: list[str] = []
        self.warnings: list[str] = []
        self.errors: list[str] = []
        self.successes: list[str] = []
        self.metrics: list[dict[str, Any]] = []
        self.captions: list[str] = []
        self.markdowns: list[str] = []

    def info(self, text: str) -> None:
        self.infos.append(text)

    def warning(self, text: str) -> None:
        self.warnings.append(text)

    def error(self, text: str) -> None:
        self.errors.append(text)

    def success(self, text: str) -> None:
        self.successes.append(text)

    def columns(self, count: int) -> list[_Ctx]:
        return [_Ctx() for _ in range(count)]

    def metric(self, label: str, value: Any, delta: Any = None, **kwargs: Any) -> None:
        self.metrics.append({"label": label, "value": value, "delta": delta, "kwargs": kwargs})

    def caption(self, text: str) -> None:
        self.captions.append(text)

    def markdown(self, text: str) -> None:
        self.markdowns.append(text)


@pytest.mark.unit
def test_every_iw_domain_has_operational_summary_and_recommended_action() -> None:
    """Every I&W domain produces a non-empty 1-2 sentence operational summary and action."""
    warnings = {
        "cyber": {"level": "ELEVATED", "firing_count": 4},
        "info_ops": {"level": "HIGH", "firing_count": 5},
        "financial": {"level": "ROUTINE", "firing_count": 1},
        "geopolitical": {"level": "CRITICAL", "firing_count": 7},
        "social": {"level": "ROUTINE", "firing_count": 0},
        "government": {"level": "ELEVATED", "firing_count": 3},
    }

    metrics, escalated, overall = build_domain_metrics(warnings)

    assert len(metrics) == len(IW_DOMAINS)
    assert escalated is True
    assert overall == WarningLevel.CRITICAL

    for item in metrics:
        summary = item["operational_summary"]
        assert isinstance(summary, str)
        assert len(summary) > 20
        assert item["level"] in summary
        assert isinstance(item["so_what"], str)
        assert len(item["so_what"]) > 10
        assert isinstance(item["recommended_action"], str)
        assert len(item["recommended_action"]) > 10


@pytest.mark.unit
def test_threshold_alert_includes_so_what_and_recommended_action() -> None:
    """Threshold crossings produce narrative alerts with 'so what' and 'recommended action'."""
    interp = interpret_domain_warning(
        Domain.CYBER,
        WarningLevel.HIGH,
        firing_count=7,
        prev_count=5,
    )

    assert interp["threshold_alert"] is not None
    assert "So what:" in interp["threshold_alert"]
    assert "Recommended action:" in interp["threshold_alert"]
    assert "40%" in interp["trend_summary"]


@pytest.mark.unit
def test_commander_brief_summary_highlights_priority_domains() -> None:
    """Commander brief summarises posture and lists elevated+ domains for upward briefing."""
    warnings = {
        "cyber": {"level": "HIGH", "firing_count": 6},
        "info_ops": {"level": "ELEVATED", "firing_count": 3},
        "government": {"level": "ELEVATED", "firing_count": 2},
    }
    metrics, escalated, overall = build_domain_metrics(warnings)
    brief = build_commander_brief_summary(metrics, escalated, overall)

    assert brief["posture"] == "HIGH"
    assert set(brief["priority_domains"]) == {"Cyber", "Info Ops", "Government"}
    assert len(brief["recommended_actions"]) >= 3
    assert "escalation" in brief["headline"].lower()


@pytest.mark.unit
def test_render_iw_panel_outputs_plain_english_interpretation() -> None:
    """render_iw_panel renders plain-English summaries and threshold alerts."""
    st = RichFakeStreamlit()
    warnings = {
        "cyber": {"level": "ELEVATED", "firing_count": 7},
        "info_ops": {"level": "ROUTINE", "firing_count": 1},
    }

    result = render_iw_panel(
        warnings,
        previous_counts={"cyber": 5, "info_ops": 1},
        st_module=st,
    )

    assert "commander_brief" in result
    assert len(st.metrics) == 6
    assert any("ELEVATED" in c for c in st.captions)
    assert any("Recommended action:" in m for m in st.markdowns)
    assert any("40%" in c for c in st.captions)
