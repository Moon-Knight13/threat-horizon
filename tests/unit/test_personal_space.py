"""Unit tests for Personal Space dashboard components (Story 7.4, FR-33)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from threat_horizon.dashboard.components.personal_view import (
    CareerSignalCard,
    HomelabCVEAlert,
    extract_action_items,
    extract_career_cards,
    extract_homelab_alerts,
    render_personal_space_content,
)
from threat_horizon.models.cluster import PersonalRelevance, ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, WarningLevel
from threat_horizon.models.event import Entity
from threat_horizon.relevance.career import CareerSignalResult
from threat_horizon.relevance.first_run import PROFILE_EXAMPLE_LINK, PROFILE_MISSING_MESSAGE


class _NullCtx:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *args: Any) -> None:
        return None


class FakeStreamlit:
    """Minimal Streamlit recorder for unit-testing dashboard components."""

    def __init__(self) -> None:
        self.subheaders: list[str] = []
        self.metrics: list[dict[str, Any]] = []
        self.warnings: list[str] = []
        self.checkboxes: list[dict[str, Any]] = []
        self.infos: list[str] = []
        self.markdowns: list[str] = []
        self.successes: list[str] = []
        self.captions: list[str] = []

    def subheader(self, text: str) -> None:
        self.subheaders.append(text)

    def metric(self, label: str, value: Any, delta: Any = None) -> None:
        self.metrics.append({"label": label, "value": value, "delta": delta})

    def warning(self, text: str) -> None:
        self.warnings.append(text)

    def checkbox(self, label: str, value: bool = False, key: str | None = None) -> bool:
        self.checkboxes.append({"label": label, "value": value, "key": key})
        return value

    def info(self, text: str) -> None:
        self.infos.append(text)

    def markdown(self, text: str, **kwargs: Any) -> None:
        self.markdowns.append(text)

    def success(self, text: str) -> None:
        self.successes.append(text)

    def caption(self, text: str) -> None:
        self.captions.append(text)

    def columns(self, count: int) -> list[_NullCtx]:
        return [_NullCtx() for _ in range(count)]


def _make_cluster(
    cluster_id: str,
    personal: PersonalRelevance | None,
    entities: list[Entity] | None = None,
) -> ThreatCluster:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    return ThreatCluster(
        id=cluster_id,
        events=["ev-1"],
        entities=entities or [],
        domains=[Domain.CYBER],
        triangulation=TriangulationScore(
            source_independence=0.8,
            domain_spread=0.5,
            temporal_coherence=0.9,
            contradiction_bonus=0.0,
            grade_weight=0.9,
            confidence=0.75,
            importance="high",
            analyst_review=False,
        ),
        warning_level=WarningLevel.HIGH,
        personal=personal,
        created_at=now,
        updated_at=now,
    )


@pytest.mark.unit
class TestPersonalDataExtractors:
    """Verify extraction of career cards, homelab CVEs, and action items."""

    def test_extract_career_cards_assigns_up_and_down_arrows(self) -> None:
        career = CareerSignalResult(
            skill_trends={"python": 42.5, "rust": -15.0, "ir": "insufficient data"}
        )

        cards = extract_career_cards(career)

        assert len(cards) == 2
        by_skill = {c.skill: c for c in cards}
        assert by_skill["python"].trend_arrow == "▲"
        assert by_skill["python"].demand_pct == pytest.approx(42.5)
        assert by_skill["rust"].trend_arrow == "▼"
        assert by_skill["rust"].demand_pct == pytest.approx(-15.0)

    def test_extract_homelab_alerts_from_relevance_and_clusters(self) -> None:
        rel = PersonalRelevance(
            homelab_risk="CVE-2024-1709 affects your Proxmox stack",
            tech_exposure=["proxmox"],
            action_items=["Patch Proxmox VE to latest build"],
        )
        cluster = _make_cluster(
            "c-1",
            personal=rel,
            entities=[Entity(type="cve", value="CVE-2024-1709")],
        )

        alerts = extract_homelab_alerts(None, clusters=[cluster])

        assert len(alerts) == 1
        assert isinstance(alerts[0], HomelabCVEAlert)
        assert alerts[0].cve_id == "CVE-2024-1709"
        assert "proxmox" in alerts[0].product.lower()

    def test_extract_action_items_deduplicates(self) -> None:
        rel = PersonalRelevance(action_items=["Patch Proxmox", "Add FastAPI to CV"])
        cluster = _make_cluster(
            "c-1",
            personal=PersonalRelevance(action_items=["Add FastAPI to CV", "Review NVD alert"]),
        )

        actions = extract_action_items(rel, clusters=[cluster])

        assert [a.text for a in actions] == [
            "Patch Proxmox",
            "Add FastAPI to CV",
            "Review NVD alert",
        ]


@pytest.mark.unit
class TestPersonalSpaceRendering:
    """Verify Streamlit rendering with and without personal relevance data."""

    def test_render_without_profile_shows_setup_prompt_and_example_link(self) -> None:
        st = FakeStreamlit()

        rendered = render_personal_space_content(None, st_module=st)

        assert rendered is False
        combined = " ".join(st.infos + st.markdowns)
        assert PROFILE_MISSING_MESSAGE in combined
        assert PROFILE_EXAMPLE_LINK in combined
        assert st.metrics == []
        assert st.warnings == []

    def test_render_with_data_displays_metrics_warnings_and_checklist(self) -> None:
        st = FakeStreamlit()
        relevance = PersonalRelevance(
            affected_sectors=["healthcare"],
            affected_skills=["incident response", "python"],
            career_signal="Incident response roles +45.0% in healthcare",
            homelab_risk="CVE-2024-1709 affects your Proxmox VE host",
            tech_exposure=["proxmox"],
            action_items=["Patch Proxmox VE", "Add incident response to CV"],
        )
        career = CareerSignalResult(
            skill_trends={"incident response": 45.0, "legacy-perl": -18.2}
        )
        cards_expected: list[CareerSignalCard] = extract_career_cards(career)
        assert len(cards_expected) == 2

        rendered = render_personal_space_content(
            relevance,
            career_result=career,
            st_module=st,
        )

        assert rendered is True
        assert len(st.metrics) == 2
        assert any("▲" in str(m["delta"]) for m in st.metrics)
        assert any("▼" in str(m["delta"]) for m in st.metrics)
        assert len(st.warnings) == 1
        assert "CVE-2024-1709" in st.warnings[0]
        assert len(st.checkboxes) == 2
        assert st.checkboxes[0]["label"] == "Patch Proxmox VE"
        assert st.checkboxes[1]["label"] == "Add incident response to CV"
