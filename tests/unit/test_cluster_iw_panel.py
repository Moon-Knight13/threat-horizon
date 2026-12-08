"""Unit tests for Cluster List & I&W Panel components (Story 7.3, FR-31, FR-32)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from threat_horizon.dashboard.components.cluster_panel import (
    rank_clusters,
    render_cluster_panel,
)
from threat_horizon.dashboard.components.iw_panel import (
    IW_DOMAINS,
    render_iw_panel,
)
from threat_horizon.dashboard.theme import SpaceName
from threat_horizon.models.cluster import (
    PersonalRelevance,
    ThreatCluster,
    TriangulationScore,
)
from threat_horizon.models.enums import Domain, WarningLevel
from threat_horizon.models.event import Entity


class _Ctx:
    def __enter__(self) -> _Ctx:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


class FakeStreamlit:
    """Lightweight Streamlit stub recording dataframe, metric, and banner calls."""

    def __init__(self) -> None:
        self.dataframes: list[dict[str, Any]] = []
        self.metrics: list[dict[str, Any]] = []
        self.infos: list[str] = []
        self.warnings: list[str] = []
        self.errors: list[str] = []
        self.successes: list[str] = []
        self.subheaders: list[str] = []

    def subheader(self, text: str) -> None:
        self.subheaders.append(text)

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

    def dataframe(self, data: Any, **kwargs: Any) -> None:
        self.dataframes.append({"data": data, "kwargs": kwargs})

    def metric(self, label: str, value: Any, delta: Any = None, **kwargs: Any) -> None:
        self.metrics.append({"label": label, "value": value, "delta": delta, "kwargs": kwargs})


def _make_cluster(
    cluster_id: str,
    *,
    confidence: float,
    domains: list[Domain],
    entity_value: str,
    personal: PersonalRelevance | None = None,
) -> ThreatCluster:
    now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    return ThreatCluster(
        id=cluster_id,
        events=["evt-1"],
        entities=[Entity(type="cve", value=entity_value, confidence=1.0)],
        domains=domains,
        triangulation=TriangulationScore(
            source_independence=0.8,
            domain_spread=0.6,
            temporal_coherence=0.9,
            contradiction_bonus=0.0,
            grade_weight=1.0,
            confidence=confidence,
            importance="high" if confidence >= 0.7 else "routine",
        ),
        personal=personal,
        created_at=now,
        updated_at=now,
    )


@pytest.mark.unit
class TestClusterPanel:
    """Verify cluster ranking by space and dataframe rendering."""

    def test_personal_space_ranks_by_relevance_descending(self) -> None:
        high_conf_low_rel = _make_cluster(
            "c-high-conf",
            confidence=0.95,
            domains=[Domain.GEOPOLITICAL],
            entity_value="RU",
            personal=None,
        )
        low_conf_high_rel = _make_cluster(
            "c-high-rel",
            confidence=0.55,
            domains=[Domain.CYBER, Domain.CAREER],
            entity_value="CVE-2024-1709",
            personal=PersonalRelevance(
                affected_sectors=["healthcare"],
                affected_skills=["python"],
                homelab_risk="ScreenConnect exposed",
                action_items=["Patch immediately"],
            ),
        )
        st = FakeStreamlit()

        rows = render_cluster_panel(
            [high_conf_low_rel, low_conf_high_rel],
            space=SpaceName.PERSONAL,
            st_module=st,
        )

        assert [r["id"] for r in rows] == ["c-high-rel", "c-high-conf"]
        assert len(st.dataframes) == 1
        df_kwargs = st.dataframes[0]["kwargs"]
        assert list(df_kwargs["column_order"]) == ["title", "domains", "confidence", "relevance"]

    def test_business_and_defence_spaces_rank_by_confidence_descending(self) -> None:
        c1 = _make_cluster(
            "c-low-conf",
            confidence=0.45,
            domains=[Domain.CYBER],
            entity_value="CVE-2024-0001",
            personal=PersonalRelevance(affected_sectors=["finance"], homelab_risk="Match"),
        )
        c2 = _make_cluster(
            "c-high-conf",
            confidence=0.88,
            domains=[Domain.CYBER, Domain.FINANCIAL],
            entity_value="CVE-2024-1709",
            personal=None,
        )

        biz_rows = rank_clusters([c1, c2], space=SpaceName.BUSINESS)
        def_rows = rank_clusters([c1, c2], space=SpaceName.DEFENCE)

        assert [r["id"] for r in biz_rows] == ["c-high-conf", "c-low-conf"]
        assert [r["id"] for r in def_rows] == ["c-high-conf", "c-low-conf"]

    def test_empty_clusters_shows_awaiting_message(self) -> None:
        st = FakeStreamlit()
        rows = render_cluster_panel([], space=SpaceName.PERSONAL, st_module=st)

        assert rows == []
        assert st.dataframes == []
        assert any("Awaiting first correlation cycle" in msg for msg in st.infos)


@pytest.mark.unit
class TestIWPanel:
    """Verify 6-domain I&W metrics, delta indicators, and cross-domain escalation."""

    def test_renders_six_domain_metrics_and_cross_domain_escalation(self) -> None:
        warnings_payload = {
            "domains": {
                "cyber": {"level": "HIGH", "firing_count": 4},
                "info_ops": {"level": "ELEVATED", "firing_count": 2},
                "financial": {"level": "ROUTINE", "firing_count": 0},
                "geopolitical": {"level": "ELEVATED", "firing_count": 3},
                "social": {"level": "ROUTINE", "firing_count": 0},
                "government": {"level": "ROUTINE", "firing_count": 1},
            }
        }
        previous = {"cyber": 2, "info_ops": 2, "geopolitical": 1}
        st = FakeStreamlit()

        result = render_iw_panel(warnings_payload, previous_counts=previous, st_module=st)

        assert len(st.metrics) == len(IW_DOMAINS) == 6
        assert result["cross_domain_escalation"] is True
        assert result["overall_level"] == WarningLevel.HIGH.value
        assert any("escalation" in msg.lower() for msg in st.warnings + st.errors)

        cyber_metric = next(m for m in st.metrics if "Cyber" in m["label"])
        assert cyber_metric["value"] == "HIGH"
        assert cyber_metric["delta"] == "+2 firing"

    def test_routine_posture_without_escalation(self) -> None:
        warnings_payload = {
            "domains": {
                "cyber": {"level": "ELEVATED", "firing_count": 1},
            }
        }
        st = FakeStreamlit()

        result = render_iw_panel(warnings_payload, st_module=st)

        assert len(st.metrics) == 6
        assert result["cross_domain_escalation"] is False
        assert any("normal" in msg.lower() or "routine" in msg.lower() for msg in st.successes)

    def test_empty_warnings_shows_awaiting_message(self) -> None:
        st = FakeStreamlit()
        result = render_iw_panel(None, st_module=st)

        assert st.metrics == []
        assert result["cross_domain_escalation"] is False
        assert any("Awaiting first correlation cycle" in msg for msg in st.infos)
