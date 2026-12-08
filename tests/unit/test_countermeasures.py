"""Unit tests for D3FEND and DISARM Blue countermeasure cards (Story 9.2, FR-35)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from threat_horizon.engine.countermeasures import (
    CountermeasureCard,
    format_countermeasure_card,
    map_techniques_to_countermeasures,
    recommend_countermeasures_for_cluster,
    render_countermeasure_cards,
)
from threat_horizon.models.cluster import ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import EventFreshness, FrameworkMapping, UnifiedEvent


def _make_event(
    event_id: str,
    frameworks: list[FrameworkMapping],
    domain: Domain = Domain.CYBER,
) -> UnifiedEvent:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    return UnifiedEvent(
        id=event_id,
        source="nvd",
        source_grade=SourceGrade.A,
        domain=domain,
        event_type="CVE",
        title=f"Event {event_id}",
        summary="Test summary for countermeasure mapping.",
        timestamp=now,
        ingested_at=now,
        freshness=EventFreshness(
            fetched_at=now,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=now + timedelta(minutes=15),
        ),
        frameworks=frameworks,
    )


def _make_cluster(
    event_ids: list[str],
    warning_level: WarningLevel = WarningLevel.HIGH,
) -> ThreatCluster:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    return ThreatCluster(
        id="cluster-1",
        events=event_ids,
        domains=[Domain.CYBER, Domain.INFO_OPS],
        triangulation=TriangulationScore(
            source_independence=0.8,
            domain_spread=0.7,
            temporal_coherence=0.9,
            contradiction_bonus=0.0,
            grade_weight=0.85,
            confidence=0.72,
            importance="high",
            analyst_review=False,
        ),
        warning_level=warning_level,
        created_at=now,
        updated_at=now,
    )


@pytest.mark.unit
class TestTechniqueMapping:
    """Verify ATT&CK -> D3FEND and DISARM -> DISARM Blue mapping."""

    def test_maps_attack_techniques_to_d3fend(self) -> None:
        mappings = [
            FrameworkMapping(
                framework="ATT&CK",
                technique_id="T1190",
                technique_name="Exploit Public-Facing Application",
                tactic="Initial Access",
            ),
            FrameworkMapping(
                framework="ATT&CK",
                technique_id="T1486",
                technique_name="Data Encrypted for Impact",
                tactic="Impact",
            ),
        ]

        cards = map_techniques_to_countermeasures(mappings, warning_level=WarningLevel.HIGH)

        assert len(cards) >= 2
        assert all(isinstance(c, CountermeasureCard) for c in cards)
        assert all(c.framework == "D3FEND" for c in cards)
        assert all(c.priority == "high" for c in cards)
        ids = {c.id for c in cards}
        assert "D3-SPA" in ids or "D3-NTF" in ids

    def test_maps_subtechnique_by_parent_id(self) -> None:
        mappings = [
            FrameworkMapping(
                framework="ATT&CK",
                technique_id="T1059.001",
                technique_name="PowerShell",
                tactic="Execution",
            )
        ]

        cards = map_techniques_to_countermeasures(mappings)

        assert len(cards) >= 1
        assert cards[0].framework == "D3FEND"
        assert cards[0].source_technique_id == "T1059.001"

    def test_maps_disarm_techniques_to_disarm_blue(self) -> None:
        mappings = [
            FrameworkMapping(
                framework="DISARM",
                technique_id="T0081",
                technique_name="Amplify Existing Narrative",
                tactic="Maximize Exposure",
            ),
            FrameworkMapping(
                framework="DISARM",
                technique_id="T0023",
                technique_name="Distort Facts",
                tactic="Develop Narratives",
            ),
        ]

        cards = map_techniques_to_countermeasures(mappings, warning_level=WarningLevel.CRITICAL)

        assert len(cards) >= 2
        assert all(c.framework == "DISARM Blue" for c in cards)
        assert all(c.priority == "critical" for c in cards)

    def test_deduplicates_duplicate_techniques(self) -> None:
        m = FrameworkMapping(framework="ATT&CK", technique_id="T1190")
        cards = map_techniques_to_countermeasures([m, m])
        card_keys = [(c.framework, c.id) for c in cards]
        assert len(card_keys) == len(set(card_keys))

    def test_unknown_technique_returns_empty_list(self) -> None:
        m = FrameworkMapping(framework="ATT&CK", technique_id="T9999")
        assert map_techniques_to_countermeasures([m]) == []


@pytest.mark.unit
class TestClusterCountermeasures:
    """Verify cluster-level recommendation and Streamlit card formatting."""

    def test_recommend_countermeasures_filters_to_cluster_events(self) -> None:
        ev1 = _make_event(
            "ev-1",
            [FrameworkMapping(framework="ATT&CK", technique_id="T1190")],
        )
        ev2 = _make_event(
            "ev-2",
            [FrameworkMapping(framework="DISARM", technique_id="T0081")],
            domain=Domain.INFO_OPS,
        )
        ev_unrelated = _make_event(
            "ev-other",
            [FrameworkMapping(framework="ATT&CK", technique_id="T1611")],
        )
        cluster = _make_cluster(["ev-1", "ev-2"], warning_level=WarningLevel.ELEVATED)

        cards = recommend_countermeasures_for_cluster(cluster, [ev1, ev2, ev_unrelated])

        frameworks = {c.framework for c in cards}
        assert "D3FEND" in frameworks
        assert "DISARM Blue" in frameworks
        assert all(c.source_technique_id != "T1611" for c in cards)

    def test_format_countermeasure_card_produces_expander_payload(self) -> None:
        card = map_techniques_to_countermeasures(
            [FrameworkMapping(framework="ATT&CK", technique_id="T1190")]
        )[0]
        formatted = format_countermeasure_card(card)

        assert card.id in formatted["expander_label"]
        assert card.framework in formatted["expander_label"]
        assert formatted["action_steps"]

    def test_render_countermeasure_cards_uses_st_expander(self) -> None:
        calls: list[str] = []

        class _ExpanderCtx:
            def __enter__(self) -> None:
                return None

            def __exit__(self, *args: Any) -> None:
                return None

        class _FakeSt:
            def expander(self, label: str, expanded: bool = False) -> _ExpanderCtx:
                calls.append(label)
                return _ExpanderCtx()

            def markdown(self, body: str) -> None:
                return None

            def caption(self, body: str) -> None:
                return None

        cards = map_techniques_to_countermeasures(
            [FrameworkMapping(framework="ATT&CK", technique_id="T1190")]
        )
        render_countermeasure_cards(cards, st_module=_FakeSt())

        assert len(calls) == len(cards)
        assert all("D3FEND" in label for label in calls)
