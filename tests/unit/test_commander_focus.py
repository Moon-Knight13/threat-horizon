"""Unit tests for Commander Strategic Aim & Theatre Focus engine (US-V2-01)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from threat_horizon.dashboard.components.commander_focus import (
    STRATEGIC_AIMS,
    THEATRES,
    AimFocusResult,
    prioritise_clusters_for_aim,
)
from threat_horizon.models.cluster import ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import Entity, EventFreshness, GeoPoint, UnifiedEvent


def _make_score(confidence: float) -> TriangulationScore:
    return TriangulationScore(
        source_independence=confidence,
        domain_spread=0.5,
        temporal_coherence=0.8,
        contradiction_bonus=0.0,
        grade_weight=0.8,
        confidence=confidence,
        importance="high" if confidence >= 0.75 else "elevated",
    )


def _make_cluster(
    cluster_id: str,
    *,
    domains: list[Domain],
    entities: list[str],
    confidence: float,
    events: list[str] | None = None,
) -> ThreatCluster:
    now = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)
    return ThreatCluster(
        id=cluster_id,
        events=events or [],
        entities=[Entity(type="org", value=val) for val in entities],
        domains=domains,
        triangulation=_make_score(confidence),
        warning_level=WarningLevel.HIGH if confidence >= 0.75 else WarningLevel.ELEVATED,
        created_at=now,
        updated_at=now,
    )


def test_theatres_and_strategic_aims_define_required_options() -> None:
    assert "All Theatres" in THEATRES
    assert "UK / Homeland" in THEATRES
    assert "Europe / NATO East" in THEATRES
    assert "North America / Transatlantic" in THEATRES

    assert "All-Domain Readiness" in STRATEGIC_AIMS
    assert "Force Protection" in STRATEGIC_AIMS
    assert "Civil Stability & Unrest" in STRATEGIC_AIMS
    assert "Cyber & Critical Infrastructure" in STRATEGIC_AIMS


def test_all_theatres_marks_all_clusters_local_with_no_fallback_notice() -> None:
    c1 = _make_cluster("c-low", domains=[Domain.CYBER], entities=["NCSC"], confidence=0.55)
    c2 = _make_cluster("c-high", domains=[Domain.CYBER], entities=["CISA"], confidence=0.90)

    result = prioritise_clusters_for_aim(
        [c1, c2],
        theatre="All Theatres",
        aim="Cyber & Critical Infrastructure",
    )

    assert isinstance(result, AimFocusResult)
    assert result.local_match_count == 2
    assert result.fallback_notice is None
    assert [c.id for c in result.ordered_clusters] == ["c-high", "c-low"]


def test_honest_fallback_when_fewer_than_three_local_matches() -> None:
    """BDD US-V2-01: 1 local match + 4 global clusters -> local first, 2 highest-conf global."""
    uk_cyber = _make_cluster(
        "uk-1",
        domains=[Domain.CYBER],
        entities=["United Kingdom", "NCSC", "CVE-2026-1001"],
        confidence=0.65,
    )
    global_high_1 = _make_cluster(
        "global-1",
        domains=[Domain.GEOPOLITICAL],
        entities=["Indo-Pacific", "Maritime"],
        confidence=0.92,
    )
    global_high_2 = _make_cluster(
        "global-2",
        domains=[Domain.INFO_OPS],
        entities=["Disinformation", "Baltic"],
        confidence=0.84,
    )
    global_low_1 = _make_cluster(
        "global-3",
        domains=[Domain.FINANCIAL],
        entities=["Sanctions"],
        confidence=0.50,
    )
    global_low_2 = _make_cluster(
        "global-4",
        domains=[Domain.SOCIAL],
        entities=["Strike"],
        confidence=0.40,
    )

    result = prioritise_clusters_for_aim(
        [global_low_1, global_high_2, uk_cyber, global_low_2, global_high_1],
        theatre="UK / Homeland",
        aim="Cyber & Critical Infrastructure",
    )

    assert result.local_match_count == 1
    assert result.fallback_notice is not None
    assert "1/3" in result.fallback_notice
    assert "2" in result.fallback_notice
    assert [c.id for c in result.ordered_clusters[:3]] == [
        "uk-1",
        "global-1",
        "global-2",
    ]


def test_three_or_more_local_matches_clears_fallback_notice() -> None:
    clusters = [
        _make_cluster(
            "ee-1", domains=[Domain.CYBER], entities=["Estonia", "Tallinn"], confidence=0.80
        ),
        _make_cluster(
            "pl-1", domains=[Domain.GEOPOLITICAL], entities=["Poland", "NATO"], confidence=0.85
        ),
        _make_cluster(
            "ua-1", domains=[Domain.INFO_OPS], entities=["Ukraine", "Kyiv"], confidence=0.75
        ),
        _make_cluster(
            "us-1", domains=[Domain.CYBER], entities=["CISA", "United States"], confidence=0.95
        ),
    ]

    result = prioritise_clusters_for_aim(
        clusters,
        theatre="Europe / NATO East",
        aim="All-Domain Readiness",
    )

    assert result.local_match_count == 3
    assert result.fallback_notice is None
    assert [c.id for c in result.ordered_clusters[:3]] == ["pl-1", "ee-1", "ua-1"]


def test_zero_local_matches_falls_back_honestly_to_highest_confidence_global() -> None:
    c_low = _make_cluster("g-low", domains=[Domain.SOCIAL], entities=["Brazil"], confidence=0.45)
    c_high = _make_cluster(
        "g-high", domains=[Domain.CYBER], entities=["Japan", "CERT"], confidence=0.91
    )

    result = prioritise_clusters_for_aim(
        [c_low, c_high],
        theatre="North America / Transatlantic",
        aim="Force Protection",
    )

    assert result.local_match_count == 0
    assert result.fallback_notice is not None
    assert "0/3" in result.fallback_notice
    assert [c.id for c in result.ordered_clusters] == ["g-high", "g-low"]


def test_strategic_aim_changes_ranking_within_same_theatre() -> None:
    cyber_cluster = _make_cluster(
        "uk-cyber",
        domains=[Domain.CYBER, Domain.GOVERNMENT],
        entities=["UK", "NCSC", "ransomware", "critical infrastructure"],
        confidence=0.78,
    )
    unrest_cluster = _make_cluster(
        "uk-unrest",
        domains=[Domain.SOCIAL, Domain.INFO_OPS],
        entities=["London", "protest", "civil unrest", "disinformation"],
        confidence=0.80,
    )

    cyber_result = prioritise_clusters_for_aim(
        [unrest_cluster, cyber_cluster],
        theatre="UK / Homeland",
        aim="Cyber & Critical Infrastructure",
    )
    assert cyber_result.ordered_clusters[0].id == "uk-cyber"

    unrest_result = prioritise_clusters_for_aim(
        [cyber_cluster, unrest_cluster],
        theatre="UK / Homeland",
        aim="Civil Stability & Unrest",
    )
    assert unrest_result.ordered_clusters[0].id == "uk-unrest"


def test_word_boundary_prevents_ukraine_from_matching_uk_homeland() -> None:
    ukraine_cluster = _make_cluster(
        "ua-only",
        domains=[Domain.GEOPOLITICAL],
        entities=["Ukraine", "Kyiv"],
        confidence=0.88,
    )

    result = prioritise_clusters_for_aim(
        [ukraine_cluster],
        theatre="UK / Homeland",
        aim="Force Protection",
    )

    assert result.local_match_count == 0
    assert result.fallback_notice is not None


def test_supports_mapping_clusters_and_event_geolocation() -> None:
    now = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)
    uk_event = UnifiedEvent(
        id="ev-uk-1",
        timestamp=now,
        ingested_at=now,
        domain=Domain.CYBER,
        event_type="advisory",
        source="ncsc_rss",
        source_grade=SourceGrade.A,
        title="Critical grid advisory",
        summary="UK energy operator patching advisory",
        location=GeoPoint(lat=51.5074, lon=-0.1278, country_code="GB", label="London"),
        freshness=EventFreshness(
            fetched_at=now,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=now + timedelta(minutes=15),
        ),
    )
    cluster_dict = {
        "cluster_id": "dict-1",
        "title": "Grid advisory",
        "events": ["ev-uk-1"],
        "confidence_pct": 82,
        "domain_grade_pills": [{"domain": "cyber", "source": "ncsc_rss", "grade": "A", "count": 1}],
        "shared_entities": ["energy"],
    }
    other_dict = {
        "cluster_id": "dict-2",
        "title": "Global financial alert",
        "confidence_pct": 90,
        "domain_grade_pills": [
            {"domain": "financial", "source": "gdelt", "grade": "B", "count": 1}
        ],
        "shared_entities": ["Tokyo"],
    }

    result = prioritise_clusters_for_aim(
        [other_dict, cluster_dict],
        theatre="UK / Homeland",
        aim="Cyber & Critical Infrastructure",
        events=[uk_event],
    )

    assert result.local_match_count == 1
    assert result.ordered_clusters[0]["cluster_id"] == "dict-1"


def test_empty_clusters_returns_empty_result() -> None:
    result = prioritise_clusters_for_aim(
        [],
        theatre="UK / Homeland",
        aim="All-Domain Readiness",
    )

    assert result.ordered_clusters == []
    assert result.local_match_count == 0
    assert result.fallback_notice is not None
    assert "0/3" in result.fallback_notice
