"""Gherkin BDD scenario verification tests from docs/bmad/TESTING.md."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from threat_horizon.engine.correlation import correlate
from threat_horizon.engine.iw.engine import evaluate_iw, evaluate_iw_cycle
from threat_horizon.engine.iw.indicators import load_catalog
from threat_horizon.engine.triangulation.scorer import triangulate
from threat_horizon.models.cluster import GraboWarning, ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    UnifiedEvent,
)
from threat_horizon.relevance.profile import PersonalProfile
from threat_horizon.relevance.scorer import score_relevance


def _event(
    event_id: str,
    *,
    source: str = "nvd",
    grade: SourceGrade = SourceGrade.A,
    domain: Domain = Domain.CYBER,
    entities: list[tuple[str, str]] | None = None,
    timestamp: datetime | None = None,
    cvss_score: float | None = None,
    kev_listed: bool | None = None,
    tone: float | None = None,
    tags: dict[str, str] | None = None,
) -> UnifiedEvent:
    ts = timestamp or datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    return UnifiedEvent(
        id=event_id,
        source=source,
        source_grade=grade,
        domain=domain,
        event_type="test_event",
        title=f"Event {event_id}",
        summary=f"Summary for {event_id}",
        entities=[Entity(type=t, value=v, confidence=0.95) for t, v in (entities or [])],
        timestamp=ts,
        ingested_at=ts,
        freshness=EventFreshness(
            fetched_at=ts,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=ts + timedelta(minutes=15),
        ),
        metadata=EventMetadata(
            cvss_score=cvss_score,
            kev_listed=kev_listed,
            tone=tone,
            tags=tags or {},
        ),
    )


def _cluster(
    events: list[UnifiedEvent], *, warnings: list[GraboWarning] | None = None
) -> ThreatCluster:
    now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    return ThreatCluster(
        id="bdd-cluster-1",
        events=[e.id for e in events],
        entities=[ent for e in events for ent in e.entities],
        domains=list({e.domain for e in events}) or [Domain.CYBER],
        triangulation=TriangulationScore(
            source_independence=0.0,
            domain_spread=0.0,
            temporal_coherence=0.0,
            contradiction_bonus=0.0,
            grade_weight=0.0,
            confidence=0.0,
            importance="routine",
        ),
        warnings=warnings or [],
        created_at=min((e.timestamp for e in events), default=now),
        updated_at=max((e.timestamp for e in events), default=now),
    )


class TestTestingMdTriangulationGherkin:
    """BDD scenarios from TESTING.md §Triangulation."""

    def test_high_confidence_cluster_5_sources_3_domains(self) -> None:
        base = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
        events = [
            _event("e1", source="nvd", grade=SourceGrade.A, domain=Domain.CYBER, timestamp=base),
            _event(
                "e2", source="cisa_kev", grade=SourceGrade.A, domain=Domain.CYBER, timestamp=base
            ),
            _event(
                "e3",
                source="gov_cert",
                grade=SourceGrade.A,
                domain=Domain.GOVERNMENT,
                timestamp=base,
            ),
            _event(
                "e4",
                source="gdelt_events",
                grade=SourceGrade.B,
                domain=Domain.GEOPOLITICAL,
                timestamp=base,
            ),
            _event(
                "e5", source="hackernews", grade=SourceGrade.C, domain=Domain.CYBER, timestamp=base
            ),
        ]
        score = triangulate(_cluster(events), events)
        assert 0.7 <= score.confidence <= 1.0

    def test_grade_weighting_a_grade_exceeds_c_grade(self) -> None:
        a_events = [
            _event("a1", source="s1", grade=SourceGrade.A, domain=Domain.CYBER),
            _event("a2", source="s2", grade=SourceGrade.A, domain=Domain.GEOPOLITICAL),
            _event("a3", source="s3", grade=SourceGrade.A, domain=Domain.INFO_OPS),
        ]
        c_events = [
            _event("c1", source="s1", grade=SourceGrade.C, domain=Domain.CYBER),
            _event("c2", source="s2", grade=SourceGrade.C, domain=Domain.GEOPOLITICAL),
            _event("c3", source="s3", grade=SourceGrade.C, domain=Domain.INFO_OPS),
        ]
        score_a = triangulate(_cluster(a_events), a_events)
        score_c = triangulate(_cluster(c_events), c_events)
        assert score_a.confidence > score_c.confidence


class TestTestingMdIWGherkin:
    """BDD scenarios from TESTING.md §I&W Engine."""

    def test_latent_indicator_p01_ignored(self) -> None:
        catalog = load_catalog()
        p01 = next(ind for ind in catalog.indicators if ind.id == "P-01")
        assert p01.observability == "latent"

        ev = _event(
            "e-latent",
            source="diplomatic_cables",
            domain=Domain.GEOPOLITICAL,
            tags={"indicator_id": "P-01"},
        )
        warnings, _ = evaluate_iw(_cluster([ev]), [ev], catalog=catalog)
        assert all(w.indicator_id != "P-01" for w in warnings)

    def test_indicator_c03_fires_on_cvss_10_in_kev(self) -> None:
        ev = _event(
            "e-kev",
            source="cisa_kev",
            domain=Domain.CYBER,
            cvss_score=10.0,
            kev_listed=True,
            tags={"indicator_id": "C-03"},
        )
        warnings, _ = evaluate_iw(_cluster([ev]), [ev])
        firing_ids = {w.indicator_id for w in warnings if w.status == "firing"}
        assert "C-03" in firing_ids

    def test_indicator_decay_after_170_hours(self) -> None:
        fired_at = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        c07 = GraboWarning(
            indicator_id="C-07",
            domain="cyber",
            description="Sample cyber indicator",
            level=WarningLevel.ELEVATED,
            weight=0.7,
            status="firing",
            fired_at=fired_at,
            decay_hours=168,
            evidence_event_ids=["ev-old"],
        )
        result = evaluate_iw_cycle(
            [_cluster([], warnings=[c07])],
            [],
            now=fired_at + timedelta(hours=170),
        )
        decayed = result.warnings_by_cluster["bdd-cluster-1"][0]
        assert decayed.status == "decayed"
        assert "C-07" not in result.firing_indicator_ids


class TestTestingMdCorrelationAndRelevanceGherkin:
    """BDD scenarios from TESTING.md §Correlation Engine and §Personal Relevance."""

    def test_correlation_6_day_window_keeps_events_separate(self) -> None:
        t1 = datetime(2024, 2, 19, 12, 0, tzinfo=UTC)
        t2 = datetime(2024, 2, 25, 12, 0, tzinfo=UTC)
        ev_a = _event("ev-a", entities=[("cve", "CVE-2024-1709")], timestamp=t1)
        ev_b = _event("ev-b", entities=[("cve", "CVE-2024-1709")], timestamp=t2)

        clusters = correlate([ev_a, ev_b])
        assert len(clusters) == 2

    def test_technology_exposure_detection_postgresql(self) -> None:
        ev = _event(
            "ev-pg",
            entities=[("cve", "CVE-2026-7102"), ("technology", "postgresql")],
        )
        profile = PersonalProfile(sectors=["technology"], technologies=["postgresql"])
        relevance = score_relevance(_cluster([ev]), profile)
        assert relevance is not None
        assert "postgresql" in relevance.tech_exposure
        assert "patch postgresql" in relevance.action_items
