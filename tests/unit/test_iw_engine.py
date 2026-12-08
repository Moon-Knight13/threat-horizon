"""Unit tests for the Grabo I&W Evaluation Engine (Story 4.2 / FR-23)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from threat_horizon.engine.iw.engine import evaluate_iw, evaluate_iw_cycle
from threat_horizon.engine.iw.indicators import apply_decay, is_decayed, load_catalog
from threat_horizon.models.cluster import GraboWarning, ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    UnifiedEvent,
)


def _make_event(
    event_id: str,
    *,
    source: str = "nvd",
    domain: Domain = Domain.CYBER,
    timestamp: datetime | None = None,
    cvss_score: float | None = 9.8,
    kev_listed: bool | None = True,
    tags: dict[str, str] | None = None,
) -> UnifiedEvent:
    ts = timestamp or datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    return UnifiedEvent(
        id=event_id,
        source=source,
        source_grade=SourceGrade.A,
        domain=domain,
        event_type="test_event",
        title=f"Event {event_id}",
        summary=f"Summary for {event_id}",
        entities=[Entity(type="cve", value="CVE-2024-1709", confidence=1.0)],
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
            tags=tags or {},
        ),
    )


def _make_cluster(
    events: list[UnifiedEvent],
    *,
    warnings: list[GraboWarning] | None = None,
    cluster_id: str = "cluster-1",
) -> ThreatCluster:
    now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    return ThreatCluster(
        id=cluster_id,
        events=[e.id for e in events],
        entities=[Entity(type="cve", value="CVE-2024-1709", confidence=1.0)],
        domains=list({e.domain for e in events}) or [Domain.CYBER],
        triangulation=TriangulationScore(
            source_independence=0.5,
            domain_spread=0.5,
            temporal_coherence=1.0,
            contradiction_bonus=0.0,
            grade_weight=1.0,
            confidence=0.7,
            importance="high",
        ),
        warnings=warnings or [],
        created_at=min((e.timestamp for e in events), default=now),
        updated_at=max((e.timestamp for e in events), default=now),
    )


class TestIndicatorCatalogAndDecay:
    """Tests for catalog loading and indicator decay helpers."""

    def test_loads_grabo_iw_catalog(self) -> None:
        catalog = load_catalog()
        assert len(catalog.domains) == 6
        assert len(catalog.indicators) == 123
        observable = catalog.observable_indicators()
        assert len(observable) >= 30

    def test_decay_marks_expired_warning_decayed(self) -> None:
        fired_at = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        warning = GraboWarning(
            indicator_id="C-07",
            domain="cyber",
            description="Test indicator",
            level=WarningLevel.ELEVATED,
            weight=0.8,
            status="firing",
            fired_at=fired_at,
            decay_hours=168,
            evidence_event_ids=["ev-1"],
        )

        assert not is_decayed(warning, fired_at + timedelta(hours=100))
        assert is_decayed(warning, fired_at + timedelta(hours=168))

        updated = apply_decay([warning], fired_at + timedelta(hours=169))
        assert updated[0].status == "decayed"


class TestIWEvaluationEngine:
    """Tests for FR-23 I&W evaluation, cross-domain escalation, decay/re-fire, and caching."""

    def test_ac1_cyber_events_matching_indicators_produce_warning_level(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
        events = [
            _make_event("e1", source="nvd", domain=Domain.CYBER, timestamp=now),
            _make_event("e2", source="cisa_kev", domain=Domain.CYBER, timestamp=now),
            _make_event("e3", source="gov_cert", domain=Domain.CYBER, timestamp=now),
            _make_event("e4", source="nvd", domain=Domain.CYBER, timestamp=now),
            _make_event("e5", source="cisa_kev", domain=Domain.CYBER, timestamp=now),
        ]
        cluster = _make_cluster(events)

        warnings, level = evaluate_iw(cluster, events, now=now)

        assert len(warnings) >= 5
        assert all(w.status == "firing" for w in warnings)
        assert level in {
            WarningLevel.ROUTINE,
            WarningLevel.ELEVATED,
            WarningLevel.HIGH,
            WarningLevel.CRITICAL,
        }
        assert level != WarningLevel.ROUTINE

    def test_ac2_cross_domain_escalation_fires_when_3_plus_domains_elevated(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
        cyber_events = [
            _make_event("c1", source="nvd", domain=Domain.CYBER, timestamp=now),
            _make_event("c2", source="cisa_kev", domain=Domain.CYBER, timestamp=now),
        ]
        geo_events = [
            _make_event("g1", source="gdelt_events", domain=Domain.GEOPOLITICAL, timestamp=now),
            _make_event("g2", source="gdelt_events", domain=Domain.GEOPOLITICAL, timestamp=now),
        ]
        info_events = [
            _make_event("i1", source="gdelt_gkg", domain=Domain.INFO_OPS, timestamp=now),
            _make_event("i2", source="gdelt_gkg", domain=Domain.INFO_OPS, timestamp=now),
        ]

        clusters = [
            _make_cluster(cyber_events, cluster_id="cl-cyber"),
            _make_cluster(geo_events, cluster_id="cl-geo"),
            _make_cluster(info_events, cluster_id="cl-info"),
        ]
        result = evaluate_iw_cycle(clusters, [*cyber_events, *geo_events, *info_events], now=now)

        elevated_domains = [
            d
            for d, lvl in result.domain_warning_levels.items()
            if lvl in {WarningLevel.ELEVATED, WarningLevel.HIGH, WarningLevel.CRITICAL}
        ]
        assert len(elevated_domains) >= 3
        assert result.cross_domain_escalation is True

    def test_ac3_decayed_indicator_refires_and_resets_timer_on_new_event(self) -> None:
        old_fire = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)
        new_event_ts = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)

        decayed_warning = GraboWarning(
            indicator_id="C-01",
            domain="cyber",
            description="Critical vulnerability in widely deployed software",
            level=WarningLevel.ELEVATED,
            weight=0.75,
            status="decayed",
            fired_at=old_fire,
            decay_hours=168,
            evidence_event_ids=["old-ev"],
        )
        new_event = _make_event(
            "new-ev",
            source="nvd",
            domain=Domain.CYBER,
            timestamp=new_event_ts,
            tags={"indicator_id": "C-01"},
        )
        cluster = _make_cluster([new_event], warnings=[decayed_warning])

        warnings, _ = evaluate_iw(cluster, [new_event], now=new_event_ts)

        c01 = next(w for w in warnings if w.indicator_id == "C-01")
        assert c01.status == "firing"
        assert c01.fired_at == new_event_ts
        assert "new-ev" in c01.evidence_event_ids

    def test_ac4_catalog_loaded_once_per_evaluation_cycle(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
        ev1 = _make_event("e1", source="nvd", domain=Domain.CYBER, timestamp=now)
        ev2 = _make_event("e2", source="gdelt_events", domain=Domain.GEOPOLITICAL, timestamp=now)
        clusters = [
            _make_cluster([ev1], cluster_id="c1"),
            _make_cluster([ev2], cluster_id="c2"),
        ]

        real_catalog = load_catalog()
        with patch(
            "threat_horizon.engine.iw.engine.load_catalog",
            return_value=real_catalog,
        ) as mock_load:
            evaluate_iw_cycle(clusters, [ev1, ev2], now=now)
            assert mock_load.call_count == 1
