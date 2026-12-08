"""Unit tests for core schema models (Story 1.1, FR-01)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from threat_horizon.models.cluster import (
    GraboWarning,
    PersonalRelevance,
    ThreatCluster,
    TriangulationScore,
    WarningLevel,
)
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    FrameworkMapping,
    GeoPoint,
    UnifiedEvent,
)


def _valid_freshness_dict() -> dict[str, Any]:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    return {
        "fetched_at": now,
        "source_lag": timedelta(minutes=15),
        "status": "live",
        "next_poll": now + timedelta(minutes=15),
    }


def _valid_event_dict() -> dict[str, Any]:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    return {
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "source": "nvd",
        "source_grade": "A",
        "domain": "cyber",
        "event_type": "CVE",
        "title": "Critical vulnerability CVE-2024-1709 in ConnectWise ScreenConnect",
        "summary": "Authentication bypass vulnerability allowing remote code execution.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1709",
        "entities": [
            {"type": "cve", "value": "CVE-2024-1709"},
            {"type": "org", "value": "ConnectWise", "confidence": 0.95},
        ],
        "location": {"lat": 38.9072, "lon": -77.0369, "country_code": "US"},
        "timestamp": now - timedelta(hours=1),
        "ingested_at": now,
        "freshness": _valid_freshness_dict(),
        "raw_data": {"cve_id": "CVE-2024-1709", "cvss": 10.0},
        "frameworks": [
            {
                "framework": "ATT&CK",
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application",
                "tactic": "Initial Access",
            }
        ],
        "metadata": {
            "external_id": "CVE-2024-1709",
            "cvss_score": 10.0,
            "kev_listed": True,
        },
    }


@pytest.mark.unit
class TestEnums:
    """Validate core enumeration values and types."""

    def test_source_grade_values(self) -> None:
        assert SourceGrade.A == "A"
        assert SourceGrade.B == "B"
        assert SourceGrade.C == "C"
        assert SourceGrade.A.weight == 1.0
        assert SourceGrade.B.weight == 0.7
        assert SourceGrade.C.weight == 0.4

    def test_domain_values(self) -> None:
        assert Domain.CYBER == "cyber"
        assert Domain.INFO_OPS == "info_ops"
        assert Domain.FINANCIAL == "financial"
        assert Domain.GEOPOLITICAL == "geopolitical"
        assert Domain.SOCIAL == "social"
        assert Domain.GOVERNMENT == "government"
        assert Domain.CAREER == "career"

    def test_warning_level_values(self) -> None:
        assert WarningLevel.ROUTINE == "ROUTINE"
        assert WarningLevel.ELEVATED == "ELEVATED"
        assert WarningLevel.HIGH == "HIGH"
        assert WarningLevel.CRITICAL == "CRITICAL"


@pytest.mark.unit
class TestUnifiedEvent:
    """Validate UnifiedEvent and nested submodels."""

    def test_valid_event_passes_validation(self) -> None:
        data = _valid_event_dict()
        event = UnifiedEvent(**data)

        assert event.id == data["id"]
        assert event.source == "nvd"
        assert event.source_grade is SourceGrade.A
        assert event.domain is Domain.CYBER
        assert isinstance(event.freshness, EventFreshness)
        assert event.freshness.status == "live"
        assert len(event.entities) == 2
        assert isinstance(event.entities[0], Entity)
        assert event.entities[0].value == "CVE-2024-1709"
        assert isinstance(event.location, GeoPoint)
        assert event.location.lat == pytest.approx(38.9072)
        assert isinstance(event.frameworks[0], FrameworkMapping)
        assert event.frameworks[0].technique_id == "T1190"
        assert isinstance(event.metadata, EventMetadata)
        assert event.metadata.kev_listed is True

    @pytest.mark.parametrize(
        "missing_field",
        [
            "id",
            "source",
            "source_grade",
            "domain",
            "event_type",
            "title",
            "summary",
            "timestamp",
            "ingested_at",
            "freshness",
        ],
    )
    def test_missing_required_field_raises_validation_error(self, missing_field: str) -> None:
        data = _valid_event_dict()
        del data[missing_field]

        with pytest.raises(ValidationError) as exc_info:
            UnifiedEvent(**data)

        assert missing_field in str(exc_info.value)

    def test_invalid_enum_rejected(self) -> None:
        data = _valid_event_dict()
        data["source_grade"] = "Z"

        with pytest.raises(ValidationError) as exc_info:
            UnifiedEvent(**data)

        assert "source_grade" in str(exc_info.value)

    def test_summary_max_length_enforced(self) -> None:
        data = _valid_event_dict()
        data["summary"] = "x" * 501

        with pytest.raises(ValidationError) as exc_info:
            UnifiedEvent(**data)

        assert "summary" in str(exc_info.value)

    def test_geopoint_bounds_enforced(self) -> None:
        with pytest.raises(ValidationError):
            GeoPoint(lat=95.0, lon=0.0)
        with pytest.raises(ValidationError):
            GeoPoint(lat=0.0, lon=181.0)

    def test_freshness_invalid_status_rejected(self) -> None:
        freshness = _valid_freshness_dict()
        freshness["status"] = "unknown"

        with pytest.raises(ValidationError) as exc_info:
            EventFreshness(**freshness)

        assert "status" in str(exc_info.value)

    def test_json_round_trip(self) -> None:
        event = UnifiedEvent(**_valid_event_dict())
        dumped = event.model_dump_json()
        restored = UnifiedEvent.model_validate_json(dumped)

        assert restored == event

    def test_optional_defaults_work(self) -> None:
        data = _valid_event_dict()
        data.pop("url")
        data.pop("location")
        data.pop("entities")
        data.pop("raw_data")
        data.pop("frameworks")
        data.pop("metadata")

        event = UnifiedEvent(**data)
        assert event.url is None
        assert event.location is None
        assert event.entities == []
        assert event.raw_data == {}
        assert event.frameworks == []
        assert isinstance(event.metadata, EventMetadata)


@pytest.mark.unit
class TestClusterModels:
    """Validate ThreatCluster and associated intelligence output models."""

    def test_threat_cluster_validation_and_round_trip(self) -> None:
        now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
        score = TriangulationScore(
            source_independence=0.8,
            domain_spread=0.6,
            temporal_coherence=0.9,
            contradiction_bonus=0.0,
            grade_weight=0.85,
            confidence=0.68,
            importance="elevated",
            analyst_review=False,
        )
        warning = GraboWarning(
            indicator_id="C-03",
            domain="Cyber",
            description="Critical vulnerability in widespread infrastructure",
            level=WarningLevel.HIGH,
            weight=0.8,
            status="firing",
            fired_at=now,
            decay_hours=168,
            evidence_event_ids=["evt-1"],
        )
        personal = PersonalRelevance(
            affected_sectors=["healthcare"],
            affected_skills=["incident response"],
            career_signal="IR roles +340% in healthcare",
            homelab_risk="CVE affects your Proxmox version",
            tech_exposure=["proxmox"],
            action_items=["Patch Proxmox VE"],
        )
        cluster = ThreatCluster(
            id="cluster-001",
            events=["evt-1", "evt-2"],
            entities=[Entity(type="cve", value="CVE-2024-1709")],
            domains=[Domain.CYBER, Domain.GOVERNMENT],
            triangulation=score,
            warnings=[warning],
            warning_level=WarningLevel.HIGH,
            personal=personal,
            created_at=now - timedelta(hours=2),
            updated_at=now,
        )

        dumped = cluster.model_dump_json()
        restored = ThreatCluster.model_validate_json(dumped)
        assert restored == cluster

    def test_triangulation_score_bounds_enforced(self) -> None:
        with pytest.raises(ValidationError):
            TriangulationScore(
                source_independence=1.2,
                domain_spread=0.5,
                temporal_coherence=0.5,
                contradiction_bonus=0.0,
                grade_weight=1.0,
                confidence=0.5,
                importance="routine",
                analyst_review=False,
            )
