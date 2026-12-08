"""Unit tests for STIX 2.1 bundle export (Story 9.3, FR-41)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from threat_horizon.export.stix import export_cluster_to_stix
from threat_horizon.models.cluster import (
    GraboWarning,
    ThreatCluster,
    TriangulationScore,
)
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    FrameworkMapping,
    UnifiedEvent,
)


def _sample_cluster() -> ThreatCluster:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    return ThreatCluster(
        id="cluster-001",
        events=["evt-1", "evt-2"],
        entities=[
            Entity(type="cve", value="CVE-2026-1234", confidence=1.0, source="nvd"),
            Entity(type="org", value="Microsoft", confidence=0.95, source="keyword"),
            Entity(type="country", value="US", confidence=0.9, source="gdelt"),
            Entity(type="sector", value="healthcare", confidence=0.85, source="keyword"),
        ],
        domains=[Domain.CYBER, Domain.GOVERNMENT],
        triangulation=TriangulationScore(
            source_independence=0.8,
            domain_spread=0.5,
            temporal_coherence=0.9,
            contradiction_bonus=0.0,
            grade_weight=1.0,
            confidence=0.78,
            importance="high",
            analyst_review=False,
        ),
        warnings=[
            GraboWarning(
                indicator_id="C-03",
                domain="cyber",
                description="Critical vulnerability in widespread infrastructure",
                level=WarningLevel.HIGH,
                weight=0.95,
                status="firing",
                fired_at=now,
                decay_hours=168,
                evidence_event_ids=["evt-1"],
            )
        ],
        warning_level=WarningLevel.HIGH,
        created_at=now,
        updated_at=now,
    )


def _sample_events() -> list[UnifiedEvent]:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    freshness = EventFreshness(
        fetched_at=now,
        source_lag=timedelta(minutes=5),
        status="live",
        next_poll=now + timedelta(minutes=15),
    )
    return [
        UnifiedEvent(
            id="evt-1",
            source="nvd",
            source_grade=SourceGrade.A,
            domain=Domain.CYBER,
            event_type="CVE",
            title="CVE-2026-1234 Critical RCE",
            summary="Remote code execution in enterprise gateway.",
            url="https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
            entities=[Entity(type="cve", value="CVE-2026-1234")],
            timestamp=now,
            ingested_at=now,
            freshness=freshness,
            frameworks=[
                FrameworkMapping(
                    framework="mitre-attack",
                    technique_id="T1190",
                    technique_name="Exploit Public-Facing Application",
                    tactic="initial-access",
                )
            ],
            metadata=EventMetadata(external_id="CVE-2026-1234", cvss_score=9.8),
        ),
    ]


@pytest.mark.unit
def test_export_cluster_produces_valid_stix21_bundle_structure() -> None:
    """Bundle has STIX 2.1 type, id, objects, and JSON serialisability."""
    cluster = _sample_cluster()
    bundle = export_cluster_to_stix(cluster)

    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert isinstance(bundle["objects"], list)
    assert len(bundle["objects"]) > 0

    # Must be JSON-serialisable
    serialised = json.dumps(bundle)
    assert "bundle--" in serialised

    for obj in bundle["objects"]:
        assert obj["spec_version"] == "2.1"
        assert "--" in obj["id"]
        assert obj["id"].startswith(f"{obj['type']}--")


@pytest.mark.unit
def test_export_includes_report_with_confidence_and_object_refs() -> None:
    """Cluster maps to a STIX Report SDO referencing all bundle objects."""
    cluster = _sample_cluster()
    bundle = export_cluster_to_stix(cluster, events=_sample_events())
    objects = bundle["objects"]

    reports = [o for o in objects if o["type"] == "report"]
    assert len(reports) == 1
    report = reports[0]

    assert report["confidence"] == 78
    assert "threat-report" in report["report_types"]
    assert len(report["object_refs"]) > 0

    all_ids = {o["id"] for o in objects}
    for ref in report["object_refs"]:
        assert ref in all_ids


@pytest.mark.unit
def test_export_maps_entities_warnings_and_attack_patterns() -> None:
    """CVEs, orgs, countries, and ATT&CK mappings map to STIX 2.1 SDOs."""
    cluster = _sample_cluster()
    bundle = export_cluster_to_stix(cluster, events=_sample_events())
    objects = bundle["objects"]

    types = {o["type"] for o in objects}
    assert "vulnerability" in types
    assert "identity" in types
    assert "location" in types
    assert "indicator" in types
    assert "attack-pattern" in types
    assert "note" in types

    vulns = [o for o in objects if o["type"] == "vulnerability"]
    assert vulns[0]["name"] == "CVE-2026-1234"
    assert vulns[0]["external_references"][0]["external_id"] == "CVE-2026-1234"

    patterns = [o for o in objects if o["type"] == "attack-pattern"]
    assert patterns[0]["external_references"][0]["external_id"] == "T1190"


@pytest.mark.unit
def test_export_is_deterministic_for_same_cluster() -> None:
    """Exporting the same cluster twice yields identical STIX IDs."""
    cluster = _sample_cluster()
    b1 = export_cluster_to_stix(cluster)
    b2 = export_cluster_to_stix(cluster)

    assert b1["id"] == b2["id"]
    assert [o["id"] for o in b1["objects"]] == [o["id"] for o in b2["objects"]]
