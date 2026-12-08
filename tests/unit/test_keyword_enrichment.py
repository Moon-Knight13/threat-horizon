"""Unit tests for the keyword enrichment pipeline (Story 1.5, FR-04)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from threat_horizon.engine.enrichment.keywords import (
    extract_countries,
    extract_cves,
    extract_orgs,
    extract_sectors,
)
from threat_horizon.engine.enrichment.pipeline import enrich
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    EventMetadata,
    GeoPoint,
    UnifiedEvent,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FRAMEWORKS_DIR = REPO_ROOT / "data" / "frameworks"


def _make_event(**overrides: Any) -> UnifiedEvent:
    """Build a valid baseline UnifiedEvent with optional field overrides."""
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    base: dict[str, Any] = {
        "id": "evt-enrichment-001",
        "source": "test_source",
        "source_grade": SourceGrade.B,
        "domain": Domain.CYBER,
        "event_type": "advisory",
        "title": "Routine operational status report",
        "summary": "All monitored systems operating within normal parameters.",
        "timestamp": now - timedelta(minutes=10),
        "ingested_at": now,
        "freshness": EventFreshness(
            fetched_at=now,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=now + timedelta(minutes=15),
        ),
    }
    base.update(overrides)
    return UnifiedEvent(**base)


@pytest.mark.unit
class TestFrameworkDataCatalogs:
    """Verify static enrichment catalogs exist, parse cleanly, and contain zero PII."""

    def test_org_names_catalog_has_around_200_entries(self) -> None:
        org_path = FRAMEWORKS_DIR / "org_names.json"
        assert org_path.is_file()
        orgs = json.loads(org_path.read_text(encoding="utf-8"))
        assert isinstance(orgs, list)
        assert 180 <= len(orgs) <= 250
        assert len({o.lower() for o in orgs}) == len(orgs)
        for required in ("Microsoft", "CrowdStrike", "Cloudflare", "Cisco", "CISA", "NCSC", "NHS"):
            assert required in orgs

    def test_sector_keywords_catalog_has_around_30_sectors(self) -> None:
        sector_path = FRAMEWORKS_DIR / "sector_keywords.json"
        assert sector_path.is_file()
        sectors = json.loads(sector_path.read_text(encoding="utf-8"))
        assert isinstance(sectors, (list, dict))
        canonical = set(sectors.keys()) if isinstance(sectors, dict) else set(sectors)
        assert 25 <= len(canonical) <= 40
        for expected in (
            "healthcare",
            "energy",
            "finance",
            "telecom",
            "defence",
            "government",
            "aviation",
            "maritime",
            "manufacturing",
            "retail",
            "cybersecurity",
            "critical_infrastructure",
        ):
            assert expected in canonical


@pytest.mark.unit
class TestExtractCves:
    """Validate regex-based CVE entity extraction."""

    def test_extracts_standard_cve_id(self) -> None:
        entities = extract_cves("Exploit published for CVE-2024-1234 in production servers.")
        assert entities == [
            Entity(type="cve", value="CVE-2024-1234", confidence=1.0, source="keyword_regex")
        ]

    def test_normalises_lowercase_and_deduplicates_long_ids(self) -> None:
        text = (
            "Patch cve-2024-12345 immediately; CVE-2024-12345 is actively "
            "exploited alongside CVE-2025-999999."
        )
        entities = extract_cves(text)
        assert [(e.type, e.value) for e in entities] == [
            ("cve", "CVE-2024-12345"),
            ("cve", "CVE-2025-999999"),
        ]

    def test_ignores_malformed_or_short_cve_patterns(self) -> None:
        text = "Invalid identifiers CVE-2024-123, CVE-24-1234, XCVE-2024-1234, and CVE-2024-1234X."
        assert extract_cves(text) == []

    def test_empty_text_returns_empty_list(self) -> None:
        assert extract_cves("") == []


@pytest.mark.unit
class TestExtractCountries:
    """Validate country extraction from structured fields and unambiguous names."""

    def test_extracts_from_metadata_country_code(self) -> None:
        event = _make_event(
            source="gdelt_events",
            domain=Domain.GEOPOLITICAL,
            metadata=EventMetadata(country_code="US"),
        )
        entities = extract_countries(event)
        expected = Entity(type="country", value="US", confidence=1.0, source="keyword_country")
        assert expected in entities

    def test_extracts_from_location_country_code_normalised(self) -> None:
        event = _make_event(
            location=GeoPoint(lat=51.5074, lon=-0.1278, country_code="gb"),
        )
        entities = extract_countries(event)
        assert entities == [
            Entity(type="country", value="GB", confidence=1.0, source="keyword_country")
        ]

    def test_extracts_unambiguous_country_name_from_text(self) -> None:
        event = _make_event(
            title="State-sponsored campaign targets infrastructure in Ukraine and Germany",
        )
        entities = extract_countries(event)
        values = {e.value for e in entities}
        assert "UA" in values
        assert "DE" in values

    def test_does_not_false_positive_on_common_two_letter_english_words(self) -> None:
        event = _make_event(
            title="Update on system status",
            summary="No issues found in testing at all; it is safe for us to deploy by noon.",
        )
        assert extract_countries(event) == []

    def test_ignores_invalid_metadata_country_code(self) -> None:
        event = _make_event(metadata=EventMetadata(country_code="ZZ"))
        assert extract_countries(event) == []


@pytest.mark.unit
class TestExtractOrgs:
    """Validate word-boundary matching against static organisation catalog."""

    def test_extracts_microsoft_case_insensitively_with_canonical_casing(self) -> None:
        entities = extract_orgs("Emergency patch issued by microsoft for Exchange servers.")
        assert entities == [
            Entity(type="org", value="Microsoft", confidence=1.0, source="keyword_org")
        ]

    def test_extracts_multiple_orgs_and_agencies(self) -> None:
        text = (
            "Joint advisory from CISA, NCSC, and CrowdStrike regarding "
            "Palo Alto Networks firewalls."
        )
        entities = extract_orgs(text)
        values = {e.value for e in entities}
        assert {"CISA", "NCSC", "CrowdStrike", "Palo Alto Networks"} <= values

    def test_respects_word_boundaries(self) -> None:
        # "NHS" should not match inside "UNHSX", "SAP" should not match inside "disappear"
        text = "Tokens disappear rapidly when UNHSX test harnesses run."
        assert extract_orgs(text) == []


@pytest.mark.unit
class TestExtractSectors:
    """Validate word-boundary matching against static sector catalog."""

    def test_extracts_healthcare_sector(self) -> None:
        entities = extract_sectors("Ransomware group disrupts regional healthcare provider.")
        assert entities == [
            Entity(type="sector", value="healthcare", confidence=1.0, source="keyword_sector")
        ]

    def test_extracts_multi_word_and_synonym_sectors(self) -> None:
        text = (
            "Heightened alert across critical infrastructure, telecommunications, "
            "and defense contractors."
        )
        entities = extract_sectors(text)
        values = {e.value for e in entities}
        assert "critical_infrastructure" in values
        assert "telecom" in values
        assert "defence" in values


@pytest.mark.unit
class TestEnrichPipeline:
    """Validate end-to-end enrichment pipeline acceptance criteria and edge cases."""

    def test_ac1_cve_in_text_added_to_event_entities(self) -> None:
        event = _make_event(
            title="Active exploitation of CVE-2024-1234",
            summary="Attackers are leveraging CVE-2024-1234 for remote execution.",
        )
        enriched = enrich(event)
        assert any(e.type == "cve" and e.value == "CVE-2024-1234" for e in enriched.entities)

    def test_ac2_gdelt_country_code_us_added_to_event_entities(self) -> None:
        event = _make_event(
            source="gdelt",
            domain=Domain.GEOPOLITICAL,
            metadata=EventMetadata(country_code="US"),
        )
        enriched = enrich(event)
        assert any(e.type == "country" and e.value == "US" for e in enriched.entities)

    def test_ac3_summary_mentioning_microsoft_adds_org_entity(self) -> None:
        event = _make_event(
            summary=(
                "Security researchers reported an authentication flaw affecting "
                "Microsoft cloud tenants."
            ),
        )
        enriched = enrich(event)
        assert any(e.type == "org" and e.value == "Microsoft" for e in enriched.entities)

    def test_ac4_summary_mentioning_healthcare_adds_sector_entity(self) -> None:
        event = _make_event(
            summary="Coordinated intrusion campaign targeting regional healthcare networks.",
        )
        enriched = enrich(event)
        assert any(e.type == "sector" and e.value == "healthcare" for e in enriched.entities)

    def test_ac5_event_with_no_matching_keywords_passes_through_without_crash(self) -> None:
        event = _make_event(
            title="General discussion thread",
            summary="Routine commentary with zero recognisable indicators.",
        )
        enriched = enrich(event)
        assert enriched.entities == []
        assert enriched.id == event.id

    def test_deduplicates_preserving_existing_entities_and_immutability(self) -> None:
        existing_cve = Entity(
            type="cve",
            value="CVE-2024-1234",
            confidence=0.95,
            source="nvd_structured",
        )
        existing_org = Entity(
            type="ORG",
            value="microsoft",
            confidence=0.9,
            source="adapter",
        )
        event = _make_event(
            title="Microsoft patches cve-2024-1234 in healthcare deployments",
            summary="Advisory covers CVE-2024-1234 for Microsoft customers in US.",
            entities=[existing_cve, existing_org],
            metadata=EventMetadata(country_code="US", sector="Healthcare", company="Microsoft"),
        )

        enriched = enrich(event)

        # Original event is not mutated
        assert len(event.entities) == 2

        # Existing entities kept once (case-insensitive dedup by type + value)
        cves = [e for e in enriched.entities if e.type.lower() == "cve"]
        orgs = [e for e in enriched.entities if e.type.lower() == "org"]
        countries = [e for e in enriched.entities if e.type.lower() == "country"]
        sectors = [e for e in enriched.entities if e.type.lower() == "sector"]

        assert len(cves) == 1
        assert cves[0].source == "nvd_structured"
        assert cves[0].confidence == 0.95

        assert len(orgs) == 1
        assert orgs[0].source == "adapter"

        assert [(c.type, c.value) for c in countries] == [("country", "US")]
        assert [(s.type, s.value) for s in sectors] == [("sector", "healthcare")]

    def test_structured_metadata_company_and_sector_extracted(self) -> None:
        event = _make_event(
            source="arbeitnow",
            domain=Domain.CAREER,
            title="Senior Incident Responder",
            summary="Remote security operations role.",
            metadata=EventMetadata(
                company="Acme Cyber Defence", sector="finance", country_code="DE"
            ),
        )
        enriched = enrich(event)
        pairs = {(e.type, e.value) for e in enriched.entities}
        assert ("org", "Acme Cyber Defence") in pairs
        assert ("sector", "finance") in pairs
        assert ("country", "DE") in pairs

    def test_empty_constructed_event_never_crashes(self) -> None:
        base = _make_event()
        empty_event = base.model_construct(
            **{
                **base.model_dump(),
                "title": "",
                "summary": "",
                "entities": [],
                "location": None,
                "metadata": EventMetadata(),
            }
        )
        enriched = enrich(empty_event)
        assert enriched.entities == []
