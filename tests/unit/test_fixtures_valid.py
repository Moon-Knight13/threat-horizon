"""Unit tests for test fixtures and deploy health skeleton (Story 1.6, FR-50)."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from threat_horizon.models.enums import Domain
from threat_horizon.models.event import UnifiedEvent

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"

EXPECTED_FIXTURES: dict[str, tuple[Domain, int]] = {
    "events_cyber.json": (Domain.CYBER, 4),
    "events_geopolitical.json": (Domain.GEOPOLITICAL, 4),
    "events_info_ops.json": (Domain.INFO_OPS, 3),
    "events_social.json": (Domain.SOCIAL, 3),
    "events_career.json": (Domain.CAREER, 3),
    "events_government.json": (Domain.GOVERNMENT, 3),
}

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ALLOWED_ENTITY_TYPES = {"cve", "org", "sector", "country", "technology", "malware"}


def _load_raw_fixture(filename: str) -> list[dict[str, Any]]:
    path = FIXTURES_DIR / filename
    assert path.is_file(), f"Missing fixture file: {path}"
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(payload, list), f"Expected JSON list in {filename}"
    return payload


def _load_all_events() -> list[UnifiedEvent]:
    events: list[UnifiedEvent] = []
    for filename in EXPECTED_FIXTURES:
        for item in _load_raw_fixture(filename):
            events.append(UnifiedEvent.model_validate(item))
    return events


@pytest.mark.unit
class TestFixtureFiles:
    """Validate all 6 domain fixture files against UnifiedEvent and data policy."""

    @pytest.mark.parametrize(
        ("filename", "expected_domain", "min_count"),
        [(name, domain, count) for name, (domain, count) in EXPECTED_FIXTURES.items()],
    )
    def test_fixture_file_validates_against_unified_event(
        self,
        filename: str,
        expected_domain: Domain,
        min_count: int,
    ) -> None:
        raw_items = _load_raw_fixture(filename)
        assert len(raw_items) >= min_count

        for item in raw_items:
            event = UnifiedEvent.model_validate(item)
            assert event.domain is expected_domain
            assert len(event.summary) <= 500

    def test_total_events_and_domain_coverage(self) -> None:
        events = _load_all_events()
        domains = {event.domain for event in events}
        event_ids = [event.id for event in events]

        assert len(events) >= 20
        assert len(domains) >= 6
        assert len(event_ids) == len(set(event_ids)), "Duplicate event IDs across fixtures"

    def test_no_pii_or_person_entities(self) -> None:
        events = _load_all_events()
        for event in events:
            serialized = event.model_dump_json()
            assert not EMAIL_RE.search(serialized), f"Email PII detected in {event.id}"
            for entity in event.entities:
                assert entity.type in ALLOWED_ENTITY_TYPES, (
                    f"Disallowed entity type {entity.type!r} in {event.id}"
                )

    def test_overlapping_entities_across_events_and_domains(self) -> None:
        events = _load_all_events()
        entity_events: dict[tuple[str, str], set[str]] = defaultdict(set)
        entity_domains: dict[tuple[str, str], set[Domain]] = defaultdict(set)

        for event in events:
            for entity in event.entities:
                key = (entity.type, entity.value.lower())
                entity_events[key].add(event.id)
                entity_domains[key].add(event.domain)

        multi_event_entities = [k for k, ids in entity_events.items() if len(ids) >= 2]
        cross_domain_entities = [k for k, doms in entity_domains.items() if len(doms) >= 2]

        assert len(multi_event_entities) >= 3
        assert len(cross_domain_entities) >= 2

    def test_opposing_goldstein_scores_in_geopolitical_fixtures(self) -> None:
        events = [
            UnifiedEvent.model_validate(item)
            for item in _load_raw_fixture("events_geopolitical.json")
        ]

        entity_scores: dict[tuple[str, str], list[float]] = defaultdict(list)
        for event in events:
            assert event.metadata.goldstein_scale is not None
            assert event.metadata.cameo_code is not None
            assert event.metadata.country_code is not None
            for entity in event.entities:
                entity_scores[(entity.type, entity.value.lower())].append(
                    event.metadata.goldstein_scale
                )

        has_opposing_for_same_entity = any(
            any(score > 0 for score in scores) and any(score < 0 for score in scores)
            for scores in entity_scores.values()
        )
        assert has_opposing_for_same_entity, (
            "Expected positive and negative Goldstein scores on a shared entity"
        )

    def test_domain_specific_metadata_populated(self) -> None:
        info_ops = [
            UnifiedEvent.model_validate(item) for item in _load_raw_fixture("events_info_ops.json")
        ]
        for event in info_ops:
            assert len(event.metadata.themes) >= 1
            assert event.metadata.tone is not None

        social = [
            UnifiedEvent.model_validate(item) for item in _load_raw_fixture("events_social.json")
        ]
        for event in social:
            assert event.metadata.score is not None

        career = [
            UnifiedEvent.model_validate(item) for item in _load_raw_fixture("events_career.json")
        ]
        for event in career:
            assert len(event.metadata.skills) >= 1
            assert event.metadata.sector is not None
            assert event.metadata.company is not None
            assert event.metadata.role is not None


@pytest.mark.unit
class TestHealthEndpoint:
    """Validate FastAPI /health skeleton endpoint (FR-50)."""

    def test_health_module_exports_and_endpoint_returns_ok(self) -> None:
        from threat_horizon.api.health import app, create_app, health_check, router

        assert isinstance(router, APIRouter)
        assert isinstance(app, FastAPI)
        assert health_check() == {"status": "ok", "version": "0.1.0"}

        fresh_app = create_app()
        assert isinstance(fresh_app, FastAPI)

        client = TestClient(app)
        response = client.get("/health")

        assert response.status_code == 200
        assert response.json() == {"status": "ok", "version": "0.1.0"}
