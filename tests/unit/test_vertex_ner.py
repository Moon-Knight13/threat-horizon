"""Unit tests for Vertex AI NER enrichment (Story 9.1, FR-05)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from threat_horizon.engine.enrichment.ner import VertexAINEREnricher, enrich_with_ner
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import (
    Entity,
    EventFreshness,
    FrameworkMapping,
    UnifiedEvent,
)


class FakeNERClient:
    """Mock Vertex AI / Gemini client returning deterministic responses."""

    def __init__(self, response_text: str | None = None, *, error: Exception | None = None) -> None:
        self._response_text = response_text
        self._error = error
        self.prompts: list[str] = []

    def generate_content(self, prompt: str) -> Any:
        self.prompts.append(prompt)
        if self._error is not None:
            raise self._error
        return SimpleNamespace(text=self._response_text)


def _make_event(
    *,
    title: str = "ALPHV Ransomware Targets Regional Hospital Network",
    summary: str = "Threat actors deployed BlackCat ransomware exploiting perimeter appliances.",
    entities: list[Entity] | None = None,
    frameworks: list[FrameworkMapping] | None = None,
) -> UnifiedEvent:
    now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    return UnifiedEvent(
        id="evt-ner-1",
        source="cisa_kev",
        source_grade=SourceGrade.A,
        domain=Domain.CYBER,
        event_type="KEV",
        title=title,
        summary=summary,
        entities=entities or [],
        frameworks=frameworks or [],
        timestamp=now,
        ingested_at=now,
        freshness=EventFreshness(
            fetched_at=now,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=now + timedelta(minutes=5),
        ),
    )


@pytest.mark.unit
class TestVertexAINEREnricher:
    """Verify entity/framework extraction, PII filtering, deduplication, and fallbacks."""

    def test_extracts_entities_and_frameworks_from_json_response(self) -> None:
        payload = {
            "entities": [
                {"type": "malware", "value": "ALPHV", "confidence": 0.95},
                {"type": "sector", "value": "healthcare", "confidence": 0.9},
                {"type": "location", "value": "United States", "confidence": 0.85},
            ],
            "frameworks": [
                {
                    "framework": "ATT&CK",
                    "technique_id": "T1486",
                    "technique_name": "Data Encrypted for Impact",
                    "tactic": "Impact",
                    "confidence": 0.92,
                }
            ],
        }
        client = FakeNERClient(json.dumps(payload))
        event = _make_event()

        enriched = enrich_with_ner(event, client=client, include_keywords=False)

        assert len(client.prompts) == 1
        assert "ALPHV Ransomware" in client.prompts[0]
        assert len(enriched.entities) == 3
        assert any(
            e.type == "malware" and e.value == "ALPHV" and e.source == "vertex_ai"
            for e in enriched.entities
        )
        assert len(enriched.frameworks) == 1
        assert enriched.frameworks[0].technique_id == "T1486"
        # Input event is not mutated.
        assert event.entities == []
        assert event.frameworks == []

    def test_strips_markdown_code_fences_from_response(self) -> None:
        inner = json.dumps(
            {"entities": [{"type": "org", "value": "Change Healthcare"}], "frameworks": []}
        )
        fenced = f"```json\n{inner}\n```"
        client = FakeNERClient(fenced)
        enriched = enrich_with_ner(_make_event(), client=client, include_keywords=False)

        assert len(enriched.entities) == 1
        assert enriched.entities[0].type == "org"
        assert enriched.entities[0].value == "Change Healthcare"

    def test_filters_out_person_and_pii_entities(self) -> None:
        payload = {
            "entities": [
                {"type": "person", "value": "Jane Doe", "confidence": 0.99},
                {"type": "pii", "value": "jane@example.com", "confidence": 0.99},
                {"type": "org", "value": "Acme Corp", "confidence": 0.9},
            ],
            "frameworks": [],
        }
        client = FakeNERClient(json.dumps(payload))
        enriched = enrich_with_ner(_make_event(), client=client, include_keywords=False)

        assert len(enriched.entities) == 1
        assert enriched.entities[0].type == "org"
        assert enriched.entities[0].value == "Acme Corp"

    def test_deduplicates_preserving_existing_and_keyword_entities(self) -> None:
        payload = {
            "entities": [
                {"type": "org", "value": "microsoft", "confidence": 0.8},
                {"type": "malware", "value": "LockBit", "confidence": 0.95},
            ],
            "frameworks": [
                {"framework": "ATT&CK", "technique_id": "T1190", "confidence": 0.9},
            ],
        }
        existing_entity = Entity(type="org", value="Microsoft", confidence=1.0, source="nvd")
        existing_fw = FrameworkMapping(framework="ATT&CK", technique_id="T1190", confidence=1.0)
        event = _make_event(
            title="Microsoft Exchange exploited with CVE-2024-1709",
            entities=[existing_entity],
            frameworks=[existing_fw],
        )
        client = FakeNERClient(json.dumps(payload))

        enriched = enrich_with_ner(event, client=client, include_keywords=True)

        org_values = [e.value for e in enriched.entities if e.type == "org"]
        assert org_values == ["Microsoft"]
        assert any(e.type == "cve" and e.value == "CVE-2024-1709" for e in enriched.entities)
        assert any(e.type == "malware" and e.value == "LockBit" for e in enriched.entities)
        assert len(enriched.frameworks) == 1

    def test_client_exception_falls_back_gracefully(self) -> None:
        client = FakeNERClient(error=RuntimeError("Vertex AI quota exceeded"))
        event = _make_event(title="CVE-2024-1709 in healthcare")

        enriched = enrich_with_ner(event, client=client, include_keywords=True)

        # Keyword enrichment still ran even though Vertex AI failed.
        assert any(e.type == "cve" and e.value == "CVE-2024-1709" for e in enriched.entities)
        assert any(e.type == "sector" and e.value == "healthcare" for e in enriched.entities)

    def test_malformed_json_response_falls_back_gracefully(self) -> None:
        client = FakeNERClient("I cannot extract entities from this text.")
        event = _make_event()

        enriched = enrich_with_ner(event, client=client, include_keywords=False)

        assert enriched.entities == []
        assert enriched.frameworks == []

    def test_unavailable_vertexai_sdk_returns_empty_without_crash(self) -> None:
        enricher = VertexAINEREnricher(client=None, project=None)
        event = _make_event()

        entities, frameworks = enricher.extract_entities_and_frameworks(event)

        assert entities == []
        assert frameworks == []
