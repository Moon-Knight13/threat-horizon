"""Vertex AI Gemini NER and framework enrichment (Story 9.1, FR-05)."""

from __future__ import annotations

import importlib
import json
import logging
import os
import re
from typing import Any, Protocol, runtime_checkable

from threat_horizon.engine.enrichment.pipeline import enrich as keyword_enrich
from threat_horizon.models.event import Entity, FrameworkMapping, UnifiedEvent

logger = logging.getLogger(__name__)

DEFAULT_MODEL_NAME = "gemini-2.0-flash"
ALLOWED_ENTITY_TYPES = frozenset(
    {"org", "malware", "sector", "location", "country", "cve", "technology", "product"}
)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*\n?(.*?)\n?```$", re.DOTALL | re.IGNORECASE)


@runtime_checkable
class NERClient(Protocol):
    """Structural protocol for a Gemini / Vertex AI generative model client."""

    def generate_content(self, prompt: str) -> Any:
        """Generate a model response for the given prompt."""


def _clamp_confidence(raw_value: Any, default: float = 0.85) -> float:
    try:
        val = float(raw_value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, val))


def _strip_code_fence(text: str) -> str:
    stripped = text.strip()
    match = _CODE_FENCE_RE.match(stripped)
    return match.group(1).strip() if match else stripped


def _build_prompt(event: UnifiedEvent) -> str:
    return (
        "Extract structured threat intelligence entities and security framework mappings "
        "from the following event.\n"
        "Return ONLY valid JSON with keys 'entities' and 'frameworks'.\n"
        "Allowed entity types: org, malware, sector, location, country, cve, technology, product. "
        "NEVER include person names or PII.\n"
        f"Domain: {event.domain.value}\n"
        f"Title: {event.title}\n"
        f"Summary: {event.summary}\n"
    )


def _parse_ner_payload(raw_text: str) -> tuple[list[Entity], list[FrameworkMapping]]:
    cleaned = _strip_code_fence(raw_text)
    data = json.loads(cleaned)
    if not isinstance(data, dict):
        return [], []

    entities: list[Entity] = []
    for item in data.get("entities") or []:
        if not isinstance(item, dict):
            continue
        ent_type = str(item.get("type") or "").strip().lower()
        ent_val = str(item.get("value") or "").strip()
        if ent_type not in ALLOWED_ENTITY_TYPES or not ent_val:
            continue
        entities.append(
            Entity(
                type=ent_type,
                value=ent_val,
                confidence=_clamp_confidence(item.get("confidence")),
                source="vertex_ai",
            )
        )

    frameworks: list[FrameworkMapping] = []
    for item in data.get("frameworks") or []:
        if not isinstance(item, dict):
            continue
        fw_name = str(item.get("framework") or "").strip()
        tech_id = str(item.get("technique_id") or "").strip()
        if not fw_name or not tech_id:
            continue
        tech_name = item.get("technique_name")
        tactic = item.get("tactic")
        frameworks.append(
            FrameworkMapping(
                framework=fw_name,
                technique_id=tech_id,
                technique_name=str(tech_name).strip() if isinstance(tech_name, str) else None,
                tactic=str(tactic).strip() if isinstance(tactic, str) else None,
                confidence=_clamp_confidence(item.get("confidence")),
            )
        )

    return entities, frameworks


def _build_default_vertex_client(
    *,
    model_name: str,
    project: str | None,
    location: str,
) -> NERClient | None:
    resolved_project = project or os.environ.get("GOOGLE_CLOUD_PROJECT")
    if not resolved_project:
        return None
    try:
        vertexai = importlib.import_module("vertexai")
        gen_models = importlib.import_module("vertexai.generative_models")
        vertexai.init(project=resolved_project, location=location)
        model: NERClient = gen_models.GenerativeModel(model_name)
        return model
    except Exception as exc:
        logger.warning("Vertex AI SDK unavailable, skipping NER enrichment: %s", exc)
        return None


class VertexAINEREnricher:
    """Enriches UnifiedEvents with Vertex AI Gemini NER entities and framework mappings."""

    def __init__(
        self,
        *,
        client: NERClient | None = None,
        model_name: str = DEFAULT_MODEL_NAME,
        project: str | None = None,
        location: str = "us-central1",
    ) -> None:
        self._client = client
        self._model_name = model_name
        self._project = project
        self._location = location

    def _resolve_client(self) -> NERClient | None:
        if self._client is not None:
            return self._client
        return _build_default_vertex_client(
            model_name=self._model_name,
            project=self._project,
            location=self._location,
        )

    def extract_entities_and_frameworks(
        self, event: UnifiedEvent
    ) -> tuple[list[Entity], list[FrameworkMapping]]:
        """Call Vertex AI Gemini to extract non-PII entities and framework mappings."""
        client = self._resolve_client()
        if client is None:
            return [], []

        prompt = _build_prompt(event)
        try:
            response = client.generate_content(prompt)
            raw_text = getattr(response, "text", None)
            if not isinstance(raw_text, str) or not raw_text.strip():
                return [], []
            return _parse_ner_payload(raw_text)
        except Exception as exc:
            logger.warning("Vertex AI NER enrichment failed for event %s: %s", event.id, exc)
            return [], []

    def enrich(self, event: UnifiedEvent, *, include_keywords: bool = True) -> UnifiedEvent:
        """Enrich an event with optional keyword extraction followed by Vertex AI NER."""
        base_event = keyword_enrich(event) if include_keywords else event
        ner_entities, ner_frameworks = self.extract_entities_and_frameworks(base_event)

        merged_entities: list[Entity] = []
        seen_entities: set[tuple[str, str]] = set()
        for entity in [*(base_event.entities or []), *ner_entities]:
            key = (entity.type.lower(), entity.value.lower())
            if key not in seen_entities:
                seen_entities.add(key)
                merged_entities.append(entity)

        merged_frameworks: list[FrameworkMapping] = []
        seen_frameworks: set[tuple[str, str]] = set()
        for fw in [*(base_event.frameworks or []), *ner_frameworks]:
            fw_key = (fw.framework.lower(), fw.technique_id.lower())
            if fw_key not in seen_frameworks:
                seen_frameworks.add(fw_key)
                merged_frameworks.append(fw)

        return base_event.model_copy(
            update={"entities": merged_entities, "frameworks": merged_frameworks}
        )


def enrich_with_ner(
    event: UnifiedEvent,
    *,
    client: NERClient | None = None,
    include_keywords: bool = True,
) -> UnifiedEvent:
    """Convenience function to enrich a UnifiedEvent using VertexAINEREnricher."""
    enricher = VertexAINEREnricher(client=client)
    return enricher.enrich(event, include_keywords=include_keywords)
