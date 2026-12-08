"""STIX 2.1 bundle exporter for ThreatClusters (Story 9.3, FR-41)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from threat_horizon.models.cluster import GraboWarning, ThreatCluster
from threat_horizon.models.event import Entity, FrameworkMapping, UnifiedEvent

_STIX_NAMESPACE = uuid.UUID("7f3d5a12-4c9e-4b2f-9f0a-1e8b3c7d9a01")


def _stix_id(stix_type: str, key: str) -> str:
    """Generate a deterministic STIX 2.1 identifier (<type>--<uuidv5>)."""
    return f"{stix_type}--{uuid.uuid5(_STIX_NAMESPACE, f'{stix_type}:{key}')}"


def _stix_timestamp(dt: datetime) -> str:
    """Format a datetime as STIX 2.1 RFC 3339 UTC timestamp."""
    utc_dt = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _producer_identity(created_ts: str) -> dict[str, Any]:
    """Create the Threat Horizon producer Identity SDO."""
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": _stix_id("identity", "threat-horizon-system"),
        "created": created_ts,
        "modified": created_ts,
        "name": "Threat Horizon",
        "identity_class": "system",
    }


def _entity_to_stix(entity: Entity, created_ts: str, producer_id: str) -> dict[str, Any]:
    """Map a Threat Horizon Entity to an appropriate STIX 2.1 SDO."""
    etype = entity.type.lower()
    value = entity.value.strip()

    if etype == "cve":
        return {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": _stix_id("vulnerability", value.upper()),
            "created": created_ts,
            "modified": created_ts,
            "created_by_ref": producer_id,
            "name": value.upper(),
            "external_references": [{"source_name": "cve", "external_id": value.upper()}],
        }

    if etype in {"country", "location"}:
        obj: dict[str, Any] = {
            "type": "location",
            "spec_version": "2.1",
            "id": _stix_id("location", value.lower()),
            "created": created_ts,
            "modified": created_ts,
            "created_by_ref": producer_id,
            "name": value,
        }
        if len(value) == 2 and value.isalpha():
            obj["country"] = value.upper()
        return obj

    if etype == "malware":
        return {
            "type": "malware",
            "spec_version": "2.1",
            "id": _stix_id("malware", value.lower()),
            "created": created_ts,
            "modified": created_ts,
            "created_by_ref": producer_id,
            "name": value,
            "is_family": True,
        }

    if etype == "sector":
        return {
            "type": "identity",
            "spec_version": "2.1",
            "id": _stix_id("identity", f"sector:{value.lower()}"),
            "created": created_ts,
            "modified": created_ts,
            "created_by_ref": producer_id,
            "name": value,
            "identity_class": "class",
            "sectors": [value.lower()],
        }

    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": _stix_id("identity", f"{etype}:{value.lower()}"),
        "created": created_ts,
        "modified": created_ts,
        "created_by_ref": producer_id,
        "name": value,
        "identity_class": "organization" if etype in {"org", "organization"} else "unknown",
    }


def _warning_to_stix(
    warning: GraboWarning,
    cluster_id: str,
    producer_id: str,
) -> dict[str, Any]:
    """Map a GraboWarning to a STIX 2.1 Indicator SDO."""
    fired_ts = _stix_timestamp(warning.fired_at)
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": _stix_id("indicator", f"{cluster_id}:{warning.indicator_id}"),
        "created": fired_ts,
        "modified": fired_ts,
        "created_by_ref": producer_id,
        "name": f"{warning.indicator_id}: {warning.description}",
        "description": warning.description,
        "indicator_types": ["anomalous-activity"],
        "pattern": f"[x-threat-horizon:indicator_id = '{warning.indicator_id}']",
        "pattern_type": "stix",
        "valid_from": fired_ts,
        "labels": [warning.domain, warning.level.value.lower(), warning.status],
    }


def _framework_to_stix(
    mapping: FrameworkMapping,
    created_ts: str,
    producer_id: str,
) -> dict[str, Any]:
    """Map an ATT&CK/DISARM FrameworkMapping to a STIX 2.1 Attack Pattern SDO."""
    key = f"{mapping.framework.lower()}:{mapping.technique_id.upper()}"
    obj: dict[str, Any] = {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": _stix_id("attack-pattern", key),
        "created": created_ts,
        "modified": created_ts,
        "created_by_ref": producer_id,
        "name": mapping.technique_name or mapping.technique_id,
        "external_references": [
            {
                "source_name": mapping.framework,
                "external_id": mapping.technique_id,
            }
        ],
    }
    if mapping.tactic:
        obj["kill_chain_phases"] = [
            {
                "kill_chain_name": mapping.framework,
                "phase_name": mapping.tactic,
            }
        ]
    return obj


def _event_to_note(
    event: UnifiedEvent,
    report_id: str,
    producer_id: str,
) -> dict[str, Any]:
    """Map a UnifiedEvent to a STIX 2.1 Note SDO preserving source lineage."""
    ts = _stix_timestamp(event.timestamp)
    note: dict[str, Any] = {
        "type": "note",
        "spec_version": "2.1",
        "id": _stix_id("note", f"event:{event.id}"),
        "created": ts,
        "modified": ts,
        "created_by_ref": producer_id,
        "abstract": event.title,
        "content": event.summary,
        "object_refs": [report_id],
        "labels": [
            f"source:{event.source}",
            f"grade:{event.source_grade.value}",
            f"domain:{event.domain.value}",
        ],
    }
    ext_ref: dict[str, str] = {"source_name": event.source}
    if event.url:
        ext_ref["url"] = event.url
    if event.metadata.external_id:
        ext_ref["external_id"] = event.metadata.external_id
    note["external_references"] = [ext_ref]
    return note


def export_cluster_to_stix(
    cluster: ThreatCluster,
    events: Sequence[UnifiedEvent] | None = None,
) -> dict[str, Any]:
    """Export a ThreatCluster (and optional constituent events) as a STIX 2.1 Bundle."""
    created_ts = _stix_timestamp(cluster.created_at)
    modified_ts = _stix_timestamp(cluster.updated_at)

    producer = _producer_identity(created_ts)
    producer_id = str(producer["id"])
    report_id = _stix_id("report", cluster.id)

    objects_by_id: dict[str, dict[str, Any]] = {producer_id: producer}
    object_refs: list[str] = []

    def _add(obj: dict[str, Any]) -> str:
        obj_id = str(obj["id"])
        if obj_id not in objects_by_id:
            objects_by_id[obj_id] = obj
        if obj_id != report_id and obj_id not in object_refs:
            object_refs.append(obj_id)
        return obj_id

    for entity in cluster.entities:
        _add(_entity_to_stix(entity, created_ts, producer_id))

    for warning in cluster.warnings:
        _add(_warning_to_stix(warning, cluster.id, producer_id))

    if events:
        for event in events:
            _add(_event_to_note(event, report_id, producer_id))
            for mapping in event.frameworks:
                _add(_framework_to_stix(mapping, created_ts, producer_id))

    report: dict[str, Any] = {
        "type": "report",
        "spec_version": "2.1",
        "id": report_id,
        "created": created_ts,
        "modified": modified_ts,
        "published": modified_ts,
        "created_by_ref": producer_id,
        "name": f"Threat Cluster {cluster.id} ({cluster.warning_level.value})",
        "description": (
            f"Domains: {', '.join(d.value for d in cluster.domains) or 'none'}; "
            f"Importance: {cluster.triangulation.importance}; "
            f"Confidence: {cluster.triangulation.confidence:.2f}; "
            f"Warning: {cluster.warning_level.value}"
        ),
        "report_types": ["threat-report"],
        "confidence": round(cluster.triangulation.confidence * 100),
        "labels": [d.value for d in cluster.domains]
        + [f"warning:{cluster.warning_level.value.lower()}"],
        "object_refs": object_refs if object_refs else [producer_id],
    }

    objects_by_id[report_id] = report

    return {
        "type": "bundle",
        "id": _stix_id("bundle", cluster.id),
        "objects": list(objects_by_id.values()),
    }
