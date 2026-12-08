"""Entity-time correlation engine grouping related events into clusters (FR-20)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from threat_horizon.models.cluster import ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain
from threat_horizon.models.event import Entity, UnifiedEvent

DEFAULT_WINDOW_HOURS = 72.0
DEFAULT_OVERLAP_THRESHOLD = 0.3


def _entity_key(entity: Entity | tuple[str, str]) -> tuple[str, str]:
    """Return normalised (type, value) key for entity matching."""
    if isinstance(entity, Entity):
        return (entity.type.strip().lower(), entity.value.strip().lower())
    return (entity[0].strip().lower(), entity[1].strip().lower())


def _entity_keys(entities: Sequence[Entity | tuple[str, str]]) -> set[tuple[str, str]]:
    """Return the set of unique normalised entity keys."""
    return {_entity_key(entity) for entity in entities}


def _normalize_ts(ts: datetime) -> datetime:
    """Ensure datetime is timezone-aware (defaulting naive timestamps to UTC)."""
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts


def _within_window(ts_a: datetime, ts_b: datetime, window: timedelta) -> bool:
    """Return True when two timestamps are strictly within the exclusive window."""
    return abs(_normalize_ts(ts_a) - _normalize_ts(ts_b)) < window


def entity_overlap(
    entities_a: Sequence[Entity | tuple[str, str]],
    entities_b: Sequence[Entity | tuple[str, str]],
) -> float:
    """Compute entity overlap ratio: shared / min(len(a), len(b))."""
    keys_a = _entity_keys(entities_a)
    keys_b = _entity_keys(entities_b)
    if not keys_a or not keys_b:
        return 0.0
    shared = len(keys_a & keys_b)
    return shared / min(len(keys_a), len(keys_b))


def _entities_match(
    keys_a: set[tuple[str, str]],
    keys_b: set[tuple[str, str]],
    threshold: float,
) -> bool:
    """Evaluate FR-20 entity match with single-entity guard."""
    if not keys_a or not keys_b:
        return False
    shared = len(keys_a & keys_b)
    if len(keys_a) < 2 and len(keys_b) < 2:
        return shared >= 1
    overlap = shared / min(len(keys_a), len(keys_b))
    return overlap >= threshold


def _merge_entities(existing: Sequence[Entity], incoming: Sequence[Entity]) -> list[Entity]:
    """Merge entity lists, deduplicating by normalised key and keeping highest confidence."""
    by_key: dict[tuple[str, str], Entity] = {}
    for entity in (*existing, *incoming):
        key = _entity_key(entity)
        current = by_key.get(key)
        if current is None or entity.confidence > current.confidence:
            by_key[key] = entity
    return list(by_key.values())


def _merge_domains(existing: Sequence[Domain], incoming: Sequence[Domain]) -> list[Domain]:
    """Merge domain lists preserving first-seen order without duplicates."""
    seen: set[Domain] = set()
    merged: list[Domain] = []
    for domain in (*existing, *incoming):
        if domain not in seen:
            seen.add(domain)
            merged.append(domain)
    return merged


def _default_triangulation() -> TriangulationScore:
    """Return baseline TriangulationScore prior to Story 3.2 scoring."""
    return TriangulationScore(
        source_independence=0.0,
        domain_spread=0.0,
        temporal_coherence=0.0,
        contradiction_bonus=0.0,
        grade_weight=0.0,
        confidence=0.0,
        importance="routine",
        analyst_review=False,
    )


def _build_cluster(events: Sequence[UnifiedEvent]) -> ThreatCluster:
    """Construct a ThreatCluster from a non-empty group of correlated events."""
    sorted_events = sorted(events, key=lambda ev: (_normalize_ts(ev.timestamp), ev.id))
    event_ids = [ev.id for ev in sorted_events]
    cluster_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, "|".join(event_ids)))

    entities: list[Entity] = []
    domains: list[Domain] = []
    for ev in sorted_events:
        entities = _merge_entities(entities, ev.entities)
        domains = _merge_domains(domains, [ev.domain])

    timestamps = [ev.timestamp for ev in sorted_events]
    return ThreatCluster(
        id=cluster_id,
        events=event_ids,
        entities=entities,
        domains=domains,
        triangulation=_default_triangulation(),
        created_at=min(timestamps, key=_normalize_ts),
        updated_at=max(timestamps, key=_normalize_ts),
    )


class _UnionFind:
    """Disjoint-set structure for connected-component clustering."""

    def __init__(self, size: int) -> None:
        self._parent = list(range(size))

    def find(self, index: int) -> int:
        while self._parent[index] != index:
            self._parent[index] = self._parent[self._parent[index]]
            index = self._parent[index]
        return index

    def union(self, a: int, b: int) -> None:
        root_a = self.find(a)
        root_b = self.find(b)
        if root_a != root_b:
            self._parent[root_b] = root_a


def _correlate_new_events(
    events: Sequence[UnifiedEvent],
    window: timedelta,
    overlap_threshold: float,
) -> list[ThreatCluster]:
    """Group a sequence of events into ThreatClusters via connected components."""
    if not events:
        return []

    keys_by_idx = [_entity_keys(ev.entities) for ev in events]
    uf = _UnionFind(len(events))

    for i in range(len(events)):
        if not keys_by_idx[i]:
            continue
        for j in range(i + 1, len(events)):
            if not keys_by_idx[j]:
                continue
            if _within_window(events[i].timestamp, events[j].timestamp, window) and _entities_match(
                keys_by_idx[i], keys_by_idx[j], overlap_threshold
            ):
                uf.union(i, j)

    components: dict[int, list[UnifiedEvent]] = {}
    for idx, event in enumerate(events):
        root = uf.find(idx)
        components.setdefault(root, []).append(event)

    return [_build_cluster(group) for group in components.values()]


def correlate(
    events: Sequence[UnifiedEvent],
    *,
    window_hours: float = DEFAULT_WINDOW_HOURS,
    overlap_threshold: float = DEFAULT_OVERLAP_THRESHOLD,
    existing_clusters: Sequence[ThreatCluster] | None = None,
) -> list[ThreatCluster]:
    """Group related UnifiedEvents into ThreatClusters per FR-20.

    Events are connected when they occur within ``window_hours`` (exclusive ``<``)
    and satisfy the entity overlap threshold (``shared / min(len(a), len(b)) >= threshold``,
    with an exact-match ``shared >= 1`` guard when both events have fewer than 2 entities).
    If ``existing_clusters`` is provided, matching new events update those clusters
    before remaining events are correlated into new clusters.
    """
    if window_hours <= 0:
        msg = "window_hours must be positive"
        raise ValueError(msg)
    if not 0.0 <= overlap_threshold <= 1.0:
        msg = "overlap_threshold must be between 0.0 and 1.0"
        raise ValueError(msg)

    window = timedelta(hours=window_hours)

    if existing_clusters is None:
        return _correlate_new_events(events, window, overlap_threshold)

    clusters = [cluster.model_copy(deep=True) for cluster in existing_clusters]
    known_event_ids: set[str] = {ev_id for c in clusters for ev_id in c.events}
    unmatched: list[UnifiedEvent] = []

    for event in events:
        if event.id in known_event_ids:
            continue
        ev_keys = _entity_keys(event.entities)
        matched_cluster: ThreatCluster | None = None
        for cluster in clusters:
            in_window = _within_window(
                event.timestamp, cluster.updated_at, window
            ) or _within_window(event.timestamp, cluster.created_at, window)
            if not in_window:
                continue
            if _entities_match(ev_keys, _entity_keys(cluster.entities), overlap_threshold):
                matched_cluster = cluster
                break

        if matched_cluster is not None:
            matched_cluster.events.append(event.id)
            matched_cluster.entities = _merge_entities(matched_cluster.entities, event.entities)
            matched_cluster.domains = _merge_domains(matched_cluster.domains, [event.domain])
            if _normalize_ts(event.timestamp) < _normalize_ts(matched_cluster.created_at):
                matched_cluster.created_at = event.timestamp
            if _normalize_ts(event.timestamp) > _normalize_ts(matched_cluster.updated_at):
                matched_cluster.updated_at = event.timestamp
            known_event_ids.add(event.id)
        else:
            unmatched.append(event)

    clusters.extend(_correlate_new_events(unmatched, window, overlap_threshold))
    return clusters


__all__ = ["correlate", "entity_overlap"]
