"""Core REST API endpoints for events, clusters, and warnings (Story 6.1, FR-40)."""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from threat_horizon.adapters.base import BaseAdapter
from threat_horizon.adapters.registry import run_all_adapters
from threat_horizon.engine.bus import InMemoryEventBus
from threat_horizon.engine.iw.snapshots import InMemoryIWSnapshotStore, IWSnapshotStore
from threat_horizon.engine.runner import run_pipeline_cycle
from threat_horizon.engine.store import EventStore, InMemoryEventStore
from threat_horizon.models.cluster import ThreatCluster
from threat_horizon.models.enums import Domain, WarningLevel
from threat_horizon.models.event import UnifiedEvent
from threat_horizon.relevance import PersonalProfile, load_profile

logger = logging.getLogger(__name__)
DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parents[2] / "tests" / "fixtures"

DEFAULT_IW_DOMAINS: tuple[str, ...] = (
    "political",
    "economic",
    "cyber",
    "info_ops",
    "civil_defense",
    "critical_infrastructure",
)

router = APIRouter()


@dataclass
class ApiState:
    """In-memory / injected backend stores backing the FastAPI routes."""

    event_store: EventStore = field(default_factory=InMemoryEventStore)
    clusters: list[ThreatCluster] = field(default_factory=list)
    snapshot_store: IWSnapshotStore = field(default_factory=InMemoryIWSnapshotStore)


class PaginatedEventsResponse(BaseModel):
    """Paginated response envelope for UnifiedEvent queries."""

    items: list[UnifiedEvent]
    total: int = Field(..., ge=0)
    limit: int = Field(..., ge=1)
    offset: int = Field(..., ge=0)


class PaginatedClustersResponse(BaseModel):
    """Paginated response envelope for confidence-ranked ThreatCluster queries."""

    items: list[ThreatCluster]
    total: int = Field(..., ge=0)
    limit: int = Field(..., ge=1)
    offset: int = Field(..., ge=0)


class WarningsResponse(BaseModel):
    """Current Grabo I&W domain warning levels and cross-domain escalation status."""

    domain_warning_levels: dict[str, WarningLevel]
    cross_domain_escalation: bool
    firing_indicator_ids: list[str] = Field(default_factory=list)
    cluster_count: int = Field(default=0, ge=0)
    timestamp: datetime | None = None


class RefreshResponse(BaseModel):
    """Summary returned after executing a live OSINT ingest and pipeline cycle."""

    events_ingested: int = Field(..., ge=0)
    persisted_count: int = Field(..., ge=0)
    cluster_count: int = Field(..., ge=0)
    warning_count: int = Field(..., ge=0)
    used_fallback: bool = False
    failed_adapters: list[str] = Field(default_factory=list)


def load_fixture_events_fallback(fixtures_dir: Path | None = None) -> list[UnifiedEvent]:
    """Load fixture UnifiedEvents when live adapter ingestion yields zero events."""
    target_dir = fixtures_dir if fixtures_dir is not None else DEFAULT_FIXTURES_DIR
    if not target_dir.is_dir():
        return []
    events: list[UnifiedEvent] = []
    for path in sorted(target_dir.glob("events_*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                events.extend(UnifiedEvent.model_validate(item) for item in raw)
        except Exception as exc:
            logger.warning("Failed to load fallback fixture %s: %s", path, exc)
    return events


async def refresh_pipeline_state(
    state: ApiState,
    *,
    adapters: Sequence[BaseAdapter] | None = None,
    profile: PersonalProfile | None = None,
    allow_fixture_fallback: bool = True,
) -> RefreshResponse:
    """Run all OSINT adapters, execute pipeline cycle, and update ApiState."""
    bus = InMemoryEventBus()
    batch = await run_all_adapters(bus, adapters=adapters)

    events = list(batch.events)
    used_fallback = False
    if not events and allow_fixture_fallback:
        events = load_fixture_events_fallback()
        used_fallback = bool(events)

    resolved_profile = profile if profile is not None else load_profile()
    cycle_result = await run_pipeline_cycle(
        events,
        profile=resolved_profile,
        event_store=state.event_store,
        snapshot_store=state.snapshot_store,
    )
    state.clusters = cycle_result.clusters

    return RefreshResponse(
        events_ingested=len(cycle_result.enriched_events),
        persisted_count=cycle_result.persisted_count,
        cluster_count=len(cycle_result.clusters),
        warning_count=len(cycle_result.iw_result.firing_indicator_ids),
        used_fallback=used_fallback,
        failed_adapters=batch.failed_adapters,
    )


def _get_state(request: Request) -> ApiState:
    """Retrieve ApiState from FastAPI application state."""
    state = getattr(request.app.state, "api_state", None)
    if isinstance(state, ApiState):
        return state
    new_state = ApiState()
    request.app.state.api_state = new_state
    return new_state


@router.get("/events", response_model=PaginatedEventsResponse)
async def list_events(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    domain: Domain | None = None,
    source: str | None = None,
) -> PaginatedEventsResponse:
    """Return a paginated list of persisted UnifiedEvents."""
    state = _get_state(request)
    items = await state.event_store.query(
        domain=domain,
        source=source,
        limit=limit,
        offset=offset,
    )
    total = await state.event_store.count(domain=domain)
    return PaginatedEventsResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/clusters", response_model=PaginatedClustersResponse)
async def list_clusters(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> PaginatedClustersResponse:
    """Return active clusters ranked by triangulation confidence descending."""
    state = _get_state(request)
    ranked = sorted(
        state.clusters,
        key=lambda c: (c.triangulation.confidence, c.updated_at),
        reverse=True,
    )
    page = ranked[offset : offset + limit]
    return PaginatedClustersResponse(
        items=page,
        total=len(ranked),
        limit=limit,
        offset=offset,
    )


@router.get("/clusters/{cluster_id}", response_model=ThreatCluster)
async def get_cluster(request: Request, cluster_id: str) -> ThreatCluster:
    """Return a single ThreatCluster by ID, or 404 if not found."""
    state = _get_state(request)
    for cluster in state.clusters:
        if cluster.id == cluster_id:
            return cluster
    raise HTTPException(status_code=404, detail=f"Cluster {cluster_id!r} not found")


@router.get("/warnings", response_model=WarningsResponse)
async def get_warnings(request: Request) -> WarningsResponse:
    """Return current I&W domain warning levels and cross-domain escalation status."""
    state = _get_state(request)
    latest = await state.snapshot_store.latest()
    if latest is not None:
        return WarningsResponse(
            domain_warning_levels=latest.domain_warning_levels,
            cross_domain_escalation=latest.cross_domain_escalation,
            firing_indicator_ids=latest.firing_indicator_ids,
            cluster_count=latest.cluster_count,
            timestamp=latest.timestamp,
        )

    return WarningsResponse(
        domain_warning_levels=dict.fromkeys(DEFAULT_IW_DOMAINS, WarningLevel.ROUTINE),
        cross_domain_escalation=False,
        firing_indicator_ids=[],
        cluster_count=len(state.clusters),
        timestamp=None,
    )


@router.post("/refresh", response_model=RefreshResponse)
async def refresh_intelligence(request: Request) -> RefreshResponse:
    """Trigger live OSINT ingestion and full intelligence pipeline refresh."""
    state = _get_state(request)
    return await refresh_pipeline_state(state)
