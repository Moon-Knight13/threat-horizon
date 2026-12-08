"""Core REST API endpoints for events, clusters, and warnings (Story 6.1, FR-40)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from threat_horizon.engine.iw.snapshots import InMemoryIWSnapshotStore, IWSnapshotStore
from threat_horizon.engine.store import EventStore, InMemoryEventStore
from threat_horizon.models.cluster import ThreatCluster
from threat_horizon.models.enums import Domain, WarningLevel
from threat_horizon.models.event import UnifiedEvent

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
