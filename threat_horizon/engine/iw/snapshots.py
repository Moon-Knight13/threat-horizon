"""I&W cycle snapshot schema and persistence interface (Story 4.3, FR-45)."""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from pydantic import BaseModel, Field, field_validator

from threat_horizon.models.enums import WarningLevel

EXPECTED_DOMAIN_COUNT = 6
CROSS_DOMAIN_ESCALATION_THRESHOLD = 3
_ELEVATED_LEVELS = frozenset(
    {WarningLevel.ELEVATED, WarningLevel.HIGH, WarningLevel.CRITICAL}
)


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class IWSnapshot(BaseModel):
    """Single-cycle Grabo I&W warning snapshot for longitudinal trend analysis."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()), min_length=1)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    domain_warning_levels: dict[str, WarningLevel]
    firing_indicator_ids: list[str] = Field(default_factory=list)
    cluster_count: int = Field(..., ge=0)
    cross_domain_escalation: bool = False

    @field_validator("timestamp")
    @classmethod
    def _validate_timestamp(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @field_validator("domain_warning_levels")
    @classmethod
    def _validate_domain_levels(
        cls, value: dict[str, WarningLevel]
    ) -> dict[str, WarningLevel]:
        if len(value) != EXPECTED_DOMAIN_COUNT:
            msg = (
                f"domain_warning_levels must contain exactly {EXPECTED_DOMAIN_COUNT} "
                f"domains, got {len(value)}"
            )
            raise ValueError(msg)
        for domain_name in value:
            if not domain_name.strip():
                msg = "Domain name keys in domain_warning_levels must be non-empty"
                raise ValueError(msg)
        return value


class IWSnapshotStore(ABC):
    """Abstract persistence interface for I&W cycle snapshots."""

    @abstractmethod
    async def store(self, snapshot: IWSnapshot) -> IWSnapshot:
        """Persist a single cycle snapshot and return the stored copy."""

    @abstractmethod
    async def query(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[IWSnapshot]:
        """Return snapshots ordered by timestamp ascending."""

    @abstractmethod
    async def latest(self) -> IWSnapshot | None:
        """Return the most recent snapshot by timestamp, or None if empty."""

    @abstractmethod
    async def count(self) -> int:
        """Return total number of stored snapshots."""


class InMemoryIWSnapshotStore(IWSnapshotStore):
    """In-memory I&W snapshot store for local runs and unit tests."""

    def __init__(self) -> None:
        self._snapshots_by_id: dict[str, IWSnapshot] = {}

    async def store(self, snapshot: IWSnapshot) -> IWSnapshot:
        """Store a deep copy of snapshot keyed by ID."""
        stored = snapshot.model_copy(deep=True)
        self._snapshots_by_id[stored.id] = stored
        return stored.model_copy(deep=True)

    async def query(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[IWSnapshot]:
        """Return stored snapshots filtered by time window and ordered by timestamp."""
        since_utc = _ensure_utc(since) if since is not None else None
        until_utc = _ensure_utc(until) if until is not None else None

        ordered = sorted(self._snapshots_by_id.values(), key=lambda s: s.timestamp)
        filtered = [
            snap
            for snap in ordered
            if (since_utc is None or snap.timestamp >= since_utc)
            and (until_utc is None or snap.timestamp <= until_utc)
        ]
        sliced = filtered[offset : offset + limit] if limit >= 0 else filtered[offset:]
        return [snap.model_copy(deep=True) for snap in sliced]

    async def latest(self) -> IWSnapshot | None:
        """Return the latest snapshot by timestamp, or None if no snapshots exist."""
        if not self._snapshots_by_id:
            return None
        newest = max(self._snapshots_by_id.values(), key=lambda s: s.timestamp)
        return newest.model_copy(deep=True)

    async def count(self) -> int:
        """Return total stored snapshot count."""
        return len(self._snapshots_by_id)


_DEFAULT_STORE = InMemoryIWSnapshotStore()


def build_snapshot(
    domain_warning_levels: Mapping[str, WarningLevel],
    firing_indicator_ids: Sequence[str],
    cluster_count: int,
    *,
    timestamp: datetime | None = None,
) -> IWSnapshot:
    """Construct an IWSnapshot for a completed correlation cycle."""
    levels = dict(domain_warning_levels)
    elevated_count = sum(1 for lvl in levels.values() if lvl in _ELEVATED_LEVELS)
    return IWSnapshot(
        timestamp=_ensure_utc(timestamp) if timestamp is not None else datetime.now(UTC),
        domain_warning_levels=levels,
        firing_indicator_ids=list(firing_indicator_ids),
        cluster_count=cluster_count,
        cross_domain_escalation=elevated_count >= CROSS_DOMAIN_ESCALATION_THRESHOLD,
    )


async def store_snapshot(
    snapshot: IWSnapshot,
    *,
    store: IWSnapshotStore | None = None,
) -> IWSnapshot:
    """Persist an I&W snapshot to the provided store (or default in-memory store)."""
    target = store if store is not None else _DEFAULT_STORE
    return await target.store(snapshot)


async def query_snapshots(
    *,
    store: IWSnapshotStore | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[IWSnapshot]:
    """Query I&W snapshots ordered by timestamp ascending."""
    target = store if store is not None else _DEFAULT_STORE
    return await target.query(since=since, until=until, limit=limit, offset=offset)
