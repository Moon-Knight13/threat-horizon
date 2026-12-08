"""Cloud-agnostic event persistence interface and in-memory store (FR-03)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime

from threat_horizon.models.enums import Domain
from threat_horizon.models.event import UnifiedEvent


def _domain_value(domain: Domain | str) -> str:
    """Normalise a Domain enum or raw domain string to its string value."""
    return domain.value if isinstance(domain, Domain) else domain


class EventStore(ABC):
    """Abstract base class for normalised intelligence event persistence."""

    @abstractmethod
    async def insert(self, event: UnifiedEvent) -> bool:
        """Persist an event, returning True if stored or False if deduplicated."""

    @abstractmethod
    async def get_by_id(self, event_id: str) -> UnifiedEvent | None:
        """Retrieve a single persisted event by its unique ID, or None if missing."""

    @abstractmethod
    async def query(
        self,
        *,
        domain: Domain | str | None = None,
        source: str | None = None,
        since: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[UnifiedEvent]:
        """Query persisted events ordered by event timestamp descending."""

    @abstractmethod
    async def count(self, *, domain: Domain | str | None = None) -> int:
        """Return total persisted event count, optionally filtered by domain."""


class InMemoryEventStore(EventStore):
    """In-memory EventStore implementation for local execution and testing."""

    def __init__(self) -> None:
        self._events_by_id: dict[str, UnifiedEvent] = {}
        self._dedup_keys: set[tuple[str, str, str]] = set()

    async def insert(self, event: UnifiedEvent) -> bool:
        """Insert event unless event.id or (source, event_type, external_id) exists."""
        if event.id in self._events_by_id:
            return False

        external_id = event.metadata.external_id
        dedup_key: tuple[str, str, str] | None = None
        if external_id is not None:
            dedup_key = (event.source, event.event_type, external_id)
            if dedup_key in self._dedup_keys:
                return False

        self._events_by_id[event.id] = event
        if dedup_key is not None:
            self._dedup_keys.add(dedup_key)
        return True

    async def get_by_id(self, event_id: str) -> UnifiedEvent | None:
        """Return persisted event matching event_id, or None if not found."""
        return self._events_by_id.get(event_id)

    async def query(
        self,
        *,
        domain: Domain | str | None = None,
        source: str | None = None,
        since: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[UnifiedEvent]:
        """Filter, sort descending by timestamp, and paginate persisted events."""
        if limit < 0:
            msg = "limit must be non-negative"
            raise ValueError(msg)
        if offset < 0:
            msg = "offset must be non-negative"
            raise ValueError(msg)

        target_domain = _domain_value(domain) if domain is not None else None

        matched = [
            event
            for event in self._events_by_id.values()
            if (target_domain is None or event.domain.value == target_domain)
            and (source is None or event.source == source)
            and (since is None or event.timestamp >= since)
        ]
        matched.sort(key=lambda event: event.timestamp, reverse=True)
        return matched[offset : offset + limit]

    async def count(self, *, domain: Domain | str | None = None) -> int:
        """Return total count of stored events or count matching domain."""
        if domain is None:
            return len(self._events_by_id)

        target_domain = _domain_value(domain)
        return sum(
            1 for event in self._events_by_id.values() if event.domain.value == target_domain
        )


__all__ = ["EventStore", "InMemoryEventStore"]
