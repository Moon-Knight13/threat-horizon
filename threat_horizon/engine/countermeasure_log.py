"""Countermeasure action logging and dashboard 'Mark Applied' support (Story 9.5, FR-48)."""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from threat_horizon.engine.countermeasures import CountermeasureCard

CountermeasureActionStatus = Literal["suggested", "applied", "dismissed"]

_LOG_NAMESPACE = uuid.UUID("9c8b7a65-4321-4fed-cba9-876543210fed")


class CountermeasureLogEntry(BaseModel):
    """Audit log entry for a suggested or applied countermeasure."""

    id: str = Field(..., min_length=1)
    cluster_id: str = Field(..., min_length=1)
    countermeasure_id: str = Field(..., min_length=1)
    framework: Literal["D3FEND", "DISARM Blue"]
    title: str = Field(..., min_length=1)
    status: CountermeasureActionStatus = "suggested"
    suggested_at: datetime
    applied_at: datetime | None = None
    notes: str | None = None


class CountermeasureLogStore(ABC):
    """Abstract store for countermeasure suggestion and application logs."""

    @abstractmethod
    def log_suggested(
        self,
        cluster_id: str,
        card: CountermeasureCard,
        *,
        suggested_at: datetime | None = None,
    ) -> CountermeasureLogEntry:
        """Record a suggested countermeasure for a cluster."""

    @abstractmethod
    def mark_applied(
        self,
        entry_id: str,
        *,
        applied_at: datetime | None = None,
        notes: str | None = None,
    ) -> CountermeasureLogEntry:
        """Mark a logged countermeasure as applied."""

    @abstractmethod
    def dismiss(
        self,
        entry_id: str,
        *,
        notes: str | None = None,
    ) -> CountermeasureLogEntry:
        """Mark a logged countermeasure as dismissed."""

    @abstractmethod
    def get(self, entry_id: str) -> CountermeasureLogEntry | None:
        """Retrieve a single log entry by ID."""

    @abstractmethod
    def list_entries(
        self,
        *,
        cluster_id: str | None = None,
        framework: str | None = None,
        status: CountermeasureActionStatus | None = None,
    ) -> list[CountermeasureLogEntry]:
        """List log entries matching optional filters, ordered by suggested_at."""


class InMemoryCountermeasureLogStore(CountermeasureLogStore):
    """In-memory implementation of CountermeasureLogStore."""

    def __init__(self) -> None:
        self._entries: dict[str, CountermeasureLogEntry] = {}

    @staticmethod
    def _entry_id(cluster_id: str, framework: str, countermeasure_id: str) -> str:
        key = f"{cluster_id}:{framework}:{countermeasure_id}"
        return f"cm-{uuid.uuid5(_LOG_NAMESPACE, key)}"

    def log_suggested(
        self,
        cluster_id: str,
        card: CountermeasureCard,
        *,
        suggested_at: datetime | None = None,
    ) -> CountermeasureLogEntry:
        """Record a suggested countermeasure idempotently per (cluster_id, framework, card.id)."""
        entry_id = self._entry_id(cluster_id, card.framework, card.id)
        existing = self._entries.get(entry_id)
        if existing is not None:
            return existing

        entry = CountermeasureLogEntry(
            id=entry_id,
            cluster_id=cluster_id,
            countermeasure_id=card.id,
            framework=card.framework,
            title=card.title,
            status="suggested",
            suggested_at=suggested_at if suggested_at is not None else datetime.now(UTC),
        )
        self._entries[entry_id] = entry
        return entry

    def log_suggestions_for_cluster(
        self,
        cluster_id: str,
        cards: Sequence[CountermeasureCard],
        *,
        suggested_at: datetime | None = None,
    ) -> list[CountermeasureLogEntry]:
        """Log all suggested CountermeasureCards for a cluster."""
        return [
            self.log_suggested(cluster_id, card, suggested_at=suggested_at)
            for card in cards
        ]

    def mark_applied(
        self,
        entry_id: str,
        *,
        applied_at: datetime | None = None,
        notes: str | None = None,
    ) -> CountermeasureLogEntry:
        """Transition a logged countermeasure to 'applied' with timestamp."""
        entry = self._entries.get(entry_id)
        if entry is None:
            msg = f"Unknown countermeasure log entry: {entry_id}"
            raise KeyError(msg)

        updated = entry.model_copy(
            update={
                "status": "applied",
                "applied_at": applied_at if applied_at is not None else datetime.now(UTC),
                "notes": notes if notes is not None else entry.notes,
            }
        )
        self._entries[entry_id] = updated
        return updated

    def dismiss(
        self,
        entry_id: str,
        *,
        notes: str | None = None,
    ) -> CountermeasureLogEntry:
        """Transition a logged countermeasure to 'dismissed'."""
        entry = self._entries.get(entry_id)
        if entry is None:
            msg = f"Unknown countermeasure log entry: {entry_id}"
            raise KeyError(msg)

        updated = entry.model_copy(
            update={
                "status": "dismissed",
                "notes": notes if notes is not None else entry.notes,
            }
        )
        self._entries[entry_id] = updated
        return updated

    def get(self, entry_id: str) -> CountermeasureLogEntry | None:
        """Return a log entry by ID or None if absent."""
        return self._entries.get(entry_id)

    def list_entries(
        self,
        *,
        cluster_id: str | None = None,
        framework: str | None = None,
        status: CountermeasureActionStatus | None = None,
    ) -> list[CountermeasureLogEntry]:
        """Return filtered log entries ordered by suggested_at ascending."""
        results = [
            entry
            for entry in self._entries.values()
            if (cluster_id is None or entry.cluster_id == cluster_id)
            and (framework is None or entry.framework == framework)
            and (status is None or entry.status == status)
        ]
        results.sort(key=lambda e: e.suggested_at)
        return results


def render_countermeasure_action_button(
    entry: CountermeasureLogEntry,
    store: CountermeasureLogStore,
    st_module: Any | None = None,
) -> bool:
    """Render a dashboard 'Mark Applied' button for a logged countermeasure."""
    if st_module is None:
        import streamlit as st

        st_module = st

    if entry.status == "applied":
        applied_str = (
            entry.applied_at.strftime("%Y-%m-%d %H:%M UTC")
            if entry.applied_at is not None
            else "recorded"
        )
        st_module.success(f"Applied ({applied_str})")
        return False

    if st_module.button("Mark Applied", key=f"apply_{entry.id}"):
        store.mark_applied(entry.id)
        return True
    return False
