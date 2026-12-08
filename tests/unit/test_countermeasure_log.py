"""Unit tests for countermeasure action logging (Story 9.5, FR-48)."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from threat_horizon.engine.countermeasure_log import (
    CountermeasureLogEntry,
    InMemoryCountermeasureLogStore,
    render_countermeasure_action_button,
)
from threat_horizon.engine.countermeasures import CountermeasureCard


def _sample_card(
    cm_id: str = "D3-SPA",
    framework: str = "D3FEND",
    title: str = "Software Patching & Application Hardening",
) -> CountermeasureCard:
    return CountermeasureCard(
        id=cm_id,
        framework=framework,  # type: ignore[arg-type]
        title=title,
        description="Patch public-facing services.",
        source_technique_id="T1190",
        source_framework="mitre-attack",
        tactic="Harden",
        priority="high",
        action_steps=["Apply vendor security patches."],
    )


@pytest.mark.unit
def test_log_suggested_records_cluster_framework_and_timestamp() -> None:
    """Logging a suggested countermeasure captures cluster_id, framework, and timestamp."""
    store = InMemoryCountermeasureLogStore()
    ts = datetime(2026, 12, 8, 14, 0, tzinfo=UTC)
    card = _sample_card()

    entry = store.log_suggested("cluster-1", card, suggested_at=ts)

    assert isinstance(entry, CountermeasureLogEntry)
    assert entry.cluster_id == "cluster-1"
    assert entry.countermeasure_id == "D3-SPA"
    assert entry.framework == "D3FEND"
    assert entry.status == "suggested"
    assert entry.suggested_at == ts
    assert entry.applied_at is None


@pytest.mark.unit
def test_log_suggested_is_idempotent_per_cluster_and_countermeasure() -> None:
    """Re-suggesting the same countermeasure for a cluster returns the existing entry."""
    store = InMemoryCountermeasureLogStore()
    card = _sample_card()

    first = store.log_suggested("cluster-1", card)
    second = store.log_suggested("cluster-1", card)

    assert first.id == second.id
    assert len(store.list_entries(cluster_id="cluster-1")) == 1


@pytest.mark.unit
def test_mark_applied_updates_status_timestamp_and_notes() -> None:
    """mark_applied transitions status to 'applied' and records applied_at timestamp."""
    store = InMemoryCountermeasureLogStore()
    suggested_at = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    applied_at = datetime(2026, 12, 8, 13, 30, tzinfo=UTC)
    entry = store.log_suggested("cluster-1", _sample_card(), suggested_at=suggested_at)

    updated = store.mark_applied(entry.id, applied_at=applied_at, notes="Patched gateway")

    assert updated.status == "applied"
    assert updated.applied_at == applied_at
    assert updated.notes == "Patched gateway"

    fetched = store.get(entry.id)
    assert fetched is not None
    assert fetched.status == "applied"


@pytest.mark.unit
def test_mark_applied_missing_entry_raises_key_error() -> None:
    """Marking a non-existent entry raises KeyError."""
    store = InMemoryCountermeasureLogStore()
    with pytest.raises(KeyError):
        store.mark_applied("nonexistent-id")


@pytest.mark.unit
def test_list_entries_filters_by_cluster_framework_and_status() -> None:
    """list_entries supports filtering by cluster_id, framework, and status."""
    store = InMemoryCountermeasureLogStore()
    e1 = store.log_suggested("cluster-1", _sample_card("D3-SPA", "D3FEND"))
    store.log_suggested("cluster-1", _sample_card("DB-001", "DISARM Blue", "Pre-bunking"))
    store.log_suggested("cluster-2", _sample_card("D3-NTF", "D3FEND", "Network Filtering"))

    store.mark_applied(e1.id)

    assert len(store.list_entries(cluster_id="cluster-1")) == 2
    assert len(store.list_entries(framework="DISARM Blue")) == 1
    assert len(store.list_entries(status="applied")) == 1
    assert store.list_entries(status="applied")[0].id == e1.id


@pytest.mark.unit
def test_render_countermeasure_action_button_marks_applied_on_click() -> None:
    """Clicking the dashboard 'Mark Applied' button updates the log store."""
    store = InMemoryCountermeasureLogStore()
    entry = store.log_suggested("cluster-1", _sample_card())

    mock_st = MagicMock()
    mock_st.button.return_value = True

    clicked = render_countermeasure_action_button(entry, store, st_module=mock_st)

    assert clicked is True
    mock_st.button.assert_called_once()
    updated = store.get(entry.id)
    assert updated is not None
    assert updated.status == "applied"


@pytest.mark.unit
def test_render_countermeasure_action_button_shows_applied_state() -> None:
    """Already-applied entries render a disabled/applied indicator without re-applying."""
    store = InMemoryCountermeasureLogStore()
    entry = store.log_suggested("cluster-1", _sample_card())
    applied = store.mark_applied(entry.id)

    mock_st = MagicMock()
    clicked = render_countermeasure_action_button(applied, store, st_module=mock_st)

    assert clicked is False
    mock_st.success.assert_called_once()
    mock_st.button.assert_not_called()
