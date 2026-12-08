"""Unit tests for I&W Snapshot Storage (Story 4.3, FR-45)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from threat_horizon.engine.iw.snapshots import (
    InMemoryIWSnapshotStore,
    IWSnapshot,
    build_snapshot,
    query_snapshots,
    store_snapshot,
)
from threat_horizon.models.enums import WarningLevel


def _six_domains(
    cyber: WarningLevel = WarningLevel.ROUTINE,
    political: WarningLevel = WarningLevel.ROUTINE,
) -> dict[str, WarningLevel]:
    return {
        "political": political,
        "economic": WarningLevel.ROUTINE,
        "cyber": cyber,
        "info_ops": WarningLevel.ROUTINE,
        "civil_defense": WarningLevel.ROUTINE,
        "critical_infrastructure": WarningLevel.ROUTINE,
    }


@pytest.mark.unit
class TestIWSnapshotSchema:
    """Validate IWSnapshot schema and field constraints."""

    def test_valid_snapshot_with_six_domains(self) -> None:
        ts = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
        snap = IWSnapshot(
            timestamp=ts,
            domain_warning_levels=_six_domains(cyber=WarningLevel.HIGH),
            firing_indicator_ids=["CYB-01", "CYB-04"],
            cluster_count=3,
        )

        assert snap.timestamp == ts
        assert len(snap.domain_warning_levels) == 6
        assert snap.domain_warning_levels["cyber"] == WarningLevel.HIGH
        assert snap.firing_indicator_ids == ["CYB-01", "CYB-04"]
        assert snap.cluster_count == 3
        assert snap.id

    def test_rejects_fewer_or_more_than_six_domains(self) -> None:
        ts = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
        with pytest.raises(ValidationError):
            IWSnapshot(
                timestamp=ts,
                domain_warning_levels={"cyber": WarningLevel.ROUTINE},
                firing_indicator_ids=[],
                cluster_count=0,
            )

    def test_rejects_negative_cluster_count(self) -> None:
        ts = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
        with pytest.raises(ValidationError):
            IWSnapshot(
                timestamp=ts,
                domain_warning_levels=_six_domains(),
                firing_indicator_ids=[],
                cluster_count=-1,
            )

    def test_build_snapshot_computes_cross_domain_escalation(self) -> None:
        levels = {
            "political": WarningLevel.ELEVATED,
            "economic": WarningLevel.HIGH,
            "cyber": WarningLevel.CRITICAL,
            "info_ops": WarningLevel.ROUTINE,
            "civil_defense": WarningLevel.ROUTINE,
            "critical_infrastructure": WarningLevel.ROUTINE,
        }
        snap = build_snapshot(
            domain_warning_levels=levels,
            firing_indicator_ids=["POL-01", "ECO-02", "CYB-01"],
            cluster_count=5,
        )
        assert snap.cross_domain_escalation is True


@pytest.mark.unit
class TestIWSnapshotStorage:
    """Validate snapshot storage, ordering, and querying."""

    async def test_single_cycle_stores_one_snapshot_row(self) -> None:
        store = InMemoryIWSnapshotStore()
        snap = build_snapshot(
            domain_warning_levels=_six_domains(cyber=WarningLevel.ELEVATED),
            firing_indicator_ids=["CYB-02"],
            cluster_count=2,
            timestamp=datetime(2026, 12, 8, 10, 0, 0, tzinfo=UTC),
        )

        stored = await store_snapshot(snap, store=store)
        assert stored.id == snap.id
        assert await store.count() == 1

        results = await query_snapshots(store=store)
        assert len(results) == 1
        assert results[0].domain_warning_levels["cyber"] == WarningLevel.ELEVATED
        assert results[0].firing_indicator_ids == ["CYB-02"]
        assert results[0].cluster_count == 2

    async def test_ten_cycles_returned_ordered_by_timestamp(self) -> None:
        store = InMemoryIWSnapshotStore()
        base = datetime(2026, 12, 8, 0, 0, 0, tzinfo=UTC)

        # Insert out of chronological order to verify explicit timestamp ordering.
        offsets = [9, 2, 7, 0, 5, 1, 8, 3, 6, 4]
        for idx in offsets:
            snap = build_snapshot(
                domain_warning_levels=_six_domains(),
                firing_indicator_ids=[f"IND-{idx:02d}"],
                cluster_count=idx,
                timestamp=base + timedelta(minutes=15 * idx),
            )
            await store_snapshot(snap, store=store)

        results = await query_snapshots(store=store)
        assert len(results) == 10
        timestamps = [row.timestamp for row in results]
        assert timestamps == sorted(timestamps)
        assert [row.cluster_count for row in results] == list(range(10))

    async def test_query_filters_by_since_until_and_pagination(self) -> None:
        store = InMemoryIWSnapshotStore()
        base = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

        for idx in range(5):
            snap = build_snapshot(
                domain_warning_levels=_six_domains(),
                firing_indicator_ids=[],
                cluster_count=idx,
                timestamp=base + timedelta(hours=idx),
            )
            await store_snapshot(snap, store=store)

        windowed = await query_snapshots(
            store=store,
            since=base + timedelta(hours=1),
            until=base + timedelta(hours=3),
        )
        assert [row.cluster_count for row in windowed] == [1, 2, 3]

        paged = await query_snapshots(store=store, limit=2, offset=2)
        assert [row.cluster_count for row in paged] == [2, 3]

    async def test_latest_returns_most_recent_snapshot(self) -> None:
        store = InMemoryIWSnapshotStore()
        assert await store.latest() is None

        t1 = datetime(2026, 12, 8, 10, 0, 0, tzinfo=UTC)
        t2 = datetime(2026, 12, 8, 11, 0, 0, tzinfo=UTC)
        await store_snapshot(
            build_snapshot(_six_domains(), [], 1, timestamp=t2),
            store=store,
        )
        await store_snapshot(
            build_snapshot(_six_domains(), [], 2, timestamp=t1),
            store=store,
        )

        latest = await store.latest()
        assert latest is not None
        assert latest.timestamp == t2
        assert latest.cluster_count == 1
