"""Unit tests for 7-day pre/post countermeasure effectiveness measurement (Story 9.6, FR-49)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from threat_horizon.engine.effectiveness import (
    EffectivenessReport,
    measure_effectiveness,
)
from threat_horizon.engine.narratives import NarrativeSnapshot, PinnedNarrative


def _make_snapshot(
    cycle_at: datetime,
    *,
    tone: float | None = -4.0,
    contradiction: float = 0.7,
    volume: int = 20,
    domain_spread: int = 3,
    iw_firing: int = 4,
) -> NarrativeSnapshot:
    return NarrativeSnapshot(
        narrative_id="nar-1",
        cluster_id="cluster-1",
        cycle_at=cycle_at,
        mean_tone=tone,
        cameo_codes={"14": volume},
        contradiction_score=contradiction,
        article_volume=volume,
        domain_spread=domain_spread,
        iw_firing_count=iw_firing,
    )


def _make_narrative(snapshots: list[NarrativeSnapshot]) -> PinnedNarrative:
    return PinnedNarrative(
        id="nar-1",
        cluster_id="cluster-1",
        label="Grid Disinformation Narrative",
        pinned_at=datetime(2026, 11, 1, 0, 0, tzinfo=UTC),
        snapshots=snapshots,
    )


@pytest.mark.unit
class TestMeasureEffectiveness:
    """Verify 7-day pre/post effectiveness comparison and cold-start guards."""

    def test_effective_countermeasure_shows_improvement(self) -> None:
        applied_at = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
        pre = [
            _make_snapshot(
                applied_at - timedelta(days=5),
                tone=-6.0,
                contradiction=0.8,
                volume=40,
                iw_firing=5,
            ),
            _make_snapshot(
                applied_at - timedelta(days=2),
                tone=-5.0,
                contradiction=0.75,
                volume=36,
                iw_firing=4,
            ),
        ]
        post = [
            _make_snapshot(
                applied_at + timedelta(days=2),
                tone=-1.0,
                contradiction=0.3,
                volume=12,
                iw_firing=1,
            ),
            _make_snapshot(
                applied_at + timedelta(days=5),
                tone=1.0,
                contradiction=0.2,
                volume=8,
                iw_firing=1,
            ),
        ]
        narrative = _make_narrative(pre + post)

        report = measure_effectiveness(narrative, applied_at, countermeasure_id="DB-001")

        assert isinstance(report, EffectivenessReport)
        assert report.status == "effective"
        assert report.countermeasure_id == "DB-001"
        assert report.pre_window.snapshot_count == 2
        assert report.post_window.snapshot_count == 2
        assert report.tone_delta is not None
        assert report.tone_delta > 0
        assert report.contradiction_delta is not None
        assert report.contradiction_delta < 0
        assert report.volume_delta is not None
        assert report.volume_delta < 0
        assert report.iw_firing_delta is not None
        assert report.iw_firing_delta < 0

    def test_ineffective_countermeasure_shows_no_improvement(self) -> None:
        applied_at = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
        pre = [
            _make_snapshot(
                applied_at - timedelta(days=3),
                tone=-2.0,
                contradiction=0.4,
                volume=15,
                iw_firing=2,
            )
        ]
        post = [
            _make_snapshot(
                applied_at + timedelta(days=3),
                tone=-6.0,
                contradiction=0.8,
                volume=35,
                iw_firing=5,
            )
        ]
        narrative = _make_narrative(pre + post)

        report = measure_effectiveness(narrative, applied_at)

        assert report.status == "ineffective"
        assert report.contradiction_delta is not None
        assert report.contradiction_delta > 0
        assert report.iw_firing_delta is not None
        assert report.iw_firing_delta > 0

    def test_mixed_countermeasure_shows_partial_improvement(self) -> None:
        applied_at = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
        pre = [
            _make_snapshot(
                applied_at - timedelta(days=2),
                tone=-5.0,
                contradiction=0.5,
                volume=20,
                iw_firing=3,
            )
        ]
        post = [
            _make_snapshot(
                applied_at + timedelta(days=2),
                tone=-1.0,  # improved
                contradiction=0.6,  # worsened
                volume=25,  # worsened
                iw_firing=4,  # worsened
            )
        ]
        narrative = _make_narrative(pre + post)

        report = measure_effectiveness(narrative, applied_at)

        assert report.status == "mixed"

    def test_cold_start_insufficient_data_when_pre_or_post_missing(self) -> None:
        applied_at = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
        only_pre = [_make_snapshot(applied_at - timedelta(days=1))]
        narrative = _make_narrative(only_pre)

        report = measure_effectiveness(narrative, applied_at)

        assert report.status == "insufficient_data"
        assert report.pre_window.snapshot_count == 1
        assert report.post_window.snapshot_count == 0
        assert report.contradiction_delta is None

    def test_ignores_snapshots_outside_7_day_windows(self) -> None:
        applied_at = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
        too_old = _make_snapshot(applied_at - timedelta(days=15))
        too_new = _make_snapshot(applied_at + timedelta(days=15))
        narrative = _make_narrative([too_old, too_new])

        report = measure_effectiveness(narrative, applied_at, window_days=7)

        assert report.status == "insufficient_data"
        assert report.pre_window.snapshot_count == 0
        assert report.post_window.snapshot_count == 0
