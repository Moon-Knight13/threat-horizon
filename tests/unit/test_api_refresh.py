"""Unit tests for FastAPI POST /refresh and startup hydration."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from threat_horizon.adapters.registry import AdapterRunOutcome, BatchRunResult
from threat_horizon.api.app import ApiState, create_app
from threat_horizon.api.routes import RefreshResponse
from threat_horizon.models.enums import Domain, SourceGrade
from threat_horizon.models.event import Entity, EventFreshness, UnifiedEvent


def _make_event(event_id: str) -> UnifiedEvent:
    ts = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    return UnifiedEvent(
        id=event_id,
        source="nvd",
        source_grade=SourceGrade.A,
        domain=Domain.CYBER,
        event_type="CVE",
        title=f"CVE-2026-0001 ({event_id})",
        summary=f"Critical vulnerability {event_id} affecting ConnectWise.",
        entities=[
            Entity(type="cve", value="CVE-2026-0001", confidence=1.0),
            Entity(type="org", value="ConnectWise", confidence=0.95),
        ],
        timestamp=ts,
        ingested_at=ts,
        freshness=EventFreshness(
            fetched_at=ts,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=ts + timedelta(minutes=15),
        ),
    )


class TestPostRefreshEndpoint:
    """Tests for POST /refresh wiring adapters -> pipeline -> ApiState."""

    def test_post_refresh_runs_adapters_and_updates_api_state(self) -> None:
        ev1 = _make_event("live-ev-1")
        ev2 = _make_event("live-ev-2")
        mock_batch = BatchRunResult(
            events=[ev1, ev2],
            outcomes=[AdapterRunOutcome(adapter_name="nvd", events=[ev1, ev2])],
        )

        app = create_app(ApiState())
        with (
            patch(
                "threat_horizon.api.routes.run_all_adapters",
                new=AsyncMock(return_value=mock_batch),
            ),
            TestClient(app) as client,
        ):
            resp = client.post("/refresh")
            assert resp.status_code == 200
            body = RefreshResponse.model_validate(resp.json())
            assert body.events_ingested == 2
            assert body.persisted_count == 2
            assert body.cluster_count >= 1
            assert body.used_fallback is False
            assert body.failed_adapters == []

            events_resp = client.get("/events")
            assert events_resp.status_code == 200
            assert events_resp.json()["total"] == 2

            clusters_resp = client.get("/clusters")
            assert clusters_resp.status_code == 200
            assert clusters_resp.json()["total"] >= 1

            warnings_resp = client.get("/warnings")
            assert warnings_resp.status_code == 200
            assert warnings_resp.json()["cluster_count"] >= 1

    def test_post_refresh_falls_back_to_fixtures_when_live_empty(self) -> None:
        empty_batch = BatchRunResult(
            events=[],
            outcomes=[AdapterRunOutcome(adapter_name="nvd", error="timeout")],
        )

        app = create_app(ApiState())
        with (
            patch(
                "threat_horizon.api.routes.run_all_adapters",
                new=AsyncMock(return_value=empty_batch),
            ),
            TestClient(app) as client,
        ):
            resp = client.post("/refresh")
            assert resp.status_code == 200
            body = RefreshResponse.model_validate(resp.json())
            assert body.used_fallback is True
            assert body.events_ingested >= 6
            assert body.cluster_count >= 1
            assert body.failed_adapters == ["nvd"]


class TestStartupHydration:
    """Tests for env-guarded startup hydration in create_app()."""

    def test_startup_hydration_skipped_by_default(self) -> None:
        with patch(
            "threat_horizon.api.app.refresh_pipeline_state",
            new=AsyncMock(),
        ) as mock_refresh:
            app = create_app(ApiState())
            with TestClient(app) as client:
                assert client.get("/health").status_code == 200
            mock_refresh.assert_not_awaited()

    def test_startup_hydration_runs_when_env_var_enabled(
        self, monkeypatch: object
    ) -> None:
        import pytest

        assert isinstance(monkeypatch, pytest.MonkeyPatch)
        monkeypatch.setenv("THREAT_HORIZON_HYDRATE_ON_STARTUP", "1")
        with patch(
            "threat_horizon.api.app.refresh_pipeline_state",
            new=AsyncMock(),
        ) as mock_refresh:
            app = create_app(ApiState())
            with TestClient(app) as client:
                assert client.get("/health").status_code == 200
            mock_refresh.assert_awaited_once()
