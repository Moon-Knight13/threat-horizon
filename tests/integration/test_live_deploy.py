"""Integration tests for live Cloud Run deployment verification (Story 8.2, FR-50, FR-51)."""

from __future__ import annotations

import os
import time

import httpx
import pytest

API_URL = os.environ.get("THREAT_HORIZON_API_URL", "").rstrip("/")
DASHBOARD_URL = os.environ.get("THREAT_HORIZON_DASHBOARD_URL", "").rstrip("/")

pytestmark = pytest.mark.integration


@pytest.mark.skipif(not API_URL, reason="THREAT_HORIZON_API_URL not set")
def test_live_api_health_and_events() -> None:
    """Verify Cloud Run API /health returns 200 and /events is reachable."""
    with httpx.Client(timeout=10.0) as client:
        health_resp = client.get(f"{API_URL}/health")
        assert health_resp.status_code == 200
        assert health_resp.json().get("status") == "ok"

        events_resp = client.get(f"{API_URL}/events")
        assert events_resp.status_code == 200


@pytest.mark.skipif(not DASHBOARD_URL, reason="THREAT_HORIZON_DASHBOARD_URL not set")
def test_live_dashboard_loads_under_3_seconds() -> None:
    """Verify Cloud Run Streamlit dashboard responds with 200 in under 3 seconds."""
    start = time.monotonic()
    with httpx.Client(timeout=10.0, follow_redirects=True) as client:
        resp = client.get(DASHBOARD_URL)
    elapsed = time.monotonic() - start

    assert resp.status_code == 200
    assert elapsed < 3.0
