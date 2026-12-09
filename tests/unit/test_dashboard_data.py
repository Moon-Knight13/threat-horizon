"""Unit tests for the enriched dashboard data loader."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

from threat_horizon.dashboard.app import main as app_main
from threat_horizon.dashboard.app import trigger_live_refresh
from threat_horizon.dashboard.data import (
    load_dashboard_data,
    load_fixture_dashboard_data,
)
from threat_horizon.models.cluster import PersonalRelevance, ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import Entity, EventFreshness, FrameworkMapping, UnifiedEvent
from threat_horizon.relevance.career import CareerSignalResult
from threat_horizon.relevance.profile import PersonalProfile


def _make_event(event_id: str, *, offset_hours: int = 0) -> UnifiedEvent:
    ts = datetime(2026, 12, 7, 12, 0, tzinfo=UTC) + timedelta(hours=offset_hours)
    return UnifiedEvent(
        id=event_id,
        source="nvd" if offset_hours == 0 else "cisa_kev",
        source_grade=SourceGrade.A,
        domain=Domain.CYBER,
        event_type="CVE",
        title=f"Event {event_id}",
        summary=f"Summary {event_id}",
        entities=[Entity(type="cve", value="CVE-2024-1709", confidence=1.0)],
        frameworks=[
            FrameworkMapping(
                framework="ATT&CK",
                technique_id="T1190",
                technique_name="Exploit Public-Facing Application",
                tactic="Initial Access",
            )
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


class TestFixtureDashboardData:
    """Tests for load_fixture_dashboard_data() rich intelligence fields."""

    def test_returns_all_required_existing_and_enriched_keys(self) -> None:
        data = load_fixture_dashboard_data()

        for key in (
            "events",
            "clusters",
            "warnings",
            "relevance",
            "career_result",
            "relevant_clusters",
            "homelab_cves",
            "exposure_gbp",
            "imposed_cost",
            "is_live",
            "source_summary",
            "narratives",
            "countermeasures",
            "timeline",
            "triangulation_proofs",
            "noise_reduction",
            "iw_evidence",
        ):
            assert key in data

        assert data["is_live"] is False
        assert len(data["events"]) >= 1

    def test_api_fetch_uses_high_limits_and_prioritizes_multi_domain_proofs(self) -> None:
        ev_cyber = _make_event("c-1", offset_hours=0)
        ev_info = _make_event("i-1", offset_hours=1).model_copy(
            update={"source": "gdelt_gkg", "domain": Domain.INFO_OPS, "source_grade": SourceGrade.B}
        )
        ev_single = _make_event("s-1", offset_hours=2).model_copy(
            update={"source": "hackernews", "domain": Domain.SOCIAL, "source_grade": SourceGrade.C}
        )

        multi_cluster = ThreatCluster(
            id="cl-multi",
            events=[ev_cyber.id, ev_info.id],
            entities=[Entity(type="cve", value="CVE-2024-1709", confidence=1.0)],
            domains=[Domain.CYBER, Domain.INFO_OPS],
            triangulation=TriangulationScore(
                source_independence=0.67,
                domain_spread=0.67,
                temporal_coherence=0.98,
                contradiction_bonus=0.0,
                grade_weight=0.85,
                confidence=0.55,
                importance="elevated",
            ),
            created_at=ev_cyber.timestamp,
            updated_at=ev_info.timestamp,
        )
        single_cluster = ThreatCluster(
            id="cl-single",
            events=[ev_single.id],
            entities=[Entity(type="org", value="Example", confidence=0.9)],
            domains=[Domain.SOCIAL],
            triangulation=TriangulationScore(
                source_independence=0.33,
                domain_spread=0.33,
                temporal_coherence=1.0,
                contradiction_bonus=0.0,
                grade_weight=0.4,
                confidence=0.95,
                importance="critical",
            ),
            created_at=ev_single.timestamp,
            updated_at=ev_single.timestamp,
        )

        requested_urls: list[str] = []

        def _fake_get(url: str) -> MagicMock:
            requested_urls.append(url)
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            if "/events" in url:
                resp.json.return_value = {
                    "items": [
                        ev_cyber.model_dump(mode="json"),
                        ev_info.model_dump(mode="json"),
                        ev_single.model_dump(mode="json"),
                    ],
                    "total": 3,
                }
            elif "/clusters" in url:
                resp.json.return_value = {
                    "items": [
                        single_cluster.model_dump(mode="json"),
                        multi_cluster.model_dump(mode="json"),
                    ],
                    "total": 2,
                }
            elif "/warnings" in url:
                resp.json.return_value = {
                    "domain_warning_levels": {"cyber": "ELEVATED"},
                    "cross_domain_escalation": False,
                }
            return resp

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.__exit__.return_value = False
        mock_client.get.side_effect = _fake_get

        with patch("threat_horizon.dashboard.data.httpx.Client", return_value=mock_client):
            data = load_dashboard_data(api_url="http://localhost:8080")

        assert any("/events?limit=500" in u for u in requested_urls)
        assert any("/clusters?limit=250" in u for u in requested_urls)
        assert {s["domain"] for s in data["source_summary"]} == {"cyber", "info_ops", "social"}
        assert data["triangulation_proofs"][0]["cluster_id"] == "cl-multi"

    def test_triangulation_proofs_noise_reduction_and_iw_evidence(self) -> None:
        data = load_fixture_dashboard_data()

        noise = data["noise_reduction"]
        assert noise["raw_events"] == len(data["events"])
        assert noise["total_clusters"] == len(data["clusters"])
        assert 1 <= noise["corroborated_clusters"] <= noise["total_clusters"]

        proofs = data["triangulation_proofs"]
        assert len(proofs) >= 1
        top_proof = proofs[0]
        assert top_proof["is_corroborated"] is True
        assert 0 <= top_proof["confidence_pct"] <= 100
        assert set(top_proof["breakdown"].keys()) == {
            "independence",
            "domain_spread",
            "temporal",
            "contradiction",
        }
        assert len(top_proof["domain_grade_pills"]) >= 1
        assert {"domain", "source", "grade", "count", "urls"}.issubset(
            top_proof["domain_grade_pills"][0].keys()
        )
        assert isinstance(top_proof["shared_entities"], list)

        iw_evidence = data["iw_evidence"]
        assert len(iw_evidence) >= 1
        assert {
            "id",
            "domain",
            "description",
            "weight",
            "status",
            "evidence_cluster_ids",
            "evidence_urls",
        }.issubset(iw_evidence[0].keys())
        assert len(data["clusters"]) >= 1
        assert all(
            0.0 <= c.triangulation.confidence <= 1.0 for c in data["clusters"]
        )
        assert any(c.triangulation.confidence > 0.0 for c in data["clusters"])
        assert len(data["source_summary"]) >= 1
        assert {
            "source",
            "domain",
            "grade",
            "count",
            "sample_urls",
            "latest_timestamp",
            "origin",
        }.issubset(data["source_summary"][0].keys())
        assert data["source_summary"][0]["origin"] == "fixture"
        assert len(data["narratives"]) >= 1
        assert len(data["countermeasures"]) >= 1
        assert len(data["timeline"]) == len(data["events"])
        timestamps = [item["timestamp"] for item in data["timeline"]]
        assert timestamps == sorted(timestamps)


class TestApiDashboardData:
    """Tests for _fetch_api_dashboard_data() via load_dashboard_data(api_url=...)."""

    def test_fetches_and_normalises_api_payloads(self) -> None:
        ev1 = _make_event("api-1", offset_hours=2)
        ev2 = _make_event("api-2", offset_hours=0)
        cluster = ThreatCluster(
            id="cl-api-1",
            events=[ev1.id, ev2.id],
            entities=[Entity(type="cve", value="CVE-2024-1709", confidence=1.0)],
            domains=[Domain.CYBER],
            triangulation=TriangulationScore(
                source_independence=0.67,
                domain_spread=0.33,
                temporal_coherence=0.97,
                contradiction_bonus=0.0,
                grade_weight=1.0,
                confidence=0.58,
                importance="elevated",
            ),
            warning_level=WarningLevel.ELEVATED,
            created_at=ev2.timestamp,
            updated_at=ev1.timestamp,
        )
        warnings_payload = {
            "domain_warning_levels": {
                "political": "ROUTINE",
                "economic": "ROUTINE",
                "cyber": "ELEVATED",
                "information": "ROUTINE",
                "civil_defense": "ROUTINE",
                "critical_infrastructure": "ROUTINE",
            },
            "cross_domain_escalation": False,
            "firing_indicator_ids": ["C-01"],
            "cluster_count": 1,
        }

        def _fake_get(url: str) -> MagicMock:
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            if "/events" in url:
                resp.json.return_value = {
                    "items": [ev1.model_dump(mode="json"), ev2.model_dump(mode="json")],
                    "total": 2,
                }
            elif "/clusters" in url:
                resp.json.return_value = {
                    "items": [cluster.model_dump(mode="json")],
                    "total": 1,
                }
            elif "/warnings" in url:
                resp.json.return_value = warnings_payload
            return resp

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.__exit__.return_value = False
        mock_client.get.side_effect = _fake_get

        with patch("threat_horizon.dashboard.data.httpx.Client", return_value=mock_client):
            data = load_dashboard_data(api_url="http://localhost:8080")

        assert data["is_live"] is True
        assert len(data["events"]) == 2
        assert len(data["clusters"]) == 1
        assert data["warnings"]["cross_domain_escalation"] is False
        assert data["warnings"]["domains"]["cyber"]["level"] == "ELEVATED"
        assert len(data["source_summary"]) == 2
        assert data["source_summary"][0]["origin"] == "live"
        assert "latest_timestamp" in data["source_summary"][0]
        assert len(data["narratives"]) == 1
        assert len(data["countermeasures"]) >= 1
        assert data["timeline"][0]["title"] == "Event api-2"

    def test_empty_api_triggers_refresh_and_re_fetches(self) -> None:
        ev1 = _make_event("hydrated-1", offset_hours=0)
        call_count = {"events": 0, "refresh": 0}

        def _fake_get(url: str) -> MagicMock:
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            if "/events" in url:
                call_count["events"] += 1
                items = (
                    []
                    if call_count["events"] == 1
                    else [ev1.model_dump(mode="json")]
                )
                resp.json.return_value = {"items": items, "total": len(items)}
            elif "/clusters" in url:
                resp.json.return_value = {"items": [], "total": 0}
            elif "/warnings" in url:
                resp.json.return_value = {
                    "domain_warning_levels": {"cyber": "ROUTINE"},
                    "cross_domain_escalation": False,
                }
            return resp

        def _fake_post(url: str, **kwargs: object) -> MagicMock:
            call_count["refresh"] += 1
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            return resp

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.__exit__.return_value = False
        mock_client.get.side_effect = _fake_get
        mock_client.post.side_effect = _fake_post

        with patch("threat_horizon.dashboard.data.httpx.Client", return_value=mock_client):
            data = load_dashboard_data(api_url="http://localhost:8080")

        assert call_count["refresh"] == 1
        assert call_count["events"] == 2
        assert data["is_live"] is True
        assert len(data["events"]) == 1

    def test_empty_api_after_refresh_falls_back_to_fixtures(self) -> None:
        def _fake_empty_get(url: str) -> MagicMock:
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = {"items": [], "total": 0}
            return resp

        def _fake_post(url: str, **kwargs: object) -> MagicMock:
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            return resp

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.__exit__.return_value = False
        mock_client.get.side_effect = _fake_empty_get
        mock_client.post.side_effect = _fake_post

        with patch("threat_horizon.dashboard.data.httpx.Client", return_value=mock_client):
            data = load_dashboard_data(api_url="http://localhost:8080")

        assert data["is_live"] is False
        assert len(data["events"]) >= 1

    def test_api_fetch_uses_high_limits_and_prioritizes_multi_domain_proofs(self) -> None:
        ev_cyber = _make_event("c-1", offset_hours=0)
        ev_info = _make_event("i-1", offset_hours=1).model_copy(
            update={"source": "gdelt_gkg", "domain": Domain.INFO_OPS, "source_grade": SourceGrade.B}
        )
        ev_single = _make_event("s-1", offset_hours=2).model_copy(
            update={"source": "hackernews", "domain": Domain.SOCIAL, "source_grade": SourceGrade.C}
        )

        multi_cluster = ThreatCluster(
            id="cl-multi",
            events=[ev_cyber.id, ev_info.id],
            entities=[Entity(type="cve", value="CVE-2024-1709", confidence=1.0)],
            domains=[Domain.CYBER, Domain.INFO_OPS],
            triangulation=TriangulationScore(
                source_independence=0.67,
                domain_spread=0.67,
                temporal_coherence=0.98,
                contradiction_bonus=0.0,
                grade_weight=0.85,
                confidence=0.55,
                importance="elevated",
            ),
            created_at=ev_cyber.timestamp,
            updated_at=ev_info.timestamp,
        )
        single_cluster = ThreatCluster(
            id="cl-single",
            events=[ev_single.id],
            entities=[Entity(type="org", value="Example", confidence=0.9)],
            domains=[Domain.SOCIAL],
            triangulation=TriangulationScore(
                source_independence=0.33,
                domain_spread=0.33,
                temporal_coherence=1.0,
                contradiction_bonus=0.0,
                grade_weight=0.4,
                confidence=0.95,
                importance="critical",
            ),
            created_at=ev_single.timestamp,
            updated_at=ev_single.timestamp,
        )

        requested_urls: list[str] = []

        def _fake_get(url: str) -> MagicMock:
            requested_urls.append(url)
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            if "/events" in url:
                resp.json.return_value = {
                    "items": [
                        ev_cyber.model_dump(mode="json"),
                        ev_info.model_dump(mode="json"),
                        ev_single.model_dump(mode="json"),
                    ],
                    "total": 3,
                }
            elif "/clusters" in url:
                resp.json.return_value = {
                    "items": [
                        single_cluster.model_dump(mode="json"),
                        multi_cluster.model_dump(mode="json"),
                    ],
                    "total": 2,
                }
            elif "/warnings" in url:
                resp.json.return_value = {
                    "domain_warning_levels": {"cyber": "ELEVATED"},
                    "cross_domain_escalation": False,
                }
            return resp

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.__exit__.return_value = False
        mock_client.get.side_effect = _fake_get

        with patch("threat_horizon.dashboard.data.httpx.Client", return_value=mock_client):
            data = load_dashboard_data(api_url="http://localhost:8080")

        assert any("/events?limit=500" in u for u in requested_urls)
        assert any("/clusters?limit=250" in u for u in requested_urls)
        assert {s["domain"] for s in data["source_summary"]} == {"cyber", "info_ops", "social"}
        assert data["triangulation_proofs"][0]["cluster_id"] == "cl-multi"

    def test_triangulation_proofs_noise_reduction_and_iw_evidence(self) -> None:
        data = load_fixture_dashboard_data()

        noise = data["noise_reduction"]
        assert noise["raw_events"] == len(data["events"])
        assert noise["total_clusters"] == len(data["clusters"])
        assert 1 <= noise["corroborated_clusters"] <= noise["total_clusters"]

        proofs = data["triangulation_proofs"]
        assert len(proofs) >= 1
        top_proof = proofs[0]
        assert top_proof["is_corroborated"] is True
        assert 0 <= top_proof["confidence_pct"] <= 100
        assert set(top_proof["breakdown"].keys()) == {
            "independence",
            "domain_spread",
            "temporal",
            "contradiction",
        }
        assert len(top_proof["domain_grade_pills"]) >= 1
        assert {"domain", "source", "grade", "count", "urls"}.issubset(
            top_proof["domain_grade_pills"][0].keys()
        )
        assert isinstance(top_proof["shared_entities"], list)

        iw_evidence = data["iw_evidence"]
        assert len(iw_evidence) >= 1
        assert {
            "id",
            "domain",
            "description",
            "weight",
            "status",
            "evidence_cluster_ids",
            "evidence_urls",
        }.issubset(iw_evidence[0].keys())


class TestFeedModeIsolationAndRelevance:
    """Tests for strict Live vs Historical Replay isolation, origin, and personal relevance."""

    def test_live_mode_never_includes_replay_events_and_sets_fixture_origin(self) -> None:
        data = load_dashboard_data(feed_mode="live")

        assert data["feed_mode"] == "live"
        assert data["is_live"] is False
        assert data["origin"] == "fixture"
        assert not any(ev.id.startswith("demo-") for ev in data["events"])
        assert all(s["origin"] == "fixture" for s in data["source_summary"])
        assert all(p["origin"] == "fixture" for p in data["triangulation_proofs"])

    def test_live_api_mode_propagates_live_origin_to_proofs(self) -> None:
        ev1 = _make_event("api-live-1", offset_hours=0)
        cluster = ThreatCluster(
            id="cl-api-live",
            events=[ev1.id],
            entities=[Entity(type="cve", value="CVE-2024-1709", confidence=1.0)],
            domains=[Domain.CYBER],
            triangulation=TriangulationScore(
                source_independence=0.5,
                domain_spread=0.33,
                temporal_coherence=1.0,
                contradiction_bonus=0.0,
                grade_weight=1.0,
                confidence=0.6,
                importance="elevated",
            ),
            created_at=ev1.timestamp,
            updated_at=ev1.timestamp,
        )

        def _fake_get(url: str) -> MagicMock:
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            if "/events" in url:
                resp.json.return_value = {"items": [ev1.model_dump(mode="json")], "total": 1}
            elif "/clusters" in url:
                resp.json.return_value = {"items": [cluster.model_dump(mode="json")], "total": 1}
            elif "/warnings" in url:
                resp.json.return_value = {
                    "domain_warning_levels": {},
                    "cross_domain_escalation": False,
                }
            return resp

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.__exit__.return_value = False
        mock_client.get.side_effect = _fake_get

        with patch("threat_horizon.dashboard.data.httpx.Client", return_value=mock_client):
            data = load_dashboard_data(api_url="http://localhost:8080", feed_mode="live")

        assert data["feed_mode"] == "live"
        assert data["is_live"] is True
        assert data["origin"] == "live"
        assert all(p["origin"] == "live" for p in data["triangulation_proofs"])

    def test_replay_mode_loads_demo_scenario_without_hitting_api(self) -> None:
        with patch(
            "threat_horizon.dashboard.data.httpx.Client",
            side_effect=AssertionError("API must not be called"),
        ):
            data = load_dashboard_data(api_url="http://localhost:8080", feed_mode="replay")

        assert data["feed_mode"] == "replay"
        assert data["is_live"] is False
        assert data["origin"] == "simulated"
        assert len(data["events"]) >= 10
        assert all(ev.metadata.tags.get("origin") == "simulated" for ev in data["events"])
        assert all(s["origin"] == "simulated" for s in data["source_summary"])
        assert all(p["origin"] == "simulated" for p in data["triangulation_proofs"])
        assert len(data.get("scenario_snapshots", [])) == 3

    def test_invalid_feed_mode_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="feed_mode"):
            load_dashboard_data(feed_mode="blended")

    def test_personal_relevance_and_career_signals_computed_when_profile_present(self) -> None:
        profile = PersonalProfile(
            sectors=["logistics"],
            skills=["python", "kubernetes"],
            technologies=["BalticGrid"],
            homelab=["BalticGrid"],
            career_keywords=["kubernetes", "security"],
        )
        with patch("threat_horizon.dashboard.data.load_profile", return_value=profile):
            data = load_dashboard_data(feed_mode="replay")

        assert isinstance(data["relevance"], PersonalRelevance)
        assert isinstance(data["career_result"], CareerSignalResult)
        assert any(c.personal is not None for c in data["clusters"])


class TestAppApiUrlParityAndReplayCTA:
    """Tests for THREAT_HORIZON_API_URL parity and Live vs Replay CTA in app.py."""

    def test_trigger_live_refresh_honours_threat_horizon_api_url(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("API_URL", raising=False)
        monkeypatch.setenv("THREAT_HORIZON_API_URL", "https://th-api.example.com/")
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        mock_resp.json.return_value = {"events_ingested": 5, "cluster_count": 2}

        with patch("threat_horizon.dashboard.app.httpx.post", return_value=mock_resp) as mock_post:
            result = trigger_live_refresh()

        mock_post.assert_called_once_with("https://th-api.example.com/refresh", timeout=60.0)
        assert result == {"events_ingested": 5, "cluster_count": 2}

    def test_main_enables_refresh_when_only_threat_horizon_api_url_set(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("API_URL", raising=False)
        monkeypatch.setenv("THREAT_HORIZON_API_URL", "https://th-api.example.com")

        sidebar_buttons: list[str] = []

        class _Sidebar:
            def title(self, text: str) -> None:
                return None

            def caption(self, text: str) -> None:
                return None

            def markdown(self, text: str, **kwargs: object) -> None:
                return None

            def radio(
                self,
                label: str,
                options: list[str],
                index: int = 0,
                **kwargs: object,
            ) -> str:
                return options[index]

            def button(self, label: str, **kwargs: object) -> bool:
                sidebar_buttons.append(label)
                return False

        class _St:
            query_params: dict[str, object] = {}
            session_state: dict[str, object] = {}
            sidebar = _Sidebar()

            def set_page_config(self, **kwargs: object) -> None:
                return None

            def markdown(self, body: str, **kwargs: object) -> None:
                return None

            def title(self, body: str) -> None:
                return None

            def subheader(self, body: str) -> None:
                return None

            def caption(self, body: str) -> None:
                return None

            def info(self, body: str) -> None:
                return None

            def warning(self, body: str) -> None:
                return None

            def metric(self, label: str, value: object, **kwargs: object) -> None:
                return None

            def button(self, label: str, **kwargs: object) -> bool:
                return False

            def columns(self, spec: object) -> list[MagicMock]:
                count = spec if isinstance(spec, int) else len(spec)  # type: ignore[arg-type]
                return [MagicMock() for _ in range(count)]

            def tabs(self, names: list[str]) -> list[MagicMock]:
                return [MagicMock() for _ in names]

        app_main(st_module=_St(), data={"is_live": True, "feed_mode": "live"})
        assert "Refresh Live OSINT" in sidebar_buttons

    def test_main_defaults_to_live_and_cta_switches_to_replay(self) -> None:
        warnings_shown: list[str] = []
        main_buttons: list[str] = []

        class _Sidebar:
            def title(self, text: str) -> None:
                return None

            def caption(self, text: str) -> None:
                return None

            def markdown(self, text: str, **kwargs: object) -> None:
                return None

            def radio(
                self,
                label: str,
                options: list[str],
                index: int = 0,
                **kwargs: object,
            ) -> str:
                return options[index]

            def button(self, label: str, **kwargs: object) -> bool:
                return False

        class _St:
            query_params: dict[str, object] = {}
            session_state: dict[str, object] = {}
            sidebar = _Sidebar()

            def set_page_config(self, **kwargs: object) -> None:
                return None

            def markdown(self, body: str, **kwargs: object) -> None:
                return None

            def title(self, body: str) -> None:
                return None

            def subheader(self, body: str) -> None:
                return None

            def caption(self, body: str) -> None:
                return None

            def info(self, body: str) -> None:
                return None

            def warning(self, body: str) -> None:
                warnings_shown.append(body)

            def metric(self, label: str, value: object, **kwargs: object) -> None:
                return None

            def button(self, label: str, **kwargs: object) -> bool:
                main_buttons.append(label)
                return label == "Run Historical Replay (Golden Thread)"

            def pydeck_chart(self, *args: object, **kwargs: object) -> None:
                return None

            def columns(self, spec: object) -> list[MagicMock]:
                count = spec if isinstance(spec, int) else len(spec)  # type: ignore[arg-type]
                return [MagicMock() for _ in range(count)]

            def tabs(self, names: list[str]) -> list[MagicMock]:
                return [MagicMock() for _ in names]

        st = _St()
        with patch(
            "threat_horizon.dashboard.app.load_dashboard_data",
            side_effect=lambda api_url=None, *, feed_mode="live": {
                "is_live": False,
                "feed_mode": feed_mode,
                "origin": "simulated" if feed_mode == "replay" else "fixture",
            },
        ) as mock_load:
            app_main(st_module=st)

        assert "Run Historical Replay (Golden Thread)" in main_buttons
        mock_load.assert_called_with(feed_mode="replay")
        assert any("EXERCISE MODE: HISTORICAL REPLAY" in w for w in warnings_shown)
