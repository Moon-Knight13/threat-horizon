"""Unit tests for rich dashboard intelligence components (TDD)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from threat_horizon.dashboard.components.intel_views import (
    render_countermeasures_panel,
    render_narratives_timeline,
    render_sources_panel,
    render_triangulation_panel,
)
from threat_horizon.engine.countermeasures import CountermeasureCard
from threat_horizon.engine.narratives import NarrativeSuggestion
from threat_horizon.models.cluster import ThreatCluster, TriangulationScore
from threat_horizon.models.enums import Domain, SourceGrade, WarningLevel
from threat_horizon.models.event import EventFreshness, UnifiedEvent

NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


class FakeContext:
    """No-op context manager for columns and expanders."""

    def __enter__(self) -> FakeContext:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@dataclass
class FakeIntelStreamlit:
    """Streamlit stub capturing intel_views calls."""

    clicked_buttons: set[str] = field(default_factory=set)
    subheaders: list[str] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    successes: list[str] = field(default_factory=list)
    captions: list[str] = field(default_factory=list)
    markdowns: list[str] = field(default_factory=list)
    dataframes: list[Any] = field(default_factory=list)
    bar_charts: list[Any] = field(default_factory=list)
    metrics: list[tuple[str, Any]] = field(default_factory=list)
    expanders: list[str] = field(default_factory=list)
    buttons: list[str] = field(default_factory=list)

    def subheader(self, body: str) -> None:
        self.subheaders.append(body)

    def info(self, body: str) -> None:
        self.infos.append(body)

    def warning(self, body: str) -> None:
        self.warnings.append(body)

    def success(self, body: str) -> None:
        self.successes.append(body)

    def caption(self, body: str) -> None:
        self.captions.append(body)

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)

    def dataframe(self, data: Any, **kwargs: Any) -> None:
        self.dataframes.append(data)

    def bar_chart(self, data: Any, **kwargs: Any) -> None:
        self.bar_charts.append(data)

    def metric(self, label: str, value: Any, **kwargs: Any) -> None:
        self.metrics.append((label, value))

    def columns(self, spec: int | list[int]) -> list[FakeContext]:
        count = spec if isinstance(spec, int) else len(spec)
        return [FakeContext() for _ in range(count)]

    def expander(self, label: str, **kwargs: Any) -> FakeContext:
        self.expanders.append(label)
        return FakeContext()

    def button(self, label: str, key: str | None = None, **kwargs: Any) -> bool:
        self.buttons.append(label)
        return (key in self.clicked_buttons) if key else (label in self.clicked_buttons)


def _make_cluster(
    cluster_id: str,
    *,
    source_independence: float = 0.8,
    contradiction_bonus: float = 0.2,
    confidence: float = 0.75,
    analyst_review: bool = False,
) -> ThreatCluster:
    return ThreatCluster(
        id=cluster_id,
        events=[f"{cluster_id}-e1", f"{cluster_id}-e2"],
        domains=[Domain.CYBER, Domain.GEOPOLITICAL],
        triangulation=TriangulationScore(
            source_independence=source_independence,
            domain_spread=0.6,
            temporal_coherence=0.9,
            contradiction_bonus=contradiction_bonus,
            grade_weight=0.85,
            confidence=confidence,
            importance="high" if analyst_review else "elevated",
            analyst_review=analyst_review,
        ),
        warning_level=WarningLevel.ELEVATED,
        created_at=NOW,
        updated_at=NOW,
    )


def _make_event(event_id: str, domain: Domain = Domain.CYBER) -> UnifiedEvent:
    return UnifiedEvent(
        id=event_id,
        source="nvd",
        source_grade=SourceGrade.A,
        domain=domain,
        event_type="CVE",
        title=f"Event {event_id}",
        summary="Test event summary.",
        timestamp=NOW,
        ingested_at=NOW,
        freshness=EventFreshness(
            fetched_at=NOW,
            source_lag=timedelta(minutes=5),
            status="live",
            next_poll=NOW + timedelta(minutes=15),
        ),
    )


class TestSourcesPanel:
    def test_render_sources_panel_live_and_fixture_modes(self) -> None:
        st_live = FakeIntelStreamlit()
        rows = render_sources_panel(
            [
                {
                    "source": "nvd",
                    "domain": "cyber",
                    "grade": "A",
                    "count": 42,
                    "origin": "live",
                    "latest_timestamp": "2026-12-08T12:00:00Z",
                    "sample_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1709"],
                },
                {
                    "source": "gdelt_events",
                    "domain": "geopolitical",
                    "grade": "B",
                    "count": 18,
                },
            ],
            is_live=True,
            st_module=st_live,
        )
        assert len(rows) == 2
        assert rows[0]["origin"] == "live"
        assert rows[0]["raw_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2024-1709"
        assert rows[0]["latest_timestamp"] == "2026-12-08T12:00:00Z"
        assert len(st_live.successes) == 1
        assert len(st_live.dataframes) == 1

        st_empty = FakeIntelStreamlit()
        assert render_sources_panel([], is_live=False, st_module=st_empty) == []
        assert len(st_empty.infos) >= 1


class TestTriangulationPanel:
    def test_render_triangulation_panel_counts_corroborated_and_review_alerts(self) -> None:
        st = FakeIntelStreamlit()
        clusters = [
            _make_cluster("c-corr", source_independence=0.8, analyst_review=True),
            _make_cluster("c-single", source_independence=0.0, analyst_review=False),
        ]
        summary = render_triangulation_panel(clusters, st_module=st)
        assert summary["total"] == 2
        assert summary["corroborated"] == 1
        assert summary["single_source"] == 1
        assert summary["analyst_review_count"] == 1
        assert len(st.warnings) == 1
        assert len(st.dataframes) == 1

    def test_render_triangulation_panel_empty_clusters(self) -> None:
        st = FakeIntelStreamlit()
        summary = render_triangulation_panel([], st_module=st)
        assert summary["total"] == 0
        assert len(st.infos) == 1


class TestNarrativesTimeline:
    def test_render_narratives_timeline_renders_pin_buttons_and_chart(self) -> None:
        st = FakeIntelStreamlit(clicked_buttons={"pin_narrative_c1"})
        narratives = [
            NarrativeSuggestion(
                cluster_id="c1",
                title="UA / energy",
                impact_score=12.4,
                contradiction=0.8,
                domain_count=3,
                iw_count=2,
                volume=7,
                reason="Contradiction 0.80, 3 domains, 2 firing I&W, volume 7",
            )
        ]
        events = [_make_event("e1"), _make_event("e2", domain=Domain.GEOPOLITICAL)]
        result = render_narratives_timeline(narratives, events, st_module=st)
        assert result["pinned_cluster_ids"] == ["c1"]
        assert result["timeline_count"] == 2
        assert len(st.bar_charts) == 1
        assert len(st.dataframes) == 1


class TestCountermeasuresPanel:
    def test_render_countermeasures_panel_renders_expanders_and_mark_applied(self) -> None:
        st = FakeIntelStreamlit(clicked_buttons={"apply_cm_D3-SPA_0"})
        cards = [
            CountermeasureCard(
                id="D3-SPA",
                framework="D3FEND",
                title="Software Patching & Application Hardening",
                description="Patch public-facing services.",
                source_technique_id="T1190",
                source_framework="ATT&CK",
                tactic="Harden",
                priority="critical",
                action_steps=["Apply vendor patches"],
            )
        ]
        applied = render_countermeasures_panel(cards, st_module=st)
        assert applied == ["D3-SPA"]
        assert len(st.expanders) == 1
        assert len(st.buttons) == 1

    def test_render_countermeasures_panel_empty(self) -> None:
        st = FakeIntelStreamlit()
        assert render_countermeasures_panel([], st_module=st) == []
        assert len(st.infos) == 1
