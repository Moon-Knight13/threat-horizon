"""Unit tests for Executive Signal, Triangulation Proof Cards, and I&W Evidence (TDD)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from threat_horizon.dashboard.components.brief_views import (
    render_executive_signal,
    render_iw_evidence_chain,
    render_triangulation_proof_cards,
)


class FakeContext:
    """No-op context manager for columns and expanders."""

    def __enter__(self) -> FakeContext:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@dataclass
class FakeBriefStreamlit:
    """Streamlit stub capturing brief_views calls."""

    subheaders: list[str] = field(default_factory=list)
    markdowns: list[str] = field(default_factory=list)
    infos: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    captions: list[str] = field(default_factory=list)
    metrics: list[tuple[str, Any]] = field(default_factory=list)
    expanders: list[str] = field(default_factory=list)

    def subheader(self, body: str) -> None:
        self.subheaders.append(body)

    def markdown(self, body: str, **kwargs: Any) -> None:
        self.markdowns.append(body)

    def info(self, body: str) -> None:
        self.infos.append(body)

    def warning(self, body: str) -> None:
        self.warnings.append(body)

    def caption(self, body: str) -> None:
        self.captions.append(body)

    def metric(self, label: str, value: Any, **kwargs: Any) -> None:
        self.metrics.append((label, value))

    def columns(self, spec: int | list[int]) -> list[FakeContext]:
        count = spec if isinstance(spec, int) else len(spec)
        return [FakeContext() for _ in range(count)]

    def expander(self, label: str, **kwargs: Any) -> FakeContext:
        self.expanders.append(label)
        return FakeContext()


class TestExecutiveSignal:
    def test_render_executive_signal_displays_noise_reduction_and_escalation(self) -> None:
        st = FakeBriefStreamlit()
        data = {
            "noise_reduction": {
                "raw_events": 2331,
                "total_clusters": 1088,
                "corroborated_clusters": 42,
            },
            "warnings": {
                "cross_domain_escalation": True,
                "overall_level": "CRITICAL",
            },
            "source_summary": [
                {"source": "nvd", "domain": "cyber", "grade": "A", "count": 500},
                {"source": "gdelt_events", "domain": "geopolitical", "grade": "B", "count": 200},
            ],
        }
        result = render_executive_signal(data, st_module=st)
        assert result["raw_events"] == 2331
        assert result["corroborated_clusters"] == 42
        assert result["active_sources"] == 2
        assert result["cross_domain_escalation"] is True
        assert any("th-signal-strip" in md for md in st.markdowns)
        assert len(st.warnings) == 1
        assert len(st.metrics) == 4


class TestTriangulationProofCards:
    def test_render_triangulation_proof_cards_filters_and_renders_pills_and_urls(self) -> None:
        st = FakeBriefStreamlit()
        proofs = [
            {
                "cluster_id": "c-corr",
                "title": "CVE-2024-1709 ConnectWise Auth Bypass",
                "confidence_pct": 88,
                "breakdown": {
                    "independence": 0.9,
                    "domain_spread": 0.7,
                    "temporal": 0.95,
                    "contradiction": 0.2,
                },
                "domain_grade_pills": [
                    {
                        "domain": "cyber",
                        "source": "nvd",
                        "grade": "A",
                        "count": 2,
                        "urls": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1709"],
                    },
                    {
                        "domain": "government",
                        "source": "gov_cert",
                        "grade": "A",
                        "count": 1,
                        "urls": ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                    },
                ],
                "shared_entities": ["CVE-2024-1709", "ConnectWise"],
                "contradiction_flag": True,
                "analyst_review": True,
                "is_corroborated": True,
            },
            {
                "cluster_id": "c-single",
                "title": "Single source noise",
                "confidence_pct": 25,
                "breakdown": {
                    "independence": 0.0,
                    "domain_spread": 0.0,
                    "temporal": 0.8,
                    "contradiction": 0.0,
                },
                "domain_grade_pills": [
                    {
                        "domain": "social",
                        "source": "hackernews",
                        "grade": "C",
                        "count": 1,
                        "urls": [],
                    }
                ],
                "shared_entities": [],
                "contradiction_flag": False,
                "analyst_review": False,
                "is_corroborated": False,
            },
        ]

        rendered = render_triangulation_proof_cards(
            proofs, show_single_source=False, st_module=st
        )
        assert len(rendered) == 1
        assert rendered[0]["cluster_id"] == "c-corr"
        assert any("th-proof-card" in md for md in st.markdowns)
        assert any("grade-a" in md for md in st.markdowns)
        assert any("CVE-2024-1709" in md for md in st.markdowns)
        assert len(st.warnings) == 1
        assert any("Source Lineage URLs" in exp for exp in st.expanders)

    def test_render_triangulation_proof_cards_empty_shows_info(self) -> None:
        st = FakeBriefStreamlit()
        rendered = render_triangulation_proof_cards([], st_module=st)
        assert rendered == []
        assert len(st.infos) == 1


class TestIWEvidenceChain:
    def test_render_iw_evidence_chain_displays_indicators_and_urls(self) -> None:
        st = FakeBriefStreamlit()
        evidence = [
            {
                "id": "C-03",
                "domain": "cyber",
                "description": "Critical vulnerability in widespread infrastructure",
                "weight": 0.8,
                "status": "firing",
                "evidence_cluster_ids": ["c-corr"],
                "evidence_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1709"],
            }
        ]
        rendered = render_iw_evidence_chain(
            evidence,
            warnings={"cross_domain_escalation": True, "overall_level": "CRITICAL"},
            st_module=st,
        )
        assert len(rendered) == 1
        assert len(st.warnings) == 1
        assert len(st.expanders) == 1
        assert any("C-03" in exp for exp in st.expanders)

    def test_render_iw_evidence_chain_empty_shows_info(self) -> None:
        st = FakeBriefStreamlit()
        assert render_iw_evidence_chain([], st_module=st) == []
        assert len(st.infos) == 1
