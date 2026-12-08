"""Unit tests for the Personal Relevance Scorer (Story 5.1 / FR-24)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from threat_horizon.models.cluster import (
    PersonalRelevance,
    ThreatCluster,
    TriangulationScore,
)
from threat_horizon.models.enums import Domain
from threat_horizon.models.event import Entity
from threat_horizon.relevance.profile import PersonalProfile, load_profile
from threat_horizon.relevance.scorer import score_relevance


def _make_cluster(
    entities: list[tuple[str, str]],
    *,
    domains: list[Domain] | None = None,
    cluster_id: str = "cluster-1",
) -> ThreatCluster:
    """Construct a minimal valid ThreatCluster for relevance testing."""
    now = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
    return ThreatCluster(
        id=cluster_id,
        events=["ev-1"],
        entities=[Entity(type=t, value=v, confidence=0.95) for t, v in entities],
        domains=domains or [Domain.CYBER],
        triangulation=TriangulationScore(
            source_independence=0.5,
            domain_spread=0.5,
            temporal_coherence=1.0,
            contradiction_bonus=0.0,
            grade_weight=1.0,
            confidence=0.6,
            importance="elevated",
        ),
        created_at=now,
        updated_at=now,
    )


class TestLoadProfile:
    """Tests for loading and validating profile.yaml."""

    def test_missing_profile_returns_none(self, tmp_path: Path) -> None:
        assert load_profile(tmp_path / "nonexistent.yaml") is None

    def test_loads_valid_profile_yaml(self, tmp_path: Path) -> None:
        profile_file = tmp_path / "profile.yaml"
        profile_file.write_text(
            """
sectors:
  - technology
  - cybersecurity
technologies:
  - python
  - postgresql
homelab:
  - proxmox
  - docker
organisations:
  - Example Corp
skills:
  - threat intelligence
""",
            encoding="utf-8",
        )

        profile = load_profile(profile_file)
        assert profile is not None
        assert profile.sectors == ["technology", "cybersecurity"]
        assert profile.technologies == ["python", "postgresql"]
        assert profile.homelab == ["proxmox", "docker"]
        assert profile.organisations == ["Example Corp"]
        assert profile.skills == ["threat intelligence"]

    def test_loads_profile_yaml_example_schema(self) -> None:
        example_path = Path(__file__).resolve().parents[2] / "profile.yaml.example"
        profile = load_profile(example_path)
        assert profile is not None
        assert "technology" in profile.sectors
        assert "python" in profile.technologies
        assert "threat intelligence" in profile.skills


class TestScoreRelevance:
    """Tests for score_relevance() acceptance criteria and edge cases."""

    def test_no_profile_returns_none_without_crash(self) -> None:
        cluster = _make_cluster([("cve", "CVE-2024-1709"), ("org", "Microsoft")])
        assert score_relevance(cluster, None) is None

    def test_missing_profile_path_returns_none(self, tmp_path: Path) -> None:
        cluster = _make_cluster([("cve", "CVE-2024-1709")])
        assert score_relevance(cluster, None, profile_path=tmp_path / "missing.yaml") is None

    def test_ac1_org_entity_maps_to_profile_sector(self) -> None:
        cluster = _make_cluster([("org", "Microsoft"), ("cve", "CVE-2026-1001")])
        profile = PersonalProfile(sectors=["technology"], technologies=["windows"])

        result = score_relevance(cluster, profile)
        assert isinstance(result, PersonalRelevance)
        assert "technology" in result.affected_sectors

    def test_direct_sector_and_technology_overlap(self) -> None:
        cluster = _make_cluster(
            [
                ("sector", "cybersecurity"),
                ("technology", "postgresql"),
                ("cve", "CVE-2026-7102"),
            ]
        )
        profile = PersonalProfile(
            sectors=["cybersecurity"],
            technologies=["postgresql", "python"],
        )

        result = score_relevance(cluster, profile)
        assert result is not None
        assert "cybersecurity" in result.affected_sectors
        assert "postgresql" in result.tech_exposure
        assert "patch postgresql" in result.action_items

    def test_ac2_cve_matching_homelab_populates_homelab_risk_and_action(self) -> None:
        cluster = _make_cluster(
            [
                ("cve", "CVE-2026-4412"),
                ("product", "Proxmox"),
            ]
        )
        profile = PersonalProfile(sectors=["technology"], homelab=["proxmox", "opnsense"])

        result = score_relevance(cluster, profile)
        assert result is not None
        assert result.homelab_risk == "CVE-2026-4412 affects your Proxmox"
        assert "patch proxmox" in result.action_items

    def test_ac3_cve_with_no_cpe_or_product_data_sets_manual_check(self) -> None:
        cluster = _make_cluster([("cve", "CVE-2026-9999")])
        profile = PersonalProfile(sectors=["technology"], homelab=["proxmox"])

        result = score_relevance(cluster, profile)
        assert result is not None
        assert result.homelab_risk == "CVE product data unavailable — check manually"

    def test_cve_with_unrelated_product_leaves_homelab_risk_none(self) -> None:
        cluster = _make_cluster([("cve", "CVE-2026-5555"), ("product", "Cisco IOS")])
        profile = PersonalProfile(sectors=["technology"], homelab=["proxmox"])

        result = score_relevance(cluster, profile)
        assert result is not None
        assert result.homelab_risk is None

    def test_ac5_empty_sectors_skips_sector_overlap_and_adds_action_item(self) -> None:
        cluster = _make_cluster([("org", "Microsoft"), ("sector", "technology")])
        profile = PersonalProfile(sectors=[], technologies=["python"])

        result = score_relevance(cluster, profile)
        assert result is not None
        assert result.affected_sectors == []
        assert "profile incomplete — add sectors" in result.action_items

    def test_affected_skills_overlap(self) -> None:
        cluster = _make_cluster(
            [
                ("skill", "threat intelligence"),
                ("sector", "cybersecurity"),
            ]
        )
        profile = PersonalProfile(
            sectors=["cybersecurity"],
            skills=["threat intelligence", "python"],
        )

        result = score_relevance(cluster, profile)
        assert result is not None
        assert "threat intelligence" in result.affected_skills
