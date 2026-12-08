"""Unit tests validating Cloud Run Dockerfiles and Cloud Build config (Story 8.2, FR-50)."""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GCP_DIR = REPO_ROOT / "deploy" / "gcp"


@pytest.mark.unit
class TestCloudRunDeployArtifacts:
    """Validate Cloud Run containers, Cloud Build pipeline, and security hygiene."""

    def test_required_deploy_files_exist(self) -> None:
        assert (REPO_ROOT / "Dockerfile.api").is_file()
        assert (REPO_ROOT / "Dockerfile.dashboard").is_file()
        assert (GCP_DIR / "cloudbuild.yaml").is_file()
        assert (GCP_DIR / "deploy.sh").is_file()

    def test_dockerfile_api_configures_port_8080_and_uvicorn(self) -> None:
        text = (REPO_ROOT / "Dockerfile.api").read_text(encoding="utf-8")
        assert "PORT=8080" in text
        assert "PORT:-8080" in text
        assert "EXPOSE 8080" in text
        assert "uvicorn" in text
        assert "threat_horizon.api" in text
        assert "COPY data/ data/" in text
        assert "USER " in text

    def test_dockerfile_dashboard_configures_port_8080_and_streamlit(self) -> None:
        text = (REPO_ROOT / "Dockerfile.dashboard").read_text(encoding="utf-8")
        assert "PORT=8080" in text
        assert "PORT:-8080" in text
        assert "EXPOSE 8080" in text
        assert "streamlit run" in text
        assert "threat_horizon/dashboard/app.py" in text
        assert "COPY data/ data/" in text
        assert "USER " in text

    def test_cloudbuild_yaml_builds_and_deploys_both_services(self) -> None:
        text = (GCP_DIR / "cloudbuild.yaml").read_text(encoding="utf-8")
        assert "Dockerfile.api" in text
        assert "Dockerfile.dashboard" in text
        assert "threat-horizon-api" in text
        assert "threat-horizon-dashboard" in text
        assert "run" in text
        assert "deploy" in text
        assert "europe-west2" in text
        assert "_TAG" in text
        assert "${SHORT_SHA}" not in text
        assert "API_URL" in text

    def test_deploy_sh_passes_tag_substitution(self) -> None:
        text = (GCP_DIR / "deploy.sh").read_text(encoding="utf-8")
        assert "_TAG=${TAG}" in text

    def test_no_static_secrets_in_deploy_configs(self) -> None:
        forbidden = ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "AIzaSy")
        for path in (
            REPO_ROOT / "Dockerfile.api",
            REPO_ROOT / "Dockerfile.dashboard",
            GCP_DIR / "cloudbuild.yaml",
            GCP_DIR / "deploy.sh",
        ):
            content = path.read_text(encoding="utf-8")
            for marker in forbidden:
                assert marker not in content
