"""Unit tests validating GCP Terraform infrastructure configuration (Story 8.1, FR-50)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

GCP_DIR = Path(__file__).resolve().parents[2] / "deploy" / "gcp"


@pytest.mark.unit
class TestGCPTerraformConfig:
    """Validate Terraform definitions for Pub/Sub, BigQuery, and Cloud Scheduler."""

    def test_required_terraform_files_exist(self) -> None:
        assert (GCP_DIR / "main.tf").is_file()
        assert (GCP_DIR / "variables.tf").is_file()

    def test_variables_tf_declares_core_inputs(self) -> None:
        variables_text = (GCP_DIR / "variables.tf").read_text(encoding="utf-8")
        for var_name in (
            'variable "project_id"',
            'variable "region"',
            'variable "dataset_id"',
            'variable "pubsub_topic"',
            'variable "pubsub_subscription"',
        ):
            assert var_name in variables_text
        assert 'default     = "threat_horizon"' in variables_text
        assert 'default     = "threat-events"' in variables_text

    def test_main_tf_defines_pubsub_bigquery_and_scheduler(self) -> None:
        main_text = (GCP_DIR / "main.tf").read_text(encoding="utf-8")

        assert 'resource "google_pubsub_topic" "threat_events"' in main_text
        assert 'resource "google_pubsub_subscription" "threat_events_sub"' in main_text
        assert 'resource "google_bigquery_dataset" "threat_horizon"' in main_text
        assert 'table_id            = "events"' in main_text
        assert 'table_id            = "clusters"' in main_text
        assert 'table_id            = "warnings"' in main_text
        assert 'resource "google_cloud_scheduler_job" "adapter_poll"' in main_text
        assert '"*/15 * * * *"' in main_text
        assert '"*/5 * * * *"' in main_text
        for adapter_key in ("nvd", "gdelt_events", "gdelt_gkg", "cisa_kev", "gov_cert"):
            assert adapter_key in main_text

    def test_terraform_fmt_check_passes(self) -> None:
        tf_bin = shutil.which("terraform")
        if tf_bin is None:
            pytest.skip("terraform binary not installed")
        result = subprocess.run(  # noqa: S603
            [tf_bin, "fmt", "-check", "-recursive", str(GCP_DIR)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"terraform fmt failed: {result.stdout}\n{result.stderr}"
