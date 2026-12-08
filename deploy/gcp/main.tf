terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

locals {
  common_labels = {
    app         = "threat-horizon"
    environment = var.environment
    managed_by  = "terraform"
  }

  required_apis = toset([
    "pubsub.googleapis.com",
    "bigquery.googleapis.com",
    "cloudscheduler.googleapis.com",
    "run.googleapis.com",
    "cloudfunctions.googleapis.com",
  ])

  adapter_schedules = {
    nvd = {
      description = "Poll NVD CVE feed every 15 minutes"
      schedule    = "*/15 * * * *"
    }
    gdelt_events = {
      description = "Poll GDELT Events feed every 15 minutes"
      schedule    = "*/15 * * * *"
    }
    gdelt_gkg = {
      description = "Poll GDELT GKG feed every 15 minutes"
      schedule    = "*/15 * * * *"
    }
    cisa_kev = {
      description = "Poll CISA KEV catalog every 5 minutes"
      schedule    = "*/5 * * * *"
    }
    gov_cert = {
      description = "Poll national CERT RSS feeds every 5 minutes"
      schedule    = "*/5 * * * *"
    }
  }
}

resource "google_project_service" "services" {
  for_each = local.required_apis

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# --- Pub/Sub Event Bus ---

resource "google_pubsub_topic" "threat_events" {
  name   = var.pubsub_topic
  labels = local.common_labels

  depends_on = [google_project_service.services]
}

resource "google_pubsub_topic" "threat_events_dlq" {
  name   = var.pubsub_dlq_topic
  labels = local.common_labels

  depends_on = [google_project_service.services]
}

resource "google_pubsub_subscription" "threat_events_sub" {
  name   = var.pubsub_subscription
  topic  = google_pubsub_topic.threat_events.id
  labels = local.common_labels

  ack_deadline_seconds       = 60
  message_retention_duration = "604800s"

  retry_policy {
    minimum_backoff = "10s"
    maximum_backoff = "600s"
  }

  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.threat_events_dlq.id
    max_delivery_attempts = 5
  }
}

# --- BigQuery Event Store ---

resource "google_bigquery_dataset" "threat_horizon" {
  dataset_id                 = var.dataset_id
  friendly_name              = "Threat Horizon"
  description                = "Multi-domain intelligence events, clusters, and I&W warnings"
  location                   = var.region
  delete_contents_on_destroy = false
  labels                     = local.common_labels

  depends_on = [google_project_service.services]
}

resource "google_bigquery_table" "events" {
  dataset_id          = google_bigquery_dataset.threat_horizon.dataset_id
  table_id            = "events"
  deletion_protection = false
  labels              = local.common_labels

  time_partitioning {
    type  = "DAY"
    field = "timestamp"
  }

  clustering = ["domain", "source"]

  schema = jsonencode([
    { name = "id", type = "STRING", mode = "REQUIRED" },
    { name = "source", type = "STRING", mode = "REQUIRED" },
    { name = "source_grade", type = "STRING", mode = "REQUIRED" },
    { name = "domain", type = "STRING", mode = "REQUIRED" },
    { name = "event_type", type = "STRING", mode = "REQUIRED" },
    { name = "title", type = "STRING", mode = "REQUIRED" },
    { name = "summary", type = "STRING", mode = "REQUIRED" },
    { name = "url", type = "STRING", mode = "NULLABLE" },
    { name = "entities", type = "JSON", mode = "NULLABLE" },
    { name = "location", type = "JSON", mode = "NULLABLE" },
    { name = "timestamp", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "ingested_at", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "freshness", type = "JSON", mode = "REQUIRED" },
    { name = "raw_data", type = "JSON", mode = "NULLABLE" },
    { name = "frameworks", type = "JSON", mode = "NULLABLE" },
    { name = "metadata", type = "JSON", mode = "NULLABLE" },
  ])
}

resource "google_bigquery_table" "clusters" {
  dataset_id          = google_bigquery_dataset.threat_horizon.dataset_id
  table_id            = "clusters"
  deletion_protection = false
  labels              = local.common_labels

  time_partitioning {
    type  = "DAY"
    field = "created_at"
  }

  clustering = ["warning_level"]

  schema = jsonencode([
    { name = "id", type = "STRING", mode = "REQUIRED" },
    { name = "events", type = "JSON", mode = "REQUIRED" },
    { name = "entities", type = "JSON", mode = "NULLABLE" },
    { name = "domains", type = "JSON", mode = "REQUIRED" },
    { name = "triangulation", type = "JSON", mode = "REQUIRED" },
    { name = "warnings", type = "JSON", mode = "NULLABLE" },
    { name = "warning_level", type = "STRING", mode = "REQUIRED" },
    { name = "personal", type = "JSON", mode = "NULLABLE" },
    { name = "created_at", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "updated_at", type = "TIMESTAMP", mode = "REQUIRED" },
  ])
}

resource "google_bigquery_table" "warnings" {
  dataset_id          = google_bigquery_dataset.threat_horizon.dataset_id
  table_id            = "warnings"
  deletion_protection = false
  labels              = local.common_labels

  time_partitioning {
    type  = "DAY"
    field = "evaluated_at"
  }

  clustering = ["domain", "warning_level"]

  schema = jsonencode([
    { name = "id", type = "STRING", mode = "REQUIRED" },
    { name = "cluster_id", type = "STRING", mode = "REQUIRED" },
    { name = "indicator_id", type = "STRING", mode = "REQUIRED" },
    { name = "domain", type = "STRING", mode = "REQUIRED" },
    { name = "warning_level", type = "STRING", mode = "REQUIRED" },
    { name = "status", type = "STRING", mode = "REQUIRED" },
    { name = "score", type = "FLOAT64", mode = "REQUIRED" },
    { name = "evaluated_at", type = "TIMESTAMP", mode = "REQUIRED" },
  ])
}

# --- Cloud Scheduler Polling Jobs ---

resource "google_cloud_scheduler_job" "adapter_poll" {
  for_each = local.adapter_schedules

  name        = "threat-horizon-${replace(each.key, "_", "-")}-poll"
  description = each.value.description
  schedule    = each.value.schedule
  time_zone   = "UTC"
  region      = var.region

  http_target {
    http_method = "POST"
    uri         = "${var.adapter_base_url}/adapters/${each.key}/poll"
  }

  depends_on = [google_project_service.services]
}

# --- Outputs ---

output "pubsub_topic_id" {
  description = "Fully qualified Pub/Sub topic ID for threat-events"
  value       = google_pubsub_topic.threat_events.id
}

output "pubsub_subscription_id" {
  description = "Fully qualified Pub/Sub subscription ID"
  value       = google_pubsub_subscription.threat_events_sub.id
}

output "bigquery_dataset_id" {
  description = "BigQuery dataset ID"
  value       = google_bigquery_dataset.threat_horizon.dataset_id
}

output "scheduler_job_names" {
  description = "Map of adapter keys to Cloud Scheduler job names"
  value       = { for k, job in google_cloud_scheduler_job.adapter_poll : k => job.name }
}
