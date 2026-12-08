variable "project_id" {
  description = "GCP project ID for Threat Horizon resources"
  type        = string
}

variable "region" {
  description = "Default GCP region for Pub/Sub, BigQuery, and Cloud Scheduler"
  type        = string
  default     = "europe-west2"
}

variable "dataset_id" {
  description = "BigQuery dataset ID for Threat Horizon intelligence tables"
  type        = string
  default     = "threat_horizon"
}

variable "pubsub_topic" {
  description = "Pub/Sub topic name for normalised UnifiedEvent messages"
  type        = string
  default     = "threat-events"
}

variable "pubsub_subscription" {
  description = "Primary Pub/Sub subscription name for event consumers"
  type        = string
  default     = "threat-events-sub"
}

variable "pubsub_dlq_topic" {
  description = "Dead-letter Pub/Sub topic name for failed event deliveries"
  type        = string
  default     = "threat-events-dlq"
}

variable "adapter_base_url" {
  description = "Base HTTPS URL for adapter polling endpoints triggered by Cloud Scheduler"
  type        = string
  default     = "https://threat-horizon-api.example.com"
}

variable "environment" {
  description = "Deployment environment label (e.g. dev, staging, prod)"
  type        = string
  default     = "dev"
}
