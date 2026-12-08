#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project)}"
REGION="${REGION:-europe-west2}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "ERROR: PROJECT_ID is not set and no active gcloud project is configured." >&2
  exit 1
fi

echo "Submitting Cloud Build for project=${PROJECT_ID} region=${REGION}..."
gcloud builds submit \
  --project="${PROJECT_ID}" \
  --config=deploy/gcp/cloudbuild.yaml \
  --substitutions="_REGION=${REGION}" \
  .
