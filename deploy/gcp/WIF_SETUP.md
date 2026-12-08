# Workload Identity Federation Setup for GitHub Actions

> **Note (`naddaichack26lon-644`):** This project currently uses the native **Cloud Build GitHub trigger `deploy-tagged-release` (`fb50c061`)** for `v*` tag deployments instead of GitHub Actions WIF, because the `gcplab.me` lab environment restricts `iam.workloadIdentityPools.create` and `setIamPolicy`. Keep this guide as reference for standard GCP organizations where WIF is permitted.

This guide configures keyless authentication between `Moon-Knight13/threat-horizon` GitHub Actions and Google Cloud (`naddaichack26lon-644` / `europe-west2`) using **Workload Identity Federation (WIF)**. No static JSON service account keys are created or stored.

## 1. Set Environment Variables (Cloud Shell)

```bash
export PROJECT_ID="naddaichack26lon-644"
export PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" --format="value(projectNumber)")
export GITHUB_REPO="Moon-Knight13/threat-horizon"
export POOL_ID="github-actions-pool"
export PROVIDER_ID="github-actions-oidc"
export SA_NAME="github-cloudrun-deployer"
export SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
```

## 2. Create Least-Privilege Deployer Service Account

```bash
gcloud iam service-accounts create "$SA_NAME" \
  --project="$PROJECT_ID" \
  --display-name="GitHub Actions Cloud Run Deployer"

for ROLE in \
  roles/cloudbuild.builds.editor \
  roles/run.admin \
  roles/artifactregistry.writer \
  roles/iam.serviceAccountUser \
  roles/storage.admin; do
  gcloud projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="$ROLE"
done
```

## 3. Create Workload Identity Pool & GitHub OIDC Provider

```bash
gcloud iam workload-identity-pools create "$POOL_ID" \
  --project="$PROJECT_ID" \
  --location="global" \
  --display-name="GitHub Actions Pool"

gcloud iam workload-identity-pools providers create-oidc "$PROVIDER_ID" \
  --project="$PROJECT_ID" \
  --location="global" \
  --workload-identity-pool="$POOL_ID" \
  --display-name="GitHub Actions OIDC Provider" \
  --issuer-uri="https://token.actions.githubusercontent.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.actor=assertion.actor,attribute.repository=assertion.repository,attribute.ref=assertion.ref" \
  --attribute-condition="assertion.repository == '${GITHUB_REPO}'"
```

## 4. Allow GitHub Repository to Impersonate Service Account

```bash
gcloud iam service-accounts add-iam-policy-binding "$SA_EMAIL" \
  --project="$PROJECT_ID" \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/attribute.repository/${GITHUB_REPO}"
```

## 5. Set GitHub Actions Secrets

Print the full provider resource name and set both repository secrets (never JSON keys):

```bash
export WIF_PROVIDER="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/providers/${PROVIDER_ID}"

gh secret set GCP_WORKLOAD_IDENTITY_PROVIDER --repo "$GITHUB_REPO" --body "$WIF_PROVIDER"
gh secret set GCP_SERVICE_ACCOUNT --repo "$GITHUB_REPO" --body "$SA_EMAIL"
```

## 6. Trigger a Release

Push a semver tag (`v*`) or run the **Release to Google Cloud Run** workflow manually from the GitHub Actions tab:

```bash
git tag v0.1.0
git push origin v0.1.0
```
