# Parallax — Project Guide

## What This Is

Hybrid threat intelligence engine. Ingests events across six domains, normalises
to unified schema, correlates with multi-source triangulation, maps to multiple
security frameworks, and generates predictive warnings + countermeasures.

## Domains

| Domain | Directory | Sources | Frameworks |
|--------|-----------|---------|------------|
| Cyber | `engine/adapters/cyber/` | NVD, KEV, EPSS, OTX, ThreatFox, URLhaus, CrowdSec, GreyNoise, Shadowserver, PhishTank | ATT&CK, D3FEND, ENGAGE |
| Info Ops | `engine/adapters/info_ops/` | GDELT narratives, social analysis, gov statements | DISARM Red + Blue |
| Financial | `engine/adapters/financial/` | FRED, SEC EDGAR, Frankfurter | PESTLE |
| Geopolitical | `engine/adapters/geopolitical/` | GDELT events, sanctions, UN data | PMESII-PT |
| Social | `engine/adapters/social/` | Bluesky, HackerNews, Mastodon, Reddit | Sentiment |
| Government | `engine/adapters/government/` | CISA, NCSC, ACSC, ANSSI, BSI | NIST CSF |

## Architecture

```
Sources → Adapters → Event Bus (Pub/Sub | Redis) → Enrichment
    ↓
Event Store (BigQuery | Postgres+TimescaleDB)
    ↓
Correlation Engine → Triangulation Scorer → I&W Engine
    ↓
API (FastAPI) → Dashboard (Streamlit) → Lenses
```

## Key Components

### Event Schema (`engine/schema/`)
Unified event model. Every source normalised to same structure.

### Adapters (`engine/adapters/<domain>/`)
One adapter per source. Each implements `BaseAdapter` with `fetch()` and
`normalise()` methods. STIX/TAXII adapter pattern for feeds that support it.

### Enrichment (`engine/enrichment/`)
NER, sentiment, classification, framework mapping. Uses Vertex AI on GCP,
local models on homelab.

### Correlation (`engine/correlation/`)
Groups events by entity + time window into clusters.

### Triangulation (`engine/triangulation/`)
Scores clusters by source independence, domain spread, temporal coherence,
sentiment agreement, contradiction detection.

### I&W Engine (`engine/iw/`)
Grabo methodology. 123 indicators mapped to Parallax domains. Threshold logic
for strategic warnings.

### Lenses (`lenses/<name>/`)
Views into same event stream: threat, career, financial, social.

## Deployment

Proven on GCP Cloud Run (hackathon Dec 2026). Currently offline — awaiting redeployment.

### Docker (homelab / VPS) — primary target
Docker Compose with Redis, Postgres+TimescaleDB, local enrichment.
Config in `deploy/docker/`.

### GCP (proven, config retained)
Cloud Functions, Pub/Sub, BigQuery, Vertex AI, Cloud Run, Cloud Scheduler.
Config in `deploy/gcp/`. Hackathon project `naddaichack26lon-644` decommissioned.

## Data Files

### Frameworks (`data/frameworks/`)
Static framework data: ATT&CK techniques, DISARM matrix, D3FEND mappings,
ATLAS techniques, ENGAGE activities, DISARM Blue counters.

### Indicators (`data/indicators/`)
Grabo I&W indicator catalog. PMESII-PT dimension definitions.

## Development

```bash
# Local dev
pip install -e ".[dev]"
pytest tests/

# GCP deploy
cd deploy/gcp && terraform apply

# Docker deploy
cd deploy/docker && docker compose up
```

## Conventions
- Python 3.11+
- FastAPI for API
- Pydantic for models
- pytest for tests
- Ruff for linting (pre-commit hook from template)
- MIT license

## Documentation Freshness

Documentation stays accurate through three mechanisms:

### 1. Drift Detection (pre-commit)
`scripts/check-docs-drift.sh` maps source directories to docs that describe
them. When source changes but corresponding doc does not, emits warning.
Informational by default; `STRICT=true` for hard failure in CI.

Source-to-doc mappings:
| Source path | Docs that may need updating |
|---|---|
| `threat_horizon/engine/`, `threat_horizon/models/` | ARCHITECTURE.md |
| `threat_horizon/adapters/` | ARCHITECTURE.md, PRD.md (source table) |
| `threat_horizon/api/` | ARCHITECTURE.md |
| `threat_horizon/dashboard/` | PRD.md (FR-30 to FR-35) |
| `threat_horizon/iw/`, `threat_horizon/indicators/` | PRD.md, ARCHITECTURE.md |
| `threat_horizon/narrative/` | PRD.md, ARCHITECTURE.md |
| `tests/` | TESTING.md |
| `docker*`, `deploy/`, `Dockerfile` | README.md, explainer |
| `pyproject.toml` | README.md |

### 2. README Freshness (CI)
`scripts/check-readme-freshness.sh` validates README has required sections,
no broken file references, no template placeholder text, and badges point
at correct repo.

### 3. Explainer Drift (pre-commit, existing)
`scripts/check-explainer-drift.sh` hard-fails when governing files (hooks,
workflows, settings, routing scripts) change without updating
`docs/explainer/index.html`. Escape: `SKIP=explainer-drift`.

### PR Template
PR template includes Documentation Impact checklist. Reviewers verify
checked items match actual changes.

### Escape Hatches
- `SKIP=docs-drift git commit ...` — bypass doc drift warning
- `SKIP=explainer-drift git commit ...` — bypass explainer gate
- Both require deliberate action; recorded in commit history
