# Threat Horizon

[![ci](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/ci.yml)
[![semgrep](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/semgrep.yml/badge.svg?branch=main)](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/semgrep.yml)
[![secret-scan](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/secret-scan.yml/badge.svg?branch=main)](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/secret-scan.yml)

Multi-domain intelligence aggregation engine with tight source lineage. Ingests free open-source data across 6 domains, correlates events, scores confidence via triangulation, generates indicators and warnings using Grabo methodology, and suggests countermeasures — all traceable from source to output.

**Not a SIEM.** Threat Horizon watches what's happening *outside* to inform decisions *inside*. It enriches SIEMs via STIX 2.1 export. The SIEM is the internal eye. Threat Horizon is the external eye.

## What It Does

- **6-domain aggregation** — cyber, government, geopolitical, info ops, social, career
- **Triangulation scoring** — confidence from source independence, domain spread, temporal coherence, contradiction detection
- **I&W engine** — 123 Grabo indicators, ~35 observable in MVP, threshold logic for strategic warnings
- **Contradiction detection** — when sources disagree, that's a signal, not noise
- **Narrative tracking** — pin narratives, track evolution, measure countermeasure effectiveness over time
- **Personal relevance** — CVE-to-stack matching, career signal detection, homelab risk assessment
- **Full lineage** — source → event → enrichment → cluster → triangulation → I&W → countermeasure

## Three Spaces

| Space | Purpose | Value Metric |
|-------|---------|--------------|
| **Personal** | Career steering, homelab CVE monitoring, risk-informed decisions | Opportunity + risk score |
| **Business** | Multi-domain risk, I&W, countermeasures for organisations | GBP £ impact estimate |
| **Defence** | Attribution, I&W, counter-tactics for defence/gov orgs | Imposed cost on adversary |

Same engine, different lenses. Personal is the daily driver. Business and Defence show range.

## Architecture

```
Sources → Adapters → Event Bus (Pub/Sub | Redis) → Enrichment
    ↓
Event Store (BigQuery | Postgres+TimescaleDB)
    ↓
Correlation Engine → Triangulation Scorer → I&W Engine
    ↓
API (FastAPI) → Dashboard (Streamlit) → Three Spaces
```

See [docs/bmad/ARCHITECTURE.md](docs/bmad/ARCHITECTURE.md) for full schemas, pipeline flow, and deployment targets.

## Data Sources (MVP)

All free, no account required, no UK GDPR risk.

| Source | Domain | Grade |
|--------|--------|-------|
| NVD/CVE | Cyber | A |
| CISA KEV | Govt/Cyber | A |
| GDELT Events | Geopolitical | B |
| GDELT GKG | Info Ops | B |
| HackerNews | Social | C |
| HN "Who's Hiring" | Career | C |
| Arbeitnow | Career | B |
| Gov CERT RSS ×5 | Government | A |

## Getting Started

### Prerequisites

- Python 3.11+
- Docker + VS Code Dev Containers (recommended)
- GCP project (for Pub/Sub, BigQuery, Vertex AI) or local Redis + Postgres

### Install

```bash
git clone git@github.com:Moon-Knight13/threat-horizon.git
cd threat-horizon
pip install -e ".[dev]"
```

### Run Tests

```bash
pytest tests/
```

### Deploy

```bash
# GCP (hackathon)
cd deploy/gcp && terraform apply

# Docker (homelab)
cd deploy/docker && docker compose up
```

## Development Workflow

Work tracked on [GitHub Project board](https://github.com/Moon-Knight13/threat-horizon/projects). Stories claimed via `/next-issue`, epics orchestrated via `/run-epic`.

- **Gemini CLI** picks issues from board autonomously, implements, runs tests, opens PRs
- **Claude on T3** reviews PRs for correctness and security
- **Human** approves merges, steers priorities

See [docs/bmad/PRD.md](docs/bmad/PRD.md) for full requirements and [docs/bmad/TESTING.md](docs/bmad/TESTING.md) for test strategy.

## Documentation

| Document | Purpose |
|----------|---------|
| [PRD](docs/bmad/PRD.md) | Product requirements, functional specs, MoSCoW priorities |
| [Architecture](docs/bmad/ARCHITECTURE.md) | System design, schemas, pipeline flow, deployment |
| [Testing](docs/bmad/TESTING.md) | TDD/BDD strategy, Gherkin scenarios, CI pipeline |
| [Research](docs/bmad/RESEARCH.md) | Open source landscape, patterns adopted, source audit |
| [Kanban Workflow](docs/KANBAN_WORKFLOW.md) | Board rules, claim protocol, routing |
| [AI Routing](docs/AI_ROUTING_POLICY.md) | Model routing: Claude vs local vs human |

## Project Status

**Stage:** BMAD planning complete. Scaffolding and epic decomposition in progress.

## License

Apache 2.0 — see [LICENSE](LICENSE).
