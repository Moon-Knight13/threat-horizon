# Threat Horizon

[![ci](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/ci.yml)
[![semgrep](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/semgrep.yml/badge.svg?branch=main)](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/semgrep.yml)
[![secret-scan](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/secret-scan.yml/badge.svg?branch=main)](https://github.com/Moon-Knight13/threat-horizon/actions/workflows/secret-scan.yml)

> **Live Dashboard (`v0.2.3` on Cloud Run):** **[Defence Commander Flagship](https://threat-horizon-dashboard-qpwv4iiela-nw.a.run.app/?space=defence)** · [Business Risk & ROI](https://threat-horizon-dashboard-qpwv4iiela-nw.a.run.app/?space=business) · [Personal Homelab & Career](https://threat-horizon-dashboard-qpwv4iiela-nw.a.run.app/?space=personal)  
> **Interactive Explainer (GitHub Pages):** **[https://moon-knight13.github.io/threat-horizon/](https://moon-knight13.github.io/threat-horizon/)**

**The Problem:** Commanders and watch desks are overwhelmed by fragmented single-domain alerts and unverified OSINT/info-ops noise, with no unified way to see how cyber, geopolitical, and information threats converge on their strategic aim—or whether their actions actually reduced risk.

Threat Horizon answers the Commander's core question in under 30 seconds:

> *"Which emerging multi-domain threats actually threaten my strategic aim and area of interest right now (vs. single-source noise), why should I trust them, what action should I order today, and did that action move the narrative and ground truth?"*

**Not a SIEM.** Threat Horizon watches what happens *outside* to inform decisions *inside*. It enriches SIEMs via STIX 2.1 export. The SIEM is the internal eye. Threat Horizon is the external eye.

## Commander's 3-Step Loop & Closed-Loop "Did It Move?" Workflow

1. **Overview — Geographic Picture & Top 3 Priority Threats:** Set your **Theatre / Area of Interest** and **Strategic Aim** (`Force Protection`, `Civil Stability & Unrest`, `Cyber & Critical Infrastructure`, `All-Domain Readiness`) using the focus scorer (with honest fallback when no cluster matches). View the keyless **Carto dark-matter** operational picture with cluster hotspots and Domain Colour Legend, followed by the **Top 3 Priority Threats** with plain-English "So What?" mission impact and **Drill Down: Lineage & Evidence**.
2. **Analyst Drill-Down:** Inspect ranked clusters (`Clusters & Evidence`), 6-domain Grabo Indicators & Warnings (`I&W Indicators`), and per-cluster constituent events, entities, ATT&CK / DISARM Red tags, and source URLs (`Detail & Attribution`).
3. **Actions & "Did It Move?" (Closed-Loop Feedback):** Order unified **D3FEND + DISARM Blue** countermeasures with persistent state, pin a threat narrative, and measure pre/post **tone, volume, contradiction, and I&W deltas** (`effective` / `mixed` / `ineffective` / `awaiting post-action data`).

## Strict Two-Mode Provenance (`Live Operations (NOW)` vs `Historical Replay`)

Threat Horizon never blurs live intelligence with exercise or simulated data:

| Feed Mode | Provenance Badge | What It Loads |
|---|---|---|
| **`Live Operations (NOW)`** *(default)* | `LIVE OSINT` | Pure real-time unclassified OSINT from the API (`NVD/CVE`, `CISA KEV`, `GDELT`, `HackerNews`, `Gov CERT RSS ×5`, `Arbeitnow`). Never mixed with historical replays. |
| **`Historical Replay (Golden Thread Exercise)`** | `EXERCISE MODE: HISTORICAL REPLAY` / `SIMULATED OPERATIONAL FEED` | Documented historical multi-domain scenario (`data/scenarios/judge_demo_scenario.json`) with a top-level interactive 3-step Exercise Timeline (`T-48h Early I&W` → `T-0 Decision Point` → `T+24h Post-Action Outcome`), `Advance Timeline →` button, and progressive map/event storytelling demonstrating where restricted operational feeds plug in. |

## Core Capabilities

- **6-domain aggregation** — cyber, government, geopolitical, info ops, social, career
- **Triangulation scoring** — confidence from source independence, domain spread, temporal coherence, contradiction detection
- **I&W engine** — 123 Grabo indicators across 6 domains, threshold logic for strategic warnings and cross-domain escalation
- **Contradiction detection** — when sources disagree, that's a signal, not noise
- **Closed-loop narrative tracking** — pin narratives, order countermeasures, and measure whether the action moved the narrative and ground truth (`"Did It Move?"`)
- **Personal relevance** — CVE-to-stack matching via `profile.yaml`, career signal detection, homelab risk assessment
- **Full lineage** — source → event → enrichment → cluster → triangulation → I&W → countermeasure

## Three Spaces

| Space | Live Link | Persona & Question Answered | Value Metric |
|-------|-----------|-----------------------------|--------------|
| **Defence** *(Flagship)* | [Open Defence](https://threat-horizon-dashboard-qpwv4iiela-nw.a.run.app/?space=defence) | Security / Defence Commander — *What threatens my strategic aim & theatre right now, what should I order, and did it move?* | Imposed cost on adversary & I&W delta |
| **Business** | [Open Business](https://threat-horizon-dashboard-qpwv4iiela-nw.a.run.app/?space=business) | Risk / CISO Lead — *What is our GBP £ financial exposure across domains, and which remediation delivers the highest ROI?* | GBP £ impact estimate |
| **Personal** | [Open Personal](https://threat-horizon-dashboard-qpwv4iiela-nw.a.run.app/?space=personal) | Solo Practitioner / Engineer — *What threatens my homelab/stack today, and what skills or career moves should I prioritise?* | Opportunity + risk score |

Same engine, three lenses.

## Architecture

```
Sources → Adapters → Event Bus (Pub/Sub | Redis) → Enrichment
    ↓
Event Store (BigQuery | Postgres+TimescaleDB)
    ↓
Correlation Engine → Triangulation Scorer → I&W Engine
    ↓
API (FastAPI) → Dashboard (Streamlit) → Three Spaces (Live NOW | Historical Replay)
```

See [docs/bmad/ARCHITECTURE/index.md](docs/bmad/ARCHITECTURE/index.md) for full schemas, pipeline flow, and deployment targets.

## Data Sources (MVP)

All free, zero account required, no UK GDPR risk.

| Source | Domain | Grade |
|--------|--------|-------|
| NVD/CVE | Cyber | A |
| CISA KEV | Govt/Cyber | A |
| Gov CERT RSS ×5 | Government | A |
| GDELT Events | Geopolitical | B |
| GDELT GKG | Info Ops | B |
| Arbeitnow | Career | B |
| HackerNews | Social | C |
| HN "Who's Hiring" | Career | C |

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

Work tracked on [GitHub Project board](https://github.com/Moon-Knight13/threat-horizon/projects). Stories claimed via `scripts/board.sh`.

- **Gemini CLI / Agent Swarm** picks issues from board, implements TDD-first, runs tests, opens PRs
- **Verifier / Reviewer** reviews PRs for correctness and security
- **Human** approves merges, steers priorities

See [docs/bmad/PRD/index.md](docs/bmad/PRD/index.md) for full requirements and [docs/bmad/TESTING.md](docs/bmad/TESTING.md) for test strategy.

## Documentation

| Document | Purpose |
|----------|---------|
| [UI & UX v2 Spec](docs/bmad/PRD/ui-ux-v2-spec.md) | Commander problem statement, Live vs Replay contract, 3-step loop & "Did It Move?" |
| [PRD](docs/bmad/PRD/index.md) | Product requirements, functional specs, MoSCoW priorities |
| [Architecture](docs/bmad/ARCHITECTURE/index.md) | System design, schemas, pipeline flow, deployment |
| [Testing](docs/bmad/TESTING.md) | TDD/BDD strategy, Gherkin scenarios, CI pipeline |
| [Research](docs/bmad/RESEARCH.md) | Open source landscape, patterns adopted, source audit |
| [Explainer](docs/explainer/index.html) | Visual architecture & methodology walkthrough |
| [Kanban Workflow](docs/KANBAN_WORKFLOW.md) | Board rules, claim protocol, routing |
| [AI Routing](docs/AI_ROUTING_POLICY.md) | Model routing: Claude vs local vs human |

## Project Status

**Stage (`v0.2.3`):** Live on Cloud Run — [Defence Flagship](https://threat-horizon-dashboard-qpwv4iiela-nw.a.run.app/?space=defence) · [GitHub Pages Explainer](https://moon-knight13.github.io/threat-horizon/). Strict `Live Operations (NOW)` vs `Historical Replay (Golden Thread)` mode isolation, top-level 3-step Exercise Timeline (`T-48h Early I&W` → `T-0 Decision Point` → `T+24h Post-Action Outcome`), Commander Strategic Aim & Theatre focus scorer, keyless Carto dark-matter map, and Closed-Loop `"Did It Move?"` tracking.

**Verification:** `476 passed, 5 skipped` (`pytest tests/`, including `AppTest` smoke suite across all 3 spaces) · `ruff check .` exit 0 · `mypy threat_horizon/` exit 0.

## License

Apache 2.0 — see [LICENSE](LICENSE).
