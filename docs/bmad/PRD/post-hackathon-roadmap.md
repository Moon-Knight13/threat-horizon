# Post-Hackathon Roadmap

All sources must pass three gates (free, no account, no legal risk).

## Phase 1: Homelab Port (ordered by dependency, not calendar)
- Docker Compose deployment
- BigQuery to Postgres + TimescaleDB
- Vertex AI to spaCy + HuggingFace + local models
- Redis Streams replacing Pub/Sub
- Cloudflare tunnel setup for live demo

## Phase 2: Source Expansion (+7 sources)
- UCDP conflict events (academic, free, no account)
- OFAC SDN sanctions list (US Treasury, free download)
- UK Sanctions list (OGL license, free download)
- SEC EDGAR 10-K/8-K parser (free API, no key, User-Agent only)
- CrisisWatch monthly reports (ICG, public)
- Bluesky firehose (public, no account for read — requires real-time filtering
  of high-volume websocket stream; significant engineering, not a simple adapter)
- STIX/TAXII adapter for keyless feeds (pattern ready from MVP)

## Phase 3: Career Lens + Financial
- FRED economic data (free key, email-only registration — only exception)
- Career I&W indicators activated (latent → observable with new sources)
- CV analysis engine (your skills vs market demand from SEC + FRED signals)
- Trend forecasting (needs accumulated historical data)
- Financial lens: SEC EDGAR + OFAC + UK Sanctions correlation

## Phase 4: Full Platform
- Full career optimizer (skills gap, sector rotation)
- Investigation tool handoff (separate repo, STIX 2.1 protocol)
- ATLAS overlay, ENGAGE recommendations
- Prefect orchestration
- Production hardening + Cloudflare security
- Palantir Foundry integration (scoped engagement, Parquet/Iceberg export)
- Private repo: production configs, threshold tuning, deployment automation
