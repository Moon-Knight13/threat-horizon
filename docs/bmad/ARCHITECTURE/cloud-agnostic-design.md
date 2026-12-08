# Cloud-Agnostic Design

Abstract interfaces for swappable components:
- `EventBus` → Pub/Sub (GCP) | Redis Streams (VPS/homelab)
- `EventStore` → BigQuery (GCP) | Postgres+TimescaleDB (VPS/homelab)
- `Enricher` → Vertex AI (GCP) | spaCy+HuggingFace (VPS/homelab)
- `Export` → STIX 2.1 bundle (Palantir Foundry, other tools)

Adapters, correlation, triangulation, I&W are pure Python — no cloud dependency.
Docker Compose is production target, not afterthought. GCP deploy wraps same logic.
