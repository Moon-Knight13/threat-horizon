# Deployment Targets

| Environment | Purpose | Infrastructure |
|-------------|---------|---------------|
| GCP | Dev/test, hackathon demo | Cloud Functions, Pub/Sub, BigQuery, Vertex AI, Cloud Run |
| Oracle VPS / Hetzner VPS / homelab | Main production | Docker Compose, Redis Streams, Postgres+TimescaleDB |
| Palantir Foundry | Redundancy | STIX 2.1 export + Foundry data integration pipeline |
