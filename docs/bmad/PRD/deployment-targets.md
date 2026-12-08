# Deployment Targets

| Environment | Purpose | Stack |
|-------------|---------|-------|
| GCP | Speed-run dev/test, hackathon demo, burn credits | Cloud Functions, Pub/Sub, BigQuery, Vertex AI, Cloud Run |
| Homelab / Oracle VPS / Hetzner VPS | Primary production (personal) | Docker Compose, Redis Streams, Postgres+TimescaleDB, local models |
| GCP / VPS | Business opportunity (if demand) | Same stack, scaled |
| Palantir Foundry | Scoped integration engagement | Parquet/Iceberg export + custom Data Connection plugin |

Architecture must be cloud-agnostic. Docker Compose is production target, not
afterthought. Palantir Foundry integration via Parquet/Iceberg export + custom
Data Connection plugin (scoped engagement).
