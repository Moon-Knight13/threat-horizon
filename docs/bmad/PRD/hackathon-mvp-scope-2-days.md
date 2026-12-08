# Hackathon MVP Scope (2 days)

## Core Pipeline

| Component | Deliverable |
|-----------|-------------|
| Event Schema | Pydantic v2 models: Event, Cluster, Triangulation, Warning |
| Event Bus | GCP Pub/Sub topic + subscription |
| Event Store | BigQuery table + insert pipeline |
| Enrichment | Keyword extraction (MUST), Vertex AI NER (SHOULD) |
| Correlation | Entity matching + temporal clustering |
| Triangulation | Confidence scoring: source independence, domain spread, temporal coherence, contradiction detection |
| I&W Engine | 123 indicator catalog, ~35 observable in MVP, threshold logic |
| API | FastAPI with cluster, event, warning endpoints |
| Dashboard | Streamlit: map view, cluster sidebar, I&W panel. Countermeasure cards (SHOULD). |

## Source Adapters (MVP)

All sources must pass three gates: free, no account required, no UK GDPR risk.

| Source | Domain | Auth | Grade | Legal Basis |
|--------|--------|------|-------|-------------|
| NVD/CVE | Cyber | None (key optional) | A | US gov public data |
| CISA KEV | Govt/Cyber | None | A | US gov public data |
| GDELT Events | Geopolitical | None | B | Public event codes, no PII |
| GDELT GKG | Info Ops | None | B | Public themes/tone, no articles |
| HackerNews | Social | None | C | Public API, metadata only |
| HN "Who's Hiring" | Career | None | C | Monthly thread (cached, re-parsed on new month). Guard: if thread not found, return empty, don't crash. |
| Arbeitnow | Career | None | B | Zero-auth REST API (verify endpoint before committing) |
| Gov CERT RSS ×5 | Government | None | A | Gov public advisories |

8 adapters, 6 domains (cyber, government, geopolitical, info ops, social, career).
Zero accounts. Low legal risk by design. Arbeitnow endpoint to be verified.

OTX dropped from MVP (requires account). STIX/TAXII adapter pattern stays in
architecture for future keyless TAXII feeds.

## Framework Mapping (MVP)

| Framework | Use | Data Source |
|-----------|-----|-------------|
| MITRE ATT&CK | Technique classification for cyber events | Static JSON (STIX bundle) |
| DISARM Red | Technique classification for info ops events | Static JSON |
| D3FEND | Auto-countermeasure generation from ATT&CK techniques | JSON knowledge graph |

## Stretch Goals (hackathon, if time)

- PMESII-PT dimensional scoring per cluster
- DISARM Blue countermeasures alongside D3FEND
- Sentiment agreement in triangulation formula
- ENGAGE active defence recommendations

## Data Policy

All sources must pass three gates before ingestion:
1. **Free and open source** — no paid feeds
2. **No account required** — no API key signup, no registration hoops
3. **No UK GDPR / legal risk** — no personal data processing, no scraping

All adapters connect to real live feeds. Pre-baked fixtures for unit tests only.

## UK GDPR Compliance by Design

- **Events not people.** Process event data (CVEs, advisories, conflict events,
  themes, job aggregates). Never person profiles.
- **No identity resolution.** Never link data to identify a specific individual.
- **No private data scraping.** All sources are government APIs, academic datasets,
  or public feeds.
- **Aggregation only.** Store counts, scores, themes. Not raw personal data.
- **Headlines + URLs only.** No full article text (copyright). No bylines stored.
- **Profile is LOCAL.** `profile.yaml` never leaves the instance. Never sent
  externally. User controls own data.
- **Lawful basis:** Legitimate interests (personal research, security monitoring).
  Data minimisation by design.

**Note:** This is a design-level compliance analysis, not a legal opinion. A formal
DPIA is recommended before production deployment. "Low risk by design" means the
architecture minimises data processing — it does not eliminate legal obligations.

## Non-Goals (hackathon)

- Person-search or identity resolution (legal/ethical hard constraint)
- Full article text ingestion (copyright — headlines + URLs only)
- Financial predictions or advice (factual data only)
- Real-time streaming (batch polling sufficient)
- Multi-tenant auth
- Production security hardening
- Full career lens: trend forecasting, CV analysis engine (post-hackathon).
  Basic career signals (HN Who's Hiring + Arbeitnow) ARE in MVP.
