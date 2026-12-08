# Directory Structure

```
threat-horizon/
├── engine/
│   ├── __init__.py
│   ├── schema/
│   │   ├── __init__.py
│   │   ├── event.py          # UnifiedEvent, RawEvent, EventMetadata
│   │   ├── cluster.py        # ThreatCluster, ClusterMembership
│   │   ├── triangulation.py  # TriangulationScore, SourceGrade
│   │   ├── warning.py        # GraboWarning, WarningLevel, Indicator
│   │   └── framework.py      # ATTACKMapping, DISARMMapping, D3FENDCounter
│   │   ├── relevance.py      # PersonalRelevance scorer
│   ├── adapters/
│   │   ├── __init__.py
│   │   ├── base.py           # BaseAdapter(fetch, normalise, grade, budget)
│   │   ├── registry.py       # Auto-discovery: scan adapters/*/*.py at startup
│   │   ├── cyber/
│   │   │   └── nvd.py        # NVD/CVE JSON feed
│   │   ├── government/
│   │   │   ├── cisa_kev.py   # CISA Known Exploited Vulnerabilities
│   │   │   └── cert_rss.py   # Multi-country CERT RSS (CISA, NCSC, ACSC, ANSSI, BSI)
│   │   ├── geopolitical/
│   │   │   └── gdelt_events.py  # GDELT Events (Goldstein, CAMEO codes)
│   │   ├── info_ops/
│   │   │   └── gdelt_gkg.py     # GDELT GKG (themes, tone, entities)
│   │   └── social/
│   │       └── hackernews.py  # HackerNews API
│   ├── bus/
│   │   ├── __init__.py
│   │   ├── base.py           # EventBus ABC
│   │   ├── pubsub.py         # GCP Pub/Sub implementation
│   │   └── redis.py          # Redis Streams implementation (post-hackathon)
│   ├── store/
│   │   ├── __init__.py
│   │   ├── base.py           # EventStore ABC
│   │   ├── bigquery.py       # BigQuery implementation
│   │   └── postgres.py       # Postgres+TimescaleDB (post-hackathon)
│   ├── enrichment/
│   │   ├── __init__.py
│   │   ├── ner.py            # Named Entity Recognition
│   │   ├── classifier.py     # Event type + domain classification
│   │   └── framework_mapper.py # ATT&CK + DISARM technique mapping
│   ├── correlation/
│   │   ├── __init__.py
│   │   └── engine.py         # Entity matching, temporal clustering
│   ├── triangulation/
│   │   ├── __init__.py
│   │   └── scorer.py         # Multi-source confidence scoring
│   └── iw/
│       ├── __init__.py
│       ├── engine.py          # I&W threshold evaluation
│       └── indicators.py      # Grabo indicator definitions + domain mapping
├── api/
│   ├── __init__.py
│   ├── main.py               # FastAPI app
│   └── routes/
│       ├── events.py
│       ├── clusters.py
│       ├── warnings.py
│       └── frameworks.py
├── dashboard/
│   ├── app.py                # Streamlit entry point
│   ├── pages/
│   │   ├── map_view.py
│   │   ├── cluster_detail.py
│   │   └── iw_panel.py
│   └── components/
│       ├── map.py
│       ├── countermeasures.py
│       └── triangulation.py
├── data/
│   ├── frameworks/
│   │   ├── attack.json       # ATT&CK techniques (from STIX bundle)
│   │   ├── disarm.json       # DISARM Red framework
│   │   ├── d3fend.json       # D3FEND knowledge graph
│   │   └── mapping.json      # ATT&CK → D3FEND countermeasure map
│   └── indicators/
│       ├── grabo_iw.json     # 123 Grabo indicators with domain mapping
│       └── pmesii_pt.json    # PMESII-PT dimensions (stretch)
├── deploy/
│   ├── gcp/
│   │   ├── cloudbuild.yaml
│   │   ├── Dockerfile
│   │   └── terraform/        # Pub/Sub, BigQuery, Cloud Run, Scheduler
│   └── docker/
│       ├── docker-compose.yml
│       └── Dockerfile
├── tests/
│   ├── conftest.py
│   ├── test_schema/
│   ├── test_adapters/
│   ├── test_enrichment/
│   ├── test_correlation/
│   ├── test_triangulation/
│   ├── test_iw/
│   └── fixtures/
│       └── healthcare_campaign.json  # Demo replay data
├── lenses/                    # Post-hackathon
│   ├── threat/               # Hackathon MVP lens
│   ├── career/
│   ├── financial/
│   └── social/
├── pyproject.toml
└── docs/
    └── bmad/
```
