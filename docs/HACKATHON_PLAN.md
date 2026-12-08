# Hackathon Plan — 2 Days, Defence Focused

## Constraints
- Chromebook — browser only, GCP Cloud Shell as IDE
- Free unlimited GCP access for 2 days
- Defence-focused hackathon — MVP must be defensive
- GitHub issues as work bus — Claude from T3, operator from Cloud Shell,
  other devs pick issues

## Strategy
Build reusable engine + defence MVP lens at hackathon. Port to homelab after.
Add career/financial/social lenses post-hackathon via harness dispatch.

## Day 1 — Foundation

### Morning (4h)
1. **Event schema** — Pydantic models for unified events, clusters, triangulation
2. **Pub/Sub event bus** — GCP Pub/Sub topic + subscription setup
3. **4 source adapters** (one per category):
   - Cyber: NVD/CVE feed
   - Government: CISA KEV + advisories
   - Info/Geopolitical: GDELT
   - Social: HackerNews

### Afternoon (4h)
4. **BigQuery event store** — schema, insert pipeline
5. **STIX/TAXII adapter** — OTX + ThreatFox ingestion via STIX 2.1
6. **Basic enrichment** — Vertex AI for NER + classification
7. **ATT&CK + DISARM mapping** — framework classifier

## Day 2 — Intelligence + Demo

### Morning (4h)
8. **Correlation engine** — entity matching, temporal clustering
9. **Triangulation scorer** — confidence formula, source grading
10. **Grabo I&W catalog** — JSON indicator definitions + threshold logic
11. **D3FEND countermeasure mapper** — ATT&CK technique → D3FEND defence

### Afternoon (4h)
12. **Dashboard** — Streamlit with map view, cluster sidebar, countermeasures
13. **PMESII-PT dimensional scoring** — per-cluster environment analysis
14. **Demo data** — replay historical hybrid event (healthcare campaign)
15. **Polish + deploy** — Cloud Run, public URL for judges

## Demo Script
1. Show map with live event markers across domains
2. Select healthcare cluster — show dual-framework mapping
3. Show triangulation confidence building as sources corroborate
4. Show Grabo I&W warning level escalating
5. Show PMESII-PT dimensional analysis
6. Show auto-generated countermeasures (cyber + info ops + active defence)
7. Pitch: "Defenders see validated hybrid threats, not raw feeds"

## Post-Hackathon Roadmap

### Week 1
- Port to Docker Compose for homelab
- Swap BigQuery → Postgres + TimescaleDB
- Swap Vertex AI → local model or Claude API

### Week 2
- Career lens: ABS/BLS job data, job board adapters
- Financial lens: FRED, SEC EDGAR correlation

### Week 3-4
- Full I&W predictive engine
- More source adapters (URLhaus, CrowdSec, GreyNoise, Shadowserver)
- ATLAS overlay for AI threats
- ENGAGE active defence recommendations
- STIX export (publish clusters for other tools)

### Month 2+
- PESTLE lens for business risk
- CV optimizer (skills vs market demand)
- Conference talk / blog post
- Community contributions
