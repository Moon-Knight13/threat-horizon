# Product Requirements Document — Threat Horizon

**Version:** 2.0
**Date:** 2026-12-07
**Status:** Approved (hackathon MVP scope, 3× adversarial + rubric validated)

## Vision

Multi-domain intelligence aggregation with tight lineage. Every output traces
back through: source → event → enrichment → cluster → triangulation → I&W →
countermeasure. No black boxes. Every confidence score, every warning level,
every countermeasure recommendation shows WHERE it came from and WHY.

Serves two needs:
1. **Cyber + info ops community:** Aggregated, accurate I&W for emerging threats
   with counter-tactics to inform business or defence decisions. No tool does
   this across domains with source lineage.
2. **Personal intelligence:** Career steering, homelab security, trend detection.
   The operator uses what they build.

This is a portfolio project kept and maintained, not a hackathon throwaway.
Hackathon speed-runs the engine. Homelab runs the product.

## Primary Use Cases (ranked)

1. **Cyber + Info Ops intelligence** — aggregated multi-domain I&W with
   countermeasures. Tight source lineage. What the community needs.
2. **Personal intelligence** — career steering, homelab CVE monitoring,
   risk-informed life decisions. The operator uses what they build.
3. **Portfolio project** — maintained, live, demonstrating capability. Three
   spaces show range. Live homelab instance shows authenticity.

## What This Is NOT

Threat Horizon is NOT a SIEM. It does not ingest internal logs, monitor
endpoints, or alert on network activity. That's Splunk/Elastic/Wazuh.

Threat Horizon is an **external intelligence aggregator** — it watches what's
happening OUTSIDE and informs decisions INSIDE. It enriches SIEMs via STIX 2.1
export. The SIEM is the internal eye. Threat Horizon is the external eye.

## Target Users

- **Primary:** The operator (you). Personal decision-making tool.
- **Hackathon:** Defence-focused judges (demo skin over same engine)
- **If business interest:** SOC analysts, intelligence analysts who need external
  multi-domain intelligence to complement their internal SIEM

## Hackathon MVP Scope (2 days)

### Core Pipeline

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

### Source Adapters (MVP)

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

### Framework Mapping (MVP)

| Framework | Use | Data Source |
|-----------|-----|-------------|
| MITRE ATT&CK | Technique classification for cyber events | Static JSON (STIX bundle) |
| DISARM Red | Technique classification for info ops events | Static JSON |
| D3FEND | Auto-countermeasure generation from ATT&CK techniques | JSON knowledge graph |

### Stretch Goals (hackathon, if time)

- PMESII-PT dimensional scoring per cluster
- DISARM Blue countermeasures alongside D3FEND
- Sentiment agreement in triangulation formula
- ENGAGE active defence recommendations

### Data Policy

All sources must pass three gates before ingestion:
1. **Free and open source** — no paid feeds
2. **No account required** — no API key signup, no registration hoops
3. **No UK GDPR / legal risk** — no personal data processing, no scraping

All adapters connect to real live feeds. Pre-baked fixtures for unit tests only.

### UK GDPR Compliance by Design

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

### Non-Goals (hackathon)

- Person-search or identity resolution (legal/ethical hard constraint)
- Full article text ingestion (copyright — headlines + URLs only)
- Financial predictions or advice (factual data only)
- Real-time streaming (batch polling sufficient)
- Multi-tenant auth
- Production security hardening
- Full career lens: trend forecasting, CV analysis engine (post-hackathon).
  Basic career signals (HN Who's Hiring + Arbeitnow) ARE in MVP.

## Longitudinal Intelligence

Threat Horizon tracks intelligence over time, not just snapshots.

### Narrative Tracking (User Feature)

The user selects narratives to track from a list. The tool suggests the most
impactful ones. Over time, the user sees how the narrative evolves across
multi-domain open-source indicators — and whether counter-tactics they apply
actually shift the narrative.

**Suggestion ranking:**
```
impact = contradiction_importance × domain_count × iw_active_count × log2(1 + article_volume)
```
Top 3-5 narratives suggested with reason. User pins ones they care about.

**What a tracked narrative shows over time:**
- GDELT tone evolution (cooperation ↔ conflict shift)
- CAMEO code stream (what percentage cooperation vs conflict vs verbal)
- Contradiction score trend (is it growing? stabilising? resolving?)
- Article volume trend (amplifying or fading?)
- I&W indicators firing count trend
- Domain spread (is it staying in one domain or crossing into others?)
- Countermeasures applied + their measured effect

**The engagement loop:**
1. Tool suggests: "Track Iran — contradiction 0.93, 3 domains, rising volume"
2. User pins Iran narrative
3. Dashboard shows daily evolution: tone, CAMEO stream, contradiction, volume
4. User applies countermeasure (e.g. DISARM Blue C00117 pre-bunk)
5. Timeline shows: did the narrative shift? Did contradiction decrease?
   Did cooperation CAMEO codes increase? Did volume drop?
6. If countermeasure worked: confidence in approach grows
7. If not: escalate, try different tactic, or flag for deeper investigation

**Value:** Gives the user understanding of multi-domain narratives from free
open-source data. Not just "what's happening now" but "how is it changing,
and can I influence it?" This is the tool you check daily, not monthly.

### I&W Timeline
Warning levels per domain stored every correlation cycle. Enables:
escalation/de-escalation trend analysis, historical pattern recognition,
"when did Cyber domain last reach HIGH?"

### Countermeasure Effectiveness
Feedback loop: suggest → user marks "applied" → track post-application I&W
levels + cluster confidence decay + narrative tone shift. After 7 days,
measure: did warning level drop? Did contradiction decrease? Did new events
stop? Did narrative tone shift toward resolution?

**MoSCoW:**
- Store snapshots from Day 1: MUST (one row per cycle, cheap, irreplaceable)
- Narrative suggestion ranking: SHOULD (needs ~1 week of data to rank)
- Pin/track UI: SHOULD (simple button, but needs data to show evolution)
- Timeline display with charts: COULD (meaningful after ~2 weeks)
- Effectiveness measurement: Phase 2 (needs ~4 weeks of tracked data)
Historical data not captured is gone forever.

## Source Lineage (Core Principle)

Every output traces its full chain:

```
Source feed (NVD, GDELT, CERT...)
  → Adapter (fetch + normalise + grade + freshness)
    → Enrichment (entities extracted, framework mapped)
      → Event Store (persisted with full provenance)
        → Correlation (which entities matched, which window)
          → Triangulation (which sources, what weights, what grade)
            → I&W (which indicators, what thresholds, what fired)
              → Countermeasure (which framework, which technique → which defence)
                → Personal Relevance (which profile fields matched)
```

No step hides its inputs. A user viewing a countermeasure recommendation
can click back through: which I&W indicator → which cluster → which events →
which sources → which adapters. This lineage is what the cyber/info ops
community lacks in existing tools.

Dashboard shows lineage: cluster detail view lists every event with source,
grade, freshness, and the entities that caused correlation. Triangulation
breakdown shows each factor. I&W shows which indicators fired and from which
cluster data.

## Contradiction Detection (Key Differentiator)

Contradiction = same entity, opposing signals across sources. Computable:

- **Goldstein polarity:** GDELT event with positive Goldstein score (cooperation)
  concurrent with negative Goldstein event (conflict) for same entity/country
- **Sentiment divergence:** Source A positive tone, Source B negative on same
  topic (measurable from GDELT tone scores only — HN adapter captures metadata,
  not comment text. HN vote count is engagement, not polarity — weak sentiment
  proxy at best. Primary sentiment source is GDELT tone scores.)
- **Factual disagreement:** KEV says "actively exploited" but another source says
  "patched/resolved" for same CVE
- **CAMEO code mismatch:** GDELT CAMEO event codes classify cooperation (01-05)
  vs conflict (13-20) natively. Same actor with cooperation + conflict codes in
  same time window = contradiction. No NLP needed — CAMEO codes are structured.

Score: `contradiction = count(opposing_signal_pairs) / count(total_signal_pairs)`
where opposing = same entity with Goldstein/sentiment polarity flip, or factual
disagreement in structured fields. Guard: if `total_signal_pairs == 0`,
`contradiction_ratio = 0.0` (no division). Minimum 2 opposing pairs required to
register (a single disagreement is noise). Ratio alone insufficient for
importance — absolute count matters: 100/100 opposing is more significant than
2/2. Final formula: `importance = contradiction_ratio * log2(1 + opposing_count)`.
When `opposing_count == 0`, `log2(1) = 0`, importance = 0 — intended behaviour.

Contradiction detection operates on **structured fields only** (CVE-IDs, CAMEO
codes, Goldstein scores, KEV status). Free-text narrative contradictions require
NLP (SHOULD tier with Vertex AI). MVP contradiction is field-based.

High contradiction + high confidence = most valuable signal. It means something
complex is happening that simple aggregation would miss.

## Personal Relevance Engine

User profile stored locally (`~/.threat-horizon/profile.yaml`). Never committed,
never sent externally. Contains: sectors, skills, technologies, homelab stack,
location.

A `profile.yaml.example` ships in the repo. First-run: if no profile exists,
personal relevance returns None gracefully and dashboard shows "Set up your
profile to see personal relevance" prompt. No crash, no empty data.

**Scoring algorithm:**
1. **Entity overlap:** `cluster.entities ∩ profile.sectors` + `cluster.entities ∩ profile.technologies`.
   Guard: if `profile.sectors` is empty, skip sector overlap and add "profile incomplete — add sectors" to action_items.
2. **CVE match:** If cluster contains CVE, check affected products (CPE) against `profile.homelab` + `profile.technologies`.
   Guard: if CVE has no CPE/product data (common for new CVEs), set `homelab_risk = "CVE product data unavailable — check manually"`.
3. **Career signal:** Classify Arbeitnow job postings by sector (from tags/title),
   aggregate counts per sector over time. Match cluster sectors against demand
   trend. HN "Who's Hiring" parsed monthly for company + role + skills mentions.
   Rising demand for profile.skills = opportunity signal.
   Guard: if previous period count = 0, emit "new_demand" (not percentage). Require
   minimum sample size ≥20 postings in sector before computing trend percentage.
   Below minimum: emit "insufficient data" not a percentage.
4. **GDELT trend:** Article volume for cluster sector over past 7 days vs 30-day
   average. Spike = signal. **Cold-start:** No baseline until ~30 days of data
   accumulated. First month uses absolute volume thresholds instead of relative.
   Guard: if `volume_30d == 0`, emit "no_coverage" — do not compute ratio.
5. **Action generation:** Template-based: CVE match → "patch X", skill demand rise → "add Y to CV".
   Sector decline: if declining sector is in `profile.sectors`, emit "your sector declining — diversify skills" (not generic "avoid targeting").
   If declining sector is NOT in profile, emit "sector X declining — monitor if relevant".

No ML. Just set intersection + trend comparison. Works with MVP data sources.

## I&W Indicator Strategy

Full 123 Grabo indicator catalog in `data/indicators/grabo_iw.json`.
Each indicator marked observable/partially/latent based on available sources.

- **Observable (~35):** MVP sources can detect. Engine evaluates these.
- **Partially observable (~25):** Some signal available. Lower confidence.
- **Latent (~63):** Defined but dormant. Auto-activate when matching source added.

Catalog is data (JSON), not code. Adding a source post-hackathon activates
latent indicators with zero engine changes.

Catalog versioned: `version` field in JSON root. Threshold changes trigger
re-evaluation of active clusters. No migration needed — engine reads latest
catalog on each cycle. ATT&CK/DISARM/D3FEND framework files refreshed manually
on quarterly cadence (ATT&CK releases quarterly, others less frequently).

## MoSCoW Prioritization

### MUST (~30h solo, ~20h with Claude agents parallelising adapters)
Schema, bus, store, **8 adapters** (NVD, KEV, GDELT Events, GDELT GKG, HN,
HN "Who's Hiring", Arbeitnow, Gov CERT RSS ×5), keyword entity extraction,
correlation, triangulation, I&W engine, personal relevance, contradiction
detection, FastAPI, Streamlit (three-space), Cloud Run deploy.

Enrichment uses keyword extraction (regex + static lists). Works without
Vertex AI. Correlation operates on structured fields from adapters + keywords.

Tight for 2-day hackathon (16h available). Claude agents run adapters in
parallel. Adapters follow BaseAdapter pattern — once first adapter works,
remaining are mechanical.

Dashboard scope in MUST: **Personal space polished** (primary use case).
Business + Defence spaces skeletal (layout + data binding, not polished).
Full three-space polish is SHOULD.

### SHOULD (Team adds, ~15h)
Vertex AI NER (improves entity extraction), ATT&CK semantic mapping, D3FEND
countermeasure generation, countermeasure dashboard cards, GBP impact estimates.

### COULD (If ahead, ~8.5h)
DISARM Red/Blue mapping, full I&W indicator detail, PMESII-PT, sentiment in
triangulation, adversary cost estimation, attribution panel.

### WON'T (Post-hackathon, architected for now)
Career lens (full), financial lens, CV analysis, Docker homelab, Palantir
Foundry, investigation tool handoff, MCP server.

## Post-Hackathon Roadmap

All sources must pass three gates (free, no account, no legal risk).

### Phase 1: Homelab Port (ordered by dependency, not calendar)
- Docker Compose deployment
- BigQuery to Postgres + TimescaleDB
- Vertex AI to spaCy + HuggingFace + local models
- Redis Streams replacing Pub/Sub
- Cloudflare tunnel setup for live demo

### Phase 2: Source Expansion (+7 sources)
- UCDP conflict events (academic, free, no account)
- OFAC SDN sanctions list (US Treasury, free download)
- UK Sanctions list (OGL license, free download)
- SEC EDGAR 10-K/8-K parser (free API, no key, User-Agent only)
- CrisisWatch monthly reports (ICG, public)
- Bluesky firehose (public, no account for read — requires real-time filtering
  of high-volume websocket stream; significant engineering, not a simple adapter)
- STIX/TAXII adapter for keyless feeds (pattern ready from MVP)

### Phase 3: Career Lens + Financial
- FRED economic data (free key, email-only registration — only exception)
- Career I&W indicators activated (latent → observable with new sources)
- CV analysis engine (your skills vs market demand from SEC + FRED signals)
- Trend forecasting (needs accumulated historical data)
- Financial lens: SEC EDGAR + OFAC + UK Sanctions correlation

### Phase 4: Full Platform
- Full career optimizer (skills gap, sector rotation)
- Investigation tool handoff (separate repo, STIX 2.1 protocol)
- ATLAS overlay, ENGAGE recommendations
- Prefect orchestration
- Production hardening + Cloudflare security
- Palantir Foundry integration (scoped engagement, Parquet/Iceberg export)
- Private repo: production configs, threshold tuning, deployment automation

## Success Metrics

Measurable targets defined in `docs/bmad/TESTING.md` § Measurable Targets.
Key metrics:

| Metric | Target |
|--------|--------|
| Adapters returning live data | 8/8 |
| Schema validation rate | 100% (zero Pydantic errors) |
| Clusters formed from live data | ≥1 |
| Triangulation score range | 0.0-1.0, no NaN/Inf |
| I&W indicators evaluating | ≥30/35 observable |
| API response time | <500ms |
| Dashboard first paint | <3s |
| Zero PII in store | Verified by data quality tests |

Counter-metrics: False cluster rate (entities matched incorrectly), I&W false
positive rate (indicators firing on noise). Not measurable until real data
accumulates. Track post-hackathon.

## Related Documents

- **Architecture:** `docs/bmad/ARCHITECTURE.md` — schema models (§1), data flow (§8a),
  adapter interface (§5), three-space dashboard (§9), pub/sub isolation, error handling
- **Testing:** `docs/bmad/TESTING.md` — BDD/TDD scenarios, acceptance criteria per FR,
  measurable targets, CI pipeline, GDPR compliance tests
- **Research:** `docs/bmad/RESEARCH.md` — open-source landscape, patterns adopted,
  source audit (three gates)

## Demo Win Condition

Judge sees:
1. Map with multi-domain event markers from LIVE sources
2. Selects cluster — framework tags + triangulation confidence
3. I&W warning levels escalating across domains
4. Personal relevance: "What this means for YOU"
5. If SHOULD features: auto-generated countermeasures

Pitch: "Aggregated open-source intelligence, personally relevant."

## Development Workflow

- **Work bus:** GitHub Issues (epics + stories)
- **Build environment:** GCP Cloud Shell (Chromebook constraint)
- **AI tooling:** Gemini on GCP (SHOULD: Vertex AI NER enrichment)
- **Code review:** Claude from T3 reviews PRs
- **Deploy:** Cloud Run for public demo URL
- **Team:** 1-3 developers picking issues from board

## Three Spaces — Same Engine

Threat Horizon serves three audiences from one engine. Each space presents the
same correlated, triangulated, I&W-scored intelligence through a different lens.

### Personal Space
For the operator. Career intelligence (CV steering, skills demand, sector health,
job hunt optimization), personal OPSEC risk, homelab security, life decisions
informed by aggregated OSINT data.

### Business Space
For a business client. Multi-domain risk intelligence, I&W warnings,
countermeasures and counter-tactics, actionable business intelligence. Deployed
on GCP or VPS.

### Defence Space
For defence / government. Multi-domain threat landscape, I&W strategic warning,
attribution, counter-tactics (D3FEND + DISARM Blue + ENGAGE). Deployed on GCP
or VPS. Palantir Foundry integration available as scoped engagement.

## Portfolio Strategy

The tool IS the portfolio piece. Three-layer demo:

1. **"Here's what I can do"** — built a multi-domain intelligence engine with
   triangulation, I&W prediction, contradiction detection, and framework mapping.
2. **"Here's what I use it for"** — protecting myself, my systems, and guiding
   career decisions. Personal instance is LIVE on homelab behind Cloudflare
   tunnel. Real data. Real-time. Not a mockup.
3. **"If you want this, you need me"** — proven on GCP (hackathon), VPS
   deployment (business), Foundry integration capability (defence). Commercial
   deployment model documented separately.

The personal homelab instance IS the live demo. Publicly accessible behind
Cloudflare tunnel. Judges, recruiters, and potential clients see a working
product, not slides. Security hardening deferred but on roadmap.

## Commercial Model

Commercial deployment model, pricing, and repo strategy documented separately
(not in public repo).

## Strategy

**Hackathon = speed-run.** Burn free GCP credits for dev velocity. Fallback if
GCP unavailable: Docker Compose on local machine or VPS. Same code, different
deploy target. 2h to pivot.

**Homelab = live demo.** Personal instance behind Cloudflare tunnel. Real data.
Always running. "Here's what I built. It's live right now."

**Business = deployment engagement.** Deploy, configure, tune on client
infrastructure.

**Defence = scoped integration.** GCP or VPS deployment standard. Foundry
integration available as dedicated engagement.

## Deployment Targets

| Environment | Purpose | Stack |
|-------------|---------|-------|
| GCP | Speed-run dev/test, hackathon demo, burn credits | Cloud Functions, Pub/Sub, BigQuery, Vertex AI, Cloud Run |
| Homelab / Oracle VPS / Hetzner VPS | Primary production (personal) | Docker Compose, Redis Streams, Postgres+TimescaleDB, local models |
| GCP / VPS | Business opportunity (if demand) | Same stack, scaled |
| Palantir Foundry | Scoped integration engagement | Parquet/Iceberg export + custom Data Connection plugin |

Architecture must be cloud-agnostic. Docker Compose is production target, not
afterthought. Palantir Foundry integration via Parquet/Iceberg export + custom
Data Connection plugin (scoped engagement).

## Functional Requirements

Acceptance criteria for each FR are defined in `docs/bmad/TESTING.md` as BDD
scenarios. FR numbers are stable IDs; stories reference them.

### Core Engine
- **FR-01** Schema: UnifiedEvent validates all required fields via Pydantic v2. No ValidationError in pipeline.
- **FR-02** Bus: Events publish to Pub/Sub topic and are received by all subscribers within 5s.
- **FR-03** Store: Events persist to BigQuery. Query returns inserted event by ID.
- **FR-04** Enrichment (MUST): Keyword extraction produces entities for every event. Entity types: CVE IDs (regex `CVE-\d{4}-\d{4,}`), org names (static list ~200 from NVD/KEV structured fields), country codes (ISO 3166-1 from GDELT), sector keywords (static list ~30: healthcare, energy, finance, etc.).
- **FR-05** Enrichment (SHOULD): Vertex AI NER extracts entities not captured by keyword extraction. Improves recall, not required for MVP.

### Adapters
- **FR-10** Each adapter implements BaseAdapter (fetch + normalise + grade + budget).
- **FR-11** NVD: Fetches CVEs modified in last poll interval. Returns valid UnifiedEvents with CVE ID in entities.
- **FR-12** CISA KEV: Fetches current catalog. Returns events with kev_listed=True.
- **FR-13** GDELT Events: Fetches recent events. Returns events with Goldstein score + CAMEO codes + country code.
- **FR-14** GDELT GKG: Fetches recent GKG records. Returns events with themes + tone score. Summary ≤500 chars. No article text.
- **FR-15** HackerNews: Fetches top/new stories. Returns events with title + score + URL. No user profile data.
- **FR-16** HN "Who's Hiring": Parses monthly hiring thread. Extracts company + role + skills mentions. Cached, re-parsed on new month.
- **FR-17** Arbeitnow: Fetches job postings via REST API. Returns events with title + skills tags + sector. Endpoint verified before committing.
- **FR-18** Gov CERT RSS: Fetches from each of 5 CERT feeds independently (CISA, NCSC, ACSC, ANSSI, BSI). Each feed fails independently — one feed outage does not suppress others. Returns advisory events with source country identifier.

### Intelligence
- **FR-20** Correlation: Groups events sharing ≥1 entity within 72h window (exclusive: `< 72h`) into clusters. Entity overlap = `shared / min(len(a), len(b))`, threshold ≥0.3. Guard: single-entity events have overlap 0.0 or 1.0 only — require ≥2 entities on at least one side for ratio to be meaningful, else use exact-match (shared ≥1).
- **FR-21** Triangulation: Scores each cluster 0.0-1.0. No NaN/Inf. Weights: source_independence=0.35, domain_spread=0.30, temporal_coherence=0.25, contradiction_bonus=0.10. Grade weights: A=1.0, B=0.7, C=0.4. These are initial defaults; tune on real data. Note: all-C-grade clusters max confidence ~0.4 by design — social-only signals should not reach HIGH without corroboration.
- **FR-22** Contradiction: Detects opposing signals for same entity. Minimum 2 opposing pairs to score >0. Ratio-based with minimum-pair threshold (≥2 pairs required; a single disagreement is noise, not contradiction).
- **FR-23** I&W Engine: Evaluates observable indicators (~35) per cluster. Produces domain warning levels (ROUTINE/ELEVATED/HIGH/CRITICAL). Cross-domain escalation at 3+ domains ELEVATED+. Default thresholds defined in `data/indicators/grabo_iw.json` — these are initial values, tunable. Load catalog once at cycle start; hold reference for full evaluation cycle (no mid-cycle reload). If indicator decayed but cluster receives new matching event, re-fire indicator and reset decay timer.
- **FR-24** Personal Relevance: Scores clusters against profile.yaml. Entity overlap ≥1 match = relevant. Skill demand change >15% over 30-day baseline = career signal (minimum sample ≥20 postings). CVE product match against homelab list = homelab_risk (guard: no CPE = "check manually"). Returns None gracefully if no profile exists.

### Dashboard
- **FR-30** Map view: Renders event markers coloured by domain. Loads in <3s.
- **FR-31** Cluster list: Shows active clusters ranked by relevance (Personal space) or confidence (default). Displays triangulation score per cluster.
- **FR-32** I&W panel: Shows 6 domain warning levels + cross-domain escalation status.
- **FR-33** Personal space: Polished. Career signals, homelab CVEs, today's actions.
- **FR-34** Business + Defence spaces: Skeletal (layout + data binding). Polish is SHOULD.
- **FR-35** Countermeasure cards: SHOULD tier. D3FEND + DISARM Blue mapped from cluster frameworks.

### API
- **FR-40** FastAPI serves: GET /events, GET /clusters, GET /clusters/{id}, GET /warnings. All list endpoints paginated (limit/offset, default limit=50). Response <500ms for cluster list.
- **FR-41** GET /clusters/{id}/stix exports cluster as STIX 2.1 bundle (post-hackathon, architected now).

### Longitudinal
- **FR-45** I&W Snapshot: Store domain warning levels + firing indicators + cluster count every correlation cycle. One row per cycle. MUST.
- **FR-46** Narrative Suggestion: Rank clusters by `impact = contradiction × domains × iw_count × log2(1 + volume)`. Suggest top 3-5 to track with reason. SHOULD.
- **FR-47** Narrative Pin: User pins narrative from suggestion list or cluster list. Pinned narratives get per-cycle snapshots: tone, CAMEO codes, contradiction score, article volume, domain spread, I&W firing count. SHOULD.
- **FR-48** Countermeasure Action: Log suggested countermeasures with cluster_id + framework + timestamp. User marks "applied" via dashboard button. SHOULD.
- **FR-49** Effectiveness Measurement: For tracked narratives with applied countermeasures, compare 7-day pre/post: I&W level change, contradiction score change, tone shift, volume change. Display as "did it move?" indicator. Phase 2.

### Deploy
- **FR-50** Cloud Run deploy with public URL. Both API and dashboard accessible.
- **FR-51** All 8 adapters polling live data on deployed instance.

## Glossary

| Term | Definition |
|------|-----------|
| **Event** | A single normalised data point from a source (UnifiedEvent model) |
| **Cluster** | A group of correlated events sharing entities within a time window (ThreatCluster model) |
| **Indicator** | One of 123 Grabo I&W warning signals, each with threshold + decay + domain mapping |
| **Domain** | Intelligence domain: cyber, government, geopolitical, info ops, social, career, financial |
| **Space** | Dashboard view: Personal, Business, or Defence. Same data, different value metric. |
| **Source grade** | Quality rating (A/B/C) determining weight in triangulation |
| **Triangulation** | Multi-source confidence scoring of a cluster |
| **Contradiction** | Opposing signals for same entity across sources. High contradiction = complex situation. |
| **Observable** | An I&W indicator whose required data sources are connected and feeding data |
| **Latent** | An I&W indicator defined in catalog but with no matching data source connected |
| **Profile** | Local `~/.threat-horizon/profile.yaml` containing operator's sectors, skills, technologies |
| **Adapter** | A module implementing BaseAdapter that fetches from one data source and normalises to UnifiedEvent |
| **Freshness** | Staleness tracking: live (within poll interval), stale (>2× interval), fallback (source unreachable) |
| **Tracked Narrative** | A cluster/entity the user has pinned for longitudinal monitoring. Gets per-cycle snapshots. |
| **Narrative Impact** | Ranking formula: contradiction × domain_count × iw_count × log2(1 + volume). Drives suggestions. |
| **Effectiveness** | Pre/post comparison of I&W + tone + contradiction after a countermeasure is applied to a tracked narrative |

## Technical Constraints

- Python 3.11+
- Pydantic v2 for all models
- FastAPI for API layer
- pytest for tests
- Ruff for linting (pre-commit from template)
- MIT license
- All dependencies must be permissive licensed
- No ACLED data (bans AI/ML use)
- Events/topics only, never person-centric data

## Source Grading System

| Grade | Criteria | Examples |
|-------|----------|----------|
| A | Regulatory, government, authoritative standards | NVD, CISA KEV, NCSC, NIST |
| B | Algorithmic, curated, structured feeds | GDELT, Arbeitnow, UCDP |
| C | Crowd-sourced, social, unverified | HackerNews, Bluesky, Reddit |

Triangulation weights source grade. A-grade confirmation raises confidence more
than C-grade. Contradiction between A and C sources flags for review rather than
discarding either.
