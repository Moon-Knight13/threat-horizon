---
stepsCompleted: ["step-01-validate-prerequisites", "step-02-design-epics", "step-03-create-stories"]
inputDocuments:
  - docs/bmad/PRD/index.md
  - docs/bmad/ARCHITECTURE/index.md
---

# threat-horizon - Epic Breakdown

## Overview

This document provides the complete epic and story breakdown for threat-horizon, decomposing the requirements from the PRD and Architecture into implementable stories.

## Requirements Inventory

### Functional Requirements

FR-01: Schema — UnifiedEvent validates all required fields via Pydantic v2. No ValidationError in pipeline.
FR-02: Bus — Events publish to Pub/Sub topic and are received by all subscribers within 5s.
FR-03: Store — Events persist to BigQuery. Query returns inserted event by ID.
FR-04: Enrichment (MUST) — Keyword extraction produces entities for every event. Entity types: CVE IDs (regex), org names (static list ~200), country codes (ISO 3166-1), sector keywords (static list ~30).
FR-05: Enrichment (SHOULD) — Vertex AI NER extracts entities not captured by keyword extraction.
FR-10: Each adapter implements BaseAdapter (fetch + normalise + grade + budget).
FR-11: NVD adapter — Fetches CVEs modified in last poll interval. Returns valid UnifiedEvents with CVE ID in entities.
FR-12: CISA KEV adapter — Fetches current catalog. Returns events with kev_listed=True.
FR-13: GDELT Events adapter — Fetches recent events. Returns events with Goldstein score + CAMEO codes + country code.
FR-14: GDELT GKG adapter — Fetches recent GKG records. Returns events with themes + tone score. Summary ≤500 chars.
FR-15: HackerNews adapter — Fetches top/new stories. Returns events with title + score + URL. No user profile data.
FR-16: HN "Who's Hiring" adapter — Parses monthly hiring thread. Extracts company + role + skills. Cached, re-parsed on new month.
FR-17: Arbeitnow adapter — Fetches job postings via REST API. Returns events with title + skills tags + sector.
FR-18: Gov CERT RSS adapter — Fetches from 5 CERT feeds independently. Each feed fails independently.
FR-20: Correlation — Groups events sharing ≥1 entity within 72h window into clusters. Entity overlap threshold ≥0.3 with single-entity guard.
FR-21: Triangulation — Scores each cluster 0.0-1.0. Weights: independence=0.35, domain_spread=0.30, temporal=0.25, contradiction=0.10. Grade weights: A=1.0, B=0.7, C=0.4.
FR-22: Contradiction — Detects opposing signals for same entity. Minimum 2 opposing pairs. Importance = ratio × log2(1 + opposing_count).
FR-23: I&W Engine — Evaluates ~35 observable indicators per cluster. Produces domain warning levels. Cross-domain escalation at 3+ domains ELEVATED+.
FR-24: Personal Relevance — Scores clusters against profile.yaml. Entity overlap ≥1 = relevant. Career signal >15% demand change (min 20 sample). Returns None if no profile.
FR-30: Map view — Renders event markers coloured by domain. Loads in <3s.
FR-31: Cluster list — Active clusters ranked by relevance or confidence. Displays triangulation score.
FR-32: I&W panel — 6 domain warning levels + cross-domain escalation status.
FR-33: Personal space — Polished. Career signals, homelab CVEs, today's actions.
FR-34: Business + Defence spaces — Skeletal (layout + data binding).
FR-35: Countermeasure cards — SHOULD tier. D3FEND + DISARM Blue mapped from cluster frameworks.
FR-40: FastAPI — GET /events, /clusters, /clusters/{id}, /warnings. Paginated. Response <500ms.
FR-41: STIX export — GET /clusters/{id}/stix exports STIX 2.1 bundle. Post-hackathon, architected now.
FR-45: I&W Snapshot — Store domain warning levels + firing indicators every cycle. MUST.
FR-46: Narrative Suggestion — Rank clusters by impact formula. Suggest top 3-5 to track. SHOULD.
FR-47: Narrative Pin — User pins narrative. Per-cycle snapshots: tone, CAMEO, contradiction, volume. SHOULD.
FR-48: Countermeasure Action — Log suggested countermeasures. User marks "applied". SHOULD.
FR-49: Effectiveness Measurement — Compare 7-day pre/post for tracked narratives. Phase 2.
FR-50: Cloud Run deploy with public URL. API and dashboard accessible.
FR-51: All 8 adapters polling live data on deployed instance.

### NonFunctional Requirements

NFR-01: Python 3.11+ required.
NFR-02: Pydantic v2 for all models.
NFR-03: All dependencies must be permissive licensed (MIT/Apache/BSD).
NFR-04: No ACLED data (bans AI/ML use).
NFR-05: Events/topics only, never person-centric data.
NFR-06: UK GDPR compliance by design — no PII, no identity resolution, aggregation only.
NFR-07: Profile data (profile.yaml) stays local, never transmitted.
NFR-08: Headlines + URLs only, no full article text (copyright).
NFR-09: API response time <500ms for cluster list.
NFR-10: Dashboard first paint <3s.
NFR-11: 100% schema validation rate (zero Pydantic errors in pipeline).
NFR-12: All adapters return live data (8/8 on deployed instance).
NFR-13: Zero PII in store (verified by data quality tests).
NFR-14: TDD — tests written before implementation. pytest + pytest-bdd.
NFR-15: Ruff linting enforced via pre-commit.
NFR-16: mypy strict mode for type checking.

### Additional Requirements

- Adapter auto-discovery: registry scans adapters/*/*.py at startup, no manual import list.
- Pub/Sub isolation: bad data rejected at bus level, adapter failure isolated, volume spike contained.
- Staleness tracking: every event carries EventFreshness metadata. Dashboard shows green/yellow/red.
- Budget governors: per-adapter daily limits, rate limiting, self-throttle. Dashboard shows quota.
- Error handling: exponential backoff (429), retry once (5xx), skip cycle (timeout), Pydantic rejects malformed, deduplicate by (source, event_type, external_id).
- Cloud-agnostic ABCs: EventBus (Pub/Sub | Redis), EventStore (BigQuery | Postgres), Enricher (Vertex AI | spaCy).
- Intelligence pipeline inline: correlate → triangulate → I&W → relevance per cluster, not separate bus consumers.
- I&W catalog as data: JSON file, versioned, loaded once per cycle. Latent indicators auto-activate on new sources.
- Framework data files: ATT&CK, DISARM, D3FEND as static JSON. Quarterly manual refresh.
- GCP deployment: Cloud Functions per adapter, Cloud Scheduler, Pub/Sub, BigQuery, Cloud Run.
- Three-space dashboard routing: URL param ?space=personal|business|defence.
- Source compliance three gates: free, no account, no UK GDPR risk.
- Investigation tool handoff: STIX 2.1 export, separate repo, post-hackathon.

### UX Design Requirements

N/A — Streamlit dashboard. UI requirements covered by FR-30 to FR-35.

### FR Coverage Map

| FR | Epic | Description |
|---|---|---|
| FR-01 | 1 | Schema (UnifiedEvent Pydantic v2) |
| FR-02 | 1 | Event Bus (Pub/Sub | Redis) |
| FR-03 | 1 | Event Store (BigQuery | Postgres) |
| FR-04 | 1 | Keyword enrichment (regex + static lists) |
| FR-05 | 9 | Vertex AI NER (SHOULD) |
| FR-10 | 1 | BaseAdapter interface (fetch + normalise + grade + budget) |
| FR-11 | 3 | NVD adapter |
| FR-12 | 3 | CISA KEV adapter |
| FR-13 | 3 | GDELT Events adapter |
| FR-14 | 3 | GDELT GKG adapter |
| FR-15 | 3 | HackerNews adapter |
| FR-16 | 3 | HN Who's Hiring adapter |
| FR-17 | 3 | Arbeitnow adapter |
| FR-18 | 3 | Gov CERT RSS adapter (×5 feeds) |
| FR-20 | 4 | Correlation engine |
| FR-21 | 4 | Triangulation scorer |
| FR-22 | 4 | Contradiction detection |
| FR-23 | 5 | I&W engine (Grabo 123) |
| FR-24 | 6 | Personal relevance scorer |
| FR-30 | 8 | Map view |
| FR-31 | 8 | Cluster list |
| FR-32 | 8 | I&W panel |
| FR-33 | 8 | Personal space (polished) |
| FR-34 | 8 | Business + Defence spaces (skeletal) |
| FR-35 | 9 | Countermeasure cards (SHOULD) |
| FR-40 | 7 | FastAPI endpoints |
| FR-41 | 9 | STIX export (post-MVP) |
| FR-45 | 5 | I&W snapshots (store from day 1) |
| FR-46 | 9 | Narrative suggestion (SHOULD) |
| FR-47 | 9 | Narrative pin (SHOULD) |
| FR-48 | 9 | Countermeasure action log (SHOULD) |
| FR-49 | 9 | Effectiveness measurement (Phase 2) |
| FR-50 | 8 | Cloud Run deploy |
| FR-51 | 8 | Live adapters on deployed instance |

## Epic List

### Epic 1: Data Models & Event Pipeline
Operator can ingest normalised events into a validated pipeline with storage and entity extraction.
Foundation for all downstream processing — schema, bus, store, adapter interface, keyword enrichment.
**FRs covered:** FR-01, FR-02, FR-03, FR-04, FR-10
**Story notes:**
- Order: schema models first, then BaseAdapter interface, then bus (stubbable as in-memory list), then store, then enrichment
- Include deploy skeleton story: Cloud Run health check endpoint + GCP infra provisioning (Pub/Sub topic, BigQuery dataset) so deployment is incremental not big-bang
- Include realistic multi-domain test fixtures for downstream epic integration tests
- Schema freeze story at end — models validated through 3× adversarial review, lock interface

### Epic 2: Source Adapters
Operator receives live intelligence from all 6 domains via 8 independent data feeds.
Each adapter is an independent story — parallelisable by Gemini CLI with zero race conditions (separate files, separate directories).
**FRs covered:** FR-11, FR-12, FR-13, FR-14, FR-15, FR-16, FR-17, FR-18
**Story notes:**
- Order by complexity: NVD (FR-11) and CISA KEV (FR-12) first (simplest, best-documented APIs), GDELT Events/GKG second (complex CSV, 15-min lag), HackerNews third, career adapters (HN Hiring + Arbeitnow) last
- Each adapter story fully independent — Gemini CLI can claim any adapter issue and work it without blocking others
- All adapters depend only on BaseAdapter + schema from Epic 1
- Arbeitnow adapter (FR-17): first task is verify endpoint exists and returns expected schema. If endpoint dead, drop adapter and note in PR

### Epic 3: Intelligence Engine
Events are correlated into clusters, scored by triangulation confidence, and contradictions detected as signals.
**FRs covered:** FR-20, FR-21, FR-22
**Story notes:**
- Include test fixtures with realistic multi-source events (from Epic 1 fixtures) for integration testing without live adapters
- Correlation story first (forms clusters), then triangulation (scores them), then contradiction (detects opposing signals)

### Epic 4: Indicators & Warnings
Operator receives strategic warnings when threat patterns emerge across domains. I&W snapshots stored every cycle from day 1 (historical data irreplaceable).
**FRs covered:** FR-23, FR-45
**Story notes:**
- First story: create Grabo I&W indicator catalog (`data/indicators/grabo_iw.json`) — data file, not code. ~35 observable indicators defined with thresholds, weights, decay
- I&W snapshot storage from day 1 — historical data not captured is gone forever

### Epic 5: Personal Relevance
Operator sees intelligence filtered through personal context — career signals, homelab CVE risks, actionable items.
Produces relevance data consumed by dashboard (Epic 7).
**FRs covered:** FR-24
**Story notes:**
- Include "first-run experience" story: when data sparse (fresh system, <20 postings, no baseline), show what WILL appear with example data, not empty panels
- Graceful None return if no profile.yaml exists — dashboard shows "set up your profile" prompt
- profile.yaml.example pre-populated with realistic values for demo

### Epic 6: API Layer
Intelligence data accessible via paginated FastAPI endpoints for dashboard and external consumers.
**FRs covered:** FR-40

### Epic 7: Dashboard
Operator views intelligence through three-space Streamlit dashboard — map, clusters, I&W panel, personal space (polished), Business + Defence (skeletal).
**FRs covered:** FR-30, FR-31, FR-32, FR-33, FR-34
**Story notes:**
- Include fixture/mock mode: dashboard renders with sample data while waiting for real pipeline. Demo-able at any stage of development
- Personal space polished (FR-33) depends on relevance scorer (Epic 5) for data but can render with mock relevance data first

### Epic 8: Deploy & Go Live
Working deployed system with public URL. All 8 adapters polling live data. Portfolio-ready demo.
**FRs covered:** FR-50, FR-51
**Story notes:**
- GCP infra skeleton provisioned in Epic 1. This epic wires full deployment: all services, all adapters, scheduler triggers
- Incremental deploy: each adapter added as completed in Epic 2, not all-at-once

### Epic 9: Enhancements & Longitudinal
SHOULD/Phase 2 features: Vertex AI NER, countermeasure cards, narrative tracking and pinning, effectiveness measurement, STIX export.
**FRs covered:** FR-05, FR-35, FR-41, FR-46, FR-47, FR-48, FR-49

---

## Epic 1: Data Models & Event Pipeline

Foundation for all downstream processing — schema, bus, store, adapter interface, keyword enrichment.

### Story 1.1: Core Schema Models

As an operator,
I want all events normalised to a validated schema,
So that every downstream component works against one consistent data structure.

**Acceptance Criteria:**

**Given** a raw event dict with all required fields
**When** passed to `UnifiedEvent(**data)`
**Then** a valid UnifiedEvent instance is returned with all fields typed
**And** `SourceGrade`, `Domain`, `EventFreshness`, `Entity`, `GeoPoint`, `FrameworkMapping`, `EventMetadata` enums/models all validate

**Given** a raw event dict missing required fields
**When** passed to `UnifiedEvent(**data)`
**Then** Pydantic `ValidationError` is raised with field name in error message

**Given** any valid UnifiedEvent
**When** `.model_dump_json()` is called
**Then** output is valid JSON that round-trips back through `UnifiedEvent.model_validate_json()`

**FRs:** FR-01
**Context:** `docs/bmad/ARCHITECTURE/component-specifications.md` §1 Schema Models
**Files to create:**
- `threat_horizon/models/event.py` — UnifiedEvent, Entity, GeoPoint, EventFreshness, EventMetadata, FrameworkMapping
- `threat_horizon/models/cluster.py` — ThreatCluster, TriangulationScore, PersonalRelevance, GraboWarning, WarningLevel
- `threat_horizon/models/enums.py` — SourceGrade, Domain, WarningLevel enums
- `tests/unit/test_schema.py` — validation, round-trip, rejection tests

### Story 1.2: BaseAdapter Interface

As an operator,
I want a standard adapter interface with budget and error handling,
So that every data source follows the same contract and fails independently.

**Acceptance Criteria:**

**Given** a class inheriting `BaseAdapter`
**When** it implements `fetch()` and `normalise()` abstract methods
**Then** it can be instantiated with name, domain, grade, poll_interval, budget

**Given** an adapter with `budget.daily_limit=10` and `used_today=10`
**When** `budget.can_call()` is checked
**Then** it returns False and adapter skips cycle with log warning

**Given** an adapter whose `fetch()` raises `AdapterError`
**When** `run()` is called
**Then** error is logged, `_backoff()` is called, other adapters are unaffected

**FRs:** FR-10
**Context:** `docs/bmad/ARCHITECTURE/component-specifications.md` §5 Adapter Interface, §5b Error Handling
**Files to create:**
- `threat_horizon/adapters/base.py` — BaseAdapter ABC, AdapterBudget, AdapterError
- `tests/unit/test_base_adapter.py` — budget enforcement, error handling, backoff

### Story 1.3: Event Bus ABC & In-Memory Implementation

As an operator,
I want events published to a bus that any consumer can subscribe to,
So that adapters and consumers are decoupled and new sources can be added without downstream changes.

**Acceptance Criteria:**

**Given** an EventBus with one subscriber
**When** an adapter publishes a valid UnifiedEvent
**Then** subscriber receives the event within 5s

**Given** an EventBus with a Pydantic schema validator
**When** an invalid event dict is published
**Then** the event is rejected and logged, bus continues operating

**Given** an InMemoryEventBus (default for local dev)
**When** multiple events are published
**Then** all subscribers receive all events in order

**FRs:** FR-02
**Context:** `docs/bmad/ARCHITECTURE/pubsub-isolation-guarantees.md`
**Files to create:**
- `threat_horizon/engine/bus.py` — EventBus ABC, InMemoryEventBus
- `tests/unit/test_event_bus.py` — publish/subscribe, validation rejection, ordering

### Story 1.4: Event Store ABC & In-Memory Implementation

As an operator,
I want events persisted to a queryable store,
So that historical data is available for correlation, analysis, and audit.

**Acceptance Criteria:**

**Given** a valid UnifiedEvent
**When** `store.insert(event)` is called
**Then** event is persisted and `store.get_by_id(event.id)` returns it

**Given** an event store with 100 events across 3 domains
**When** `store.query(domain="cyber", limit=10)` is called
**Then** at most 10 cyber events are returned, ordered by timestamp descending

**Given** a duplicate event (same source, event_type, external_id)
**When** `store.insert(event)` is called
**Then** event is deduplicated — no duplicate in store

**FRs:** FR-03
**Context:** `docs/bmad/ARCHITECTURE/component-specifications.md` §6 GCP Services (BigQuery table structure)
**Files to create:**
- `threat_horizon/engine/store.py` — EventStore ABC, InMemoryEventStore
- `tests/unit/test_event_store.py` — insert, query, dedup, get_by_id

### Story 1.5: Keyword Enrichment Pipeline

As an operator,
I want every event enriched with extracted entities,
So that correlation can group events by shared CVEs, orgs, countries, and sectors.

**Acceptance Criteria:**

**Given** an event with text containing "CVE-2024-1234"
**When** keyword enrichment runs
**Then** entity with type="cve", value="CVE-2024-1234" is added to event.entities

**Given** an event from GDELT with country_code="US"
**When** keyword enrichment runs
**Then** entity with type="country", value="US" is added

**Given** an event with summary mentioning "Microsoft"
**When** keyword enrichment runs against org static list
**Then** entity with type="org", value="Microsoft" is added

**Given** an event with summary mentioning "healthcare"
**When** keyword enrichment runs against sector keyword list (~30)
**Then** entity with type="sector", value="healthcare" is added

**Given** an event with no matching keywords
**When** keyword enrichment runs
**Then** event passes through with empty enrichment additions (no crash)

**FRs:** FR-04
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-04, `docs/bmad/ARCHITECTURE/component-specifications.md` §7 Enrichment Pipeline (MUST tier)
**Files to create:**
- `threat_horizon/engine/enrichment/keywords.py` — CVE regex, org list, country codes, sector keywords
- `threat_horizon/engine/enrichment/pipeline.py` — enrich() function, chains extractors
- `data/frameworks/org_names.json` — static org list (~200)
- `data/frameworks/sector_keywords.json` — static sector list (~30)
- `tests/unit/test_keyword_enrichment.py` — CVE regex, org match, country, sector, empty input

### Story 1.6: Test Fixtures & Deploy Skeleton

As an operator,
I want realistic test data and a deployable health check endpoint,
So that downstream epics can integration-test without live adapters and deployment is incremental.

**Acceptance Criteria:**

**Given** test fixture files in `tests/fixtures/`
**When** loaded by any downstream test
**Then** fixtures contain ≥20 events across ≥4 domains with valid UnifiedEvent schema
**And** fixtures include events with overlapping entities (for correlation testing)
**And** fixtures include events with opposing Goldstein scores (for contradiction testing)

**Given** a Cloud Run container with the health endpoint
**When** GET /health is called
**Then** response is 200 with `{"status": "ok", "version": "0.1.0"}`

**FRs:** Supports all downstream FRs. FR-50 (skeleton).
**Context:** `docs/bmad/PRD/hackathon-mvp-scope-2-days.md` (data policy), `docs/bmad/ARCHITECTURE/deployment-targets.md`
**Files to create:**
- `tests/fixtures/events_cyber.json` — NVD + KEV events
- `tests/fixtures/events_geopolitical.json` — GDELT events with Goldstein/CAMEO
- `tests/fixtures/events_info_ops.json` — GKG events with tone scores
- `tests/fixtures/events_social.json` — HN events
- `tests/fixtures/events_career.json` — job posting events
- `tests/fixtures/events_government.json` — CERT advisory events
- `threat_horizon/api/health.py` — health check endpoint
- `tests/unit/test_fixtures_valid.py` — all fixtures pass UnifiedEvent validation

---

## Epic 2: Source Adapters

8 adapters across 6 domains. Each story is independent — parallelisable by Gemini CLI.

### Story 2.1: NVD/CVE Adapter

As an operator,
I want CVE data ingested from NVD,
So that I see newly disclosed and modified vulnerabilities in my intelligence picture.

**Acceptance Criteria:**

**Given** NVD API is reachable
**When** adapter polls with last_modified window
**Then** returns valid UnifiedEvents with domain="cyber", source_grade=A
**And** each event has entity type="cve" with CVE ID extracted

**Given** NVD returns 0 results
**When** adapter polls
**Then** logs "0 events" (not an error), returns empty list

**Given** NVD returns malformed JSON for one CVE
**When** adapter normalises
**Then** malformed event is dropped with log, valid events still published

**FRs:** FR-11
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-11, `docs/bmad/ARCHITECTURE/component-specifications.md` §5 Adapter Interface
**Files to create:**
- `threat_horizon/adapters/cyber/nvd.py` — NVDAdapter
- `tests/unit/test_nvd_adapter.py` — normalisation, empty response, malformed handling
- `tests/integration/test_nvd_live.py` — real API call (marked @pytest.mark.integration)

### Story 2.2: CISA KEV Adapter

As an operator,
I want known exploited vulnerabilities tracked,
So that actively exploited CVEs are flagged with higher urgency.

**Acceptance Criteria:**

**Given** CISA KEV catalog is reachable
**When** adapter fetches current catalog
**Then** returns valid UnifiedEvents with kev_listed=True in metadata
**And** domain="cyber", source_grade=A

**Given** a CVE appears in both NVD and KEV
**When** both adapters run
**Then** events share CVE entity, enabling correlation in Epic 3

**FRs:** FR-12
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-12
**Files to create:**
- `threat_horizon/adapters/cyber/kev.py` — CISAKEVAdapter
- `tests/unit/test_kev_adapter.py`
- `tests/integration/test_kev_live.py`

### Story 2.3: GDELT Events Adapter

As an operator,
I want geopolitical event data ingested,
So that I see cooperation/conflict patterns with structured CAMEO codes and Goldstein scores.

**Acceptance Criteria:**

**Given** GDELT Events feed is reachable
**When** adapter fetches recent events
**Then** returns valid UnifiedEvents with domain="geopolitical", source_grade=B
**And** each event has Goldstein score (float), CAMEO code (string), country code in entities

**Given** GDELT CSV has malformed rows
**When** adapter parses
**Then** malformed rows are skipped with log, valid rows normalised

**Given** GDELT returns events with known ~15min lag
**When** adapter creates EventFreshness
**Then** source_lag is set to timedelta(minutes=15)

**FRs:** FR-13
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-13, `docs/bmad/PRD/contradiction-detection-key-differentiator.md` (CAMEO codes)
**Files to create:**
- `threat_horizon/adapters/geopolitical/gdelt_events.py` — GDELTEventsAdapter
- `tests/unit/test_gdelt_events_adapter.py`
- `tests/integration/test_gdelt_events_live.py`

### Story 2.4: GDELT GKG Adapter

As an operator,
I want info ops themes and tone data ingested,
So that I see narrative-level intelligence with sentiment for contradiction detection.

**Acceptance Criteria:**

**Given** GDELT GKG feed is reachable
**When** adapter fetches recent records
**Then** returns valid UnifiedEvents with domain="info_ops", source_grade=B
**And** each event has themes list, tone score (float), summary ≤500 chars

**Given** a GKG record with article text
**When** adapter normalises
**Then** only themes + tone + summary are stored. No article text (copyright).

**FRs:** FR-14
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-14
**Files to create:**
- `threat_horizon/adapters/info_ops/gdelt_gkg.py` — GDELTGKGAdapter
- `tests/unit/test_gdelt_gkg_adapter.py`
- `tests/integration/test_gdelt_gkg_live.py`

### Story 2.5: HackerNews Adapter

As an operator,
I want tech community signals from HackerNews,
So that I see trending security and tech topics from social sources.

**Acceptance Criteria:**

**Given** HN Firebase API is reachable
**When** adapter fetches top/new stories
**Then** returns valid UnifiedEvents with domain="social", source_grade=C
**And** each event has title, score, URL. No user profile data (NFR-05).

**FRs:** FR-15
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-15
**Files to create:**
- `threat_horizon/adapters/social/hackernews.py` — HackerNewsAdapter
- `tests/unit/test_hackernews_adapter.py`
- `tests/integration/test_hackernews_live.py`

### Story 2.6: HN "Who's Hiring" Adapter

As an operator,
I want job market signals from monthly HN hiring threads,
So that I detect career demand trends for skills and sectors.

**Acceptance Criteria:**

**Given** current month's "Who's Hiring" thread exists
**When** adapter parses thread
**Then** returns UnifiedEvents with domain="career", source_grade=C
**And** each event has company, role, skills mentions extracted

**Given** current month's thread not found
**When** adapter runs
**Then** returns empty list (no crash), logs "thread not found"

**Given** thread was already parsed this month
**When** adapter runs again
**Then** returns cached results without re-fetching

**FRs:** FR-16
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-16
**Files to create:**
- `threat_horizon/adapters/career/hn_hiring.py` — HNHiringAdapter
- `tests/unit/test_hn_hiring_adapter.py`
- `tests/integration/test_hn_hiring_live.py`

### Story 2.7: Arbeitnow Adapter

As an operator,
I want job posting data from Arbeitnow,
So that I have structured career signals with skills tags and sectors.

**Acceptance Criteria:**

**Given** Arbeitnow REST API endpoint exists and returns expected schema
**When** adapter fetches job postings
**Then** returns valid UnifiedEvents with domain="career", source_grade=B
**And** each event has title, skills tags, sector

**Given** Arbeitnow endpoint is unreachable or returns unexpected schema
**When** adapter attempts fetch
**Then** logs error, returns empty list, does not crash pipeline
**And** PR notes endpoint status for team awareness

**FRs:** FR-17
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-17 ("verify endpoint before committing")
**Files to create:**
- `threat_horizon/adapters/career/arbeitnow.py` — ArbeitnowAdapter
- `tests/unit/test_arbeitnow_adapter.py`
- `tests/integration/test_arbeitnow_live.py`
**Note:** First task — verify endpoint exists. If dead, mark story blocked and move on.

### Story 2.8: Gov CERT RSS Adapter

As an operator,
I want government security advisories from 5 national CERTs,
So that I see authoritative threat warnings from CISA, NCSC, ACSC, ANSSI, BSI.

**Acceptance Criteria:**

**Given** 5 CERT RSS feeds configured (CISA, NCSC, ACSC, ANSSI, BSI)
**When** adapter fetches from all 5
**Then** each feed produces independent UnifiedEvents with domain="government", source_grade=A
**And** each event has source country identifier in entities

**Given** one CERT feed is down (e.g. ANSSI returns 503)
**When** adapter fetches all 5
**Then** other 4 feeds return normally, failed feed logged, no crash

**Given** a CERT feed returns 0 new advisories
**When** adapter fetches
**Then** logs "0 events" for that feed (not an error)

**FRs:** FR-18
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-18
**Files to create:**
- `threat_horizon/adapters/government/cert_rss.py` — GovCERTAdapter (handles all 5 feeds)
- `tests/unit/test_cert_rss_adapter.py` — per-feed independence, failure isolation
- `tests/integration/test_cert_rss_live.py`

---

## Epic 3: Intelligence Engine

Correlate events into clusters, score confidence, detect contradictions.

### Story 3.1: Correlation Engine

As an operator,
I want related events grouped into clusters,
So that I see patterns across sources rather than individual disconnected events.

**Acceptance Criteria:**

**Given** events sharing ≥1 entity within 72h window
**When** correlation runs
**Then** events are grouped into a ThreatCluster with shared entities listed

**Given** entity overlap = shared / min(len(a), len(b))
**When** overlap ≥0.3 and both events have ≥2 entities
**Then** events are clustered

**Given** two single-entity events sharing that entity
**When** correlation runs
**Then** exact-match used (shared ≥1), not ratio (single-entity guard per FR-20)

**Given** events >72h apart
**When** correlation runs
**Then** events are NOT clustered (window is exclusive: `< 72h`)

**FRs:** FR-20
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-20, `docs/bmad/ARCHITECTURE/component-specifications.md` §8 Correlation Engine
**Files to create:**
- `threat_horizon/engine/correlation/correlator.py` — correlate() function
- `tests/unit/test_correlation.py` — overlap threshold, single-entity guard, time window, cluster formation

### Story 3.2: Triangulation Scorer

As an operator,
I want each cluster scored by confidence,
So that I know which intelligence is well-corroborated versus single-source.

**Acceptance Criteria:**

**Given** a cluster with events from 3 independent sources across 2 domains within 24h
**When** triangulation scores the cluster
**Then** confidence is 0.0-1.0, no NaN/Inf
**And** weights applied: independence=0.35, domain_spread=0.30, temporal=0.25, contradiction=0.10

**Given** a cluster with all C-grade sources
**When** triangulation scores
**Then** max confidence ≈0.4 (grade_weight=0.4 caps it)

**Given** a cluster with one A-grade and one C-grade source disagreeing
**When** triangulation scores
**Then** analyst_review=True (contradiction between grades flags for review)

**FRs:** FR-21
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-21, `docs/bmad/ARCHITECTURE/component-specifications.md` §2 Triangulation Formula
**Files to create:**
- `threat_horizon/engine/triangulation/scorer.py` — triangulate() function
- `tests/unit/test_triangulation.py` — weight application, grade capping, NaN guard, analyst_review flag

### Story 3.3: Contradiction Detection

As an operator,
I want opposing signals detected and scored,
So that contradictions become a valuable intelligence signal rather than hidden noise.

**Acceptance Criteria:**

**Given** a cluster with 3 opposing signal pairs (Goldstein polarity flip for same entity)
**When** contradiction detection runs
**Then** contradiction_ratio = opposing / total, importance = ratio × log2(1 + 3)

**Given** a cluster with 1 opposing pair
**When** contradiction detection runs
**Then** importance = 0 (minimum 2 pairs required)

**Given** a cluster with 0 signal pairs (total_signal_pairs == 0)
**When** contradiction detection runs
**Then** contradiction_ratio = 0.0 (zero-division guard)

**Given** a cluster with CAMEO codes 01-05 (cooperation) AND 13-20 (conflict) for same actor
**When** contradiction detection runs
**Then** CAMEO mismatch counted as opposing pair

**FRs:** FR-22
**Context:** `docs/bmad/PRD/contradiction-detection-key-differentiator.md` (full formula and field definitions)
**Files to create:**
- `threat_horizon/engine/triangulation/contradiction.py` — detect_contradictions() function
- `tests/unit/test_contradiction.py` — min pairs, zero division, CAMEO mismatch, Goldstein polarity, importance formula

---

## Epic 4: Indicators & Warnings

Grabo I&W engine with snapshot storage.

### Story 4.1: Grabo I&W Indicator Catalog

As an operator,
I want a structured catalog of 123 Grabo indicators,
So that the I&W engine has defined thresholds and data source mappings.

**Acceptance Criteria:**

**Given** `data/indicators/grabo_iw.json` exists
**When** loaded by I&W engine
**Then** contains 123 indicators with fields: id, domain, description, data_sources, threshold, weight, decay_hours, observability (observable/partial/latent)

**Given** the catalog
**When** filtered by observability=="observable"
**Then** ~35 indicators returned (matchable by MVP sources)

**Given** the catalog
**When** `version` field read
**Then** version string is present for change tracking

**FRs:** FR-23 (data dependency)
**Context:** `docs/bmad/PRD/iw-indicator-strategy.md`, `docs/bmad/ARCHITECTURE/component-specifications.md` §4 Grabo I&W Engine
**Files to create:**
- `data/indicators/grabo_iw.json` — full 123 indicator catalog
- `tests/unit/test_iw_catalog.py` — schema validation, count checks, version field

### Story 4.2: I&W Evaluation Engine

As an operator,
I want clusters evaluated against I&W indicators producing domain warning levels,
So that I receive strategic warnings when threat patterns emerge.

**Acceptance Criteria:**

**Given** a cluster with cyber events matching 5 observable indicators
**When** I&W engine evaluates
**Then** cyber domain warning level computed from indicator weights
**And** warning level is one of: ROUTINE, ELEVATED, HIGH, CRITICAL

**Given** 3+ domains at ELEVATED or above
**When** I&W engine evaluates cross-domain
**Then** cross-domain escalation fires

**Given** an indicator that decayed but cluster receives new matching event
**When** I&W engine evaluates
**Then** indicator re-fires and decay timer resets

**Given** I&W engine starts a cycle
**When** catalog is loaded
**Then** loaded once at cycle start, held for full evaluation cycle (no mid-cycle reload)

**FRs:** FR-23
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-23, `docs/bmad/ARCHITECTURE/component-specifications.md` §4
**Files to create:**
- `threat_horizon/engine/iw/engine.py` — evaluate_iw() function
- `threat_horizon/engine/iw/indicators.py` — indicator loading, decay logic
- `tests/unit/test_iw_engine.py` — warning levels, cross-domain escalation, decay/re-fire, catalog loading

### Story 4.3: I&W Snapshot Storage

As an operator,
I want warning levels stored every correlation cycle,
So that historical I&W data is preserved for trend analysis (data not captured is lost forever).

**Acceptance Criteria:**

**Given** a completed correlation cycle with I&W evaluation
**When** cycle completes
**Then** one snapshot row stored: timestamp, domain warning levels (6), firing indicator IDs, cluster count

**Given** 10 cycles completed
**When** snapshots queried
**Then** 10 rows returned, ordered by timestamp

**FRs:** FR-45
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-45, `docs/bmad/PRD/longitudinal-intelligence.md` §I&W Timeline
**Files to create:**
- `threat_horizon/engine/iw/snapshots.py` — IWSnapshot model, store/query functions
- `tests/unit/test_iw_snapshots.py` — storage, ordering, schema validation

---

## Epic 5: Personal Relevance

Profile-based intelligence filtering.

### Story 5.1: Personal Relevance Scorer

As an operator,
I want clusters scored against my personal profile,
So that I see which intelligence directly affects my career, homelab, and interests.

**Acceptance Criteria:**

**Given** a cluster with entity "Microsoft" and profile.sectors includes "technology"
**When** relevance scorer runs
**Then** affected_sectors includes "technology", entity overlap ≥1

**Given** a cluster with CVE affecting "Proxmox" and profile.homelab includes "proxmox"
**When** relevance scorer runs
**Then** homelab_risk = "CVE-XXXX-YYYY affects your Proxmox"

**Given** a CVE with no CPE/product data
**When** relevance scorer runs
**Then** homelab_risk = "CVE product data unavailable — check manually"

**Given** no profile.yaml exists
**When** relevance scorer runs
**Then** returns None (no crash)

**Given** profile.sectors is empty
**When** relevance scorer runs
**Then** skips sector overlap, adds "profile incomplete — add sectors" to action_items

**FRs:** FR-24
**Context:** `docs/bmad/PRD/personal-relevance-engine.md` (full algorithm), `docs/bmad/PRD/functional-requirements.md` FR-24
**Files to create:**
- `threat_horizon/relevance/scorer.py` — score_relevance() function
- `threat_horizon/relevance/profile.py` — load profile.yaml, validate, handle missing
- `tests/unit/test_relevance_scorer.py` — entity overlap, CVE match, no CPE, no profile, empty sectors

### Story 5.2: Career Signal Detection

As an operator,
I want career demand trends detected from job posting data,
So that I know when skills in my profile are rising or declining in demand.

**Acceptance Criteria:**

**Given** ≥20 job postings in "cybersecurity" sector over 30 days
**When** career signal detection runs
**Then** demand change percentage calculated against baseline

**Given** demand change >15% for a skill in profile.career_keywords
**When** signal detection runs
**Then** career_signal populated (e.g. "threat intelligence roles +22%")

**Given** <20 postings in a sector
**When** signal detection runs
**Then** emits "insufficient data" not a percentage

**Given** previous period count = 0 for a sector
**When** signal detection runs
**Then** emits "new_demand" not a percentage (zero-division guard)

**FRs:** FR-24 (career signal component)
**Context:** `docs/bmad/PRD/personal-relevance-engine.md` §Career signal
**Files to create:**
- `threat_horizon/relevance/career.py` — detect_career_signals() function
- `tests/unit/test_career_signal.py` — threshold, min sample, zero baseline, insufficient data

### Story 5.3: First-Run Experience

As an operator,
I want graceful behaviour when the system has sparse data,
So that I understand what will appear once data accumulates rather than seeing empty panels.

**Acceptance Criteria:**

**Given** no profile.yaml exists
**When** dashboard renders personal space
**Then** shows "Set up your profile to see personal relevance" with link to profile.yaml.example

**Given** <20 job postings accumulated
**When** career signals requested
**Then** shows "Collecting career data — signals available after ~20 postings in your sectors"

**Given** <30 days of GDELT data
**When** volume baseline requested
**Then** uses absolute volume thresholds, shows "Building baseline — relative trends available after ~30 days"

**FRs:** FR-24 (sparse data handling)
**Context:** `docs/bmad/PRD/personal-relevance-engine.md` (cold-start guards)
**Files to create:**
- `threat_horizon/relevance/first_run.py` — sparse data messages and fallback logic
- `tests/unit/test_first_run.py` — no profile, insufficient postings, no baseline

---

## Epic 6: API Layer

FastAPI endpoints serving intelligence data.

### Story 6.1: FastAPI Core Endpoints

As an operator,
I want REST endpoints for events, clusters, and warnings,
So that the dashboard and external tools can query intelligence data.

**Acceptance Criteria:**

**Given** events in store
**When** GET /events?limit=10&offset=0
**Then** returns paginated list of UnifiedEvents, default limit=50

**Given** clusters in store
**When** GET /clusters
**Then** returns clusters ranked by confidence, paginated

**Given** a cluster ID
**When** GET /clusters/{id}
**Then** returns full cluster with triangulation score, warnings, personal relevance

**Given** I&W evaluation complete
**When** GET /warnings
**Then** returns current domain warning levels + cross-domain escalation status

**Given** any list endpoint
**When** response measured
**Then** response time <500ms

**FRs:** FR-40
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-40
**Files to create:**
- `threat_horizon/api/routes.py` — /events, /clusters, /clusters/{id}, /warnings
- `threat_horizon/api/app.py` — FastAPI app setup, include routers
- `tests/unit/test_api_routes.py` — pagination, response schema, 404 handling
- `tests/integration/test_api_performance.py` — <500ms response time (marked integration)

---

## Epic 7: Dashboard

Three-space Streamlit dashboard.

### Story 7.1: Dashboard Shell & Three-Space Routing

As an operator,
I want a Streamlit app with three space views,
So that I can switch between Personal, Business, and Defence perspectives.

**Acceptance Criteria:**

**Given** Streamlit app running
**When** URL param ?space=personal
**Then** personal space layout renders with cyan accent

**Given** URL param ?space=business
**When** dashboard loads
**Then** business space layout renders with purple accent

**Given** URL param ?space=defence
**When** dashboard loads
**Then** defence space layout renders with red accent

**Given** no space param
**When** dashboard loads
**Then** defaults to personal space

**FRs:** FR-33, FR-34
**Context:** `docs/bmad/ARCHITECTURE/component-specifications.md` §9 Dashboard — Three Spaces
**Files to create:**
- `threat_horizon/dashboard/app.py` — Streamlit entry point, space routing
- `threat_horizon/dashboard/spaces.py` — personal_space(), business_space(), defence_space() layouts
- `threat_horizon/dashboard/theme.py` — accent colours per space

### Story 7.2: Map View

As an operator,
I want a map showing event markers coloured by domain,
So that I see the geographic spread of intelligence at a glance.

**Acceptance Criteria:**

**Given** events with GeoPoint locations
**When** map renders
**Then** markers displayed, coloured by domain (cyber=blue, geopolitical=orange, etc.)
**And** map loads in <3s (st.pydeck_chart or folium)

**Given** events with no GeoPoint (location=None)
**When** map renders
**Then** those events are excluded from map (no crash)

**Given** fixture/mock mode active (no live data)
**When** map renders
**Then** sample events displayed with valid locations

**FRs:** FR-30
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-30
**Files to create:**
- `threat_horizon/dashboard/components/map_view.py` — render_map() with pydeck or folium
- `tests/unit/test_map_view.py` — domain colours, null location handling

### Story 7.3: Cluster List & I&W Panel

As an operator,
I want to see active clusters ranked by relevance and current warning levels,
So that I know what matters most and the overall threat posture.

**Acceptance Criteria:**

**Given** clusters available from API
**When** cluster list renders in personal space
**Then** ranked by personal relevance score, displayed as `st.dataframe` with columns: title, domains, confidence, relevance

**Given** clusters available from API
**When** cluster list renders in business/defence space
**Then** ranked by confidence score

**Given** I&W data available
**When** I&W panel renders
**Then** 6 domain warning levels shown as `st.metric` with delta indicators
**And** cross-domain escalation status displayed

**Given** no clusters or warnings yet
**When** dashboard renders
**Then** shows "Awaiting first correlation cycle..." (fixture/mock mode uses sample data)

**FRs:** FR-31, FR-32
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-31, FR-32
**Files to create:**
- `threat_horizon/dashboard/components/cluster_list.py` — render with ranking by space
- `threat_horizon/dashboard/components/iw_panel.py` — st.metric per domain, escalation badge
- `threat_horizon/dashboard/mock_data.py` — sample clusters + warnings for fixture mode

### Story 7.4: Personal Space Polish

As an operator,
I want the personal space to show career signals, homelab CVEs, and today's actions,
So that I have an actionable morning briefing from my intelligence tool.

**Acceptance Criteria:**

**Given** personal relevance data available
**When** personal space renders
**Then** career signals shown as `st.metric` cards: skill name, demand %, trend arrow (▲/▼)
**And** homelab CVEs shown as `st.warning` cards with CVE ID + affected product
**And** action items shown as checklist: "patch X", "add Y to CV"

**Given** no personal relevance data (no profile)
**When** personal space renders
**Then** shows setup prompt with link to profile.yaml.example

**FRs:** FR-33
**Context:** `docs/bmad/PRD/functional-requirements.md` FR-33, `docs/bmad/PRD/personal-relevance-engine.md`
**Files to create:**
- `threat_horizon/dashboard/components/personal.py` — career cards, CVE warnings, action checklist
- `tests/unit/test_personal_dashboard.py` — render with data, render without profile

---

## Epic 8: Deploy & Go Live

Full deployment to Cloud Run.

### Story 8.1: GCP Infrastructure Provisioning

As an operator,
I want GCP resources provisioned,
So that the full pipeline can run in the cloud.

**Acceptance Criteria:**

**Given** GCP project configured
**When** provisioning script runs
**Then** Pub/Sub topic `threat-events` + subscription created
**And** BigQuery dataset `threat_horizon` + tables created
**And** Cloud Scheduler jobs configured (15min for NVD/GDELT, 5min for KEV/CERT)

**FRs:** FR-50
**Context:** `docs/bmad/ARCHITECTURE/component-specifications.md` §6 GCP Services, `docs/bmad/ARCHITECTURE/deployment-targets.md`
**Files to create:**
- `deploy/gcp/main.tf` — Terraform config (or `deploy/gcp/provision.sh` with gcloud CLI)
- `deploy/gcp/variables.tf` — project ID, region, dataset names

### Story 8.2: Cloud Run Deployment

As an operator,
I want API and dashboard deployed to Cloud Run with public URLs,
So that the intelligence tool is accessible as a live portfolio demo.

**Acceptance Criteria:**

**Given** Docker images built for API and dashboard
**When** deployed to Cloud Run
**Then** API accessible at public URL, /health returns 200
**And** dashboard accessible at public URL, loads in <3s

**Given** all 8 adapters configured with Cloud Scheduler triggers
**When** system is running
**Then** all 8 adapters polling live data (verified by GET /events returning recent events)

**FRs:** FR-50, FR-51
**Context:** `docs/bmad/ARCHITECTURE/deployment-targets.md`
**Files to create:**
- `Dockerfile.api` — FastAPI container
- `Dockerfile.dashboard` — Streamlit container
- `deploy/gcp/cloudbuild.yaml` — build + deploy pipeline
- `tests/integration/test_live_deploy.py` — health check, adapter polling verification

---

## Epic 9: Enhancements & Longitudinal

SHOULD/Phase 2 features. Stories here are lower priority — work when MVP is solid.

### Story 9.1: Vertex AI NER Enrichment

**FRs:** FR-05. Improves entity extraction recall beyond keyword matching.

### Story 9.2: Countermeasure Cards

**FRs:** FR-35. D3FEND + DISARM Blue mapped from cluster ATT&CK techniques. `st.expander` per countermeasure.

### Story 9.3: STIX 2.1 Export

**FRs:** FR-41. GET /clusters/{id}/stix returns STIX bundle. Post-MVP, architected now.

### Story 9.4: Narrative Suggestion & Pinning

**FRs:** FR-46, FR-47. Rank clusters by impact formula, suggest top 3-5. User pins to track.

### Story 9.5: Countermeasure Action Logging

**FRs:** FR-48. Log suggested countermeasures, user marks "applied" via dashboard button.

### Story 9.6: Effectiveness Measurement

**FRs:** FR-49. Compare 7-day pre/post for tracked narratives. Phase 2 — needs ~4 weeks of data.

---

### Dependency Flow

```
Epic 1 (pipeline + enrichment) → Epic 2 (adapters, parallel)
                                        ↓
              Epic 3 (intelligence) → Epic 4 (I&W) → Epic 5 (relevance)
                                        ↓
                         Epic 6 (API) → Epic 7 (dashboard)
                                        ↓
                              Epic 8 (deploy)
                                        ↓
                              Epic 9 (enhancements)
```
