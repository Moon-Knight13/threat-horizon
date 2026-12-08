# Functional Requirements

Acceptance criteria for each FR are defined in `docs/bmad/TESTING.md` as BDD
scenarios. FR numbers are stable IDs; stories reference them.

## Core Engine
- **FR-01** Schema: UnifiedEvent validates all required fields via Pydantic v2. No ValidationError in pipeline.
- **FR-02** Bus: Events publish to Pub/Sub topic and are received by all subscribers within 5s.
- **FR-03** Store: Events persist to BigQuery. Query returns inserted event by ID.
- **FR-04** Enrichment (MUST): Keyword extraction produces entities for every event. Entity types: CVE IDs (regex `CVE-\d{4}-\d{4,}`), org names (static list ~200 from NVD/KEV structured fields), country codes (ISO 3166-1 from GDELT), sector keywords (static list ~30: healthcare, energy, finance, etc.).
- **FR-05** Enrichment (SHOULD): Vertex AI NER extracts entities not captured by keyword extraction. Improves recall, not required for MVP.

## Adapters
- **FR-10** Each adapter implements BaseAdapter (fetch + normalise + grade + budget).
- **FR-11** NVD: Fetches CVEs modified in last poll interval. Returns valid UnifiedEvents with CVE ID in entities.
- **FR-12** CISA KEV: Fetches current catalog. Returns events with kev_listed=True.
- **FR-13** GDELT Events: Fetches recent events. Returns events with Goldstein score + CAMEO codes + country code.
- **FR-14** GDELT GKG: Fetches recent GKG records. Returns events with themes + tone score. Summary ≤500 chars. No article text.
- **FR-15** HackerNews: Fetches top/new stories. Returns events with title + score + URL. No user profile data.
- **FR-16** HN "Who's Hiring": Parses monthly hiring thread. Extracts company + role + skills mentions. Cached, re-parsed on new month.
- **FR-17** Arbeitnow: Fetches job postings via REST API. Returns events with title + skills tags + sector. Endpoint verified before committing.
- **FR-18** Gov CERT RSS: Fetches from each of 5 CERT feeds independently (CISA, NCSC, ACSC, ANSSI, BSI). Each feed fails independently — one feed outage does not suppress others. Returns advisory events with source country identifier.

## Intelligence
- **FR-20** Correlation: Groups events sharing ≥1 entity within 72h window (exclusive: `< 72h`) into clusters. Entity overlap = `shared / min(len(a), len(b))`, threshold ≥0.3. Guard: single-entity events have overlap 0.0 or 1.0 only — require ≥2 entities on at least one side for ratio to be meaningful, else use exact-match (shared ≥1).
- **FR-21** Triangulation: Scores each cluster 0.0-1.0. No NaN/Inf. Weights: source_independence=0.35, domain_spread=0.30, temporal_coherence=0.25, contradiction_bonus=0.10. Grade weights: A=1.0, B=0.7, C=0.4. These are initial defaults; tune on real data. Note: all-C-grade clusters max confidence ~0.4 by design — social-only signals should not reach HIGH without corroboration.
- **FR-22** Contradiction: Detects opposing signals for same entity. Minimum 2 opposing pairs to score >0. Ratio-based with minimum-pair threshold (≥2 pairs required; a single disagreement is noise, not contradiction).
- **FR-23** I&W Engine: Evaluates observable indicators (~35) per cluster. Produces domain warning levels (ROUTINE/ELEVATED/HIGH/CRITICAL). Cross-domain escalation at 3+ domains ELEVATED+. Default thresholds defined in `data/indicators/grabo_iw.json` — these are initial values, tunable. Load catalog once at cycle start; hold reference for full evaluation cycle (no mid-cycle reload). If indicator decayed but cluster receives new matching event, re-fire indicator and reset decay timer.
- **FR-24** Personal Relevance: Scores clusters against profile.yaml. Entity overlap ≥1 match = relevant. Skill demand change >15% over 30-day baseline = career signal (minimum sample ≥20 postings). CVE product match against homelab list = homelab_risk (guard: no CPE = "check manually"). Returns None gracefully if no profile exists.

## Dashboard
- **FR-30** Map view: Renders event markers coloured by domain. Loads in <3s.
- **FR-31** Cluster list: Shows active clusters ranked by relevance (Personal space) or confidence (default). Displays triangulation score per cluster.
- **FR-32** I&W panel: Shows 6 domain warning levels + cross-domain escalation status.
- **FR-33** Personal space: Polished. Career signals, homelab CVEs, today's actions.
- **FR-34** Business + Defence spaces: Skeletal (layout + data binding). Polish is SHOULD.
- **FR-35** Countermeasure cards: SHOULD tier. D3FEND + DISARM Blue mapped from cluster frameworks.

## API
- **FR-40** FastAPI serves: GET /events, GET /clusters, GET /clusters/{id}, GET /warnings. All list endpoints paginated (limit/offset, default limit=50). Response <500ms for cluster list.
- **FR-41** GET /clusters/{id}/stix exports cluster as STIX 2.1 bundle (post-hackathon, architected now).

## Longitudinal
- **FR-45** I&W Snapshot: Store domain warning levels + firing indicators + cluster count every correlation cycle. One row per cycle. MUST.
- **FR-46** Narrative Suggestion: Rank clusters by `impact = contradiction × domains × iw_count × log2(1 + volume)`. Suggest top 3-5 to track with reason. SHOULD.
- **FR-47** Narrative Pin: User pins narrative from suggestion list or cluster list. Pinned narratives get per-cycle snapshots: tone, CAMEO codes, contradiction score, article volume, domain spread, I&W firing count. SHOULD.
- **FR-48** Countermeasure Action: Log suggested countermeasures with cluster_id + framework + timestamp. User marks "applied" via dashboard button. SHOULD.
- **FR-49** Effectiveness Measurement: For tracked narratives with applied countermeasures, compare 7-day pre/post: I&W level change, contradiction score change, tone shift, volume change. Display as "did it move?" indicator. Phase 2.

## Deploy
- **FR-50** Cloud Run deploy with public URL. Both API and dashboard accessible.
- **FR-51** All 8 adapters polling live data on deployed instance.
