# Component Specifications

## 1. Schema Models

```python
class UnifiedEvent(BaseModel):
    id: str                        # UUID
    source: str                    # Adapter name
    source_grade: SourceGrade      # A, B, C
    domain: Domain                 # cyber, info_ops, financial, geopolitical, social, government
    event_type: str                # CVE, advisory, narrative, social_post, etc.
    title: str
    summary: str                   # Headlines + summary only, no full text (max 500 chars)
    url: str | None
    entities: list[Entity]         # Named entities (orgs, sectors, countries, CVEs — never people)
    location: GeoPoint | None      # Lat/lon for map display
    timestamp: datetime            # Event time (source-reported)
    ingested_at: datetime          # When we got it
    freshness: EventFreshness      # Staleness tracking
    raw_data: dict                 # Original payload
    frameworks: list[FrameworkMapping]  # ATT&CK, DISARM technique IDs
    metadata: EventMetadata

class EventFreshness(BaseModel):
    fetched_at: datetime
    source_lag: timedelta          # Known delay (GDELT ~15min)
    status: Literal["live", "stale", "fallback"]
    next_poll: datetime

class ThreatCluster(BaseModel):
    id: str
    events: list[str]              # Event IDs
    entities: list[Entity]         # Union of all event entities
    domains: list[Domain]          # Unique domains represented
    triangulation: TriangulationScore
    warnings: list[GraboWarning]   # I&W indicators firing for this cluster
    warning_level: WarningLevel    # Overall: ROUTINE/ELEVATED/HIGH/CRITICAL
    personal: PersonalRelevance | None  # Populated if profile.yaml exists
    created_at: datetime
    updated_at: datetime

class PersonalRelevance(BaseModel):
    affected_sectors: list[str]    # Overlap with profile.sectors
    affected_skills: list[str]     # Overlap with profile.skills
    career_signal: str | None      # "IR roles +340% in healthcare"
    homelab_risk: str | None       # "CVE affects your Proxmox version"
    tech_exposure: list[str]       # Overlap with profile.technologies
    action_items: list[str]        # Concrete next steps for operator

class TriangulationScore(BaseModel):
    source_independence: float     # 0-1
    domain_spread: float           # 0-1
    temporal_coherence: float      # 0-1
    contradiction_bonus: float     # 0-1 (higher = more contradiction)
    grade_weight: float            # Weighted by source grade distribution
    confidence: float              # Final score 0-1
    importance: Literal["routine", "elevated", "high", "critical"]
    analyst_review: bool           # True if contradictions need human review
```

## 2. Triangulation Formula

```
confidence = (
    w1 * source_independence   +  # How many independent sources
    w2 * domain_spread         +  # How many different domains
    w3 * temporal_coherence    +  # Events within time window
    w4 * contradiction_bonus      # Contradictions flag for review (increase, not decrease)
) * grade_weight                  # Weighted by source grade distribution
```

Default weights: w1=0.35, w2=0.30, w3=0.25, w4=0.10
Grade weights: A=1.0, B=0.7, C=0.4

Contradiction between A-grade and C-grade sources flags cluster for analyst review
rather than discarding either. Contradictions between same-grade sources raise
overall cluster importance.

## 3. Source Grading

| Grade | Weight | Criteria |
|-------|--------|----------|
| A (1.0) | Regulatory, authoritative | NVD, CISA KEV, Gov CERT advisories |
| B (0.7) | Algorithmic, curated | GDELT, OTX, structured feeds |
| C (0.4) | Crowd, social, unverified | HackerNews, social media |

## 4. Grabo I&W Engine

123 indicators across 6 intelligence domains:
- Political (22 indicators)
- Economic (18 indicators)
- Cyber (25 indicators)
- Information/Propaganda (20 indicators)
- Civil Defense/Preparedness (19 indicators)
- Critical Infrastructure (19 indicators)

Each indicator defines:
- `id`: Unique identifier
- `domain`: Intelligence domain
- `description`: What to look for
- `data_sources`: Which Threat Horizon sources can observe it
- `threshold`: Activation condition (count, rate, severity)
- `weight`: Contribution to domain warning level
- `decay_hours`: How fast indicator fades without reinforcement

Warning levels: ROUTINE → ELEVATED → HIGH → CRITICAL
Domain-level aggregation. Cross-domain escalation when 3+ domains reach ELEVATED.

## 5. Adapter Interface

```python
class BaseAdapter(ABC):
    name: str
    domain: Domain
    grade: SourceGrade
    poll_interval: timedelta
    budget: AdapterBudget

    @abstractmethod
    async def fetch(self) -> list[RawEvent]: ...

    @abstractmethod
    def normalise(self, raw: RawEvent) -> UnifiedEvent: ...

    async def run(self, bus: EventBus) -> None:
        if not self.budget.can_call():
            logger.warning(f"{self.name}: budget exhausted, skipping")
            return
        try:
            raw_events = await self.fetch()
            self.budget.record_call()
        except AdapterError as e:
            logger.error(f"{self.name}: fetch failed: {e}")
            self._backoff()
            return
        for raw in raw_events:
            event = self.normalise(raw)
            event.freshness = EventFreshness(
                fetched_at=datetime.utcnow(),
                source_lag=self._known_lag,
                status="live",
                next_poll=datetime.utcnow() + self.poll_interval,
            )
            await bus.publish(event)
```

## 5a. Adapter Auto-Discovery

```python
# engine/adapters/registry.py
# Scans engine/adapters/*/*.py at startup.
# Any class inheriting BaseAdapter is registered automatically.
# No manual import list. Add a file, restart, adapter is live.

def discover_adapters() -> list[type[BaseAdapter]]:
    adapters = []
    for path in Path("engine/adapters").rglob("*.py"):
        if path.name.startswith("_") or path.name == "base.py":
            continue
        module = import_module_from_path(path)
        for obj in vars(module).values():
            if isinstance(obj, type) and issubclass(obj, BaseAdapter) and obj is not BaseAdapter:
                adapters.append(obj)
    return adapters
```

## 5b. Error Handling and Retry

| Failure | Strategy |
|---------|----------|
| HTTP 429 (rate limit) | Exponential backoff: 30s → 60s → 120s → skip cycle |
| HTTP 5xx (server error) | Retry once after 10s, then skip cycle and log |
| Timeout | Skip cycle, log, adapter runs next scheduled poll |
| Malformed response | Pydantic rejects at normalise(), event dropped, logged |
| Empty feed | Normal — log "0 events", no error. Some feeds are quiet. |
| Duplicate event | Deduplicate by (source, event_type, external_id) before bus publish |
| BigQuery insert failure | Retry once, then dead-letter queue (Pub/Sub DLQ) |
| Bus publish failure | Retry with backoff, circuit breaker after 3 consecutive failures |

## 6. GCP Services (Hackathon)

| Service | Purpose | Config |
|---------|---------|--------|
| Cloud Functions | Adapter polling (triggered by Scheduler) | 1 function per adapter, 256MB, 60s timeout |
| Cloud Scheduler | Cron triggers for adapters | 15min intervals (NVD, GDELT), 5min (KEV, CERT) |
| Pub/Sub | Event bus | 1 topic `threat-events`, subscriptions per consumer |
| BigQuery | Event store | Dataset `threat_horizon`, tables: events, clusters, warnings |
| Vertex AI | NER + classification | gemini-2.0-flash for classification, NER |
| Cloud Run | API + Dashboard | 2 services: `api` (FastAPI), `dashboard` (Streamlit) |

No Secret Manager needed — all MVP sources are zero-auth.

## Source Compliance

Three gates for every source:
1. Free and open source
2. No account / API key required
3. No UK GDPR / legal risk

MVP sources (all PASS):
- NVD/CVE: US gov, key optional (5 req/30s without, 50 with)
- CISA KEV: US gov, no auth
- GDELT Events: public event codes, no PII
- GDELT GKG: public themes/tone, no article text
- HackerNews: public Firebase API, metadata only
- Gov CERT RSS ×5: government advisories

Data minimisation rules:
- Ingest: event codes, themes, tone scores, CVE IDs, advisory metadata
- Never ingest: article full text, bylines, user profiles, PII
- Store: UnifiedEvent with entities (orgs, sectors, CVEs), not people
- Profile: local only (`~/.threat-horizon/profile.yaml`), never transmitted

## 7. Enrichment Pipeline

Two tiers: MUST (keyword-based, works solo) and SHOULD (Vertex AI, needs team).

**MUST — Keyword Entity Extraction (solo-achievable):**
```
Raw Event
  → Keyword entity extraction (regex: CVE-\d{4}-\d+, org name lists, country codes, sector keywords)
  → Domain assignment from adapter (already set by adapter, validated here)
  → Framework mapping: keyword match against ATT&CK/DISARM technique names + descriptions
  → Enriched Event (published to bus)
```

**SHOULD — Vertex AI NER (team adds):**
```
Raw Event
  → Vertex AI NER (extract entities: orgs, malware families, sectors, locations)
  → Vertex AI classification (confirm/correct domain, classify event type)
  → Framework mapping: Vertex AI semantic match against ATT&CK/DISARM
  → D3FEND Lookup (ATT&CK technique → defensive countermeasures)
  → Enriched Event (published to bus)
```

Solo path works because: CVE IDs are regex-extractable. Org names come from NVD/KEV
structured fields. Country codes come from GDELT. Sector keywords are a static list.
Vertex AI improves recall but keyword extraction handles MVP.

## 8. Correlation Engine

1. **Entity extraction:** Pull normalised entities from enriched events
2. **Entity matching:** Group events sharing entities (CVE IDs, org names, country codes, sector tags)
3. **Temporal windowing:** Events within 72-hour window grouped into candidate clusters
4. **Cluster formation:** Connected components in entity-time graph become ThreatClusters
5. **Cluster update:** New events assigned to existing clusters if entity overlap > 0.3

## 8a. Intelligence Pipeline — Data Flow

Correlation, triangulation, I&W, and relevance run as an **inline pipeline** after
each correlation cycle, not as separate bus consumers. One function call chain:

```
correlate(events) → clusters
  for each cluster:
    triangulate(cluster) → TriangulationScore
    evaluate_iw(cluster) → list[GraboWarning], WarningLevel
    score_relevance(cluster, profile) → PersonalRelevance | None
    cluster.triangulation = score
    cluster.warnings = warnings
    cluster.warning_level = level
    cluster.personal = relevance
  → store updated clusters
  → API serves via FastAPI
```

I&W evaluates **per-cluster**, not per-event. A single CVE event does not fire
indicators. A cluster of correlated events across sources does. This matches Grabo
methodology: warnings come from patterns, not individual reports.

## 9. Dashboard — Three Spaces

Same Streamlit app, three space views. URL param `?space=personal|business|defence`.
Each space selects which components render and which value metric applies.

| Space | Value Metric | Cluster Ranking | Accent |
|-------|-------------|----------------|--------|
| Personal | Opportunity + personal risk | Personal relevance score (profile match) | Cyan |
| Business | GBP £ financial impact | Financial exposure (£ estimate) | Purple |
| Defence | Imposed cost on adversary | Strategic risk + attribution confidence | Red |

**Value metric sources:**

- **Personal:** Relevance scorer compares cluster entities against profile.yaml.
  Career signals from sector/skill demand trends. Homelab risk from CVE-to-stack matching.
- **Business:** GBP impact from static lookup table: event_type × sector × severity → £ estimate.
  Source: published breach cost data (IBM Cost of a Data Breach, Ponemon). Remediation
  cost estimated from countermeasure complexity. ROI = exposure / remediation.
- **Defence:** Adversary cost estimated from campaign complexity heuristics: number of TTPs,
  infrastructure diversity, duration. Imposed cost = sum of countermeasure impacts
  (re-tooling cost, OPSEC degradation, campaign delay). Source: MITRE ENGAGE cost models.

## Dashboard Pages

| Page | Personal | Business | Defence |
|------|----------|----------|---------|
| Overview | Morning brief, today's actions | Financial exposure summary | Full-screen map with floating panels |
| Clusters | Ranked by personal relevance | Ranked by £ impact | Ranked by strategic risk |
| I&W | Domain warning levels | £ exposure per domain | Indicators firing with IDs |
| Detail | Career signals, homelab CVEs | Cost/benefit countermeasures | Attribution + imposed cost |
| Actions | CV steering, patch priorities | Remediation ROI cards | Counter-tactics (all 6 frameworks) |
