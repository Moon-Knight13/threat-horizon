# Testing & Quality Plan — Threat Horizon

**Version:** 1.0
**Date:** 2026-12-07
**BMAD Stage:** Architecture / Task Decomposition

## Testing Strategy

TDD for engine logic (schema, correlation, triangulation, I&W). BDD for
integration flows (adapter → bus → store → correlate → dashboard). Manual
verification for dashboard visual correctness.

## Success Criteria

### MVP "Done" Definition

The hackathon MVP is done when ALL of these pass:

1. **6 adapters fetch real data** from live feeds (NVD, KEV, GDELT Events,
   GDELT GKG, HackerNews, Gov CERT RSS)
2. **Events normalise** to UnifiedEvent schema and validate (Pydantic)
3. **Events publish** to event bus and persist to store
4. **Correlation engine** groups events into clusters by entity + temporal window
5. **Triangulation scorer** produces confidence score (0-1) for each cluster
6. **I&W engine** evaluates observable indicators and produces domain warning levels
7. **Dashboard** shows map with markers, cluster list, I&W panel, countermeasures
8. **Personal relevance** scores clusters against profile.yaml
9. **Deployed** on Cloud Run with public URL
10. **All tests pass** in CI

### Measurable Targets

| Metric | Target | How Measured |
|--------|--------|-------------|
| Adapters returning data | 6/6 | Integration test: each adapter fetches ≥1 event |
| Schema validation rate | 100% | No Pydantic ValidationError in pipeline |
| Correlation accuracy | ≥1 cluster formed from Change Healthcare data | Integration test with live data |
| Triangulation range | 0.0-1.0, no NaN/Inf | Unit test: edge cases (1 source, contradictions) |
| I&W indicators evaluating | ≥30 of 35 observable | Unit test: indicator evaluation on sample data |
| Warning level escalation | ROUTINE→ELEVATED→HIGH→CRITICAL | Unit test: threshold logic |
| Cross-domain escalation | Triggers at 3+ domains ELEVATED+ | Unit test |
| Dashboard loads | <3s to first meaningful paint | Manual check |
| API response time | <500ms for cluster list | Integration test |
| Zero PII in store | No person names stored as entities | Grep test on stored data |

## TDD — Unit Tests

### Schema (`tests/test_schema/`)

```gherkin
Feature: Unified Event Schema
  Scenario: Valid event passes validation
    Given a raw event from NVD with CVE-2024-1709
    When normalised to UnifiedEvent
    Then all required fields present
    And source_grade is SourceGrade.A
    And domain is Domain.CYBER
    And entities list contains "CVE-2024-1709"
    And timestamp is a valid datetime

  Scenario: Invalid event rejected
    Given a raw event missing required field "source"
    When normalised to UnifiedEvent
    Then Pydantic ValidationError raised

  Scenario: Event freshness tracked
    Given an event fetched at 14:00
    And source poll interval is 15 minutes
    When freshness evaluated at 14:10
    Then status is "live"
    When freshness evaluated at 14:45
    Then status is "stale"
```

### Triangulation (`tests/test_triangulation/`)

```gherkin
Feature: Triangulation Scorer
  Scenario: High confidence cluster
    Given a cluster with 5 events from 5 independent sources
    And 3 different domains
    And all within 72h window
    And no contradictions
    And grade distribution 3A + 1B + 1C
    When triangulation scored
    Then confidence > 0.8
    And confidence <= 1.0

  Scenario: Single source cluster
    Given a cluster with 1 event from 1 source
    When triangulation scored
    Then source_independence = 0.0
    And domain_spread = 0.0
    And confidence < 0.3

  Scenario: Contradiction raises importance
    Given a cluster where source A says "cooperation"
    And source B says "aggression"
    When triangulation scored
    Then contradiction_bonus > 0.5
    And cluster importance flag is HIGH

  Scenario: Grade weighting
    Given two clusters with identical scores
    But cluster A has 3 A-grade sources
    And cluster B has 3 C-grade sources
    When triangulation scored
    Then cluster A confidence > cluster B confidence

  Scenario: Edge case — all contradictions
    Given a cluster where every source contradicts every other
    When triangulation scored
    Then confidence is moderate (mixed signals)
    And importance is CRITICAL (maximum contradiction)
    And analyst_review flag is True
```

### I&W Engine (`tests/test_iw/`)

```gherkin
Feature: Grabo I&W Engine
  Scenario: Indicator fires from matching event
    Given indicator C-03 "Critical vulnerability in widespread infrastructure"
    And threshold is cvss >= 9.0 AND kev_listed
    And a cluster contains CVE with CVSS 10.0 in KEV
    When I&W engine evaluates
    Then C-03 status is "firing"
    And Cyber domain count increments

  Scenario: Latent indicator ignored
    Given indicator P-01 with status "latent"
    And no matching source connected
    When I&W engine evaluates
    Then P-01 is skipped
    And not counted in domain totals

  Scenario: Domain warning level escalation
    Given Cyber domain has 4 indicators firing
    And their combined weighted score exceeds ELEVATED threshold
    When domain level calculated
    Then Cyber domain level is HIGH

  Scenario: Cross-domain escalation
    Given Cyber is HIGH, Information is ELEVATED, Civil Defense is ELEVATED
    When cross-domain logic evaluated
    Then overall warning is HIGH (3 domains at ELEVATED+)

  Scenario: Indicator decay
    Given indicator C-07 fired 170 hours ago
    And decay_hours is 168
    When I&W engine evaluates
    Then C-07 status is "decayed"
    And Cyber domain count decrements
```

### Correlation Engine (`tests/test_correlation/`)

```gherkin
Feature: Correlation Engine
  Scenario: Entity match groups events
    Given event A with entities ["CVE-2024-1709", "healthcare"]
    And event B with entities ["CVE-2024-1709", "ALPHV"]
    And both within 72h window
    When correlation runs
    Then events A and B are in same cluster
    And cluster entities include all three unique entities

  Scenario: No entity overlap keeps events separate
    Given event A with entities ["CVE-2024-1709"]
    And event B with entities ["Log4j"]
    When correlation runs
    Then events are in different clusters

  Scenario: Temporal window enforced
    Given event A at 2024-02-19T12:00
    And event B with matching entities at 2024-02-25T12:00 (6 days later)
    When correlation runs with 72h window
    Then events are in different clusters

  Scenario: New event joins existing cluster
    Given existing cluster with entities ["ALPHV", "healthcare"]
    And new event with entities ["ALPHV", "ransomware"]
    And entity overlap > 0.3
    When correlation runs
    Then new event added to existing cluster
    And cluster entities updated to include "ransomware"
```

### Personal Relevance (`tests/test_relevance/`)

```gherkin
Feature: Personal Relevance Engine
  Scenario: CVE matches homelab stack
    Given profile.yaml lists "proxmox" in homelab
    And cluster contains CVE affecting Proxmox
    When relevance scored
    Then homelab_risk is populated
    And action_items includes "patch proxmox"

  Scenario: Career signal from unrelated sector
    Given profile.yaml lists "cybersecurity" in sectors
    And cluster is about healthcare ransomware
    When relevance scored
    Then career_signal includes "IR roles in healthcare"
    And affected_sectors is empty (not your sector directly)

  Scenario: No profile file
    Given profile.yaml does not exist
    When relevance scored
    Then personal relevance is None
    And cluster still displays without personal notes

  Scenario: Technology exposure detection
    Given profile.yaml lists "postgresql" in technologies
    And cluster contains CVE-2026-7102 affecting PostgreSQL
    When relevance scored
    Then tech_exposure includes "postgresql"
    And action_items includes patch instruction
```

## BDD — Integration Tests

### Adapter Integration (`tests/integration/`)

```gherkin
Feature: Live Data Ingestion
  Scenario: NVD adapter fetches real CVEs
    Given NVD API is reachable
    When NVD adapter runs fetch()
    Then at least 1 RawEvent returned
    And each normalises to valid UnifiedEvent
    And source is "nvd"
    And grade is SourceGrade.A

  Scenario: CISA KEV adapter fetches real data
    Given CISA KEV JSON feed is reachable
    When KEV adapter runs fetch()
    Then at least 1 RawEvent returned
    And each has a CVE ID
    And kev_listed metadata is True

  Scenario: GDELT adapter fetches recent events
    Given GDELT API is reachable
    When GDELT adapter runs fetch()
    Then at least 1 event returned
    And each has goldstein_scale numeric value
    And each has country_code

  Scenario: HackerNews adapter fetches top stories
    Given HN Firebase API is reachable
    When HN adapter runs fetch()
    Then at least 1 story returned
    And each has title and score
    And no user profile data stored

  Scenario: Gov CERT RSS fetches advisories
    Given at least 1 of 5 CERT RSS feeds is reachable
    When CERT adapter runs fetch()
    Then at least 1 advisory returned
    And source identifies which country CERT
```

### Pipeline Integration

```gherkin
Feature: End-to-End Pipeline
  Scenario: Event flows through full pipeline
    Given all adapters configured
    When pipeline runs one cycle
    Then events appear in event store
    And enrichment adds entities to events
    And correlation produces at least 1 cluster (if entity overlap exists)
    And triangulation scores each cluster
    And I&W engine evaluates indicators
    And API serves cluster data
    And no PII detected in stored events

  Scenario: Dashboard serves data
    Given API has cluster data
    When dashboard page loaded
    Then map renders with markers
    And cluster list shows at least 1 cluster
    And I&W panel shows domain levels
    And response time < 3 seconds
```

## Adapter Budget & Error Tests

```gherkin
Feature: Adapter Budget Governor
  Scenario: Budget exhaustion skips cycle
    Given NVD adapter has daily_limit of 100
    And used_today is 100
    When adapter.run() called
    Then fetch() is NOT called
    And log contains "budget exhausted, skipping"

  Scenario: Rate limit backoff
    Given NVD returns HTTP 429
    When adapter handles error
    Then next retry after 30s
    And subsequent retries double (60s, 120s)
    And after 3 retries, skip cycle

Feature: Adapter Error Handling
  Scenario: Malformed API response
    Given NVD returns invalid JSON
    When adapter runs fetch()
    Then AdapterError raised and caught
    And no events published to bus
    And error logged with source name

  Scenario: Empty feed is normal
    Given CISA KEV returns empty list (no new KEVs today)
    When adapter runs fetch()
    Then 0 events returned (not an error)
    And log contains "0 events" at INFO level

  Scenario: Duplicate event deduplicated
    Given event with (source=nvd, cve_id=CVE-2024-1709) already in store
    When same event fetched again
    Then event NOT published to bus
    And dedup counter increments
```

## GDELT GKG Specific Tests

```gherkin
Feature: GDELT GKG Adapter
  Scenario: GKG fetches themes and tone
    Given GDELT GKG API is reachable
    When GKG adapter runs fetch()
    Then at least 1 event returned
    And each has themes list (non-empty)
    And each has tone value (numeric)
    And no full article text in summary
    And summary length <= 500 characters

  Scenario: GKG entity extraction
    Given a GKG record with themes ["CYBER_ATTACK", "HEALTH"]
    When normalised to UnifiedEvent
    Then entities include sector tag "healthcare"
    And domain is Domain.INFO_OPS
```

## Negative / Adversarial Tests

```gherkin
Feature: Resilience
  Scenario: Clock skew between sources
    Given NVD event timestamp is 2024-02-19T14:00 UTC
    And GDELT event timestamp is 2024-02-19T15:30 UTC+1 (same moment)
    When correlation runs
    Then events correlate correctly (timestamps normalised to UTC)

  Scenario: Entity extraction returns garbage
    Given enrichment extracts entity "the" from a malformed source
    When entity validated
    Then "the" rejected (below minimum entity length)
    And event still published with remaining valid entities

  Scenario: All adapters fail simultaneously
    Given all 6 adapters return errors
    When pipeline cycle runs
    Then no events published (expected)
    And all errors logged
    And previous clusters still served from store
    And dashboard shows stale indicators (not empty)
```

## Data Quality Tests

```gherkin
Feature: GDPR Compliance Verification
  Scenario: No PII in event store
    Given a full pipeline run has completed
    When all stored events examined
    Then no field contains email addresses
    And no field contains phone numbers
    And entity list contains only orgs, sectors, CVEs, countries
    And no person names stored as primary entities

  Scenario: No full article text stored
    Given GDELT events in store
    When event summaries examined
    Then no summary exceeds 500 characters
    And each event has a URL field (link to source, not content)

  Scenario: Profile stays local
    Given profile.yaml exists
    When network traffic monitored during pipeline run
    Then profile.yaml contents never transmitted to any external endpoint
```

## Test Pyramid

```
        /  Manual  \          Dashboard visual check, demo walkthrough
       /  BDD (5)   \         Live adapter + pipeline integration
      /  TDD (25+)   \        Schema, triangulation, I&W, correlation, relevance
     /  Data Quality   \       GDPR compliance, PII detection, freshness
    /  Static Analysis  \      Ruff lint, type checking (mypy), Pydantic validation
```

| Layer | Count | Runner | When |
|-------|-------|--------|------|
| Static | - | Ruff + mypy + pre-commit | Every commit |
| Data Quality | 4 | pytest | Every pipeline run |
| TDD Unit | 25+ | pytest | Every commit |
| BDD Integration | 5 | pytest (live feeds) | Pre-deploy, CI daily |
| Manual | 1 | Human | Pre-demo |

## Acceptance Test for Each Space

### Personal Space
```gherkin
Given the personal dashboard is loaded
And profile.yaml contains sectors, skills, homelab stack
When real data has been ingested
Then at least 1 cluster shows personal relevance note
And at least 1 CVE matches homelab stack (if any exist in NVD)
And CV steering section shows skills with demand percentages
And today's actions list is populated
```

### Business Space
```gherkin
Given the business dashboard is loaded
When real data has been ingested
Then clusters show GBP impact estimates
And countermeasures show cost/benefit with ROI
And I&W domains show financial exposure
And triangulation breakdown is visible for top cluster
```

### Business Value Metric
```gherkin
Feature: GBP Impact Estimation
  Scenario: Ransomware cluster gets £ estimate
    Given cluster with event_type "ransomware" in sector "healthcare"
    When GBP impact calculated
    Then estimate sourced from breach cost lookup table
    And estimate is a positive GBP value
    And remediation cost is lower than exposure
    And ROI = exposure / remediation (> 1)

  Scenario: Unknown event type gets conservative estimate
    Given cluster with event_type not in lookup table
    When GBP impact calculated
    Then estimate is "unquantified"
    And cluster still displays without £ value
```

### Defence Space
```gherkin
Given the defence dashboard is loaded
When real data has been ingested
Then map shows event markers from multiple domains
And I&W panel shows indicators firing with IDs
And attribution panel shows actor profile for top cluster
And counter-tactics show imposed cost on adversary
And all 6 framework tags are present where applicable
```

### Defence Value Metric
```gherkin
Feature: Adversary Cost Estimation
  Scenario: Campaign cost estimated from TTPs
    Given cluster with 3 ATT&CK techniques and 2-week duration
    When adversary cost calculated
    Then estimate based on TTP complexity heuristic
    And imposed cost = sum of countermeasure impacts
    And imposed cost < adversary cost (cost imposition ratio)

  Scenario: Attribution confidence from source agreement
    Given cluster where 3 sources name same threat actor
    And 1 source names different actor
    When attribution scored
    Then primary actor has HIGH confidence
    And alternative actor flagged with LOW confidence
    And contradiction noted
```

## CI Pipeline

```yaml
# Runs on every PR
lint:        ruff check + ruff format --check
typecheck:   mypy engine/ api/
unit:        pytest tests/test_schema/ tests/test_triangulation/
             tests/test_iw/ tests/test_correlation/ tests/test_relevance/
integration: pytest tests/integration/ (live feeds, may skip if offline)
quality:     pytest tests/test_quality/ (PII detection, freshness)
```

PR merges only when all checks pass. Claude on T3 reviews code + test coverage.
