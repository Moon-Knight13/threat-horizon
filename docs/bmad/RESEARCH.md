# Research — Open Source Landscape

**Date:** 2026-12-07
**BMAD Stage:** Discovery / Requirements

## Tools Studied

### Tier 1: Threat Intelligence Platforms

| Tool | License | Learn From | Gap We Fill |
|------|---------|-----------|-------------|
| OpenCTI | Apache 2.0 | Connector SDK, STIX 2.1 knowledge graph, 400+ connectors | Cyber-only, no triangulation, no I&W, no personal relevance |
| MISP | AGPL-3.0 | Enrichment module architecture, 33+ expansion modules, STIX import/export | Sharing-focused not analysis, no multi-domain, no confidence formula |
| IntelOwl | AGPL-3.0 | Plugin system (analyzers → connectors → playbooks), Django+Celery async pipeline | Single-observable analysis, no event fusion, no correlation |

### Tier 2: OSINT Collection

| Tool | License | Learn From | Gap We Fill |
|------|---------|-----------|-------------|
| SpiderFoot | GPL-3.0 | 200+ modules, pub/sub event model, sfp_*.py auto-discovery | Target-centric (investigate entity) not event-centric (monitor feeds) |
| Taranis AI | EUPL | Full pipeline (collect → enrich → analyze → report), story aggregation | Single-lens (CSIRT), no multi-domain, no triangulation |
| God's Eye View | MIT | One module per source, staleness tracking, budget governors, dead reckoning, MCP server | No correlation engine, no cyber/financial/career, geospatial fusion only |

### Tier 3: Correlation Engines

| Tool | License | Learn From | Gap We Fill |
|------|---------|-----------|-------------|
| OpenSearch Security Analytics | Apache 2.0 | Correlation score metric, rule-based correlation DSL | Tied to OpenSearch, SIEM-only |
| Wazuh AI Correlation | (check) | ML risk scoring, semantic similarity for grouping | Wazuh-specific, no multi-source triangulation |
| CNSL | (check) | Kill Chain Confidence (0-100%), explicit confidence percentage | Linux host SIEM only |

### Tier 4: Career Intelligence

| Tool | License | Learn From | Gap We Fill |
|------|---------|-----------|-------------|
| JAAT | (academic) | O*NET skill taxonomy mapping from job postings | Research-grade, not a product |
| Arte.ai | MIT | Resume vs job posting gap detection | One-shot comparison, not continuous feed |

## Key Discoveries

### LurkAPI (from OSINT Newsletter tools)
16 social platforms in 1 JSON format with MCP server. Replaces need for separate
Bluesky + Reddit + Mastodon + Telegram adapters. Post-hackathon priority.

### UCDP (Uppsala Conflict Data Program)
Academic-grade structured conflict event datasets. Free. Strong geopolitical feed.

### HullCipher
Detects sanctioned vessels changing name/MMSI/flag. Unique sanctions evasion signal.

### Registry Lookup
479M+ entities across 309 jurisdictions. Company data at scale for financial lens.

### God's Eye View Patterns
Best architectural patterns of any tool studied:
- One module per source with independent refresh + budget
- Staleness tracking surfaced in output
- Dead reckoning for sparse feeds
- Cross-layer handoff between data types
- MCP server for agent access
- Entity-scope guardrail (events not people)

## Patterns Adopted

| Pattern | Source | Applied To |
|---------|--------|-----------|
| Connector SDK | OpenCTI | BaseAdapter interface |
| Plugin auto-discovery | SpiderFoot | Adapter registration |
| Async task pipeline | IntelOwl (Celery) | Enrichment pipeline |
| Enrichment module hot-load | MISP | NER, classification, framework mapping |
| Budget governors per source | God's Eye View | Per-adapter quota tracking |
| Staleness in output | God's Eye View | freshness field on UnifiedEvent |
| Story-level aggregation | Taranis AI | Correlation engine |
| Correlation score metric | OpenSearch | Triangulation scorer |
| Op/Tac/Strat taxonomy | CTI-Tooling | Source organization |
| O*NET skill taxonomy | JAAT | Career skill standardization |

## Source Audit (Three Gates)

Every source must pass: (1) free, (2) no account required, (3) no UK GDPR risk.

### Hackathon MVP: 6 sources (all PASS)
NVD, CISA KEV, GDELT Events, GDELT GKG, HackerNews, Gov CERT RSS ×5

OTX dropped (requires account). LurkAPI dropped (requires account + paid).
Cloudflare Radar dropped (requires Cloudflare account).

### Week 2 Post-Hackathon: +7 = 13 (all zero-account)
UCDP, OFAC SDN, UK Sanctions, SEC EDGAR, CrisisWatch, Bluesky firehose,
keyless STIX/TAXII feeds

### Week 3-4: +1 = 14 (one exception: FRED needs free email key)
FRED economic data

### Sources requiring accounts (deferred, optional enrichment only)
OTX, LurkAPI, Cloudflare Radar, Registry Lookup, GreyNoise, CrowdSec

### Full zero-account catalog: ~20 identified
Full catalog with accounts: 88 identified

## What Nobody Does (Confirmed)

Checked across all studied tools, 500+ CTI bookmarks, 290+ OSINT tools,
60-country resource catalog:

1. Multi-domain event correlation (6 domains fused)
2. Contradiction detection (disagreement raises importance)
3. Grabo I&W prediction (123 indicators, threshold logic)
4. Personal relevance scoring (profile-aware)
5. Career intelligence feed (continuous, not one-shot)
6. Multi-source triangulation with grade weighting

## References

- [OpenCTI](https://filigran.io/products/opencti)
- [MISP](https://misp-project.org)
- [IntelOwl](https://github.com/intelowlproject/IntelOwl)
- [SpiderFoot](https://github.com/smicallef/spiderfoot)
- [Taranis AI](https://github.com/taranis-ai/taranis-ai)
- [God's Eye View](https://github.com/bilawalsidhu/gods-eye-view)
- [Open_Source-CTI-Tooling](https://github.com/Chick3nHawk01/Open_Source-CTI-Tooling)
- [OSINT-Resources-by-Countries](https://github.com/D-XPL01T/OSINT-Resources-by-Countries-GLOBAL)
- [OSINT Newsletter Tools](https://tools.osintnewsletter.com/osint-tools)
- [OpenSearch Correlation](https://opensearch.org/platform/event-correlation/)
- [GdeltForge](https://pypi.org/project/gdeltforge/)
- [JAAT](https://learnworkecosystemlibrary.com/initiatives/job-ad-analysis-toolkit-jaat-loyola-university-chicago/)
- [LurkAPI](https://tools.osintnewsletter.com/osint-tools) (from OSINT Newsletter catalog)
- [UCDP](https://ucdp.uu.se/) (Uppsala Conflict Data Program)
