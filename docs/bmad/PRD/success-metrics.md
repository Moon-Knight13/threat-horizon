# Success Metrics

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
