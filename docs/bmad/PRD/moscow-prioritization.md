# MoSCoW Prioritization

## MUST (~30h solo, ~20h with Claude agents parallelising adapters)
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

## SHOULD (Team adds, ~15h)
Vertex AI NER (improves entity extraction), ATT&CK semantic mapping, D3FEND
countermeasure generation, countermeasure dashboard cards, GBP impact estimates.

## COULD (If ahead, ~8.5h)
DISARM Red/Blue mapping, full I&W indicator detail, PMESII-PT, sentiment in
triangulation, adversary cost estimation, attribution panel.

## WON'T (Post-hackathon, architected for now)
Career lens (full), financial lens, CV analysis, Docker homelab, Palantir
Foundry, investigation tool handoff, MCP server.
