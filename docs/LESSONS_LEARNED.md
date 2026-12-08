# Lessons Learned — Threat Horizon Hackathon

A candid engineering retrospective on building a multi-domain intelligence engine with an AI-augmented swarm workflow.

## What Worked

1. **BMAD Specs as the Shared Contract**
   Writing `docs/bmad/PRD/`, `docs/bmad/ARCHITECTURE/component-specifications.md`, and `docs/bmad/TESTING.md` upfront meant parallel agents could implement 8 adapters, correlation, triangulation, I&W, API, and dashboard modules simultaneously without inventing conflicting schemas.

2. **Isolated Git Worktrees + Strict TDD**
   Giving each story its own `git worktree` off `origin/main` prevented file-level collisions across parallel agents. Writing unit tests first (with mocked HTTP via `httpx.MockTransport`) kept velocity high and ensured `BaseAdapter` fault isolation worked before touching live APIs.

3. **Zero-Auth Public OSINT + Graceful Fallback**
   Selecting free, zero-auth feeds (NVD, CISA KEV, GDELT, HackerNews, Gov CERT RSS, Arbeitnow) eliminated secret-management bottlenecks during the hackathon, while fixture fallbacks guaranteed the dashboard never rendered a blank screen if an upstream feed throttled.

4. **Static Type & Lint Gates (`mypy --strict` + `ruff`)**
   Running `mypy --strict` and `ruff` on every branch caught subtle contract mismatches (e.g., naive vs. UTC-aware datetimes, `Summary` length bounds, and optional metadata fields) before PRs were merged.

## What Didn't Work / Friction Points

1. **GitHub GraphQL Rate Limits Under Parallel Swarm Updates**
   Running `scripts/board.sh` (which uses `gh project item-list` / GraphQL) concurrently across multiple agents exhausted the hourly GraphQL quota. **Mitigation:** Switching PR creation and issue reads to GitHub's REST API (`gh api repos/.../pulls`) and batching board reads via project node ID.

2. **Cloud Run Cold-Start & Packaging Gaps**
   Our first Cloud Run deployment returned empty `/events` on cold start and lacked `data/` inside the container images:
   - `Dockerfile.api` and `Dockerfile.dashboard` initially omitted `COPY data/ data/` (needed for `data/indicators/grabo_iw.json`).
   - `deploy/gcp/cloudbuild.yaml` relied on `${SHORT_SHA}`, which is empty during manual `gcloud builds submit` runs.
   - Fresh containers needed `THREAT_HORIZON_HYDRATE_ON_STARTUP=1` plus an automatic `/refresh` fallback in the dashboard loader.

3. **Initial Cyber/CVE Skew in Live Ingestion**
   NVD's high volume of daily CVEs initially drowned out geopolitical, social, and government CERT signals in the top cluster list, making the early UI look cyber-only despite having 6 domains wired.

## Key Insights & Surprises

- **Structured Contradiction Detection Beats Naive NLP for MVP:** Using GDELT Goldstein polarity flips, CAMEO cooperation (`01`–`05`) vs. conflict (`13`–`20`) codes, and KEV status disagreements delivered explainable contradiction scoring with zero LLM latency or hallucination risk.
- **Commanders Need Proof, Not Just a Number:** Early UI reviews showed that displaying `confidence: 0.78` was meaningless without showing *which* domains (`cyber [A]`, `government [A]`, `social [C]`), *which* shared entities bridged them, and clickable source URLs.
- **Human Judgment Remains the Bottleneck—and the Value:** AI agents can write 50+ PRs in hours, but deciding what an intelligence analyst actually needs to see on screen—and rejecting technically valid but operationally noisy outputs—requires human domain context.
