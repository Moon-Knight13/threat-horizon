# Team & Approach — Threat Horizon

> **1-Page Presentation Brief (Criteria 05: Cross-Domain & AI-Augmented Collaboration)**

## 1. Honest Framing: Solo Domain Operator + AI Engineering Swarm

Threat Horizon was built by a **solo human operator** paired with a structured **AI-augmented engineering swarm**. Rather than hiding that model, we designed our workflow around it—treating human domain judgement and AI parallel execution as complementary roles with explicit quality gates:

| Role | Owner | Responsibilities |
|------|-------|------------------|
| **Mission & Domain Lead** | Human Operator | Problem framing, Grabo I&W methodology, source grading (`A`/`B`/`C`), operational priorities, final PR & deployment sign-off |
| **Architecture & Quality Gates** | Claude / BMAD Specs | Requirements (`docs/bmad/PRD/`), component contracts (`docs/bmad/ARCHITECTURE/`), Gherkin acceptance criteria (`docs/bmad/TESTING.md`), PR review |
| **Parallel Implementation Swarm** | Antigravity / Gemini Agents | Isolated `git worktree` execution per story, strict TDD (tests written before code), `pytest` / `ruff` / `mypy --strict` verification |

## 2. Multi-Perspective by Design

Cross-functional thinking is embedded directly in the architecture:

- **6+ Intelligence Domains:** `cyber` (NVD, CISA KEV), `geopolitical` (GDELT Events), `info_ops` (GDELT GKG), `social` (HackerNews), `government` (5 national CERT RSS feeds: CISA, NCSC, ACSC, ANSSI, BSI), and `career` (Arbeitnow, HN Who's Hiring).
- **Triangulation Over Silos:** Single-source social signals are capped at `0.4` confidence; high confidence requires cross-source, cross-domain corroboration.
- **Three Operational Spaces:** The same intelligence graph serves **Personal** (career & homelab exposure), **Business** (sector & vendor risk), and **Defence** (Grabo I&W posture, triangulation proofs, and D3FEND / DISARM Blue countermeasures).

## 3. Evidence of Disciplined Iteration

- **36 Core Stories (`#2`–`#37`)** tracked on GitHub Project #18 across Epics 1–9, all closed and marked `Done`.
- **55+ Closed/Merged PRs** (through PR `#91`) and **61 commits** on `main` (`b9323e8`), each scoped to an isolated feature branch and worktree.
- **Automated Quality Gates:** Every PR verified against `pytest`, `ruff check .`, and `mypy --strict` before merge.
- **Live Cloud Run Iteration:** Multiple build-deploy-verify cycles on GCP (`naddaichack26lon-644` / `europe-west2`) catching and fixing cold-start hydration, Docker `data/` packaging, and UX clarity.

## 4. Openness to External Feedback

To counter single-perspective blind spots during the hackathon, we scheduled a **10-minute peer review** with an external hackathon participant focused on three questions:
1. *Can a non-author understand why a cluster is trusted within 10 seconds?*
2. *Do the I&W panels read as operational posture rather than raw math?*
3. *What domain or source blind spot stands out first?*
