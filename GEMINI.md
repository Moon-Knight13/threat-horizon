# Gemini CLI Autonomous Workflow

## Role

Gemini CLI picks up GitHub issues from the project board, implements them, and
opens PRs. Claude on T3 reviews PRs. Human approves merges.

## Workflow Loop

```bash
# Claim next ready issue
bash scripts/board.sh next
bash scripts/board.sh claim <issue_number>

# Read the story
gh issue view <issue_number>

# Implement
# - Read docs/bmad/PRD.md for requirements
# - Read docs/bmad/ARCHITECTURE.md for schemas and patterns
# - Read docs/bmad/TESTING.md for test expectations
# - Write tests first (TDD)
# - Implement until tests pass

# Verify
pytest tests/
ruff check .
mypy threat_horizon/

# Commit and PR
git checkout -b feat/<issue_number>-<short-name>
git add <changed files>
git commit -m "feat: <description>

Closes #<issue_number>"
git push -u origin feat/<issue_number>-<short-name>
gh pr create --title "<description>" --body "Closes #<issue_number>"

# Move card
bash scripts/board.sh move <issue_number> "In Review"

# Next
bash scripts/board.sh next
```

## Rules

1. One branch, one PR per issue. PR title matches issue title.
2. `Closes #N` in PR body links to board card.
3. Never touch a card already assigned or In Progress.
4. Write tests BEFORE implementation (TDD).
5. All tests must pass before opening PR.
6. Read BMAD docs for context — they contain schemas, formulas, and acceptance criteria.
7. Follow existing code patterns. Check similar files before writing new ones.
8. No secrets in code. No PII. Profile data stays in profile.yaml (gitignored).

## Key Files

| File | Purpose |
|------|---------|
| `docs/bmad/PRD.md` | Requirements, functional specs, formulas |
| `docs/bmad/ARCHITECTURE.md` | Schemas, pipeline, adapter interface |
| `docs/bmad/TESTING.md` | Test strategy, Gherkin scenarios, done criteria |
| `pyproject.toml` | Dependencies, tool config |
| `profile.yaml.example` | Personal relevance profile template |

## Adapter Pattern

Every adapter implements:

```python
class BaseAdapter:
    async def fetch(self) -> list[RawEvent]: ...
    async def normalise(self, raw: list[RawEvent]) -> list[UnifiedEvent]: ...

    # Budget: max requests per cycle, backoff on failure
    # Staleness: track last_success, alert if stale > threshold
    # Isolation: publish independently, fail independently
```

## Schema Quick Reference

Core models in `threat_horizon/models/`:
- `UnifiedEvent` — normalised event from any source
- `ThreatCluster` — correlated group of events
- `TriangulationScore` — confidence scoring result
- `IWWarning` — indicators and warnings output
- `PersonalRelevance` — personal space relevance score
