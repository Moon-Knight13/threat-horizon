#!/usr/bin/env bash
# check-docs-drift.sh — flag when source changes may require documentation updates.
#
# Extends check-explainer-drift.sh (which covers template governing surfaces) to
# cover Threat Horizon's domain documentation: BMAD docs, README, and explainer.
#
# Maps source directories/files to the documentation that describes them. When a
# mapped source changes but its corresponding doc does not appear in the same
# changeset, emits a warning (not a hard failure — domain doc updates are a
# judgment call, unlike explainer drift which is a gate).
#
# Usage:
#   bash scripts/check-docs-drift.sh                 # staged changes
#   bash scripts/check-docs-drift.sh origin/main...  # branch diff
#   STRICT=true bash scripts/check-docs-drift.sh     # exit 1 on drift (CI mode)
set -euo pipefail

STRICT="${STRICT:-false}"
EXIT_CODE=0

if [[ $# -gt 0 ]]; then
    changed="$(git diff --name-only "$@")"
    context="$*"
else
    changed="$(git diff --cached --name-only)"
    context="staged changes"
fi

[[ -n "$changed" ]] || exit 0

# ── Mapping: source patterns → docs that describe them ──────────────────────
# Each entry: regex_pattern|doc_file|description
# Order does not matter; all matching rules fire.
MAPPINGS=(
    # Engine core → Architecture + PRD
    '^(threat_horizon|src)/(engine|core|pipeline)/|^(threat_horizon|src)/models/'
    'docs/bmad/ARCHITECTURE.md'
    'engine/pipeline/model changes'

    # Adapters → Architecture + PRD (adapter table)
    '^(threat_horizon|src)/adapters/'
    'docs/bmad/ARCHITECTURE.md'
    'adapter changes'

    # Adapters → PRD source table
    '^(threat_horizon|src)/adapters/'
    'docs/bmad/PRD.md'
    'adapter changes may affect PRD source table'

    # Test infrastructure → Testing doc
    '^tests/|^(threat_horizon|src)/.*test.*\.py$|^pytest\.ini$|^pyproject\.toml$'
    'docs/bmad/TESTING.md'
    'test infrastructure changes'

    # API layer → Architecture
    '^(threat_horizon|src)/api/'
    'docs/bmad/ARCHITECTURE.md'
    'API layer changes'

    # Dashboard → PRD (FR-30 to FR-35)
    '^(threat_horizon|src)/dashboard/'
    'docs/bmad/PRD.md'
    'dashboard changes may affect PRD functional requirements'

    # I&W engine → PRD + Architecture
    '^(threat_horizon|src)/(iw|indicators|grabo)/'
    'docs/bmad/PRD.md'
    'I&W engine changes'

    '^(threat_horizon|src)/(iw|indicators|grabo)/'
    'docs/bmad/ARCHITECTURE.md'
    'I&W engine changes'

    # Deployment configs → README + explainer
    '^(docker|deploy|\.github/workflows|Dockerfile|compose)'
    'README.md'
    'deployment/CI changes'

    '^(docker|deploy|\.github/workflows|Dockerfile|compose)'
    'docs/explainer/index.html'
    'deployment/CI changes may affect explainer'

    # Project config → README
    '^pyproject\.toml$|^setup\.cfg$|^requirements.*\.txt$'
    'README.md'
    'project config changes'

    # Narrative tracking → PRD + Architecture
    '^(threat_horizon|src)/(narrative|tracking|countermeasure)/'
    'docs/bmad/PRD.md'
    'narrative tracking changes'

    '^(threat_horizon|src)/(narrative|tracking|countermeasure)/'
    'docs/bmad/ARCHITECTURE.md'
    'narrative tracking changes'

    # Schema/model changes → Architecture
    '^(threat_horizon|src)/.*schema.*|^(threat_horizon|src)/.*models?\.(py|sql)$'
    'docs/bmad/ARCHITECTURE.md'
    'schema/model changes'
)

# ── Evaluate mappings ───────────────────────────────────────────────────────
declare -A warnings=()  # doc → list of reasons

i=0
while [[ $i -lt ${#MAPPINGS[@]} ]]; do
    pattern="${MAPPINGS[$i]}"
    doc="${MAPPINGS[$((i+1))]}"
    desc="${MAPPINGS[$((i+2))]}"
    i=$((i + 3))

    # Check if any changed file matches source pattern
    if grep -qE "$pattern" <<<"$changed"; then
        # Check if corresponding doc is also in changeset
        if ! grep -qxF "$doc" <<<"$changed"; then
            if [[ -n "${warnings[$doc]:-}" ]]; then
                warnings[$doc]="${warnings[$doc]}, $desc"
            else
                warnings[$doc]="$desc"
            fi
        fi
    fi
done

# ── Report ──────────────────────────────────────────────────────────────────
if [[ ${#warnings[@]} -gt 0 ]]; then
    echo "──────────────────────────────────────────────────────────────" >&2
    echo "docs-drift: $context touch source files whose documentation" >&2
    echo "may need updating:" >&2
    echo "" >&2

    for doc in "${!warnings[@]}"; do
        if [[ -f "$doc" ]]; then
            echo "  $doc" >&2
            echo "    reason: ${warnings[$doc]}" >&2
        else
            echo "  $doc (file not yet created)" >&2
            echo "    reason: ${warnings[$doc]}" >&2
        fi
    done

    echo "" >&2
    echo "Review each doc and update if the change alters what it describes." >&2
    echo "If no doc update needed, this is informational only." >&2

    if [[ "$STRICT" == "true" ]]; then
        echo "" >&2
        echo "STRICT mode: failing. Set SKIP=docs-drift to bypass." >&2
        EXIT_CODE=1
    fi

    echo "──────────────────────────────────────────────────────────────" >&2
fi

exit "$EXIT_CODE"
