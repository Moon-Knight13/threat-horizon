#!/usr/bin/env bash
# check-readme-freshness.sh — validate README.md contains expected sections
# and cross-references match reality.
#
# Runs in CI or locally. Checks:
# 1. Required sections exist (project name, install, usage, architecture ref)
# 2. Referenced files actually exist
# 3. Badge URLs are well-formed
# 4. No template placeholder text remains
set -euo pipefail

README="${1:-README.md}"
EXIT_CODE=0

if [[ ! -f "$README" ]]; then
    echo "ERROR: $README not found" >&2
    exit 1
fi

warn() { echo "readme-freshness: WARNING: $1" >&2; EXIT_CODE=1; }
info() { echo "readme-freshness: $1" >&2; }

# ── Check for template placeholders ─────────────────────────────────────────
if grep -qi "claude.secure.template\|claude_template_repo\|language-agnostic.*template" "$README"; then
    warn "README still contains template placeholder text. Update for Threat Horizon."
fi

# ── Check required sections ─────────────────────────────────────────────────
for section in "## " "Install\|Setup\|Getting Started" "Usage\|Quick Start\|Getting Started" "Architecture\|How it works\|What It Does"; do
    if ! grep -qiE "^#.*($section)" "$README" 2>/dev/null; then
        # Fallback: check without anchor
        if ! grep -qi "$section" "$README" 2>/dev/null; then
            warn "Missing section matching: $section"
        fi
    fi
done

# ── Check internal file references exist ────────────────────────────────────
# Match markdown links like [text](path/to/file) but not URLs
grep -oP '\]\(\K[^)]+' "$README" | grep -v '^http' | grep -v '^#' | while read -r ref; do
    # Strip anchor
    file="${ref%%#*}"
    if [[ -n "$file" ]] && [[ ! -f "$file" ]] && [[ ! -d "$file" ]]; then
        warn "Broken reference: $ref (file not found)"
    fi
done

# ── Check badge image URLs are well-formed ──────────────────────────────────
grep -oP '!\[.*?\]\(\K[^)]+' "$README" | while read -r url; do
    if [[ "$url" == http* ]]; then
        # Verify it's not pointing at template repo
        if echo "$url" | grep -qi "claude_template_repo" && ! echo "$url" | grep -qi "threat-horizon"; then
            warn "Badge URL still references template repo: $url"
        fi
    fi
done

if [[ $EXIT_CODE -eq 0 ]]; then
    info "README.md passed freshness checks"
fi

exit "$EXIT_CODE"
