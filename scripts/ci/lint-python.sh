#!/usr/bin/env bash
set -euo pipefail

if ! command -v ruff >/dev/null 2>&1 || ! command -v mypy >/dev/null 2>&1; then
  if [[ ! -x .venv/bin/ruff || ! -x .venv/bin/mypy ]]; then
    python3 -m venv .venv
    .venv/bin/pip install --quiet --upgrade pip
    .venv/bin/pip install --quiet -e ".[dev]"
  fi
  export PATH="$PWD/.venv/bin:$PATH"
fi

echo "Running ruff..."
ruff check .
echo "Running mypy..."
mypy threat_horizon/
