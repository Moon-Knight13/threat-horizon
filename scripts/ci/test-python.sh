#!/usr/bin/env bash
set -euo pipefail

if ! command -v pytest >/dev/null 2>&1; then
  if [[ ! -x .venv/bin/pytest ]]; then
    python3 -m venv .venv
    .venv/bin/pip install --quiet --upgrade pip
    .venv/bin/pip install --quiet -e ".[dev]"
  fi
  export PATH="$PWD/.venv/bin:$PATH"
fi

echo "Running pytest..."
pytest tests/ -v --tb=short -m "not integration"
