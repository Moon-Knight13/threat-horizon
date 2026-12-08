#!/usr/bin/env bash
set -euo pipefail
echo "Running ruff..."
ruff check .
echo "Running mypy..."
mypy threat_horizon/
