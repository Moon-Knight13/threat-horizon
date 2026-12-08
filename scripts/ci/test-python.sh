#!/usr/bin/env bash
set -euo pipefail
echo "Running pytest..."
pytest tests/ -v --tb=short
