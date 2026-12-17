#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"

exec sudo "$ROOT/.venv/bin/python" \
    -m scripts.review_console
