#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

exec sudo "$ROOT/.venv/bin/python"     "$ROOT/scripts/device_manager.py" "restart"
