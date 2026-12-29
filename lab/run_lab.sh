#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
"$PY" lab/simulate_activity.py
"$PY" lab/detect_anomalies.py
