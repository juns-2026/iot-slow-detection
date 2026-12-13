#!/usr/bin/env bash
set -eo pipefail
cd "$(dirname "$0")/.."
python -u scripts/test_capacity_v1.py 2>&1 | tee records/test_capacity_v1.log
python scripts/plot_test_capacity_v1.py
bash scripts/index_test_capacity_v1.sh
