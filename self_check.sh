#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
node run_cases.mjs
node baseline_compare.mjs
node mutation_check.mjs
