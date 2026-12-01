#!/usr/bin/env bash
set -euo pipefail

source "$(dirname -- "${BASH_SOURCE[0]}")/support.sh"

BENCH_WARMUP=1 BENCH_RUNS=3 benchmark_online --collect=workflows woodruffw-experiments/extreme-workflows@n200
