#!/usr/bin/env bash
set -euo pipefail

source "$(dirname -- "${BASH_SOURCE[0]}")/support.sh"

benchmark_online --collect=workflows woodruffw-experiments/extreme-workflows@n200
