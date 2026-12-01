#!/usr/bin/env bash
set -euo pipefail

source "$(dirname -- "${BASH_SOURCE[0]}")/support.sh"

benchmark_offline python/cpython 48f88310044c6ef877f3b0761cf7afece2f8fb3a
