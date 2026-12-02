#!/usr/bin/env bash
set -euo pipefail

source "$(dirname -- "${BASH_SOURCE[0]}")/support.sh"

benchmark_online --collect=workflows python/cpython@48f88310044c
