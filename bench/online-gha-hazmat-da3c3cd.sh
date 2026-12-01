#!/usr/bin/env bash
set -euo pipefail

source "$(dirname -- "${BASH_SOURCE[0]}")/support.sh"

benchmark_online woodruffw/gha-hazmat@da3c3cd
