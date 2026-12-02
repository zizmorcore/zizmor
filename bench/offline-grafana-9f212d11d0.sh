#!/usr/bin/env bash
set -euo pipefail

source "$(dirname -- "${BASH_SOURCE[0]}")/support.sh"

benchmark_offline grafana/grafana 9f212d11d0ac9c38ada62a7db830844bb9b02905
