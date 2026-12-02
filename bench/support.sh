#!/usr/bin/env bash

benchmark() (
    local base="${ZIZMOR_BASE:?Set ZIZMOR_BASE to a release binary}"
    local head="${ZIZMOR_HEAD:?Set ZIZMOR_HEAD to a release binary}"
    [[ "$base" = /* ]] || base="$PWD/$base"
    [[ "$head" = /* ]] || head="$PWD/$head"

    local binary
    for binary in "$base" "$head"; do
        if [[ ! -f "$binary" || ! -x "$binary" ]]; then
            printf 'Not an executable file: %s\n' "$binary" >&2
            return 1
        fi
    done

    python3 "$(dirname -- "${BASH_SOURCE[0]}")/../support/bench-pairs.py" \
        --warmup "${BENCH_WARMUP:-2}" --runs "${BENCH_RUNS:-10}" "$base" "$head" "$@"
)

benchmark_online() {
    : "${GH_TOKEN:?Set GH_TOKEN to run online benchmarks}"
    benchmark --format=plain --no-exit-codes --no-config "$@"
}

benchmark_offline() (
    local repository="$1" commit="$2"
    local tmp
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    curl --fail --silent --show-error --location --retry 3 \
        --output "$tmp/source.zip" "https://github.com/$repository/archive/$commit.zip"
    unzip -q "$tmp/source.zip" -d "$tmp"
    benchmark --offline --format=plain --no-exit-codes --no-config \
        "$tmp/${repository##*/}-$commit"
)
