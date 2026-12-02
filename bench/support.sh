#!/usr/bin/env bash

# Quote argv for Hyperfine's shell-free command parser.
benchmark_command() {
    local arg
    for arg in "$@"; do
        arg=${arg//\\/\\\\}
        arg=${arg//\"/\\\"}
        printf '"%s" ' "$arg"
    done
}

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

    local tmp
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    hyperfine --shell=none --warmup "${BENCH_WARMUP:-2}" --runs "${BENCH_RUNS:-10}" \
        --export-json "$tmp/results.json" \
        --command-name base "$(benchmark_command "$base" "$@")" \
        --command-name head "$(benchmark_command "$head" "$@")" >&2
    cat "$tmp/results.json"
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
