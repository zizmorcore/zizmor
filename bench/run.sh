#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export LC_ALL=C

output_dir=target/bench
mkdir -p -- "$output_dir"
tmp=$(mktemp -d "$output_dir/.run.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

for script in bench/{basic,offline,online}-*.sh; do
    name=${script##*/}
    printf '\nRunning %s\n' "${name%.sh}" >&2
    "$script" > "$tmp/${name%.sh}.json"
done

mv -- "$tmp"/*.json "$output_dir/"
