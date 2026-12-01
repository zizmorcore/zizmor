#!/usr/bin/env -S uv run --script --locked
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///

import argparse
import json
from pathlib import Path


def wall_clock_stats(result: dict) -> tuple[float, float]:
    stats = result["summary"]["time_wall_clock"]
    mean, stddev = stats["mean"], stats["stddev"]
    if type(mean) not in (int, float) or type(stddev) not in (int, float):
        raise ValueError("expected numeric wall-clock mean and standard deviation")
    return mean, stddev


def milliseconds(seconds: float) -> str:
    return f"{seconds * 1000:.3f}".rstrip("0").rstrip(".")


def report_row(path: Path) -> str:
    with path.open(encoding="utf-8") as source:
        base, head = json.load(source)["results"]
    base_mean, base_stddev = wall_clock_stats(base)
    head_mean, head_stddev = wall_clock_stats(head)

    change = "n/a"
    if base_mean != 0:
        delta = round((head_mean / base_mean - 1) * 100, 1)
        change = f"{delta:+g}%" if delta else "0%"

    return (
        f"| {path.stem} | {milliseconds(base_mean)} ± {milliseconds(base_stddev)} "
        f"| {milliseconds(head_mean)} ± {milliseconds(head_stddev)} | {change} |"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Render Hyperfine benchmark results as a Markdown table."
    )
    parser.add_argument("results", type=Path, nargs="+", metavar="RESULT.json")
    args = parser.parse_args()

    rows = []
    for path in args.results:
        try:
            rows.append(report_row(path))
        except (OSError, ValueError, KeyError, TypeError) as error:
            parser.exit(1, f"{path}: {error}\n")

    print("| Benchmark | Base (ms) | Head (ms) | Change |")
    print("| --- | ---: | ---: | ---: |")
    print("\n".join(rows))


if __name__ == "__main__":
    main()
