#!/usr/bin/env -S uv run --script --locked
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///

import argparse
from collections import defaultdict
import json
from math import comb
import os
from pathlib import Path
from statistics import median, quantiles


def milliseconds(seconds: float) -> str:
    return f"{seconds * 1000:.3f}".rstrip("0").rstrip(".")


def samples(result: dict, metric: str) -> list[float]:
    return [run[metric]["value"] for run in result["measurements"]]


def wall_clock_stats(times: list[float]) -> tuple[float, str]:
    if len(times) == 1:
        lower = middle = upper = times[0]
    else:
        lower, middle, upper = quantiles(times, method="inclusive")

    spread = f"[{milliseconds(lower)}–{milliseconds(upper)}]"
    return middle, f"{milliseconds(middle)} {spread}"


def percent(change: float) -> str:
    delta = round(change * 100, 1)
    return f"{delta:+g}%" if delta else "0%"


def median_interval(values: list[float]) -> tuple[float, float] | None:
    """Return a distribution-free interval with at least 95% coverage."""
    ordered = sorted(values)
    count = len(ordered)
    tail_outcomes = 0
    interval = None
    # Each binomial tail can account for at most 2.5% of the outcomes.
    max_tail_outcomes = 2**count // 40

    for rank in range(count // 2):
        tail_outcomes += comb(count, rank)

        if tail_outcomes > max_tail_outcomes:
            break

        interval = ordered[rank], ordered[-rank - 1]

    return interval


def report_row(name: str, paths: list[Path]) -> str:
    base_times, head_times = [], []
    base_cpus, head_cpus = [], []
    changes_by_runner = []
    failed_pairs = 0

    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        failed_pairs += len(data.get("failed_pairs", []))
        base, head = data["results"]
        base_wall_times = samples(base, "time_wall_clock")
        head_wall_times = samples(head, "time_wall_clock")
        base_times.extend(base_wall_times)
        head_times.extend(head_wall_times)

        if name.startswith("online-"):
            base_cpus.extend(samples(base, "time_cpu"))
            head_cpus.extend(samples(head, "time_cpu"))

        if "pair_order" in data:
            pair_order = data["pair_order"]

            if not len(pair_order) == len(base_wall_times) == len(head_wall_times):
                raise ValueError(f"Mismatched pair counts in {path}")

            pair_changes = [
                head_time / base_time - 1
                for base_time, head_time in zip(base_wall_times, head_wall_times)
            ]
            changes_by_runner.append(pair_changes)

    base_median, base_wall = wall_clock_stats(base_times)
    head_median, head_wall = wall_clock_stats(head_times)
    confidence = "—"

    if changes_by_runner:
        if len(changes_by_runner) != len(paths):
            raise ValueError("Repeated runner results must all be paired")

        if len(changes_by_runner) == 1:
            changes = changes_by_runner[0]
        else:
            # Use one independent observation per runner.
            changes = [median(runner_changes) for runner_changes in changes_by_runner]

        change = percent(median(changes))
        interval = median_interval(changes)

        if interval is not None:
            confidence = f"[{percent(interval[0])}, {percent(interval[1])}]"
    else:
        change = percent(head_median / base_median - 1) if base_median else "n/a"

    if failed_pairs:
        successful_pairs = len(base_times)
        total_pairs = successful_pairs + failed_pairs
        change += f" ({successful_pairs}/{total_pairs} pairs)"

    cpu = "—"

    if base_cpus:
        base_cpu = milliseconds(median(base_cpus))
        head_cpu = milliseconds(median(head_cpus))
        cpu = f"{base_cpu} → {head_cpu}"

    return f"| {name} | {base_wall} | {head_wall} | {change} | {confidence} | {cpu} |"


def github_header() -> str:
    event = Path(os.environ["GITHUB_EVENT_PATH"])

    with event.open(encoding="utf-8") as source:
        pr = json.load(source)["pull_request"]

    server = os.environ["GITHUB_SERVER_URL"]
    repo = os.environ["GITHUB_REPOSITORY"]
    run = os.environ["GITHUB_RUN_ID"]
    return (
        "### Benchmark results\n\n"
        f"Base {pr['base']['sha']} · Head {pr['head']['sha']} · "
        f"[Workflow run]({server}/{repo}/actions/runs/{run})\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Render Hyperfine benchmark results as a Markdown table."
    )
    parser.add_argument("results", type=Path, nargs="+", metavar="RESULT.json")
    parser.add_argument(
        "--github", action="store_true", help="Include PR revisions and the workflow run link."
    )
    args = parser.parse_args()

    benchmarks = defaultdict(list)

    for path in args.results:
        benchmarks[path.stem].append(path)

    rows = []

    for name, paths in benchmarks.items():
        try:
            rows.append(report_row(name, paths))
        except (OSError, ValueError, KeyError, TypeError, ZeroDivisionError) as error:
            parser.exit(1, f"{name}: {error}\n")

    if args.github:
        print(github_header())

    print("| Benchmark | Base wall (ms) | Head wall (ms) | Change | 95% CI | CPU (ms) |")
    print("| --- | ---: | ---: | ---: | ---: | ---: |")
    print("\n".join(rows))


if __name__ == "__main__":
    main()
