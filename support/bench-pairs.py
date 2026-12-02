"""Measure adjacent base/head pairs with Hyperfine."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import random
from statistics import mean, median, stdev
import subprocess
import sys
from tempfile import TemporaryDirectory


def command_line(argv: list[str]) -> str:
    # Hyperfine parses argv itself in shell-free mode.
    return " ".join('"' + arg.replace("\\", "\\\\").replace('"', '\\"') + '"' for arg in argv)


def summarize(measurements: list[dict]) -> dict:
    metrics = defaultdict(list)
    for measurement in measurements:
        for name, metric in measurement.items():
            if name != "exit_code":
                metrics[name].append(metric)

    summary = {}
    for name, metrics in metrics.items():
        values = [metric["value"] for metric in metrics]
        result = {
            "count": len(values),
            "mean": mean(values),
            "stddev": stdev(values) if len(values) > 1 else 0,
            "median": median(values),
            "min": min(values),
            "max": max(values),
        }
        if "unit" in metrics[0]:
            result["unit"] = metrics[0]["unit"]
        summary[name] = result
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, required=True, help="Number of timed pairs")
    parser.add_argument("--warmup", type=int, required=True, help="Warmups per binary")
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.runs < 1 or args.warmup < 0:
        parser.error("--runs must be positive and --warmup must be nonnegative")

    commands = {"base": [args.base, *args.args], "head": [args.head, *args.args]}
    for _ in range(args.warmup):
        for command in commands.values():
            subprocess.run(command, stdout=subprocess.DEVNULL, check=True)

    rng = random.SystemRandom()
    order = ["base", "head"] * (args.runs // 2)
    if args.runs % 2:
        order.append(rng.choice(list(commands)))
    rng.shuffle(order)

    command_lines = {name: command_line(command) for name, command in commands.items()}
    schedule = []
    with TemporaryDirectory() as tmp:
        output = Path(tmp) / "results.json"
        benchmark = ["hyperfine", "--shell=none", "--runs", "1", "--export-json", str(output)]
        for index, first in enumerate(order, start=1):
            second = "head" if first == "base" else "base"
            for side in (first, second):
                name = f"{side} {index}/{args.runs}"
                schedule.append((name, side))
                benchmark.extend(["--command-name", name, command_lines[side]])
        subprocess.run(benchmark, stdout=sys.stderr, check=True)
        results = json.loads(output.read_text(encoding="utf-8"))["results"]

    samples = {name: [] for name in commands}
    for (name, side), result in zip(schedule, results, strict=True):
        if result["name"] != name or len(result["measurements"]) != 1:
            raise ValueError(f"Unexpected Hyperfine result for {name}")
        samples[side].append(result["measurements"][0])

    json.dump(
        {
            "pair_order": order,
            "results": [
                {
                    "command": command_lines[side],
                    "name": side,
                    "measurements": measurements,
                    "summary": summarize(measurements),
                }
                for side, measurements in samples.items()
            ],
        },
        sys.stdout,
    )
    print()


if __name__ == "__main__":
    main()
