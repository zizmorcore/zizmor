#!/usr/bin/env -S uv run --script --locked
# /// script
# requires-python = ">=3.11"
# dependencies = ["astral-dev-toolchain-hyperfine==2.0.0"]
# ///

import argparse
import json
import os
from pathlib import Path
import random
import subprocess
import sys
from tempfile import TemporaryDirectory


WORKLOADS = {
    "basic-help": ("--help",),
    "basic-startup": ("--version",),
    "offline-cpython-48f88310044c": ("python/cpython", "48f88310044c6ef877f3b0761cf7afece2f8fb3a"),
    "offline-grafana-9f212d11d0": ("grafana/grafana", "9f212d11d0ac9c38ada62a7db830844bb9b02905"),
    "online-cpython-48f88310044c-workflows": ("--collect=workflows", "python/cpython@48f88310044c"),
    "online-cpython-48f88310044c": ("python/cpython@48f88310044c",),
    "online-extreme-workflows-n200": ("--collect=workflows", "woodruffw-experiments/extreme-workflows@n200"),
    "online-gha-hazmat-da3c3cd": ("woodruffw/gha-hazmat@da3c3cd",),
}

AUDIT_ARGS = ("--format=plain", "--no-exit-codes", "--no-config")


def workload_args(name: str, directory: Path) -> tuple[str, ...]:
    args = WORKLOADS[name]
    if name.startswith("offline-"):
        repository, revision = args
        archive = directory / "source.zip"
        url = f"https://github.com/{repository}/archive/{revision}.zip"
        subprocess.run(
            ["curl", "--fail", "--silent", "--show-error", "--location", "--retry", "3", "--output", str(archive), url],
            check=True,
        )
        subprocess.run(["unzip", "-q", str(archive), "-d", str(directory)], check=True)
        return ("--offline", *AUDIT_ARGS, str(directory / f"{repository.split('/')[1]}-{revision}"))
    if name.startswith("online-"):
        return (*AUDIT_ARGS, *args)
    return args


def quote_command(argv: list[str]) -> str:
    # Hyperfine parses argv in shell-free mode.
    return " ".join('"' + arg.replace("\\", "\\\\").replace('"', '\\"') + '"' for arg in argv)


def benchmark(commands: dict[str, list[str]], runs: int, warmup: int, raw_output: Path) -> dict:
    for _ in range(warmup):
        for command in commands.values():
            subprocess.run(command, stdout=subprocess.DEVNULL, check=True)

    order = ["base", "head"] * (runs // 2)
    if runs % 2:
        order.append(random.choice(["base", "head"]))
    random.shuffle(order)

    command_lines = {name: quote_command(command) for name, command in commands.items()}
    schedule = [side for first in order for side in (first, "head" if first == "base" else "base")]
    args = ["hyperfine", "--shell=none", "--runs", "1", "--export-json", str(raw_output)]
    for side in schedule:
        args.extend(["--command-name", side, command_lines[side]])
    subprocess.run(args, stdout=sys.stderr, check=True)

    samples = {side: [] for side in commands}
    results = json.loads(raw_output.read_text(encoding="utf-8"))["results"]
    for side, result in zip(schedule, results, strict=True):
        if result["name"] != side:
            raise ValueError(f"Expected Hyperfine result for {side}")
        [measurement] = result["measurements"]
        samples[side].append(measurement)

    return {
        "pair_order": order,
        "results": [
            {"name": side, "command": command_lines[side], "measurements": measurements}
            for side, measurements in samples.items()
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark two zizmor release binaries")
    parser.add_argument("--only", nargs="+", choices=WORKLOADS, help="Run selected workloads")
    parser.add_argument("--runs", type=int, default=os.environ.get("BENCH_RUNS", "10"))
    parser.add_argument("--warmup", type=int, default=os.environ.get("BENCH_WARMUP", "2"))
    args = parser.parse_args()
    if args.runs < 1 or args.warmup < 0:
        parser.error("--runs must be positive and --warmup must be nonnegative")

    os.chdir(Path(__file__).resolve().parents[1])
    os.environ["LC_ALL"] = "C"
    binaries = {}
    for side in ("base", "head"):
        variable = f"ZIZMOR_{side.upper()}"
        if not (value := os.environ.get(variable)):
            parser.error(f"Set {variable} to a release binary")
        binary = Path(value).resolve()
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"Not an executable file: {binary}")
        binaries[side] = str(binary)

    workloads = args.only or WORKLOADS
    if any(name.startswith("online-") for name in workloads) and not os.environ.get("GH_TOKEN"):
        parser.error("Set GH_TOKEN to run online benchmarks")

    output = Path("target/bench")
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output) as staging:
        for name in workloads:
            print(f"\nRunning {name}", file=sys.stderr)
            with TemporaryDirectory() as temporary:
                directory = Path(temporary)
                flags = workload_args(name, directory)
                commands = {side: [binary, *flags] for side, binary in binaries.items()}
                results = benchmark(commands, args.runs, args.warmup, directory / "raw.json")
                (Path(staging) / f"{name}.json").write_text(json.dumps(results) + "\n", encoding="utf-8")
        for path in Path(staging).glob("*.json"):
            path.replace(output / path.name)


if __name__ == "__main__":
    main()
