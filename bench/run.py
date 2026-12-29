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


def workload_args(name: str, directory: Path, format: str) -> tuple[str, ...]:
    args = WORKLOADS[name]
    audit_args = (f"--format={format}", "--no-exit-codes", "--no-config")

    if name.startswith("offline-"):
        repository, revision = args
        archive = directory / "source.zip"
        url = f"https://github.com/{repository}/archive/{revision}.zip"
        subprocess.run(
            [
                "curl", "--fail", "--silent", "--show-error", "--location",
                "--retry", "3", "--output", str(archive), url,
            ],
            check=True,
        )
        subprocess.run(["unzip", "-q", str(archive), "-d", str(directory)], check=True)
        repo_name = repository.rsplit("/", 1)[1]
        checkout = directory / f"{repo_name}-{revision}"
        return ("--offline", *audit_args, str(checkout))

    if name.startswith("online-"):
        return (*audit_args, *args)

    return args


def quote_command(argv: list[str]) -> str:
    # Hyperfine parses argv in shell-free mode.
    quoted = []

    for argument in argv:
        escaped = argument.replace("\\", "\\\\").replace('"', '\\"')
        quoted.append(f'"{escaped}"')

    return " ".join(quoted)


def benchmark(
    commands: dict[str, list[str]], runs: int, warmup: int, raw_output: Path, *, online: bool
) -> dict:
    for _ in range(warmup):
        for command in commands.values():
            subprocess.run(command, stdout=subprocess.DEVNULL, check=True)

    orders = [("base", "head"), ("head", "base")]
    pairs = orders * (runs // 2)

    if runs % 2:
        pairs.append(random.choice(orders))

    random.shuffle(pairs)

    command_lines = {name: quote_command(command) for name, command in commands.items()}
    hyperfine = ["hyperfine", "--shell=none", "--runs", "1", "--export-json", str(raw_output)]

    if online:
        hyperfine.append("--ignore-failure=1")

    for pair in pairs:
        for side in pair:
            hyperfine.extend(["--command-name", side, command_lines[side]])

    subprocess.run(hyperfine, check=True)

    results = json.loads(raw_output.read_text(encoding="utf-8"))["results"]
    return collect_results(pairs, command_lines, results)


def collect_results(
    pairs: list[tuple[str, str]], command_lines: dict[str, str], results: list[dict]
) -> dict:
    expected_count = 2 * len(pairs)

    if len(results) != expected_count:
        raise ValueError(f"Expected {expected_count} Hyperfine results, got {len(results)}")

    samples = {side: [] for side in command_lines}
    pair_order = []
    failed_pairs = []
    remaining_results = iter(results)

    for pair_number, pair in enumerate(pairs, start=1):
        measurements = {}

        for side in pair:
            result = next(remaining_results)

            if result["name"] != side:
                raise ValueError(f"Expected Hyperfine result for {side}")

            [measurement] = result["measurements"]
            measurements[side] = measurement

        exit_codes = {side: sample["exit_code"] for side, sample in measurements.items()}

        if any(exit_codes.values()):
            failed_pairs.append({"pair": pair_number, "exit_codes": exit_codes})
            print(
                f"Discarding pair {pair_number} "
                f"(base exit {exit_codes['base']}, head exit {exit_codes['head']})",
                file=sys.stderr,
            )
            continue

        pair_order.append(pair[0])

        for side, measurement in measurements.items():
            samples[side].append(measurement)

    if not pair_order:
        raise SystemExit("No successful benchmark pairs")

    grouped_results = []

    for side, measurements in samples.items():
        grouped_results.append({
            "name": side,
            "command": command_lines[side],
            "measurements": measurements,
        })

    return {"pair_order": pair_order, "failed_pairs": failed_pairs, "results": grouped_results}


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark two zizmor release binaries")
    parser.add_argument("--only", nargs="+", choices=WORKLOADS, help="Run selected workloads")
    parser.add_argument("--runs", type=int, default=os.environ.get("BENCH_RUNS", "10"))
    parser.add_argument("--warmup", type=int, default=os.environ.get("BENCH_WARMUP", "2"))
    parser.add_argument(
        "--format",
        choices=("plain", "json", "sarif", "github"),
        default=os.environ.get("BENCH_FORMAT", "plain"),
    )
    args = parser.parse_args()

    if args.runs < 1 or args.warmup < 0:
        parser.error("--runs must be positive and --warmup must be nonnegative")

    os.chdir(Path(__file__).resolve().parents[1])
    binaries = {}

    for side in ("base", "head"):
        variable = f"ZIZMOR_{side.upper()}"
        value = os.environ.get(variable)

        if not value:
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
        staging_dir = Path(staging)

        for name in workloads:
            print(f"\nRunning {name}", file=sys.stderr)

            with TemporaryDirectory() as temporary:
                directory = Path(temporary)
                flags = workload_args(name, directory, args.format)
                commands = {side: [binary, *flags] for side, binary in binaries.items()}
                results = benchmark(
                    commands,
                    args.runs,
                    args.warmup,
                    directory / "raw.json",
                    online=name.startswith("online-"),
                )
                result_file = staging_dir / f"{name}.json"
                result_file.write_text(json.dumps(results) + "\n", encoding="utf-8")

        for path in staging_dir.glob("*.json"):
            path.replace(output / path.name)


if __name__ == "__main__":
    main()
