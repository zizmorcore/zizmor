import os
import shutil

import pytest

from bench.common import zizmor


@pytest.mark.skipif("GH_TOKEN" not in os.environ, reason="GH_TOKEN not set")
def test_zizmor_online_gha_hazmat_da3c3cd(benchmark, tmp_path):
    """
    Runs `zizmor --format=plain --no-exit-codes --no-config woodruffw/gha-hazmat@da3c3cd`
    """

    cache_dir = tmp_path / "cache"

    def setup(_args):
        if cache_dir.exists():
            shutil.rmtree(cache_dir)

    benchmark.pedantic(
        zizmor,
        args=(
            [
                "--format=plain",
                "--no-exit-codes",
                "--no-config",
                f"--cache-dir={cache_dir}",
                "woodruffw/gha-hazmat@da3c3cd",
            ],
        ),
        warmup_rounds=2,
        rounds=10,
        setup=setup,
    )


@pytest.mark.skipif("GH_TOKEN" not in os.environ, reason="GH_TOKEN not set")
def test_zizmor_online_cpython_48f88310044c(benchmark, tmp_path):
    """
    Runs `zizmor --format=plain --no-exit-codes --no-config python/cpython@48f88310044c`
    """

    cache_dir = tmp_path / "cache"

    def setup(_args):
        if cache_dir.exists():
            shutil.rmtree(cache_dir)

    benchmark.pedantic(
        zizmor,
        args=(
            [
                "--format=plain",
                "--no-exit-codes",
                "--no-config",
                f"--cache-dir={cache_dir}",
                "python/cpython@48f88310044c",
            ],
        ),
        warmup_rounds=2,
        rounds=10,
        setup=setup,
    )


@pytest.mark.skipif("GH_TOKEN" not in os.environ, reason="GH_TOKEN not set")
def test_zizmor_online_collect_workflows_fast_path(benchmark, tmp_path):
    """
    Tests the performance of the `--collect=workflows` fast path, which should
    be much faster than retrieving the entire repository.
    """

    cache_dir = tmp_path / "cache"

    def setup(_args):
        if cache_dir.exists():
            shutil.rmtree(cache_dir)

    benchmark.pedantic(
        zizmor,
        args=(
            [
                "--collect=workflows",
                "--format=plain",
                "--no-exit-codes",
                "--no-config",
                f"--cache-dir={cache_dir}",
                "python/cpython@48f88310044c",
            ],
        ),
        warmup_rounds=2,
        rounds=10,
        setup=setup,
    )


@pytest.mark.skipif("GH_TOKEN" not in os.environ, reason="GH_TOKEN not set")
def test_zizmor_online_collect_workflows_fast_path_200_workflows(benchmark, tmp_path):
    """
    Tests the performance of the `--collect=workflows` fast path when the target
    has a huge number (200) of individual GitHub workflows.
    """

    cache_dir = tmp_path / "cache"

    def setup(_args):
        if cache_dir.exists():
            shutil.rmtree(cache_dir)

    benchmark.pedantic(
        zizmor,
        args=(
            [
                "--collect=workflows",
                "--format=plain",
                "--no-exit-codes",
                "--no-config",
                f"--cache-dir={cache_dir}",
                "woodruffw-experiments/extreme-workflows@n200",
            ],
        ),
        warmup_rounds=1,
        rounds=3,
        setup=setup,
    )
