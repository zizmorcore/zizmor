use std::{cell::Cell, env, fs, io, time::Duration};

use anyhow::{Context as _, ensure};
use futures::{StreamExt as _, stream};
use serde_json::{Value, json};
use tokio::{
    io::AsyncReadExt as _,
    time::{Instant, sleep_until},
};
use tokio_util::io::StreamReader;

use super::{Client, CollectionOptions, InputGroup, InputSlug};
use crate::{cli::CliCollectionMode, config::Config};

async fn replay(
    archive: &[u8],
    bytes_per_second: f64,
    buffered: bool,
    slug: &InputSlug,
    options: &CollectionOptions,
) -> anyhow::Result<(Value, usize)> {
    const CHUNK_SIZE: usize = 64 * 1024;

    let mut group = InputGroup::new(Config::default(), None, None);
    let last_chunk = Cell::new(None);
    let start = Instant::now();
    let body = stream::iter(archive.chunks(CHUNK_SIZE).enumerate()).then(|(index, chunk)| {
        let last_chunk = &last_chunk;
        async move {
            // Schedule arrivals against a shared clock even if decoding falls behind.
            let end = index * CHUNK_SIZE + chunk.len();
            sleep_until(start + Duration::from_secs_f64(end as f64 / bytes_per_second)).await;
            if end == archive.len() {
                last_chunk.set(Some(start.elapsed()));
            }
            Ok::<_, io::Error>(chunk)
        }
    });
    let mut reader = StreamReader::new(Box::pin(body));
    if buffered {
        let mut contents = Vec::with_capacity(archive.len());
        reader.read_to_end(&mut contents).await?;
        Client::collect_archive(contents.as_slice(), slug, options, &mut group).await?;
    } else {
        Client::collect_archive(reader, slug, options, &mut group).await?;
    }
    let wall = start.elapsed();
    let arrival = last_chunk.get().context("the replay body did not finish")?;

    Ok((
        json!({
            "time_wall_clock": {"value": wall.as_secs_f64(), "unit": "second"},
            "time_body_arrival": {"value": arrival.as_secs_f64(), "unit": "second"},
        }),
        group.len(),
    ))
}

#[tokio::test]
#[ignore = "release-mode benchmark requiring a gzip tarball fixture"]
async fn replay_archive() -> anyhow::Result<()> {
    let archive_path = env::var_os("BENCH_TARBALL").context("set BENCH_TARBALL")?;
    let output = env::var_os("BENCH_OUTPUT").context("set BENCH_OUTPUT")?;
    let archive = fs::read(archive_path)?;
    let rate: u64 = env::var("BENCH_MIB_PER_SECOND")
        .unwrap_or_else(|_| "20".into())
        .parse()?;
    let runs: usize = env::var("BENCH_RUNS")
        .unwrap_or_else(|_| "10".into())
        .parse()?;
    let warmups: usize = env::var("BENCH_WARMUP")
        .unwrap_or_else(|_| "2".into())
        .parse()?;
    ensure!(
        rate > 0 && runs > 0,
        "the transfer rate and pair count must be positive"
    );
    let bytes_per_second = rate as f64 * 1024.0 * 1024.0;
    let slug = "benchmark/replay".parse()?;
    let options = CollectionOptions {
        mode_set: [CliCollectionMode::Default].as_slice().into(),
        strict: false,
        no_config: true,
        ignore_lockfile: false,
        global_config: None,
    };

    let mut measurements = [Vec::new(), Vec::new()];
    let mut order = Vec::new();
    let mut input_count = None;
    for index in 0..warmups.checked_add(runs).context("too many replay pairs")? {
        let first = index % 2;
        for side in [first, 1 - first] {
            let (sample, count) =
                replay(&archive, bytes_per_second, side == 0, &slug, &options).await?;
            ensure!(
                count > 0 && count == *input_count.get_or_insert(count),
                "mismatched input counts in replay"
            );
            if index >= warmups {
                measurements[side].push(sample);
            }
        }
        if index >= warmups {
            order.push(["base", "head"][first]);
        }
    }

    let [buffered, streamed] = measurements;
    fs::write(
        output,
        serde_json::to_vec_pretty(&json!({
            "pair_order": order,
            "mib_per_second": rate,
            "results": [
                {"name": "base", "command": "buffered", "measurements": buffered},
                {"name": "head", "command": "streamed", "measurements": streamed},
            ],
        }))?,
    )?;
    Ok(())
}
