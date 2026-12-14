// measures real work: log lines in, finished report out

use std::hint::black_box;
use std::time::Instant;

use aegoria_rust::engine;
use aegoria_rust::threat_intel::intel_engine::IntelEngine;
use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};

// mostly routine traffic with failures from many sources, the shape of an internet facing host
fn log_lines(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| {
            let stamp = format!("Mar 10 {:02}:{:02}:{:02}", i / 3600 % 24, i / 60 % 60, i % 60);
            match i % 10 {
                0..3 => format!(
                    "{stamp} web-{} sshd[{i}]: Failed password for root from 198.18.{}.{} port 4000 ssh2",
                    i % 4,
                    i / 2000 % 250,
                    i % 7
                ),
                3 => format!("{stamp} web-{} sudo: deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", i % 4),
                4..6 => format!("{stamp} web-{} sshd[{i}]: Accepted publickey for deploy from 10.0.0.{} port 4000 ssh2", i % 4, i % 200),
                _ => format!("{stamp} web-{} systemd[1]: Started Session {i} of user deploy.", i % 4),
            }
        })
        .collect()
}

fn bench_pipeline(c: &mut Criterion) {
    let intel = IntelEngine::new();
    let mut group = c.benchmark_group("pipeline");
    group.sample_size(20);
    for count in [1_000, 10_000, 100_000] {
        let lines = log_lines(count);
        group.throughput(Throughput::Elements(count as u64));
        group.bench_function(format!("parse {count} lines"), |b| {
            b.iter(|| engine::parse_lines(black_box(&lines).iter().map(String::as_str), "bench"))
        });
        let events = engine::parse_lines(lines.iter().map(String::as_str), "bench");
        group.bench_function(format!("analyze {count} events"), |b| {
            b.iter_batched(
                || events.clone(),
                |mut events| engine::analyze(&mut events, &intel, Instant::now()),
                BatchSize::LargeInput,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, bench_pipeline);
criterion_main!(benches);
