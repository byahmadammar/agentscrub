//! Criterion benchmarks for `AgentScrub` stages and full pipeline throughput.
#![allow(missing_docs)]

use agentscrub::ansi::process_ansi;
use agentscrub::config::{ScrubConfig, TokenEstimatorMode};
use agentscrub::dedup::deduplicate_lines;
use agentscrub::progress::collapse_progress_lines;
use agentscrub::redact::Redactor;
use agentscrub::tokens::estimate_tokens;
use agentscrub::Scrubber;
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use std::fmt::Write as _;
use std::hint::black_box;

/// Generates a realistic noisy coding-agent terminal log of at least `target_bytes`.
fn build_realistic_log(target_bytes: usize) -> String {
    let mut out = String::with_capacity(target_bytes + 4096);
    let mut cycle = 0usize;

    while out.len() < target_bytes {
        cycle += 1;

        // 1. ANSI-colored carriage-return download progress
        for pct in (10..=100).step_by(10) {
            let _ = write!(
                out,
                "\x1b[36mDownloading registry index\x1b[0m [{:=<10}] {pct}%\r",
                "=".repeat(pct / 10)
            );
        }
        out.push_str("\x1b[32mDownloaded registry index [==========] 100%\x1b[0m\n");

        // 2. Braille spinner frames
        for (idx, sp) in ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'].iter().enumerate()
        {
            let _ = writeln!(out, "{sp} Resolving crate graph ({}.{}s)", idx, idx * 12);
        }

        // 3. Interleaved Docker layer downloads
        for pct in (20..=100).step_by(20) {
            let _ = writeln!(
                out,
                "a1b2c3d4e5f6: Downloading [{:=<10}] {pct}.0MB/100.0MB",
                "=".repeat(pct / 10)
            );
            let _ = writeln!(
                out,
                "998877665544: Extracting [{:=<10}] {pct}.0MB/100.0MB",
                "=".repeat(pct / 10)
            );
        }

        // 4. Timestamped fuzzy-duplicate INFO worker logs
        for step in 1..=20 {
            let _ = writeln!(
                out,
                "\x1b[90m2026-12-25T10:{:02}:{:02}.123Z\x1b[0m INFO worker={step} compiled unit #{cycle}_{step} in {}ms",
                cycle % 60,
                step % 60,
                10 + step
            );
        }

        // 5. Realistic leaked secrets mixed with non-secret hashes & paths
        let _ = writeln!(
            out,
            "commit e3b0c44298fc1c149afbf4c8996fb92427ae41e4 path=/workspace/src/main.rs"
        );
        let _ = writeln!(
            out,
            "env OPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz DATABASE_URL=postgres://app:Sup3rS3cret!@db.local:5432/app"
        );

        // 6. Rust compiler diagnostic block with error context
        let _ = writeln!(
            out,
            "\x1b[1;31merror[E0382]\x1b[0m: borrow of moved value: `payload_{cycle}`"
        );
        out.push_str("  --> src/worker.rs:84:20\n");
        out.push_str("   |\n");
        out.push_str("84 |     send(payload);\n");
        out.push_str("   |          ^^^^^^^ value used here after move\n\n");
    }

    out
}

fn bench_stages(c: &mut Criterion) {
    let sample = build_realistic_log(64 * 1024);
    let config = ScrubConfig::default();
    let redactor = Redactor::from_config(&config).expect("redactor");

    let ansi_done = process_ansi(&sample, true, true).text;
    let progress_done = collapse_progress_lines(&ansi_done).text;
    let dedup_done = deduplicate_lines(&progress_done, &config).text;

    let mut group = c.benchmark_group("stages_64kb");
    group.throughput(Throughput::Bytes(sample.len() as u64));

    group.bench_function("1_ansi_and_inline_rewrites", |b| {
        b.iter(|| process_ansi(black_box(&sample), true, true));
    });

    group.bench_function("2_progress_collapse", |b| {
        b.iter(|| collapse_progress_lines(black_box(&ansi_done)));
    });

    group.bench_function("3_error_aware_dedup", |b| {
        b.iter(|| deduplicate_lines(black_box(&progress_done), black_box(&config)));
    });

    group.bench_function("4_secret_redaction", |b| {
        b.iter(|| redactor.redact(black_box(&dedup_done)));
    });

    group.bench_function("5_token_estimation_bpe_approx", |b| {
        b.iter(|| estimate_tokens(black_box(&sample), TokenEstimatorMode::BpeApprox));
    });

    group.finish();
}

fn bench_full_pipeline(c: &mut Criterion) {
    let scrubber = Scrubber::new(ScrubConfig::default()).expect("scrubber");
    let mut group = c.benchmark_group("full_pipeline");

    for &(label, size) in &[
        ("10KB", 10 * 1024),
        ("100KB", 100 * 1024),
        ("1MB", 1024 * 1024),
    ] {
        let log = build_realistic_log(size);
        group.throughput(Throughput::Bytes(log.len() as u64));
        group.bench_with_input(BenchmarkId::from_parameter(label), &log, |b, input| {
            b.iter(|| scrubber.scrub(black_box(input)));
        });
    }

    group.finish();
}

criterion_group!(benches, bench_stages, bench_full_pipeline);
criterion_main!(benches);
