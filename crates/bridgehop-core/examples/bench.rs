//! Performance bench (SPEC §14): parse, dedupe, rank and store
//! insert/query at 10 / 100 / 1k / 10k entries.
//!
//! Zero new dependencies (no criterion): `std::time::Instant`, adaptive
//! repetition to ~200 ms per row, median reported. All data is synthetic
//! and generated deterministically in-process — no network, no disk
//! (in-memory SQLite), so the 10k rows are simulator-only by
//! construction and safe to run anywhere.
//!
//! Run: `cargo run --release -p bridgehop-core --example bench`
//! (release is the shipped profile: opt-level=z, LTO). Output is a
//! Markdown table; recorded numbers live in `docs/TEST-RESULTS.md`.

use std::hint::black_box;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use bridgehop_core::model::{Bridge, Reachability, ScanResult};
use bridgehop_core::parse::parse_bridge_lines;
use bridgehop_core::store::{RunMeta, Store};
use bridgehop_core::verify::simulator::{classify_dns, is_private_or_reserved};

/// Deterministic splitmix64 for corpus generation (fixed seed, so the
/// corpus is identical on every machine and run).
fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn fingerprint(state: &mut u64) -> String {
    // 40 hex chars from 20 deterministic bytes.
    (0..5)
        .map(|_| format!("{:08X}", splitmix(state) as u32))
        .collect()
}

/// `n` unique synthetic bridge lines, mixed transports like a real list.
fn corpus(n: usize) -> Vec<String> {
    let mut state = 0xB21D_6E00u64;
    (0..n)
        .map(|i| {
            let fp = fingerprint(&mut state);
            let ip = format!(
                "{}.{}.{}.{}",
                11 + (i / 1_000_000) % 200,
                (i / 10_000) % 256,
                (i / 100) % 256,
                i % 256
            );
            let port = 1024 + (i % 60_000);
            match i % 4 {
                0 => format!(
                    "obfs4 {ip}:{port} {fp} cert={} iat-mode={}",
                    fingerprint(&mut state),
                    i % 3
                ),
                1 => format!("{ip}:{port} {fp}"),
                2 => format!(
                    "snowflake 192.0.2.3:80 {fp} url=https://broker{i}.example.net/ \
                     fronts=front{i}.example.com,backup{i}.example.com"
                ),
                _ => format!(
                    "webtunnel [2001:db8::{:x}]:443 {fp} url=https://host{i}.example.net/path ver=0.0.1",
                    i % 0xffff
                ),
            }
        })
        .collect()
}

fn scan_results(bridges: &[Bridge]) -> Vec<ScanResult> {
    bridges
        .iter()
        .enumerate()
        .map(|(i, b)| ScanResult {
            bridge_id: b.id.clone(),
            raw: b.raw.clone(),
            transport: b.transport.clone(),
            probed_host: b
                .front_host
                .clone()
                .or_else(|| b.endpoint.as_ref().map(|e| e.host.clone()))
                .unwrap_or_default(),
            probed_port: b
                .front_port
                .or_else(|| b.endpoint.as_ref().map(|e| e.port))
                .unwrap_or(443),
            ping_ms: Some(20 + (i % 400) as u32),
            reachability: match i % 4 {
                0 => Reachability::Reachable,
                1 => Reachability::Slow,
                2 => Reachability::Fronted,
                _ => Reachability::Unreachable,
            },
            detail: "bench".to_string(),
            deep: None,
            geo: None,
        })
        .collect()
}

/// Time `f` (which returns the duration of its measured section, setup
/// excluded) with adaptive repetition; print one Markdown table row with
/// the median total and per-entry cost.
fn measure(label: &str, n: usize, mut f: impl FnMut() -> Duration) {
    let _ = f(); // warmup
    let first = f();
    let target = Duration::from_millis(200);
    let reps = if first.is_zero() {
        10_000
    } else {
        (target.as_nanos() / first.as_nanos().max(1)).clamp(1, 10_000) as usize
    };
    let mut durations: Vec<Duration> = Vec::with_capacity(reps);
    durations.push(first);
    for _ in 1..reps {
        durations.push(f());
    }
    durations.sort();
    let median = durations[durations.len() / 2];
    let per_entry_ns = median.as_nanos() as f64 / n as f64;
    println!(
        "| {label} | {n} | {reps} | {:.3} ms | {per_entry_ns:.0} ns |",
        median.as_secs_f64() * 1000.0
    );
}

fn main() {
    println!(
        "bench: os={} arch={} cpus={} debug_assertions={} (synthetic corpus, in-memory store, no network)",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism().map(|c| c.get()).unwrap_or(0),
        cfg!(debug_assertions)
    );
    println!("| operation | entries | reps | median total | per entry |");
    println!("|---|---:|---:|---:|---:|");

    for &n in &[10usize, 100, 1_000, 10_000] {
        let lines = corpus(n);
        // 50% exact duplicates (reversed second copy), the dedupe load.
        let mut dup_lines = lines.clone();
        dup_lines.extend(lines.iter().rev().cloned());
        let bridges = parse_bridge_lines(lines.iter().map(String::as_str));
        assert_eq!(bridges.len(), n, "corpus must parse to {n} unique bridges");
        let results = scan_results(&bridges);
        let meta = RunMeta {
            started_unix: 1_700_000_000,
            source: "bench".to_string(),
            transport_filter: String::new(),
            deep: false,
        };

        measure("parse+dedupe (unique)", n, || {
            let start = Instant::now();
            let parsed = parse_bridge_lines(lines.iter().map(String::as_str));
            black_box(parsed.len());
            start.elapsed()
        });
        measure("parse+dedupe (50% dup)", n * 2, || {
            let start = Instant::now();
            let parsed = parse_bridge_lines(dup_lines.iter().map(String::as_str));
            black_box(parsed.len());
            start.elapsed()
        });

        // Rank: Thompson-sampled candidate selection over an empty
        // verify history (the cold-start path every first run takes).
        let rank_store = Store::open_in_memory().expect("in-memory store");
        measure("rank select_candidates (no history)", n, || {
            let input = bridges.clone();
            let start = Instant::now();
            let selection = rank_store
                .select_candidates(input, "bench", 1_700_000_000, 42)
                .expect("select candidates");
            black_box(selection.ordered.len());
            start.elapsed()
        });

        // Store insert: one full scan run into a fresh in-memory DB
        // (store open/schema excluded from the measured section).
        measure("store record_run (fresh db)", n, || {
            let mut store = Store::open_in_memory().expect("in-memory store");
            let start = Instant::now();
            let run_id = store.record_run(&meta, &results).expect("record run");
            black_box(run_id);
            start.elapsed()
        });

        // Store query: reliability leaderboard over the populated DB.
        let mut query_store = Store::open_in_memory().expect("in-memory store");
        query_store.record_run(&meta, &results).expect("seed run");
        measure("store reliability query", n, || {
            let start = Instant::now();
            let rows = query_store.reliability(n).expect("reliability");
            black_box(rows.len());
            start.elapsed()
        });

        // Simulator classification over the corpus endpoints (the
        // large-scale path is simulator-only; this is its per-entry cost).
        let ips: Vec<IpAddr> = bridges
            .iter()
            .filter_map(|b| b.endpoint.as_ref())
            .filter_map(|e| e.host.parse().ok())
            .collect();
        measure("simulator classify_dns+private", ips.len(), || {
            let start = Instant::now();
            let mut acc = 0usize;
            for ip in &ips {
                acc += classify_dns(std::slice::from_ref(ip)).is_some() as usize;
                acc += is_private_or_reserved(ip) as usize;
            }
            black_box(acc);
            start.elapsed()
        });
    }
}
