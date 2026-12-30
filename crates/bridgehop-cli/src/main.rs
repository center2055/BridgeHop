//! BridgeHop command-line companion.
//!
//! Shares the `bridgehop-core` engine with the desktop app: scan bridge lines (from a file,
//! stdin, or a live source) and fetch bridges from the collector / built-in pools.

use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use bridgehop_core::io::{export, qr_svg, to_slipnet_uri, ExportFormat};
use bridgehop_core::sources::{self, Category as SrcCategory, Selection};
use bridgehop_core::store::{RunMeta, Store};
use bridgehop_core::{parse_bridge_lines, scan_bridges, Reachability, ScanOptions, ScanResult};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "bridgehop", version, about = "Tor bridge reachability scanner")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan bridge lines for reachability.
    Scan(ScanArgs),
    /// Fetch bridge lines from a source (collector mirror or built-in defaults).
    Sources(SourcesArgs),
    /// Show recorded scan history and per-bridge reliability.
    History(HistoryArgs),
    /// Convert/export bridge lines (plain, torrc, JSON, or a QR code).
    Export(ExportArgs),
    /// Show the transport capability matrix: what each stage (S0–S5) can
    /// actually prove in this build (D25).
    Capabilities(CapabilitiesArgs),
    /// Real verification (S3+S4): isolated tor per bridge, bootstrap to
    /// 100%, then real data over a circuit. VERIFIED only after S4.
    /// Exit 0 = at least one VERIFIED, 1 = none verified, 2 = error.
    /// JSON on stdout, diagnostics on stderr.
    /// Boxed: VerifyArgs is large (328 bytes on Windows) and would
    /// otherwise trip clippy::large_enum_variant there.
    Verify(Box<VerifyArgs>),
    /// Check what this machine can run (tor / lyrebird presence).
    /// Exit 0 = verification possible, 1 = tor missing, 2 = error.
    Doctor(DoctorArgs),
    /// Panic wipe (A12): delete all recorded bridges/scans/verify
    /// records and the source cache. Requires --yes.
    PanicWipe(PanicWipeArgs),
    /// Replay a redacted flight-recorder export (A3) and check its
    /// verdict against its stage evidence. Exit 0 = consistent.
    FlightReplay(FlightReplayArgs),
    /// Create a signed offline pack (A11) from VERIFIED/STABLE lines in
    /// the store. The 32-byte Ed25519 seed file is created if missing
    /// (owner-only); never share the seed.
    PackCreate(PackCreateArgs),
    /// Verify a signed offline pack's signature and print its lines.
    PackVerify(PackVerifyArgs),
    /// Connect mode (A9, partial): loopback SOCKS forwarder with
    /// health-checked failover across already-running tor SOCKS
    /// endpoints. Launching/managing those tors is not yet automated.
    Connect(ConnectArgs),
}

#[derive(Args)]
struct PanicWipeArgs {
    /// Confirm the wipe. Without it, nothing is deleted.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
struct FlightReplayArgs {
    /// Flight-recorder JSON file (from verify --flight-out).
    file: PathBuf,
}

#[derive(Args)]
struct PackCreateArgs {
    /// Ed25519 seed file (32 raw bytes; created owner-only if missing).
    #[arg(long)]
    key: PathBuf,
    /// Only pack bridges verified on this network label.
    #[arg(long, default_value = "")]
    network_label: String,
    /// Output pack JSON file.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct PackVerifyArgs {
    /// Pack JSON file to verify.
    file: PathBuf,
}

#[derive(Args)]
struct ConnectArgs {
    /// Loopback bind address for the SOCKS forwarder.
    #[arg(long, default_value = "127.0.0.1:19050")]
    bind: String,
    /// Upstream tor SOCKS endpoint (repeatable, failover order).
    #[arg(long = "socks", required = true)]
    socks: Vec<String>,
}

#[derive(Args)]
struct DoctorArgs {
    /// Path to the tor binary.
    #[arg(long)]
    tor: Option<PathBuf>,
    /// Path to the pluggable-transport client (lyrebird).
    #[arg(long)]
    pt: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = SourcesFormat::Lines)]
    format: SourcesFormat,
    /// Also probe foreign/domestic control hosts (A5).
    #[arg(long)]
    check_controls: bool,
    /// Foreign control host URL.
    #[arg(long, default_value = "https://check.torproject.org/api/ip")]
    control_foreign: String,
    /// Domestic control host URL (set one domestic on your network).
    #[arg(long, default_value = "")]
    control_domestic: String,
}

#[derive(Args)]
struct VerifyArgs {
    /// Read bridge lines from a file (default: stdin).
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// Fetch bridge lines from a source transport instead of a file.
    #[arg(long)]
    source: Option<String>,
    /// Source category (used with --source).
    #[arg(long, value_enum, default_value_t = CategoryArg::Tested)]
    category: CategoryArg,
    /// Fetch the IPv6 list (used with --source).
    #[arg(long)]
    ipv6: bool,
    /// Path to the tor binary (default: BridgeHop pt dir, then PATH).
    #[arg(long)]
    tor: Option<PathBuf>,
    /// Path to the pluggable-transport client (lyrebird).
    #[arg(long)]
    pt: Option<PathBuf>,
    /// S4 payload size in KiB (default 256).
    #[arg(long, default_value_t = 256)]
    payload_kb: u64,
    /// Safety cap: at most this many candidates (default 12, spec §10).
    #[arg(long, default_value_t = 12)]
    max_candidates: usize,
    /// Safety cap: concurrent real tests (default 2).
    #[arg(long, default_value_t = 2)]
    workers: usize,
    /// Safety cap: stop after this many VERIFIED (default 3).
    #[arg(long, default_value_t = 3)]
    stop_after: usize,
    /// Random start jitter per test, milliseconds.
    #[arg(long, default_value_t = 250)]
    jitter_ms: u64,
    /// Consent to exceed the safety caps. Real tests are visible to your
    /// network provider and download directory data through each bridge.
    #[arg(long)]
    full_scan: bool,
    /// Local-only network label recorded with results (never uploaded).
    #[arg(long, default_value = "")]
    network_label: String,
    /// Mark that a VPN/proxy is active: results are not representative.
    #[arg(long)]
    vpn: bool,
    /// Output format (json = full records incl. flight timeline).
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
    /// Warm re-check (T9): copy cached consensus/descriptors from this
    /// directory (never state). Timings are not comparable to cold runs.
    #[arg(long)]
    warm_from: Option<PathBuf>,
    /// Session id for S5 STABLE (default: this process). A later
    /// session re-passing S4 >=10 min after an earlier pass is STABLE.
    #[arg(long)]
    session: Option<String>,
    /// Do not record results in the store (no S5/quarantine memory).
    #[arg(long)]
    no_store: bool,
    /// Test quarantined bridges anyway (default: held back per §9.1).
    #[arg(long)]
    include_quarantined: bool,
    /// Write redacted flight-recorder JSON (one file per record) here.
    #[arg(long)]
    flight_out: Option<PathBuf>,
    /// Probe control hosts first (A5); abort if the local network is down.
    #[arg(long)]
    check_controls: bool,
    /// Foreign control host URL.
    #[arg(long, default_value = "https://check.torproject.org/api/ip")]
    control_foreign: String,
    /// Domestic control host URL.
    #[arg(long, default_value = "")]
    control_domestic: String,
}

#[derive(Args)]
struct CapabilitiesArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = CapabilitiesFormat::Table)]
    format: CapabilitiesFormat,
}

#[derive(Copy, Clone, ValueEnum)]
enum CapabilitiesFormat {
    Table,
    Json,
    /// Markdown matrix (generates docs/TRANSPORT-SUPPORT.md body).
    Markdown,
}

#[derive(Args)]
struct ExportArgs {
    /// Read bridge lines from a file.
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// Fetch bridge lines from a source transport instead of a file.
    #[arg(long)]
    source: Option<String>,
    /// Source category (used with --source).
    #[arg(long, value_enum, default_value_t = CategoryArg::Tested)]
    category: CategoryArg,
    /// Fetch the IPv6 list (used with --source).
    #[arg(long)]
    ipv6: bool,
    /// Output format.
    #[arg(long, value_enum, default_value_t = ExportFmt::Plain)]
    format: ExportFmt,
}

#[derive(Copy, Clone, ValueEnum)]
enum ExportFmt {
    Plain,
    Torrc,
    Json,
    /// SVG QR code (encodes the first bridge).
    Qr,
    /// SlipNet `slipnet://` config URIs (one per bridge) for import into SlipNet.
    Slipnet,
}

#[derive(Args)]
struct HistoryArgs {
    /// Show the per-bridge reliability leaderboard instead of the run list.
    #[arg(long)]
    reliability: bool,
    /// Maximum rows to show.
    #[arg(long, default_value_t = 30)]
    limit: usize,
}

#[derive(Args)]
struct ScanArgs {
    /// Read bridge lines from a file.
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// Fetch bridge lines from a source transport (e.g. all, obfs4, snowflake) instead of a file.
    #[arg(long)]
    source: Option<String>,
    /// Source category (used with --source).
    #[arg(long, value_enum, default_value_t = CategoryArg::Tested)]
    category: CategoryArg,
    /// Fetch the IPv6 list (used with --source).
    #[arg(long)]
    ipv6: bool,
    /// Maximum concurrent probes (1-64). Default 2 (safety cap, spec T11).
    #[arg(short, long, default_value_t = 2)]
    workers: usize,
    /// Per-probe timeout in milliseconds.
    #[arg(short, long, default_value_t = 3000)]
    timeout: u64,
    /// Probe at most this many candidates (safety cap; 0 = no cap, needs --full-scan consent to exceed the default 12 in spirit).
    #[arg(long, default_value_t = 12)]
    max_candidates: usize,
    /// Stop after this many working bridges (safety cap).
    #[arg(long, default_value_t = 3)]
    stop_after: usize,
    /// Random start jitter per probe, milliseconds (safety cap).
    #[arg(long, default_value_t = 250)]
    jitter_ms: u64,
    /// Consent to scan the whole list: lifts the candidate/stop-after safety
    /// caps. Scanning many bridges is visible to your network provider.
    #[arg(long)]
    full_scan: bool,
    /// Deep-verify working bridges by launching the real pluggable-transport client (obfs4).
    #[arg(long)]
    deep: bool,
    /// Output format. `table`/`json` cover every bridge; `plain`/`torrc` emit only the working ones.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    format: OutputFormat,
}

#[derive(Args)]
struct SourcesArgs {
    /// Transport to fetch (all, obfs4, webtunnel, vanilla, snowflake, meek-azure, conjure, dnstt).
    #[arg(default_value = "all")]
    transport: String,
    /// Source category.
    #[arg(long, value_enum, default_value_t = CategoryArg::Tested)]
    category: CategoryArg,
    /// Fetch the IPv6 list (collector transports only).
    #[arg(long)]
    ipv6: bool,
    /// List the available source transports and categories, then exit.
    #[arg(long)]
    list: bool,
    /// Output format.
    #[arg(long, value_enum, default_value_t = SourcesFormat::Lines)]
    format: SourcesFormat,
}

#[derive(Copy, Clone, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    /// Only the working bridges, one per line.
    Plain,
    /// Only the working bridges, each as a torrc `Bridge <line>`.
    Torrc,
}

#[derive(Copy, Clone, ValueEnum)]
enum SourcesFormat {
    Lines,
    Json,
}

#[derive(Copy, Clone, ValueEnum)]
enum CategoryArg {
    Tested,
    Fresh72h,
    FullArchive,
}

impl From<CategoryArg> for SrcCategory {
    fn from(value: CategoryArg) -> Self {
        match value {
            CategoryArg::Tested => SrcCategory::Tested,
            CategoryArg::Fresh72h => SrcCategory::Fresh72h,
            CategoryArg::FullArchive => SrcCategory::FullArchive,
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let ok = match cli.command {
        Command::Scan(args) => run_scan(args).await,
        Command::Sources(args) => run_sources(args).await,
        Command::History(args) => run_history(args),
        Command::Export(args) => run_export(args).await,
        Command::Capabilities(args) => run_capabilities(args),
        Command::Verify(args) => run_verify(*args).await,
        Command::Doctor(args) => run_doctor(args).await,
        Command::PanicWipe(args) => run_panic_wipe(args),
        Command::FlightReplay(args) => run_flight_replay(args),
        Command::PackCreate(args) => run_pack_create(args),
        Command::PackVerify(args) => run_pack_verify(args),
        Command::Connect(args) => run_connect(args).await,
    };
    match ok {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

async fn run_scan(args: ScanArgs) -> io::Result<bool> {
    let input = if let Some(path) = &args.file {
        std::fs::read_to_string(path)?
    } else if let Some(transport) = &args.source {
        match load_source(transport, args.category.into(), args.ipv6).await {
            Ok(lines) => lines.join("\n"),
            Err(err) => {
                eprintln!("source error: {err}");
                return Ok(false);
            }
        }
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf
    };

    let bridges = parse_bridge_lines(input.lines());
    if bridges.is_empty() {
        eprintln!("no bridge lines found in input");
        return Ok(false);
    }
    let total = bridges.len();

    if total > 12 && !args.full_scan {
        eprintln!(
            "safety cap: probing at most {} of {total} bridges, {} at a time, \
             stopping after {} working. Scanning a whole list is visible to your \
             network provider; pass --full-scan only if you accept that.",
            args.max_candidates, args.workers, args.stop_after
        );
    }
    let options = ScanOptions {
        workers: args.workers,
        timeout: Duration::from_millis(args.timeout),
        deep: args.deep,
        max_candidates: (args.max_candidates > 0).then_some(args.max_candidates),
        stop_after_successes: (args.stop_after > 0).then_some(args.stop_after),
        jitter: Duration::from_millis(args.jitter_ms),
        full_scan_consent: args.full_scan,
    };
    let started_unix = unix_now();
    let source = args.source.clone().unwrap_or_else(|| "manual".to_string());
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let handle = tokio::spawn(async move { scan_bridges(bridges, options, tx, cancel).await });

    let results = match args.format {
        OutputFormat::Table => {
            print_table_header();
            while let Some(result) = rx.recv().await {
                print_row(&result);
            }
            let results = handle.await.expect("scan task panicked");
            print_summary(&results, total);
            results
        }
        OutputFormat::Json => {
            while rx.recv().await.is_some() {}
            let results = handle.await.expect("scan task panicked");
            let json = serde_json::to_string_pretty(&results).expect("results serialize");
            println!("{json}");
            results
        }
        OutputFormat::Plain | OutputFormat::Torrc => {
            while rx.recv().await.is_some() {}
            let results = handle.await.expect("scan task panicked");
            // Emit only the bridges that actually work, so the output is a reusable bridge list.
            let working: Vec<String> = results
                .iter()
                .filter(|r| r.is_working())
                .map(|r| r.raw.clone())
                .collect();
            let fmt = if matches!(args.format, OutputFormat::Torrc) {
                ExportFormat::Torrc
            } else {
                ExportFormat::Plain
            };
            println!("{}", export(&working, fmt));
            // Summary goes to stderr, so redirecting stdout to a file keeps only the bridges.
            print_summary(&results, total);
            results
        }
    };

    // Record the run in the shared database so it shows up in the app's history.
    if !results.is_empty() {
        if let Ok(mut store) = Store::open() {
            let meta = RunMeta {
                started_unix,
                source,
                transport_filter: String::new(),
                deep: args.deep,
            };
            if let Err(e) = store.record_run(&meta, &results) {
                eprintln!("warning: could not record scan history: {e}");
            }
        }
    }

    Ok(results.iter().any(ScanResult::is_working))
}

async fn run_sources(args: SourcesArgs) -> io::Result<bool> {
    if args.list {
        println!("Transports: {}", sources::SOURCE_TRANSPORTS.join(", "));
        println!("Categories: tested, fresh72h, full-archive");
        return Ok(true);
    }

    let client = sources::http_client();
    let selection = Selection {
        transport: args.transport.clone(),
        category: args.category.into(),
        ipv6: args.ipv6,
    };
    match sources::fetch_with_cache(&selection, &client).await {
        Ok(result) => {
            match args.format {
                SourcesFormat::Lines => {
                    for line in &result.lines {
                        println!("{line}");
                    }
                }
                SourcesFormat::Json => {
                    let json = serde_json::to_string_pretty(&result).expect("result serialize");
                    println!("{json}");
                }
            }
            match result.cache_age_secs {
                // D16: cached lists are labelled with their age.
                Some(age) => eprintln!(
                    "{} bridge(s) from {} (cached, {}h old{})",
                    result.lines.len(),
                    result.source,
                    age / 3600,
                    if result.stale { ", stale" } else { "" }
                ),
                None => eprintln!("{} bridge(s) from {}", result.lines.len(), result.source),
            }
            Ok(!result.lines.is_empty())
        }
        Err(err) => {
            eprintln!("error: {err}");
            Ok(false)
        }
    }
}

async fn load_source(
    transport: &str,
    category: SrcCategory,
    ipv6: bool,
) -> Result<Vec<String>, String> {
    let client = sources::http_client();
    let selection = Selection {
        transport: transport.to_string(),
        category,
        ipv6,
    };
    sources::fetch_with_cache(&selection, &client)
        .await
        .map(|result| result.lines)
        .map_err(|err| err.to_string())
}

async fn run_export(args: ExportArgs) -> io::Result<bool> {
    let input = if let Some(path) = &args.file {
        std::fs::read_to_string(path)?
    } else if let Some(transport) = &args.source {
        match load_source(transport, args.category.into(), args.ipv6).await {
            Ok(lines) => lines.join("\n"),
            Err(err) => {
                eprintln!("source error: {err}");
                return Ok(false);
            }
        }
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf
    };

    let bridges = parse_bridge_lines(input.lines());
    let lines: Vec<String> = bridges.iter().map(|b| b.raw.clone()).collect();
    if lines.is_empty() {
        eprintln!("no bridges to export");
        return Ok(false);
    }

    match args.format {
        ExportFmt::Plain => println!("{}", export(&lines, ExportFormat::Plain)),
        ExportFmt::Torrc => println!("{}", export(&lines, ExportFormat::Torrc)),
        ExportFmt::Json => println!("{}", export(&lines, ExportFormat::Json)),
        ExportFmt::Qr => match qr_svg(&lines[0]) {
            Ok(svg) => {
                println!("{svg}");
                if lines.len() > 1 {
                    eprintln!("note: QR encodes the first of {} bridges", lines.len());
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                return Ok(false);
            }
        },
        ExportFmt::Slipnet => {
            for line in &lines {
                if let Some(uri) = to_slipnet_uri(line) {
                    println!("{uri}");
                }
            }
        }
    }
    Ok(true)
}

fn run_capabilities(args: CapabilitiesArgs) -> io::Result<bool> {
    use bridgehop_core::capability::{matrix_markdown, registry, Stage};
    match args.format {
        CapabilitiesFormat::Markdown => print!("{}", matrix_markdown()),
        CapabilitiesFormat::Json => {
            let rows: Vec<_> = registry()
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "transport": r.transport,
                        "s1_probe": r.s1_probe,
                        "stages": Stage::ALL.iter().map(|s| {
                            serde_json::json!({"stage": s.code(), "support": r.support(*s)})
                        }).collect::<Vec<_>>(),
                        "highest_verdict": r.highest_stage().verdict_label(),
                        "proof": r.proof,
                        "notes": r.notes,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&rows).unwrap_or_default()
            );
        }
        CapabilitiesFormat::Table => {
            println!(
                "{:<14} {:<4} {:<9} {:<9} {:<5} {:<6} {:<5} {:<5}  HIGHEST VERDICT",
                "TRANSPORT", "S0", "S1", "S2", "S2L", "S3", "S4", "S5"
            );
            for r in registry() {
                println!(
                    "{:<14} {:<4} {:<9} {:<9} {:<5} {:<6} {:<5} {:<5}  {}",
                    r.transport,
                    r.support(Stage::Parse).mark(),
                    r.support(Stage::Reachability).mark(),
                    r.support(Stage::Handshake).mark(),
                    r.support(Stage::Link).mark(),
                    r.support(Stage::Bootstrap).mark(),
                    r.support(Stage::Data).mark(),
                    r.support(Stage::Stable).mark(),
                    r.highest_stage().verdict_label(),
                );
            }
            eprintln!(
                "note: S1 REACHABLE is not verification; S2L/S3/S4 run via `verify` with real tor (+lyrebird); S5 not implemented."
            );
        }
    }
    Ok(true)
}

fn run_history(args: HistoryArgs) -> io::Result<bool> {
    let store = match Store::open() {
        Ok(store) => store,
        Err(err) => {
            eprintln!("error: {err}");
            return Ok(false);
        }
    };

    if args.reliability {
        let rows = match store.reliability(args.limit) {
            Ok(rows) => rows,
            Err(err) => {
                eprintln!("error: {err}");
                return Ok(false);
            }
        };
        if rows.is_empty() {
            eprintln!("no reliability data yet — run a scan first");
            return Ok(false);
        }
        println!(
            "{:<11} {:>7} {:>7} {:>9}  BRIDGE",
            "TRANSPORT", "UPTIME", "PROBES", "AVG"
        );
        for r in &rows {
            let avg = r
                .avg_ms
                .map(|m| format!("{m:.0} ms"))
                .unwrap_or_else(|| "-".to_string());
            println!(
                "{:<11} {:>6.0}% {:>7} {:>9}  {}",
                r.transport,
                r.uptime * 100.0,
                r.probes,
                avg,
                // T14: history is a diagnostic view, not an export.
                truncate(&bridgehop_core::redact::redact_bridge_line(&r.raw), 60)
            );
        }
        return Ok(true);
    }

    let runs = match store.list_runs(args.limit) {
        Ok(runs) => runs,
        Err(err) => {
            eprintln!("error: {err}");
            return Ok(false);
        }
    };
    if runs.is_empty() {
        eprintln!("no scan runs recorded yet");
        return Ok(false);
    }
    println!(
        "{:>5} {:<12} {:>6} {:>8} {:>6}  SOURCE",
        "RUN", "WHEN", "TOTAL", "WORKING", "DOWN"
    );
    for r in &runs {
        let working = r.reachable + r.slow + r.fronted;
        println!(
            "{:>5} {:<12} {:>6} {:>8} {:>6}  {}",
            r.id,
            ago(r.started_unix),
            r.total,
            working,
            r.unreachable,
            truncate(&r.source, 50)
        );
    }
    Ok(true)
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() > max {
        format!("{}…", text.chars().take(max).collect::<String>())
    } else {
        text.to_string()
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ago(unix: u64) -> String {
    let secs = unix_now().saturating_sub(unix);
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

async fn run_doctor(args: DoctorArgs) -> io::Result<bool> {
    use bridgehop_core::verify::engine::doctor;
    use bridgehop_core::verify::VerifyOptions;
    let opts = VerifyOptions {
        tor_path: args.tor,
        pt_path: args.pt,
        ..Default::default()
    };
    let report = doctor(&opts);
    match args.format {
        SourcesFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        }
        SourcesFormat::Lines => {
            println!("bridgehop {}", report.bridgehop_version);
            println!("tor: {}", report.tor_path.as_deref().unwrap_or("NOT FOUND"));
            println!(
                "lyrebird/pt: {}",
                report.pt_path.as_deref().unwrap_or("NOT FOUND")
            );
            println!(
                "can verify (S3/S4): {}",
                if report.can_verify { "yes" } else { "no" }
            );
            println!("data dir: {}", report.data_dir);
            println!(
                "store: {} · source cache: {}",
                if report.store_present {
                    "present"
                } else {
                    "absent"
                },
                if report.source_cache_present {
                    "present"
                } else {
                    "absent"
                }
            );
            for note in &report.notes {
                eprintln!("note: {note}");
            }
        }
    }
    if args.check_controls {
        use bridgehop_core::verify::advanced::{check_controls, ControlHosts};
        let hosts = ControlHosts {
            foreign: args.control_foreign.clone(),
            domestic: args.control_domestic.clone(),
        };
        let controls = check_controls(&hosts, Duration::from_secs(5)).await;
        eprintln!(
            "controls: foreign_up={} domestic_up={:?} verdict={:?}",
            controls.foreign_up, controls.domestic_up, controls.verdict
        );
        if matches!(
            controls.verdict,
            bridgehop_core::verify::advanced::ControlVerdict::LocalNetworkDown
        ) {
            eprintln!("local network appears down; bridge results would not be representative");
            return Ok(false);
        }
    }
    Ok(report.can_verify)
}

fn run_panic_wipe(args: PanicWipeArgs) -> io::Result<bool> {
    if !args.yes {
        eprintln!("panic-wipe deletes all recorded bridges, scans, verify records and the source cache. Re-run with --yes to confirm.");
        return Ok(false);
    }
    let mut store = Store::open().map_err(io::Error::other)?;
    store.panic_wipe().map_err(io::Error::other)?;
    let cache_removed = bridgehop_core::sources::cache::wipe();
    eprintln!(
        "panic wipe done: store cleared{}",
        if cache_removed {
            ", source cache removed"
        } else {
            " (no source cache file present)"
        }
    );
    Ok(true)
}

fn run_flight_replay(args: FlightReplayArgs) -> io::Result<bool> {
    let text = std::fs::read_to_string(&args.file)?;
    match bridgehop_core::verify::advanced::replay_flight(&text) {
        Ok(case) => {
            println!(
                "flight consistent: verdict={} highest_stage={} failure={} stages={}",
                case.verdict.label(),
                case.highest_stage.as_deref().unwrap_or("-"),
                case.failure.as_deref().unwrap_or("-"),
                case.stage_codes.join(",")
            );
            Ok(true)
        }
        Err(e) => {
            eprintln!("flight replay failed: {e}");
            Ok(false)
        }
    }
}

/// Generate an owner-held pack signing seed from the OS RNG and write it
/// owner-only; the seed is never printed. Platforms without a wired-up OS
/// RNG path must supply an existing 32-byte key file instead — a weak
/// fallback seed for a signing key is never acceptable.
#[cfg(unix)]
fn create_pack_seed(key_path: &std::path::Path) -> io::Result<[u8; 32]> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt;
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    std::fs::write(key_path, seed)?;
    let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
    eprintln!("created new pack signing key (owner-only); back it up, never share it");
    Ok(seed)
}

#[cfg(not(unix))]
fn create_pack_seed(_key_path: &std::path::Path) -> io::Result<[u8; 32]> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "supply an existing 32-byte key file on this platform",
    ))
}

fn run_pack_create(args: PackCreateArgs) -> io::Result<bool> {
    let seed: [u8; 32] = if args.key.is_file() {
        let bytes = std::fs::read(&args.key)?;
        bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "key file must be 32 bytes"))?
    } else {
        create_pack_seed(&args.key)?
    };
    let store = Store::open().map_err(io::Error::other)?;
    let verified = store
        .verified_lines(&args.network_label)
        .map_err(io::Error::other)?;
    if verified.is_empty() {
        eprintln!("no VERIFIED/STABLE bridges in the store for this network; pack not created");
        return Ok(false);
    }
    let lines: Vec<String> = verified.iter().map(|v| v.raw.clone()).collect();
    let pack =
        bridgehop_core::verify::advanced::sign_pack(&seed, unix_now(), &args.network_label, lines);
    std::fs::write(
        &args.out,
        serde_json::to_string_pretty(&pack).unwrap_or_default(),
    )?;
    eprintln!(
        "signed pack with {} verified line(s) written; share narrowly — wide sharing gets bridges blocked",
        pack.lines.len()
    );
    Ok(true)
}

fn run_pack_verify(args: PackVerifyArgs) -> io::Result<bool> {
    let text = std::fs::read_to_string(&args.file)?;
    let pack: bridgehop_core::verify::advanced::SignedPack =
        serde_json::from_str(&text).map_err(io::Error::other)?;
    match bridgehop_core::verify::advanced::verify_pack(&pack) {
        Ok(lines) => {
            eprintln!(
                "pack signature valid; created={} network={:?} (trust the signer key out of band)",
                pack.created_unix, pack.network_label
            );
            for line in lines {
                println!("{line}");
            }
            Ok(true)
        }
        Err(e) => {
            eprintln!("pack verification failed: {e}");
            Ok(false)
        }
    }
}

async fn run_connect(args: ConnectArgs) -> io::Result<bool> {
    use bridgehop_core::verify::advanced::{run_connect_forwarder, ConnectUpstream};
    let bind: std::net::SocketAddr = args
        .bind
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid --bind address"))?;
    let mut upstreams = Vec::new();
    for (i, socks) in args.socks.iter().enumerate() {
        let addr: std::net::SocketAddr = socks
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid --socks address"))?;
        if !addr.ip().is_loopback() {
            eprintln!("refusing non-loopback upstream {addr}");
            return Ok(false);
        }
        upstreams.push(ConnectUpstream {
            label: format!("upstream-{}", i + 1),
            socks_addr: addr,
        });
    }
    eprintln!(
        "connect mode: SOCKS forwarder on {bind} -> {} upstream(s), health-checked failover. Ctrl-C to stop.",
        upstreams.len()
    );
    let cancel = CancellationToken::new();
    let signal = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        signal.cancel();
    });
    run_connect_forwarder(bind, upstreams, cancel).await?;
    Ok(true)
}

async fn run_verify(args: VerifyArgs) -> io::Result<bool> {
    use bridgehop_core::verify::engine::verify_bridge;
    use bridgehop_core::verify::VerifyOptions;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let input = if let Some(path) = &args.file {
        std::fs::read_to_string(path)?
    } else if let Some(transport) = &args.source {
        match load_source(transport, args.category.into(), args.ipv6).await {
            Ok(lines) => lines.join("\n"),
            Err(err) => {
                eprintln!("source error: {err}");
                return Ok(false);
            }
        }
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf
    };
    let bridges = parse_bridge_lines(input.lines());
    if bridges.is_empty() {
        eprintln!("no bridge lines found in input");
        return Ok(false);
    }
    let total = bridges.len();
    let cap = if args.full_scan {
        usize::MAX
    } else {
        args.max_candidates.max(1)
    };
    if total > cap {
        eprintln!(
            "safety cap: verifying at most {cap} of {total} bridges, {} at a time, \
             stopping after {} VERIFIED. Each real test bootstraps an isolated tor \
             through the bridge and is visible to your network provider; pass \
             --full-scan only if you accept that.",
            args.workers, args.stop_after
        );
    }
    // A5 control preflight: a dead local network must mark nothing dead.
    if args.check_controls {
        use bridgehop_core::verify::advanced::{check_controls, ControlHosts, ControlVerdict};
        let hosts = ControlHosts {
            foreign: args.control_foreign.clone(),
            domestic: args.control_domestic.clone(),
        };
        let controls = check_controls(&hosts, Duration::from_secs(5)).await;
        eprintln!(
            "controls: foreign_up={} domestic_up={:?} verdict={:?}",
            controls.foreign_up, controls.domestic_up, controls.verdict
        );
        if controls.verdict == ControlVerdict::LocalNetworkDown {
            eprintln!("local network down: aborting, no bridge marked dead (local_network_down)");
            return Ok(false);
        }
        if controls.verdict == ControlVerdict::ForeignDownDomesticUp {
            eprintln!(
                "warning: foreign control down, domestic up — possible shutdown/allow-list; \
                 bridge failures may not be the bridges' fault"
            );
        }
    }
    // Ranking + quarantine (§9.1) from store memory on this network.
    let mut store = if args.no_store {
        None
    } else {
        match Store::open() {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("store unavailable ({e}); continuing without memory");
                None
            }
        }
    };
    let bridges = match &store {
        Some(store) => match store.select_candidates(
            bridges.clone(),
            &args.network_label,
            unix_now(),
            unix_now() ^ (std::process::id() as u64),
        ) {
            Ok(selection) => {
                for (bridge, state) in &selection.quarantined {
                    eprintln!(
                        "quarantined on this network: {} {} ({} consecutive failures, retry after {:?}){}",
                        bridge.transport.token(),
                        &bridge.id[..bridge.id.len().min(8)],
                        state.consecutive_failures,
                        state.retry_after_unix,
                        if args.include_quarantined {
                            " — included by --include-quarantined"
                        } else {
                            " — held back"
                        }
                    );
                }
                let mut ordered = selection.ordered;
                if args.include_quarantined {
                    ordered.extend(selection.quarantined.into_iter().map(|(b, _)| b));
                }
                ordered
            }
            Err(e) => {
                eprintln!("candidate selection failed ({e}); using input order");
                bridges
            }
        },
        None => bridges,
    };
    let candidates: Vec<_> = bridges.into_iter().take(cap).collect();
    let raw_by_id: std::collections::HashMap<String, String> = candidates
        .iter()
        .map(|b| (b.id.clone(), b.raw.clone()))
        .collect();
    let opts = VerifyOptions {
        tor_path: args.tor.clone(),
        pt_path: args.pt.clone(),
        payload_bytes: args.payload_kb.saturating_mul(1024),
        network_label: args.network_label.clone(),
        vpn_detected: args.vpn,
        run_id: format!("verify-{}", unix_now()),
        session_id: args
            .session
            .clone()
            .unwrap_or_else(|| format!("session-{}-{}", unix_now(), std::process::id())),
        warm_from: args.warm_from.clone(),
        ..Default::default()
    };
    let cancel = CancellationToken::new();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(args.workers.clamp(1, 8)));
    let verified = Arc::new(AtomicUsize::new(0));
    let mut join = tokio::task::JoinSet::new();
    for (i, bridge) in candidates.into_iter().enumerate() {
        let opts = opts.clone();
        let cancel = cancel.clone();
        let semaphore = semaphore.clone();
        let verified = verified.clone();
        let jitter = args.jitter_ms;
        let stop_after = args.stop_after;
        join.spawn(async move {
            let _permit = semaphore.acquire().await.expect("semaphore open");
            if jitter > 0 && i > 0 {
                // Deterministic-ish jitter without a rand dependency.
                let wait = (i as u64 * 2654435761 % jitter.max(1)) + jitter / 2;
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            if stop_after > 0 && verified.load(Ordering::Relaxed) >= stop_after {
                eprintln!("safety cap: stopping, {stop_after} VERIFIED reached");
                return None;
            }
            eprintln!(
                "verifying {} bridge {} (isolated tor, cold)...",
                bridge.transport.token(),
                &bridge.id[..bridge.id.len().min(8)]
            );
            let record = verify_bridge(&bridge, &opts, &cancel).await;
            if record.verdict.is_verified() {
                verified.fetch_add(1, Ordering::Relaxed);
            }
            Some(record)
        });
    }
    let mut records = Vec::new();
    while let Some(done) = join.join_next().await {
        if let Ok(Some(record)) = done {
            records.push(record);
        }
    }
    // S5 promotion + persistence + flight export (A3).
    if let Some(store) = &mut store {
        for record in records.iter_mut() {
            if record.verdict.is_verified() {
                if let Ok(previous) = store.previous_verified(&record.bridge_id) {
                    if bridgehop_core::verify::advanced::promote_to_stable(record, &previous) {
                        eprintln!(
                            "STABLE (S5): {} passed S4 again in a later session",
                            &record.bridge_id[..record.bridge_id.len().min(8)]
                        );
                    }
                }
            }
            if let Some(raw) = raw_by_id.get(&record.bridge_id) {
                if let Err(e) = store.record_verify(raw, record) {
                    eprintln!("warning: could not record verify result: {e}");
                }
            }
        }
    }
    if let Some(dir) = &args.flight_out {
        std::fs::create_dir_all(dir)?;
        for record in &records {
            let path = dir.join(format!(
                "flight-{}-{}.json",
                record.transport,
                &record.bridge_id[..record.bridge_id.len().min(8)]
            ));
            std::fs::write(
                &path,
                bridgehop_core::verify::advanced::export_flight(record),
            )?;
            eprintln!("flight record: {}", path.display());
        }
    }
    let verified_count = records.iter().filter(|r| r.verdict.is_verified()).count();
    match args.format {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&records).unwrap_or_default()
            );
        }
        _ => {
            for r in &records {
                println!(
                    "{:<12} {:<14} stage={} bootstrap={}% bytes={} failure={}",
                    r.transport,
                    r.verdict.label(),
                    r.highest_stage.as_deref().unwrap_or("-"),
                    r.bootstrap_percent,
                    r.bytes,
                    r.failure.as_deref().unwrap_or("-"),
                );
            }
        }
    }
    eprintln!(
        "{total} candidate(s), {} tested, {verified_count} VERIFIED (S4 data over circuit)",
        records.len()
    );
    Ok(verified_count > 0)
}

fn print_table_header() {
    println!(
        "{:<7} {:>8} {:<11} {:<30} DETAIL",
        "STATUS", "PING", "TRANSPORT", "HOST:PORT"
    );
}

fn print_row(result: &ScanResult) {
    let host_port = format!("{}:{}", result.probed_host, result.probed_port);
    let ping = result
        .ping_ms
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_else(|| "-".to_string());
    let detail = match &result.deep {
        Some(d) if d.ok => format!(
            "{} · deep OK ({} ms)",
            result.detail,
            d.socks_ms.unwrap_or(0)
        ),
        Some(d) => format!("{} · deep FAIL: {}", result.detail, d.detail),
        None => result.detail.clone(),
    };
    println!(
        "{:<7} {:>8} {:<11} {:<30} {}",
        status_label(result.reachability),
        ping,
        result.transport.token(),
        host_port,
        detail
    );
}

fn status_label(reachability: Reachability) -> &'static str {
    match reachability {
        Reachability::Reachable => "OK",
        Reachability::Slow => "SLOW",
        Reachability::Unreachable => "DOWN",
        Reachability::Unparsed => "SKIP",
        Reachability::Fronted => "FRONT",
        Reachability::Cancelled => "CANCELLED",
        Reachability::Unsupported => "UNSUPPORTED",
    }
}

fn print_summary(results: &[ScanResult], total: usize) {
    let mut reachable = 0;
    let mut slow = 0;
    let mut fronted = 0;
    let mut unreachable = 0;
    let mut unparsed = 0;
    let mut cancelled = 0;
    let mut unsupported = 0;
    for result in results {
        match result.reachability {
            Reachability::Reachable => reachable += 1,
            Reachability::Slow => slow += 1,
            Reachability::Fronted => fronted += 1,
            Reachability::Unreachable => unreachable += 1,
            Reachability::Unparsed => unparsed += 1,
            Reachability::Cancelled => cancelled += 1,
            Reachability::Unsupported => unsupported += 1,
        }
    }
    // D3: "working" is the typed verdict — a failed deep check is not working
    // even when the S1 probe passed.
    let working = results.iter().filter(|r| r.is_working()).count();
    eprintln!(
        "\n{total} scanned — {working} working ({reachable} reachable, {slow} slow, \
         {fronted} fronted), {unreachable} unreachable, {unparsed} skipped, \
         {cancelled} cancelled, {unsupported} unsupported"
    );
}
