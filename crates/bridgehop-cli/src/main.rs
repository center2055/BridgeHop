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
    /// Connect mode (A9): loopback SOCKS forwarder with health-checked
    /// failover. Either pass already-running tor SOCKS endpoints
    /// (--socks) or bridge lines (--bridges) and BridgeHop launches and
    /// manages one isolated tor per bridge with backoff restarts.
    Connect(Box<ConnectArgs>),
    /// Parameter lab (A6): list one-parameter-at-a-time variants of a
    /// bridge line (front/url/servername/utls-imitate). Dry-run by
    /// default; --run verifies each variant (capped, consent required).
    /// A cheap-probe failure never eliminates a variant (T3).
    ParamLab(Box<ParamLabArgs>),
    /// Country hints (A7): recommended transport order from the Tor
    /// Circumvention Settings API. Ordering hint only; local VERIFIED
    /// results always win. Fetching needs --consent (reveals your IP).
    CountryHints(CountryHintsArgs),
    /// Blocking diagnosis (§9.3): rank hypotheses (DNS poisoning, SNI
    /// filtering, TLS reset, address block, volume cut, UDP filtering,
    /// shutdown) from evidence. Opt-in: needs --consent. Hypotheses
    /// only, never proof and never a bridge verdict. JSON on stdout.
    /// Exit 0 = report produced, 1 = consent missing, 2 = error.
    Diagnose(DiagnoseArgs),
    /// Adaptive calibration (A13): per-transport timeout budgets from
    /// recorded stage durations, tightened inside the spec caps.
    /// JSON on stdout. Exit 0 = report produced.
    Calibrate(CalibrateArgs),
    /// Import a signed offline pack (A18) from a JSON or QR-payload
    /// file: signature, expiry, revocation and trusted-signer checks.
    /// Imported lines are NOT verified on your network; re-test them.
    /// Exit 0 = imported, 1 = rejected, 2 = error.
    PackImport(PackImportArgs),
    /// Scheduled re-check planner (A19): dry-run STABLE-maintenance
    /// plan with jitter, quarantine and data budget. Opt-in (--consent);
    /// planning only, nothing is probed. JSON on stdout.
    RecheckPlan(RecheckPlanArgs),
    /// Resolver comparison (A20): system DNS vs DNS-over-HTTPS for one
    /// name, feeding §9.3 diagnosis. Needs --consent (lookups are
    /// visible to your provider and the DoH provider). JSON on stdout.
    ResolverCompare(ResolverCompareArgs),
    /// Local on-device AI (A21): train/predict/explain/status. Pure
    /// Rust logistic regression on YOUR verify history only; nothing
    /// leaves the device, no cloud, no telemetry. Predictions order
    /// candidates; they are never a verdict. JSON on stdout.
    Ai(AiArgs),
    /// Comparative report (A27): rank verify records only within the
    /// same verification level, with AI prediction vs observed.
    /// Reads verify JSON (array) from --file or stdin. JSON stdout.
    Compare(CompareArgs),
}

#[derive(Args)]
struct AiArgs {
    #[command(subcommand)]
    command: AiCommand,
}

#[derive(Subcommand)]
enum AiCommand {
    /// Train (or retrain) the local model from stored verify history
    /// and persist it. Cold start (<24 usable samples or one class)
    /// keeps the labelled spec prior.
    Train,
    /// Predict S4-success probability for bridge lines (--file/stdin).
    Predict(AiPredictArgs),
    /// Predict + top contributing features in plain words.
    Explain(AiPredictArgs),
    /// Model status: basis, metrics, sample count, enabled flag.
    Status,
    /// Enable or disable local training (--enabled true|false).
    /// Disabling also wipes the stored model.
    SetEnabled {
        #[arg(long)]
        enabled: bool,
    },
}

#[derive(Args)]
struct AiPredictArgs {
    /// Read bridge lines from a file (default: stdin).
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// Network label for context features.
    #[arg(long, default_value = "")]
    network_label: String,
}

#[derive(Args)]
struct CompareArgs {
    /// Verify-records JSON file (default: stdin).
    #[arg(short, long)]
    file: Option<PathBuf>,
}

#[derive(Args)]
struct CalibrateArgs {
    /// Transport token to calibrate (e.g. obfs4, webtunnel, snowflake).
    #[arg(long, default_value = "obfs4")]
    transport: String,
    /// Network label to calibrate for (empty = all networks).
    #[arg(long, default_value = "")]
    network_label: String,
}

#[derive(Args)]
struct PackImportArgs {
    /// Pack file: JSON or base64(JSON) QR payload.
    file: PathBuf,
    /// Maximum pack age in days before it is refused as expired.
    #[arg(long, default_value_t = 30)]
    max_age_days: u64,
    /// Revocation list JSON file (array of {public_key, signature_hash, reason}).
    #[arg(long)]
    revocations: Option<PathBuf>,
    /// Trusted signer public key, hex (repeatable). If given, only
    /// these signers are accepted.
    #[arg(long = "trusted-key")]
    trusted_keys: Vec<String>,
}

#[derive(Args)]
struct RecheckPlanArgs {
    /// Opt in to planning re-checks. Without it, no plan is produced.
    #[arg(long)]
    consent: bool,
    /// Network label whose VERIFIED/STABLE bridges are planned.
    #[arg(long, default_value = "")]
    network_label: String,
    /// Data budget for the plan, MiB.
    #[arg(long, default_value_t = 16)]
    budget_mib: u64,
}

#[derive(Args)]
struct ResolverCompareArgs {
    /// DNS name to compare resolvers on.
    #[arg(long)]
    name: String,
    /// Consent to live lookups (system resolver + DoH provider).
    #[arg(long)]
    consent: bool,
}

#[derive(Args)]
struct DiagnoseArgs {
    /// Opt in to diagnosis. Without it nothing is probed or classified.
    /// Live probing (--check-controls) is visible to your network
    /// provider, like any other connection.
    #[arg(long)]
    consent: bool,
    /// Evidence JSON file (Observations fields; missing = unmeasured).
    /// May include failure_codes from a verify run.
    #[arg(long)]
    evidence: Option<PathBuf>,
    /// Also probe foreign/domestic control hosts (A5) and merge the
    /// result into the evidence. Needs --consent.
    #[arg(long)]
    check_controls: bool,
    /// Foreign control host URL.
    #[arg(long, default_value = "https://check.torproject.org/api/ip")]
    control_foreign: String,
    /// Domestic control host URL (set one domestic on your network).
    #[arg(long, default_value = "")]
    control_domestic: String,
    /// Per-control probe timeout in milliseconds.
    #[arg(long, default_value_t = 5000)]
    timeout_ms: u64,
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
    #[arg(long = "socks")]
    socks: Vec<String>,
    /// Bridge lines file: launch/manage one isolated tor per bridge
    /// (A9 lifecycle, health checks, backoff restarts). At most 4.
    #[arg(long)]
    bridges: Option<PathBuf>,
    /// Path to the tor binary (managed mode).
    #[arg(long)]
    tor: Option<PathBuf>,
    /// Path to the pluggable-transport client (managed mode).
    #[arg(long)]
    pt: Option<PathBuf>,
    /// A10 warm standby: keep VERIFIED/STABLE bridges from the store
    /// warm (active + standby), ordered for --network-label. Real tor
    /// connections, visible to your network provider.
    #[arg(long)]
    standby: bool,
    /// Network label for standby ordering (per-network memory).
    #[arg(long, default_value = "")]
    network_label: String,
    /// How many bridges to keep warm in standby mode (1-4).
    #[arg(long, default_value_t = 2)]
    warm: usize,
}

#[derive(Args)]
struct ParamLabArgs {
    /// Read one bridge line from a file (default: stdin, first line).
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// Alternative front= value (repeatable). Default: rotate fronts=.
    #[arg(long = "front")]
    fronts: Vec<String>,
    /// Alternative url= value (repeatable).
    #[arg(long = "url")]
    urls: Vec<String>,
    /// Alternative servername= value (repeatable, webtunnel SNI).
    #[arg(long = "servername")]
    servernames: Vec<String>,
    /// Alternative utls-imitate= value (repeatable, snowflake).
    #[arg(long = "utls-imitate")]
    utls_imitate: Vec<String>,
    /// Actually verify each variant with an isolated tor (real tests,
    /// visible to your network provider). Needs --consent.
    #[arg(long)]
    run: bool,
    /// Consent to run real verification for each variant (max 12).
    #[arg(long)]
    consent: bool,
    /// Path to the tor binary (with --run).
    #[arg(long)]
    tor: Option<PathBuf>,
    /// Path to the pluggable-transport client (with --run).
    #[arg(long)]
    pt: Option<PathBuf>,
}

#[derive(Args)]
struct CountryHintsArgs {
    /// ISO 3166-1 alpha-2 country code (default: server geolocates IP).
    #[arg(long)]
    country: Option<String>,
    /// Consent to contact bridges.torproject.org (reveals your IP).
    /// Without it, only a fresh local cache is shown.
    #[arg(long)]
    consent: bool,
    /// Transports to ask about (repeatable; default: all known).
    #[arg(long = "transport")]
    transports: Vec<String>,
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
    /// A4 profiler consent: required for --payload-kb above 256 or any
    /// --soak-secs. Larger transfers download more through the bridge.
    #[arg(long)]
    profile_consent: bool,
    /// A4 soak: keep transferring for this many seconds after the first
    /// S4 success (max 300, needs --profile-consent).
    #[arg(long, default_value_t = 0)]
    soak_secs: u64,
    /// A14 diversity selection: order candidates so transport, network
    /// prefix and front domain are spread out; one block cannot kill
    /// the whole set. Top-ranked bridge stays first.
    #[arg(long)]
    diverse: bool,
    /// A13 adaptive calibration: tighten per-transport timeouts from
    /// recorded stage durations on this network (never beyond the
    /// spec caps, never loosens safety caps).
    #[arg(long)]
    calibrate: bool,
    /// A25 multi-round S4: repeat the data stage this many times on
    /// fresh circuits (default 3, max 5). More than 3 needs
    /// --profile-consent (more data through each bridge).
    #[arg(long, default_value_t = 3)]
    rounds: u32,
    /// A21 local AI ordering: active-learning selection balancing
    /// predicted success, uncertainty and diversity inside the
    /// safety caps. Never exceeds caps, never tests quarantined
    /// bridges, never a verdict.
    #[arg(long)]
    ai: bool,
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
    /// §9.2 parallel routes: race direct/system-proxy/user-proxy/CDN
    /// routes under one deadline and report per-source statuses
    /// (JSON includes them; lines mode prints them on stderr).
    #[arg(long)]
    parallel: bool,
    /// User proxy URL for the parallel fetch (http:// or https://;
    /// SOCKS is reported Unsupported in this build).
    #[arg(long)]
    proxy: Option<String>,
    /// Shared deadline for all parallel routes, seconds.
    #[arg(long, default_value_t = 25)]
    deadline_secs: u64,
    /// Refresh built-in bridges from the official Moat
    /// circumvention/builtin document instead of fetching a list.
    /// Requires --consent (contacts bridges.torproject.org).
    #[arg(long)]
    refresh_builtins: bool,
    /// Consent to contact bridges.torproject.org (reveals your IP).
    #[arg(long)]
    consent: bool,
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
        Command::Connect(args) => run_connect(*args).await,
        Command::ParamLab(args) => run_param_lab(*args).await,
        Command::CountryHints(args) => run_country_hints(args).await,
        Command::Diagnose(args) => run_diagnose(args).await,
        Command::Calibrate(args) => run_calibrate(args),
        Command::PackImport(args) => run_pack_import(args),
        Command::RecheckPlan(args) => run_recheck_plan(args),
        Command::ResolverCompare(args) => run_resolver_compare(args).await,
        Command::Ai(args) => run_ai(args),
        Command::Compare(args) => run_compare(args),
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

fn run_calibrate(args: CalibrateArgs) -> io::Result<bool> {
    use bridgehop_core::verify::intelligence::calibrate;
    use bridgehop_core::verify::Timeouts;
    let transport: bridgehop_core::Transport = args
        .transport
        .parse()
        .unwrap_or(bridgehop_core::Transport::Vanilla);
    let store = Store::open().map_err(io::Error::other)?;
    let samples = store
        .stage_duration_samples(&args.network_label)
        .map_err(io::Error::other)?;
    let base = Timeouts::for_transport(&transport);
    let cal = calibrate(&samples, transport.token(), &args.network_label, &base);
    println!(
        "{}",
        serde_json::json!({
            "transport": transport.token(),
            "network_label": args.network_label,
            "calibration": cal,
            "note": "timeouts only tighten inside spec caps; safety caps unchanged",
        })
    );
    Ok(true)
}

fn run_pack_import(args: PackImportArgs) -> io::Result<bool> {
    use bridgehop_core::verify::intelligence::{decode_pack_input, import_pack, PackRevocation};
    let text = std::fs::read_to_string(&args.file)?;
    let pack = match decode_pack_input(&text) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pack import rejected: {e}");
            return Ok(false);
        }
    };
    let revocations: Vec<PackRevocation> = match &args.revocations {
        Some(path) => {
            let raw = std::fs::read_to_string(path)?;
            match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("revocation list malformed: {e}");
                    return Ok(false);
                }
            }
        }
        None => Vec::new(),
    };
    let trusted = (!args.trusted_keys.is_empty()).then_some(args.trusted_keys.as_slice());
    match import_pack(&pack, unix_now(), args.max_age_days, &revocations, trusted) {
        Ok(imported) => {
            for w in &imported.warnings {
                eprintln!("warning: {w}");
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&imported).unwrap_or_default()
            );
            Ok(true)
        }
        Err(e) => {
            eprintln!("pack import rejected: {e}");
            Ok(false)
        }
    }
}

fn run_recheck_plan(args: RecheckPlanArgs) -> io::Result<bool> {
    use bridgehop_core::verify::intelligence::plan_rechecks;
    let store = Store::open().map_err(io::Error::other)?;
    let candidates = store
        .recheck_candidates(&args.network_label, unix_now())
        .map_err(io::Error::other)?;
    match plan_rechecks(
        &candidates,
        unix_now(),
        args.budget_mib.saturating_mul(1024 * 1024),
        args.consent,
        unix_now() ^ (std::process::id() as u64),
    ) {
        Ok(plan) => {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": true,
                    "network_label": args.network_label,
                    "planned": plan,
                    "note": "planning only; nothing was probed",
                })
            );
            Ok(true)
        }
        Err(e) => {
            eprintln!("{e}");
            Ok(false)
        }
    }
}

async fn run_resolver_compare(args: ResolverCompareArgs) -> io::Result<bool> {
    use bridgehop_core::verify::intelligence::{
        compare_resolvers, resolve_doh, resolve_system, FakeResolver,
    };
    if !args.consent {
        eprintln!(
            "resolver comparison is opt-in: pass --consent (lookups are visible \
             to your network provider and the DoH provider)"
        );
        return Ok(false);
    }
    // Live lookups (UNVERIFIED until field-tested), then the pure
    // comparison + §9.3 diagnosis over their results.
    let system = FakeResolver(resolve_system(&args.name).await);
    let doh = FakeResolver(resolve_doh(&args.name).await);
    match compare_resolvers(&args.name, &system, &doh, true) {
        Ok(cmp) => {
            let diagnosis = bridgehop_core::diagnose::diagnose(&cmp.observations);
            println!(
                "{}",
                serde_json::json!({
                    "comparison": cmp,
                    "diagnosis": diagnosis,
                    "label": "HYPOTHESIS_ONLY",
                })
            );
            Ok(true)
        }
        Err(e) => {
            eprintln!("{e}");
            Ok(false)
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
            let results = match handle.await {
                Ok(results) => results,
                Err(err) => {
                    eprintln!("scan task failed: {err}");
                    return Ok(false);
                }
            };
            print_summary(&results, total);
            results
        }
        OutputFormat::Json => {
            while rx.recv().await.is_some() {}
            let results = match handle.await {
                Ok(results) => results,
                Err(err) => {
                    eprintln!("scan task failed: {err}");
                    return Ok(false);
                }
            };
            let json = serde_json::to_string_pretty(&results)
                .unwrap_or_else(|err| format!("{{\"error\":\"serialize failed: {err}\"}}"));
            println!("{json}");
            results
        }
        OutputFormat::Plain | OutputFormat::Torrc => {
            while rx.recv().await.is_some() {}
            let results = match handle.await {
                Ok(results) => results,
                Err(err) => {
                    eprintln!("scan task failed: {err}");
                    return Ok(false);
                }
            };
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

/// §9.3 blocking diagnosis: opt-in, hypothesis-only, JSON on stdout.
/// Live probing happens only with --check-controls (and --consent),
/// reusing the A5 control-host probe; evidence-file classification is
/// pure and touches no network.
async fn run_diagnose(args: DiagnoseArgs) -> io::Result<bool> {
    if !args.consent {
        eprintln!(
            "diagnose is opt-in: pass --consent to classify evidence{}",
            if args.check_controls {
                " and probe control hosts (visible to your network provider)"
            } else {
                ""
            }
        );
        return Ok(false);
    }
    let mut observations = match &args.evidence {
        Some(path) => {
            let text = std::fs::read_to_string(path)?;
            serde_json::from_str::<bridgehop_core::diagnose::Observations>(&text)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
        }
        None => bridgehop_core::diagnose::Observations::default(),
    };
    // Failure codes in the evidence file also map to observations.
    if !observations.failure_codes.is_empty() {
        let codes: Vec<&str> = observations
            .failure_codes
            .iter()
            .map(|c| c.as_str())
            .collect();
        let derived = bridgehop_core::diagnose::Observations::from_failure_codes(&codes);
        if observations.tcp_bridge.is_none() {
            observations.tcp_bridge = derived.tcp_bridge;
        }
        if observations.tls_target_sni.is_none() {
            observations.tls_target_sni = derived.tls_target_sni;
        }
        if observations.dns_system.is_none() {
            observations.dns_system = derived.dns_system;
        }
        if observations.transfer_cut_bytes.is_empty() {
            observations.transfer_cut_bytes = derived.transfer_cut_bytes;
        }
    }
    if args.check_controls {
        let hosts = bridgehop_core::verify::advanced::ControlHosts {
            foreign: args.control_foreign.clone(),
            domestic: args.control_domestic.clone(),
        };
        let report = bridgehop_core::verify::advanced::check_controls(
            &hosts,
            Duration::from_millis(args.timeout_ms),
        )
        .await;
        observations.merge_control_report(&report);
    }
    let report = bridgehop_core::diagnose::diagnose(&observations);
    println!(
        "{}",
        serde_json::to_string_pretty(&report)
            .unwrap_or_else(|err| format!("{{\"error\":\"serialize failed: {err}\"}}"))
    );
    if let Some(primary) = report.primary() {
        eprintln!(
            "{}: {} ({}) — next: {}",
            report.label, primary.title, primary.confidence_wording, primary.next_step
        );
    }
    Ok(true)
}

async fn run_sources(args: SourcesArgs) -> io::Result<bool> {
    if args.refresh_builtins {
        let result = sources::builtin::refresh_builtins(args.consent).await;
        match args.format {
            SourcesFormat::Lines => {
                for (transport, lines) in &result.groups {
                    for line in lines {
                        println!("{line}");
                    }
                    eprintln!("{transport}: {} built-in bridge(s)", lines.len());
                }
            }
            SourcesFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|err| format!("{{\"error\":\"serialize failed: {err}\"}}"))
                );
            }
        }
        eprintln!("{}", result.label);
        return Ok(result.refreshed || result.from_cache);
    }
    if args.list {
        println!("Transports: {}", sources::SOURCE_TRANSPORTS.join(", "));
        println!("Categories: tested, fresh72h, full-archive");
        return Ok(true);
    }

    let selection = Selection {
        transport: args.transport.clone(),
        category: args.category.into(),
        ipv6: args.ipv6,
    };
    if args.parallel {
        let config = sources::RouteConfig {
            deadline: Duration::from_secs(args.deadline_secs.max(1)),
            user_proxy: args.proxy.clone(),
            ..sources::RouteConfig::default()
        };
        let result = sources::fetch_parallel_with_cache(&selection, &config).await;
        match args.format {
            SourcesFormat::Lines => {
                for line in &result.lines {
                    println!("{line}");
                }
                for status in &result.statuses {
                    eprintln!(
                        "source {:?} {:?} {} ({} lines, {} ms) {}",
                        status.route,
                        status.outcome,
                        status.source,
                        status.lines,
                        status.elapsed_ms,
                        status.detail
                    );
                }
            }
            SourcesFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|err| format!("{{\"error\":\"serialize failed: {err}\"}}"))
                );
            }
        }
        eprintln!("{}", result.label);
        return Ok(result.ok);
    }

    let client = sources::http_client();
    match sources::fetch_with_cache(&selection, &client).await {
        Ok(result) => {
            match args.format {
                SourcesFormat::Lines => {
                    for line in &result.lines {
                        println!("{line}");
                    }
                }
                SourcesFormat::Json => {
                    let json = serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|err| format!("{{\"error\":\"serialize failed: {err}\"}}"));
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
    if !bind.ip().is_loopback() {
        eprintln!("refusing non-loopback bind {bind} (connect mode is loopback only)");
        return Ok(false);
    }
    let cancel = CancellationToken::new();
    let signal = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        signal.cancel();
    });

    // A10 warm standby: VERIFIED/STABLE bridges from the store, ordered
    // for this network, kept warm with promotion on active death.
    if args.standby {
        use bridgehop_core::verify::standby::{
            candidates_from_verified_lines, order_preverified, ManagedTorSpawner, StandbyConfig,
            StandbyPool,
        };
        use bridgehop_core::verify::VerifyOptions;
        use std::collections::HashSet;
        eprintln!(
            "warning: standby mode keeps real tor connections warm; this is \
             visible to your network provider like any other connection"
        );
        let store = Store::open().map_err(io::Error::other)?;
        // All labels: order_preverified ranks same-label first, then
        // unlabelled, then other-label (per-network memory, A10).
        let verified = store.verified_lines("").map_err(io::Error::other)?;
        let ordered = order_preverified(
            candidates_from_verified_lines(&verified),
            &args.network_label,
            &HashSet::new(),
        );
        if ordered.is_empty() {
            eprintln!("no VERIFIED/STABLE bridges in the store; run verify first");
            return Ok(false);
        }
        eprintln!(
            "standby: {} candidate(s), keeping {} warm",
            ordered.len(),
            args.warm.clamp(1, 4)
        );
        let opts = VerifyOptions {
            tor_path: args.tor.clone(),
            pt_path: args.pt.clone(),
            ..Default::default()
        };
        let mut pool = StandbyPool::new(
            ordered,
            StandbyConfig {
                target_warm: args.warm,
                ..Default::default()
            },
        );
        let mut spawner = ManagedTorSpawner {
            opts,
            control_timeout: Duration::from_secs(60),
        };
        loop {
            let report = pool.maintain(&mut spawner, unix_now()).await;
            eprintln!(
                "standby: warm={:?} active={:?} spawned={} dropped={}",
                report.warm,
                report.active,
                report.spawned.len(),
                report.dropped.len()
            );
            let upstreams = pool.upstreams();
            if upstreams.is_empty() {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(15)) => continue,
                }
            }
            let cycle = CancellationToken::new();
            let cycle_signal = cycle.clone();
            let parent = cancel.clone();
            tokio::spawn(async move {
                parent.cancelled().await;
                cycle_signal.cancel();
            });
            let forwarder = tokio::spawn(run_connect_forwarder(bind, upstreams, cycle.clone()));
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = tokio::time::sleep(Duration::from_secs(15)) => {}
            }
            cycle.cancel();
            let _ = forwarder.await;
            if cancel.is_cancelled() {
                break;
            }
        }
        pool.shutdown_all().await;
        eprintln!("connect mode stopped; standby tors shut down");
        return Ok(true);
    }

    // Managed mode (A9 lifecycle): one isolated tor per bridge, health
    // checks, failover order, exponential-backoff restarts.
    if let Some(path) = &args.bridges {
        use bridgehop_core::verify::connect::{ManagedTor, UpstreamState};
        use bridgehop_core::verify::VerifyOptions;
        let input = std::fs::read_to_string(path)?;
        let bridges: Vec<_> = parse_bridge_lines(input.lines())
            .into_iter()
            .filter(|b| b.invalid_reason.is_none())
            .take(4)
            .collect();
        if bridges.is_empty() {
            eprintln!("no valid bridge lines in {}", path.display());
            return Ok(false);
        }
        let opts = VerifyOptions {
            tor_path: args.tor.clone(),
            pt_path: args.pt.clone(),
            ..Default::default()
        };
        let mut managed: Vec<Option<ManagedTor>> = Vec::new();
        let mut states: Vec<UpstreamState> = Vec::new();
        for bridge in &bridges {
            match ManagedTor::spawn(bridge, &opts, Duration::from_secs(60)).await {
                Ok(tor) => {
                    eprintln!(
                        "managed tor up: {} socks={} bootstrap={}%",
                        tor.label, tor.socks_addr, tor.bootstrap_percent
                    );
                    managed.push(Some(tor));
                    states.push(UpstreamState::default());
                }
                Err(code) => {
                    eprintln!(
                        "managed tor failed for {} bridge: {} (will retry with backoff)",
                        bridge.transport.token(),
                        code.code()
                    );
                    managed.push(None);
                    let mut state = UpstreamState::default();
                    state.record_failure(unix_now());
                    states.push(state);
                }
            }
        }
        // Supervisor: restart dead tors when their backoff is due; the
        // forwarder snapshot is refreshed by restarting it with the
        // current healthy set whenever membership changes.
        loop {
            let upstreams: Vec<ConnectUpstream> =
                managed.iter().flatten().map(|tor| tor.upstream()).collect();
            if upstreams.is_empty() {
                eprintln!("no managed tor running; waiting for backoff retry");
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            } else {
                eprintln!(
                    "connect mode (managed): SOCKS forwarder on {bind} -> {} tor(s),                      health-checked failover. Ctrl-C to stop.",
                    upstreams.len()
                );
                let cycle = CancellationToken::new();
                let cycle_signal = cycle.clone();
                let parent = cancel.clone();
                tokio::spawn(async move {
                    parent.cancelled().await;
                    cycle_signal.cancel();
                });
                let forwarder = tokio::spawn(run_connect_forwarder(bind, upstreams, cycle.clone()));
                // Health/restart supervision every 15 s; a membership
                // change restarts the forwarder with a fresh snapshot.
                let mut changed = false;
                while !cancel.is_cancelled() {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_secs(15)) => {}
                    }
                    for (i, slot) in managed.iter_mut().enumerate() {
                        match slot {
                            Some(tor) => {
                                if tor.health(Duration::from_secs(5)).await {
                                    states[i].record_success();
                                } else if !tor.is_running() {
                                    eprintln!("managed tor died: {}", tor.label);
                                    *slot = None;
                                    states[i].record_failure(unix_now());
                                    changed = true;
                                }
                            }
                            None => {
                                if states[i].retry_due(unix_now()) {
                                    match ManagedTor::spawn(
                                        &bridges[i],
                                        &opts,
                                        Duration::from_secs(60),
                                    )
                                    .await
                                    {
                                        Ok(tor) => {
                                            eprintln!(
                                                "managed tor restarted: {} socks={}",
                                                tor.label, tor.socks_addr
                                            );
                                            *slot = Some(tor);
                                            states[i].record_success();
                                            changed = true;
                                        }
                                        Err(code) => {
                                            eprintln!(
                                                "managed tor restart failed: {}",
                                                code.code()
                                            );
                                            states[i].record_failure(unix_now());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if changed {
                        break;
                    }
                }
                cycle.cancel();
                let _ = forwarder.await;
                if cancel.is_cancelled() {
                    break;
                }
            }
            // Retry due restarts even when no tor is running.
            for (i, slot) in managed.iter_mut().enumerate() {
                if slot.is_none() && states[i].retry_due(unix_now()) {
                    if let Ok(tor) =
                        ManagedTor::spawn(&bridges[i], &opts, Duration::from_secs(60)).await
                    {
                        eprintln!(
                            "managed tor restarted: {} socks={}",
                            tor.label, tor.socks_addr
                        );
                        *slot = Some(tor);
                        states[i].record_success();
                    } else {
                        states[i].record_failure(unix_now());
                    }
                }
            }
        }
        for slot in managed.into_iter().flatten() {
            slot.shutdown().await;
        }
        eprintln!("connect mode stopped; managed tors shut down");
        return Ok(true);
    }

    // External mode: already-running tor SOCKS endpoints.
    if args.socks.is_empty() {
        eprintln!("connect mode needs --socks <addr> (repeatable) or --bridges <file>");
        return Ok(false);
    }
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
    // A14 diversity selection (opt-in): spread transport/prefix/front
    // so one block cannot kill the whole candidate set.
    let candidates: Vec<_> = if args.ai {
        // A29 dynamic: full pool stays available for live re-ranking,
        // but the number actually tested is hard-capped (<=12) by
        // LiveOrdering; the archive is never auto-tested wholesale.
        bridges
    } else if args.diverse {
        let (picked, report) = bridgehop_core::verify::intelligence::select_diverse(bridges, cap);
        eprintln!(
            "diversity: {} selected, {} transports, {} prefixes, {} fronts, score {}",
            report.selected, report.transports, report.prefixes, report.front_domains, report.score
        );
        picked
    } else {
        bridges.into_iter().take(cap).collect()
    };
    // A13 calibration samples from store memory on this network.
    let calibration_samples: std::sync::Arc<
        Vec<bridgehop_core::verify::intelligence::StageDurationSample>,
    > = std::sync::Arc::new(if args.calibrate {
        store
            .as_ref()
            .and_then(|s| s.stage_duration_samples(&args.network_label).ok())
            .unwrap_or_default()
    } else {
        Vec::new()
    });
    let raw_by_id: std::collections::HashMap<String, String> = candidates
        .iter()
        .map(|b| (b.id.clone(), b.raw.clone()))
        .collect();
    // A4 profiler caps + consent (larger payload / soak).
    let profile = bridgehop_core::verify::lab::ProfileOptions {
        payload_bytes: args.payload_kb.saturating_mul(1024),
        soak: Duration::from_secs(args.soak_secs),
        consent: args.profile_consent,
    };
    if let Err(e) = profile.validate() {
        eprintln!("profiler: {e}");
        return Ok(false);
    }
    // A25 rounds cap + consent (data-use honesty).
    let rounds = args.rounds.clamp(1, 5);
    if rounds > 3 && !args.profile_consent {
        eprintln!("--rounds above 3 downloads more through each bridge; pass --profile-consent");
        return Ok(false);
    }
    let opts = VerifyOptions {
        tor_path: args.tor.clone(),
        pt_path: args.pt.clone(),
        payload_bytes: profile.payload_bytes,
        soak: profile.soak,
        network_label: args.network_label.clone(),
        vpn_detected: args.vpn,
        run_id: format!("verify-{}", unix_now()),
        session_id: args
            .session
            .clone()
            .unwrap_or_else(|| format!("session-{}-{}", unix_now(), std::process::id())),
        warm_from: args.warm_from.clone(),
        rounds,
        ..Default::default()
    };
    let cancel = CancellationToken::new();
    // A29 dynamic live ordering: batch -> observe -> online-learn ->
    // re-rank remaining -> adapt budgets, all inside safety caps.
    let mut dynamic_records: Option<Vec<bridgehop_core::verify::VerifyRecord>> = None;
    if args.ai {
        if let Some(store_ref) = &store {
            if store_ref.ai_enabled().unwrap_or(false) {
                use bridgehop_core::verify::ai::{adapt_budgets, AiModel, LiveOrdering};
                let model = store_ref
                    .load_ai_model()
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| AiModel::spec_prior(unix_now()));
                let history = store_ref.ai_history(2000).unwrap_or_default();
                let pool: Vec<_> = candidates
                    .iter()
                    .map(|b| {
                        (
                            b.clone(),
                            ai_context(&history, b, &args.network_label),
                            false,
                        )
                    })
                    .collect();
                let mut live = LiveOrdering::new(model, pool, cap, args.stop_after);
                let mut records = Vec::new();
                let mut recent_first_byte: Vec<u64> = Vec::new();
                let mut recent_failures = 0usize;
                loop {
                    let base = bridgehop_core::verify::Timeouts::for_transport(
                        &bridgehop_core::Transport::Obfs4,
                    );
                    let ceiling = bridgehop_core::verify::Timeouts::for_transport(
                        &bridgehop_core::Transport::Snowflake,
                    );
                    let budgets = adapt_budgets(
                        &base,
                        &ceiling,
                        args.workers,
                        &recent_first_byte,
                        recent_failures,
                        records.len(),
                    );
                    eprintln!(
                        "ai dynamic: exploration={:.2} budgets: {}",
                        live.exploration(),
                        budgets.reason
                    );
                    let batch = live.next_batch(budgets.concurrency);
                    if batch.is_empty() {
                        break;
                    }
                    let mut join = tokio::task::JoinSet::new();
                    for bridge in batch {
                        let mut opts = opts.clone();
                        let b_base =
                            bridgehop_core::verify::Timeouts::for_transport(&bridge.transport);
                        let b_budgets = adapt_budgets(
                            &b_base,
                            &ceiling,
                            args.workers,
                            &recent_first_byte,
                            recent_failures,
                            records.len(),
                        );
                        opts.timeouts = Some(b_budgets.timeouts());
                        let cancel = cancel.clone();
                        join.spawn(async move {
                            eprintln!(
                                "verifying {} bridge {} (isolated tor, cold, ai-live)...",
                                bridge.transport.token(),
                                &bridge.id[..bridge.id.len().min(8)]
                            );
                            let record = verify_bridge(&bridge, &opts, &cancel).await;
                            (bridge, record)
                        });
                    }
                    while let Some(done) = join.join_next().await {
                        if let Ok((bridge, record)) = done {
                            if let Some(ms) = record.first_byte_ms {
                                recent_first_byte.push(ms);
                            }
                            if !record.verdict.is_verified() {
                                recent_failures += 1;
                            }
                            let reranked = live.observe(&bridge, &record);
                            eprintln!(
                                "ai dynamic: learned from {} (verdict {}); next up: {}",
                                &bridge.id[..bridge.id.len().min(8)],
                                record.verdict.label(),
                                reranked
                                    .iter()
                                    .take(3)
                                    .map(|id| id[..id.len().min(8)].to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            );
                            records.push(record);
                        }
                    }
                    if args.jitter_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(args.jitter_ms / 2)).await;
                    }
                }
                // Persist the online-updated model immediately.
                if let Some(store_mut) = &mut store {
                    let _ = store_mut.save_ai_model(&live.model);
                }
                dynamic_records = Some(records);
            } else {
                eprintln!("ai: disabled; using ranked order");
            }
        } else {
            eprintln!("ai: no store; using ranked order");
        }
    }
    let semaphore = Arc::new(tokio::sync::Semaphore::new(args.workers.clamp(1, 8)));
    let verified = Arc::new(AtomicUsize::new(0));
    let mut join = tokio::task::JoinSet::new();
    let static_candidates: Vec<_> = if dynamic_records.is_some() {
        Vec::new()
    } else if args.ai {
        candidates.into_iter().take(cap).collect()
    } else {
        candidates
    };
    for (i, bridge) in static_candidates.into_iter().enumerate() {
        let mut opts = opts.clone();
        if args.calibrate {
            // A13: per-transport calibrated timeouts, capped by spec.
            let base = bridgehop_core::verify::Timeouts::for_transport(&bridge.transport);
            let cal = bridgehop_core::verify::intelligence::calibrate(
                &calibration_samples,
                bridge.transport.token(),
                &args.network_label,
                &base,
            );
            eprintln!(
                "calibration {}: basis={} samples={} bootstrap_total={}ms concurrency<={}",
                bridge.transport.token(),
                cal.basis,
                cal.samples_used,
                cal.bootstrap_total_ms,
                cal.concurrency
            );
            opts.timeouts = Some(cal.timeouts());
        }
        let cancel = cancel.clone();
        let semaphore = semaphore.clone();
        let verified = verified.clone();
        let jitter = args.jitter_ms;
        let stop_after = args.stop_after;
        join.spawn(async move {
            let _permit = match semaphore.acquire().await {
                Ok(permit) => permit,
                Err(_) => return None,
            };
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
    let mut records = dynamic_records.unwrap_or_default();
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
                // A29: online learning after EVERY result, automatic.
                ai_online_learn(store, raw, record);
            }
        }
    }
    // A21 auto-retrain: when local AI is enabled and drift says the
    // model is stale (or none exists yet with enough samples),
    // retrain on-device. Labelled on stderr; never uploads anything.
    if let Some(store) = &mut store {
        ai_maybe_retrain(store);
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

/// Feature context from stored history for one candidate (A21).
fn ai_context(
    history: &[(bridgehop_core::Bridge, bridgehop_core::verify::VerifyRecord)],
    bridge: &bridgehop_core::Bridge,
    network_label: &str,
) -> bridgehop_core::verify::ai::FeatureContext {
    let mut ctx = bridgehop_core::verify::ai::FeatureContext {
        network_match: false,
        hour_of_day: ((unix_now() / 3600) % 24) as f64,
        network_label: network_label.to_string(),
        ..Default::default()
    };
    let mut latency_sum = 0.0;
    let mut latency_n = 0u32;
    let mut throughput_sum = 0.0;
    let mut throughput_n = 0u32;
    for (past_bridge, record) in history {
        if past_bridge.id != bridge.id {
            continue;
        }
        if record.verdict == bridgehop_core::verify::VerifyVerdict::Cancelled
            || !record.representative
        {
            continue;
        }
        ctx.past_attempts += 1;
        if record.verdict.is_verified() {
            ctx.past_successes += 1;
        }
        if record.bootstrap_percent >= 100 {
            ctx.past_bootstraps += 1;
        }
        if record.network_label == network_label && !network_label.is_empty() {
            ctx.network_match = true;
        }
        if let Some(ms) = record.latency_p50_ms.or(record.first_byte_ms) {
            latency_sum += ms as f64;
            latency_n += 1;
        }
        if let Some(bps) = record.throughput_bps {
            throughput_sum += bps as f64;
            throughput_n += 1;
        }
        let age_hours = unix_now().saturating_sub(record.timestamp_unix) as f64 / 3600.0;
        if ctx.age_hours == 0.0 || age_hours < ctx.age_hours {
            ctx.age_hours = age_hours;
        }
    }
    if latency_n > 0 {
        ctx.past_latency_ms = Some(latency_sum / latency_n as f64);
    }
    if throughput_n > 0 {
        ctx.past_throughput_bps = Some(throughput_sum / throughput_n as f64);
    }
    ctx
}

/// A29 online learning after every verify result: one incremental
/// update, persisted immediately. No manual retrain, nothing leaves
/// the device. Disabled AI learns nothing.
fn ai_online_learn(store: &mut Store, raw: &str, record: &bridgehop_core::verify::VerifyRecord) {
    use bridgehop_core::verify::ai::{
        extract_features, online_update, sample_label, AiModel, AiSample, FeatureContext,
    };
    if !store.ai_enabled().unwrap_or(false) {
        return;
    }
    let Some(label) = sample_label(record) else {
        return;
    };
    let Some(bridge) = bridgehop_core::parse_bridge_line(raw) else {
        return;
    };
    let mut model = store
        .load_ai_model()
        .ok()
        .flatten()
        .unwrap_or_else(|| AiModel::spec_prior(unix_now()));
    let ctx = FeatureContext {
        network_label: record.network_label.clone(),
        hour_of_day: ((record.timestamp_unix / 3600) % 24) as f64,
        ..Default::default()
    };
    let sample = AiSample {
        bridge_id: bridge.id.clone(),
        transport: bridge.transport.token().to_string(),
        network_label: record.network_label.clone(),
        timestamp_unix: record.timestamp_unix,
        features: extract_features(&bridge, &ctx),
        label,
    };
    online_update(&mut model, &sample);
    if store.save_ai_model(&model).is_ok() {
        eprintln!(
            "ai: online update #{} (basis={}, samples={})",
            model.online_updates, model.basis, model.sample_count
        );
    }
}

/// A21: retrain when enabled and (no trained model yet with enough
/// samples, or drift detected). On-device only.
fn ai_maybe_retrain(store: &mut Store) {
    use bridgehop_core::verify::ai::{build_samples, drift_report};
    if !store.ai_enabled().unwrap_or(false) {
        return;
    }
    let history = match store.ai_history(5000) {
        Ok(h) => h,
        Err(_) => return,
    };
    let samples = build_samples(&history, 0.5);
    let existing = store.load_ai_model().ok().flatten();
    let should = match &existing {
        None => samples.len() >= bridgehop_core::verify::ai::AI_MIN_SAMPLES,
        Some(model) if model.basis != "trained" => {
            samples.len() >= bridgehop_core::verify::ai::AI_MIN_SAMPLES
        }
        Some(model) => drift_report(model, &samples, 60).needs_retrain,
    };
    if should {
        // A29: candidate refresh is adopted only if it does not
        // score worse on recent samples; otherwise rolled back.
        let current =
            existing.unwrap_or_else(|| bridgehop_core::verify::ai::AiModel::spec_prior(unix_now()));
        let (model, action) =
            bridgehop_core::verify::ai::refresh_or_rollback(&current, &samples, unix_now());
        if store.save_ai_model(&model).is_ok() {
            eprintln!(
                "ai: {action} (basis={}, samples={}); no data left the device",
                model.basis, model.sample_count
            );
        }
    }
}

fn run_ai(args: AiArgs) -> io::Result<bool> {
    use bridgehop_core::verify::ai::{build_samples, drift_report, train, TrainConfig};
    let mut store = Store::open().map_err(io::Error::other)?;
    match args.command {
        AiCommand::Train => {
            if !store.ai_enabled().map_err(io::Error::other)? {
                eprintln!(
                    "local AI is disabled; enable with: bridgehop ai set-enabled --enabled true"
                );
                return Ok(false);
            }
            let history = store.ai_history(5000).map_err(io::Error::other)?;
            let samples = build_samples(&history, 0.5);
            let model = train(&samples, &TrainConfig::default(), unix_now());
            store.save_ai_model(&model).map_err(io::Error::other)?;
            println!(
                "{}",
                serde_json::json!({
                    "basis": model.basis,
                    "sample_count": model.sample_count,
                    "positive_count": model.positive_count,
                    "metrics": model.metrics,
                    "trained_unix": model.trained_unix,
                    "note": "trained on-device on your verify history only; nothing left the device",
                })
            );
            Ok(true)
        }
        AiCommand::Status => {
            let enabled = store.ai_enabled().map_err(io::Error::other)?;
            let model = store.load_ai_model().map_err(io::Error::other)?;
            let history = store.ai_history(5000).map_err(io::Error::other)?;
            let samples = build_samples(&history, 0.5);
            let drift = model.as_ref().map(|m| drift_report(m, &samples, 60));
            println!(
                "{}",
                serde_json::json!({
                    "enabled": enabled,
                    "basis": model.as_ref().map(|m| m.basis.clone()).unwrap_or_else(|| "spec_prior".into()),
                    "sample_count": samples.len(),
                    "model_sample_count": model.as_ref().map(|m| m.sample_count),
                    "metrics": model.as_ref().and_then(|m| m.metrics.clone()),
                    "trained_unix": model.as_ref().map(|m| m.trained_unix),
                    "drift": drift,
                    "note": "local on-device model; predictions order candidates, never a verdict",
                })
            );
            Ok(true)
        }
        AiCommand::SetEnabled { enabled } => {
            store.set_ai_enabled(enabled).map_err(io::Error::other)?;
            if !enabled {
                store.delete_ai_model().map_err(io::Error::other)?;
            }
            println!(
                "{}",
                serde_json::json!({ "enabled": enabled, "model_wiped": !enabled })
            );
            Ok(true)
        }
        AiCommand::Predict(predict_args) => ai_predict(&store, &predict_args, false),
        AiCommand::Explain(predict_args) => ai_predict(&store, &predict_args, true),
    }
}

fn ai_predict(store: &Store, args: &AiPredictArgs, explain: bool) -> io::Result<bool> {
    use bridgehop_core::verify::ai::{feature_plain_words, AiModel};
    let input = if let Some(path) = &args.file {
        std::fs::read_to_string(path)?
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
    let model = store
        .load_ai_model()
        .map_err(io::Error::other)?
        .unwrap_or_else(|| AiModel::spec_prior(unix_now()));
    let history = store.ai_history(2000).map_err(io::Error::other)?;
    let mut rows: Vec<serde_json::Value> = bridges
        .iter()
        .map(|bridge| {
            let prediction =
                model.predict(bridge, &ai_context(&history, bridge, &args.network_label));
            let mut row = serde_json::json!({
                "bridge_id": prediction.bridge_id,
                "transport": bridge.transport.token(),
                "probability": prediction.probability,
                "interval": [prediction.interval_low, prediction.interval_high],
                "uncertainty": prediction.uncertainty,
                "basis": prediction.basis,
            });
            if explain {
                row["top_features"] = serde_json::json!(prediction
                    .top_features
                    .iter()
                    .map(|f| serde_json::json!({
                        "feature": f.feature,
                        "contribution": f.contribution,
                        "plain_words": feature_plain_words(&f.feature),
                    }))
                    .collect::<Vec<_>>());
            }
            row
        })
        .collect();
    rows.sort_by(|a, b| {
        b["probability"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&a["probability"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    println!(
        "{}",
        serde_json::json!({
            "basis": model.basis,
            "note": "predicted S4 success probability from local history; ordering only, never a verdict",
            "predictions": rows,
        })
    );
    Ok(true)
}

fn run_compare(args: CompareArgs) -> io::Result<bool> {
    use bridgehop_core::verify::ai::compare_records;
    let input = if let Some(path) = &args.file {
        std::fs::read_to_string(path)?
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf
    };
    let records: Vec<bridgehop_core::verify::VerifyRecord> =
        serde_json::from_str(&input).map_err(io::Error::other)?;
    // AI prediction vs observed, when a local model exists.
    let mut predictions = std::collections::BTreeMap::new();
    if let Ok(store) = Store::open() {
        if let Ok(Some(model)) = store.load_ai_model() {
            let history = store.ai_history(2000).unwrap_or_default();
            for record in &records {
                if let Some((bridge, _)) = history.iter().find(|(b, _)| b.id == record.bridge_id) {
                    let p =
                        model.predict(bridge, &ai_context(&history, bridge, &record.network_label));
                    predictions.insert(record.bridge_id.clone(), p.probability);
                }
            }
        }
    }
    let rows = compare_records(&records, &predictions);
    println!(
        "{}",
        serde_json::json!({
            "note": "ranked only within equal verification level; a BOOTSTRAPPED bridge never outranks VERIFIED",
            "rows": rows,
        })
    );
    Ok(!rows.is_empty())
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

/// A6 parameter lab: dry-run listing by default (labels only, lines are
/// secrets and are not printed); --run --consent verifies each variant.
async fn run_param_lab(args: ParamLabArgs) -> io::Result<bool> {
    use bridgehop_core::verify::lab::{param_variants, ParamAlternatives};
    let input = if let Some(path) = &args.file {
        std::fs::read_to_string(path)?
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf
    };
    let bridges = parse_bridge_lines(input.lines());
    let Some(bridge) = bridges.first() else {
        eprintln!("no bridge line found in input");
        return Ok(false);
    };
    let alts = ParamAlternatives {
        fronts: args.fronts.clone(),
        urls: args.urls.clone(),
        servernames: args.servernames.clone(),
        utls_imitate: args.utls_imitate.clone(),
    };
    let variants = param_variants(bridge, &alts);
    eprintln!(
        "parameter lab: {} variant(s), one parameter changed at a time; \
         a cheap-probe failure eliminates nothing (T3)",
        variants.len()
    );
    if !args.run {
        for v in &variants {
            println!(
                "{:<40} changed={:<14} {}",
                v.label,
                v.changed_param.as_deref().unwrap_or("-"),
                v.note
            );
        }
        eprintln!("dry-run: pass --run --consent to verify each variant for real");
        return Ok(true);
    }
    if !args.consent {
        eprintln!(
            "--run needs --consent: each variant bootstraps an isolated tor \
             and is visible to your network provider"
        );
        return Ok(false);
    }
    use bridgehop_core::verify::engine::verify_bridge;
    use bridgehop_core::verify::VerifyOptions;
    let opts = VerifyOptions {
        tor_path: args.tor.clone(),
        pt_path: args.pt.clone(),
        run_id: format!("param-lab-{}", unix_now()),
        ..Default::default()
    };
    let cancel = CancellationToken::new();
    let signal = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        signal.cancel();
    });
    let mut any_verified = false;
    for variant in &variants {
        let parsed = parse_bridge_lines(std::iter::once(variant.line.as_str()));
        let Some(variant_bridge) = parsed.first() else {
            println!("{:<40} UNPARSED", variant.label);
            continue;
        };
        let record = verify_bridge(variant_bridge, &opts, &cancel).await;
        any_verified |= record.verdict.is_verified();
        println!(
            "{:<40} {:<14} stage={} failure={}",
            variant.label,
            record.verdict.label(),
            record.highest_stage.as_deref().unwrap_or("-"),
            record.failure.as_deref().unwrap_or("-")
        );
        if cancel.is_cancelled() {
            break;
        }
    }
    Ok(any_verified)
}

/// A7 country hints: consent-gated fetch + 7-day cache; ordering hint
/// only, local VERIFIED results always win.
async fn run_country_hints(args: CountryHintsArgs) -> io::Result<bool> {
    use bridgehop_core::verify::lab::{
        fetch_country_hints, hints_cache_path, CachedHints, HttpsHintTransport,
    };
    let cache_path = hints_cache_path();
    let cached = CachedHints::load(&cache_path);
    let hints = if args.consent {
        let transport = HttpsHintTransport::default();
        match fetch_country_hints(&transport, true, args.country.as_deref(), &args.transports).await
        {
            Ok(hints) => {
                let entry = CachedHints {
                    fetched_unix: unix_now(),
                    hints: hints.clone(),
                };
                if let Err(e) = entry.save(&cache_path) {
                    eprintln!("warning: could not cache country hints: {e}");
                }
                hints
            }
            Err(e) => {
                eprintln!("{e}");
                match cached {
                    Some(entry) => {
                        eprintln!("falling back to cached hints (ordering only)");
                        entry.hints
                    }
                    None => return Ok(false),
                }
            }
        }
    } else {
        match cached {
            Some(entry) if entry.is_fresh(unix_now()) => entry.hints,
            Some(_) => {
                eprintln!(
                    "cached country hints are stale; pass --consent to refresh \
                     (the request reveals your IP to bridges.torproject.org)"
                );
                return Ok(false);
            }
            None => {
                eprintln!(
                    "no cached country hints; pass --consent to fetch \
                     (the request reveals your IP to bridges.torproject.org)"
                );
                return Ok(false);
            }
        }
    };
    println!(
        "{}",
        serde_json::json!({
            "country": hints.country,
            "transport_order": hints.transport_order(),
            "note": "ordering hint only; local VERIFIED results always win; \
                     a hint never verifies or eliminates a bridge",
        })
    );
    Ok(true)
}
