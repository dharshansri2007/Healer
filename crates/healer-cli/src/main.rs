mod ingest;
#[cfg(feature = "tui")]
mod tui;
mod fuzzer;

use clap::{Parser, Subcommand};
use healer_graph::dual_cut::{DualCutVerdict, SinkArtifact, WorkflowGraph};
use healer_ir::codec::verify_three_view_refinement;
use healer_ml::{
    brief::{generate_advisory_triage, AdvisoryTriageReport},
    model::{train_from_jsonl, TriageModel},
};
use healer_probe::{
    cegis::{learn_and_probe_oracle, DecoderPolicyOracle, FlawedTransferOnlyEngine, PolicyOracle, SubprocessPolicyOracle},
    erc7730::{find_erc7730_rendering_collision, Erc7730Descriptor},
    http_oracle::{HttpOracleMode, HttpPolicyOracle},
};
use healer_prover::{
    bmc::{verify_workflow_end_to_end, BmcPolicy, BmcVerdict, CandidateAction, FullVerificationReport},
    evm_codec::{NaiveLegacyPolicyDecoder, StrictEvmTxDecoder},
};
use healer_sever::synth::{synthesize_and_verify_severance, SeveranceContext};
#[cfg(feature = "plugins")]
use healer_plugins::{protocol::PluginRequest, PluginRegistry};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(
    name = "healer",
    about = "HEALER — Formal Verification, Input Provenance, Probing & Severance CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run full Layer 3 (Dual-Cut Datalog) + Layer 4 (Z3 BMC + Severance) verification on a workflow JSON
    Verify {
        #[arg(long)]
        workflow: PathBuf,
    },
    /// Run Three-View binary differential check on a raw EVM transaction hex string (0x02 / 0x04 / 0x05)
    DiffTx {
        #[arg(long)]
        hex: String,

        /// Treat signer as falling back to opaque digest signing when all decoders reject
        #[arg(long, default_value_t = false)]
        opaque_fallback: bool,
    },
    /// Run deterministic differential mutation fuzzer over RLP/EIP-7702 transactions
    FuzzRlp {
        #[arg(long, default_value_t = 500)]
        iterations: usize,

        #[arg(long, default_value_t = 1337)]
        seed: u64,

        /// Optional JSONL output path to export labeled feature traces for Layer 6 (healer-ml) training
        #[arg(long)]
        out_dataset: Option<PathBuf>,
    },
    /// Train the Layer 6 (healer-ml) non-decisional triage model from a fuzz-rlp JSONL dataset
    TrainTriage {
        #[arg(long)]
        dataset: PathBuf,

        #[arg(long, default_value = "models/triage_weights.json")]
        out_model: PathBuf,
    },
    /// Run Layers 3+4 formal verification plus Layer 6 advisory ML triage & incident brief
    Triage {
        #[arg(long)]
        workflow: PathBuf,

        #[arg(long, default_value = "models/triage_weights.json")]
        model: PathBuf,
    },
    /// Synthesize canonical unsigned severance transactions (Layer 5) and verify post-severance Z3 UNSAT
    Sever {
        #[arg(long)]
        workflow: PathBuf,

        /// Optional SeveranceContext JSON path (falls back to default victim/chain flags if omitted)
        #[arg(long)]
        context: Option<PathBuf>,

        #[arg(long, default_value = "0x1111111111111111111111111111111111111111")]
        victim: String,

        /// Comma-separated active chain IDs for wildcard chain_id=0 clearance
        #[arg(long, default_value = "1,10")]
        chains: String,
    },
    /// Active Z3 CEGIS black-box policy learner + revm-confirmed bypass synthesizer
    ProbePolicy {
        /// Target oracle: "flawed-transfer-only" or "naive-legacy" (ignored when --cmd is set)
        #[arg(long, default_value = "flawed-transfer-only")]
        oracle: String,

        /// External black-box policy command (receives 0x... tx hex on stdin & HEALER_TX_HEX; exit 0 = allow)
        #[arg(long)]
        cmd: Option<String>,

        /// Local JSON-RPC signer endpoint (e.g. http://127.0.0.1:8550 for Clef/Web3Signer)
        #[arg(long)]
        rpc_url: Option<String>,

        /// Local OPA / Policy-as-Code HTTP endpoint (e.g. http://127.0.0.1:8181/v1/data/signing/allow)
        #[arg(long)]
        opa_url: Option<String>,

        /// Per-query timeout in milliseconds for --cmd / --rpc-url / --opa-url (fail-closed)
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,

        #[arg(long, default_value_t = 1_000_000_000_000_000)]
        max_eth_wei: u128,

        #[arg(long, default_value_t = 64)]
        max_queries: usize,

        /// Optional JSON path to export confirmed bypass witnesses as concrete fixtures
        #[arg(long)]
        out_fixtures: Option<PathBuf>,
    },
    /// Ingest a live EVM account via JSON-RPC (eth_chainId, eth_getCode, eth_getTransactionCount) and emit a WorkflowBundle
    Ingest {
        /// EVM JSON-RPC endpoint (e.g. https://ethereum-rpc.publicnode.com or http://127.0.0.1:8545)
        #[arg(long)]
        rpc: String,

        /// Target EOA or contract address (0x...)
        #[arg(long)]
        address: String,

        /// Output path for the generated WorkflowBundle JSON (optional)
        #[arg(long)]
        out: Option<PathBuf>,

        /// Number of consecutive pending nonces to include in the burn window if delegated
        #[arg(long, default_value_t = 3)]
        pending_window: u64,

        /// Treat detected EIP-7702 delegation as cross-chain wildcard (chain_id=0) for conservative analysis
        #[arg(long, default_value_t = false)]
        assume_wildcard: bool,
    },
    /// Audit real ERC-7730 v2 descriptor files or an entire registry directory for hidden/excluded high-impact parameters
    ScanErc7730 {
        /// Path to a calldata-*.json descriptor or registry directory
        #[arg(long)]
        path: PathBuf,
        /// Limit printed findings in JSON output (0 = all)
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Search an ERC-7730 wallet display descriptor for Z3 + revm rendering collisions
    ProbeErc7730 {
        #[arg(long)]
        descriptor: PathBuf,
    },
    /// Manage and execute opt-in diagnostic plugins (Rust built-ins + polyglot stdio plugins)
    #[cfg(feature = "plugins")]
    Plugin {
        #[command(subcommand)]
        action: PluginCommands,
    },
    /// Launch interactive terminal GUI (TUI) for Verify, Severance, Active Probe & Polyglot Plugins
    #[cfg(feature = "tui")]
    Tui {
        #[arg(long, default_value = "fixtures")]
        fixtures_dir: PathBuf,

        #[arg(long, default_value = "plugins")]
        plugins_dir: PathBuf,
    },
}

#[cfg(feature = "plugins")]
#[derive(Subcommand)]
enum PluginCommands {
    /// List all available native Rust and external polyglot plugins
    List {
        #[arg(long, default_value = "plugins")]
        plugins_dir: PathBuf,
    },
    /// Run one or more plugins (or an ad-hoc --exec command) without altering formal verdicts
    Run {
        /// Comma-separated plugin names (or "all")
        #[arg(long, default_value = "all")]
        names: String,

        #[arg(long, default_value = "plugins")]
        plugins_dir: PathBuf,

        /// Optional workflow bundle JSON
        #[arg(long)]
        workflow: Option<PathBuf>,

        /// Optional raw EVM transaction hex
        #[arg(long)]
        tx_hex: Option<String>,

        /// Optional JSONL trace path (e.g. fuzz-rlp dataset)
        #[arg(long)]
        trace: Option<PathBuf>,

        /// Optional ad-hoc external command speaking HEALER JSON-over-stdio protocol
        #[arg(long)]
        exec: Option<String>,

        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkflowBundle {
    name: String,
    description: String,
    graph: WorkflowGraph,
    sink_artifacts: Vec<SinkArtifact>,
    candidate_actions: Vec<CandidateAction>,
    bmc_policy: BmcPolicy,
}

#[derive(Debug, Serialize)]
struct FullTriageOutput {
    formal_verification: FullVerificationReport,
    layer6_advisory_triage: AdvisoryTriageReport,
}

fn load_bundle(path: &PathBuf) -> Result<WorkflowBundle, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid workflow bundle JSON: {e}"))
}

fn default_severance_context(victim: String, chains_csv: &str) -> Result<SeveranceContext, String> {
    let active_chain_ids: Vec<u64> = chains_csv
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().parse::<u64>().map_err(|_| format!("invalid chain id '{s}'")))
        .collect::<Result<_, _>>()?;
    let victim_nonces: BTreeMap<u64, u64> = active_chain_ids.iter().map(|&c| (c, 0)).collect();
    let relayer_nonces = victim_nonces.clone();
    Ok(SeveranceContext {
        victim_eoa: victim,
        sponsor_eoa: Some("0x2222222222222222222222222222222222222222".into()),
        victim_nonces,
        relayer_nonces,
        active_chain_ids,
        max_priority_fee_wei: 1_000_000_000,
        max_fee_wei: 2_000_000_000,
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Verify { workflow } => {
            let bundle = match load_bundle(&workflow) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return ExitCode::from(2);
                }
            };

            match verify_workflow_end_to_end(
                &bundle.graph,
                &bundle.sink_artifacts,
                &bundle.candidate_actions,
                &bundle.bmc_policy,
            ) {
                Ok(report) => {
                    println!("=== HEALER VERIFY: {} ===", bundle.name);
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());

                    let graph_ok = report.graph_report.verdict == DualCutVerdict::Holds;
                    let bmc_ok = matches!(report.bmc_verdict, BmcVerdict::SafeUpToBound { .. });

                    if graph_ok && bmc_ok {
                        println!("[PASS] Dual-Cut holds with full coverage and Z3 proved SafeUpToBound.");
                        ExitCode::SUCCESS
                    } else if (report.graph_report.verdict == DualCutVerdict::NoCoverage
                        || report.bmc_verdict == BmcVerdict::NoCoverage)
                        && !matches!(report.bmc_verdict, BmcVerdict::WitnessFound(_))
                        && report.graph_report.verdict != DualCutVerdict::Violated
                    {
                        println!("[WARN] Incomplete artifact coverage (NoCoverage).");
                        ExitCode::from(2)
                    } else {
                        println!("[FAIL] Security violation or multi-step attack witness detected.");
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("[ERROR] Verification failed closed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::DiffTx {
            hex: hex_input,
            opaque_fallback,
        } => {
            let cleaned = hex_input.trim().trim_start_matches("0x");
            let bytes = match hex::decode(cleaned) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[ERROR] Invalid hex string: {e}");
                    return ExitCode::from(2);
                }
            };

            let verdict = verify_three_view_refinement(
                &bytes,
                &NaiveLegacyPolicyDecoder,
                &StrictEvmTxDecoder,
                &StrictEvmTxDecoder,
                opaque_fallback,
            );

            println!("{verdict:#?}");
            if verdict.is_safe() {
                println!("[PASS] Three-View refinement safe.");
                ExitCode::SUCCESS
            } else {
                println!("[FAIL] Parser differential or opaque escalation detected.");
                ExitCode::from(1)
            }
        }
        Commands::FuzzRlp {
            iterations,
            seed,
            out_dataset,
        } => {
            let (summary, records) = fuzzer::run_rlp_fuzzer(iterations, seed);
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());

            if let Some(path) = out_dataset {
                let mut lines = String::new();
                for rec in &records {
                    lines.push_str(&serde_json::to_string(rec).unwrap());
                    lines.push('\n');
                }
                if let Err(e) = fs::write(&path, lines) {
                    eprintln!("[ERROR] Failed to write dataset {}: {e}", path.display());
                    return ExitCode::from(2);
                }
                println!(
                    "[OK] Wrote {} labeled feature records to {}",
                    records.len(),
                    path.display()
                );
            }

            if summary.unexpected_strict_accepts > 0 {
                eprintln!(
                    "[FAIL] Strict decoder accepted {} malformed/non-canonical mutations!",
                    summary.unexpected_strict_accepts
                );
                ExitCode::from(1)
            } else {
                println!(
                    "[PASS] Zero strict-decoder soundness breaks across {} mutations ({} policy differentials caught).",
                    summary.iterations, summary.differentials_found
                );
                ExitCode::SUCCESS
            }
        }
        Commands::TrainTriage { dataset, out_model } => {
            let raw = match fs::read_to_string(&dataset) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[ERROR] Failed to read dataset {}: {e}", dataset.display());
                    return ExitCode::from(2);
                }
            };
            let trained = match train_from_jsonl(&raw) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("[ERROR] Training failed: {e}");
                    return ExitCode::from(2);
                }
            };
            if let Some(parent) = out_model.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            if let Err(e) = fs::write(&out_model, serde_json::to_string_pretty(&trained).unwrap()) {
                eprintln!("[ERROR] Failed to save model {}: {e}", out_model.display());
                return ExitCode::from(2);
            }
            println!(
                "[PASS] Trained {} on {} samples (validation accuracy: {:.2}%) -> {}",
                trained.version,
                trained.training_samples,
                trained.validation_accuracy * 100.0,
                out_model.display()
            );
            ExitCode::SUCCESS
        }
        Commands::Triage { workflow, model } => {
            let bundle = match load_bundle(&workflow) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return ExitCode::from(2);
                }
            };
            let model_raw = match fs::read_to_string(&model) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[ERROR] Failed to read model {}: {e}", model.display());
                    return ExitCode::from(2);
                }
            };
            let parsed_model: TriageModel = match serde_json::from_str(&model_raw) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("[ERROR] Invalid model JSON: {e}");
                    return ExitCode::from(2);
                }
            };

            match verify_workflow_end_to_end(
                &bundle.graph,
                &bundle.sink_artifacts,
                &bundle.candidate_actions,
                &bundle.bmc_policy,
            ) {
                Ok(report) => {
                    let advisory = match generate_advisory_triage(&bundle.name, &report, &parsed_model) {
                        Ok(a) => a,
                        Err(e) => {
                            eprintln!("[ERROR] Triage sidecar failed: {e}");
                            return ExitCode::from(2);
                        }
                    };
                    let out = FullTriageOutput {
                        formal_verification: report,
                        layer6_advisory_triage: advisory,
                    };
                    println!("{}", serde_json::to_string_pretty(&out).unwrap());

                    let graph_ok = out.formal_verification.graph_report.verdict == DualCutVerdict::Holds;
                    let bmc_ok = matches!(
                        out.formal_verification.bmc_verdict,
                        BmcVerdict::SafeUpToBound { .. }
                    );
                    if graph_ok && bmc_ok {
                        ExitCode::SUCCESS
                    } else if (out.formal_verification.graph_report.verdict == DualCutVerdict::NoCoverage
                        || out.formal_verification.bmc_verdict == BmcVerdict::NoCoverage)
                        && !matches!(out.formal_verification.bmc_verdict, BmcVerdict::WitnessFound(_))
                        && out.formal_verification.graph_report.verdict != DualCutVerdict::Violated
                    {
                        ExitCode::from(2)
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("[ERROR] Verification failed closed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::Sever {
            workflow,
            context,
            victim,
            chains,
        } => {
            let bundle = match load_bundle(&workflow) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return ExitCode::from(2);
                }
            };
            let ctx: SeveranceContext = match context {
                Some(path) => match fs::read_to_string(&path)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))
                    .and_then(|s| serde_json::from_str(&s).map_err(|e| format!("invalid context JSON: {e}")))
                {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("[ERROR] {e}");
                        return ExitCode::from(2);
                    }
                },
                None => match default_severance_context(victim, &chains) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("[ERROR] {e}");
                        return ExitCode::from(2);
                    }
                },
            };

            match verify_workflow_end_to_end(
                &bundle.graph,
                &bundle.sink_artifacts,
                &bundle.candidate_actions,
                &bundle.bmc_policy,
            ) {
                Ok(report) => match report.bmc_verdict {
                    BmcVerdict::WitnessFound(w) => {
                        match synthesize_and_verify_severance(
                            &w.severance_plan,
                            &bundle.candidate_actions,
                            &bundle.bmc_policy,
                            &ctx,
                        ) {
                            Ok(sev) => {
                                println!("{}", serde_json::to_string_pretty(&sev).unwrap());
                                if sev.post_severance_z3_safe {
                                    println!("[PASS] Emitted {} canonical severance tx(s); post-severance Z3 UNSAT.", sev.transactions.len());
                                    ExitCode::SUCCESS
                                } else {
                                    println!("[FAIL] Residual attack path remains after severance.");
                                    ExitCode::from(1)
                                }
                            }
                            Err(e) => {
                                eprintln!("[ERROR] Severance synthesis failed: {e}");
                                ExitCode::from(2)
                            }
                        }
                    }
                    BmcVerdict::SafeUpToBound { .. } => {
                        println!("[PASS] Workflow already SafeUpToBound; no severance required.");
                        ExitCode::SUCCESS
                    }
                    BmcVerdict::NoCoverage => {
                        eprintln!("[WARN] Cannot synthesize severance: Z3 BMC reported NoCoverage.");
                        ExitCode::from(2)
                    }
                },
                Err(e) => {
                    eprintln!("[ERROR] Verification failed closed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::ProbePolicy {
            oracle,
            cmd,
            rpc_url,
            opa_url,
            timeout_ms,
            max_eth_wei,
            max_queries,
            out_fixtures,
        } => {
            let boxed: Box<dyn PolicyOracle> = if let Some(url) = rpc_url {
                match HttpPolicyOracle::new(&url, HttpOracleMode::JsonRpcSignTx, timeout_ms) {
                    Ok(o) => Box::new(o),
                    Err(e) => { eprintln!("[ERROR] {e}"); return ExitCode::from(2); }
                }
            } else if let Some(url) = opa_url {
                match HttpPolicyOracle::new(&url, HttpOracleMode::OpaJson, timeout_ms) {
                    Ok(o) => Box::new(o),
                    Err(e) => { eprintln!("[ERROR] {e}"); return ExitCode::from(2); }
                }
            } else if let Some(command) = cmd {
                Box::new(SubprocessPolicyOracle::new(command, timeout_ms))
            } else {
                match oracle.as_str() {
                    "flawed-transfer-only" => Box::new(FlawedTransferOnlyEngine { max_eth_wei }),
                    "naive-legacy" => Box::new(DecoderPolicyOracle(NaiveLegacyPolicyDecoder)),
                    other => {
                        eprintln!("[ERROR] Unknown oracle '{other}'. Use 'flawed-transfer-only', 'naive-legacy', or --cmd.");
                        return ExitCode::from(2);
                    }
                }
            };

            match learn_and_probe_oracle(boxed.as_ref(), max_eth_wei, max_queries) {
                Ok(report) => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    if let Some(path) = out_fixtures {
                        if let Some(parent) = path.parent() {
                            if !parent.as_os_str().is_empty() {
                                let _ = fs::create_dir_all(parent);
                            }
                        }
                        if let Err(e) = fs::write(&path, serde_json::to_string_pretty(&report.confirmed_bypasses).unwrap()) {
                            eprintln!("[ERROR] Failed to write fixtures {}: {e}", path.display());
                            return ExitCode::from(2);
                        }
                        println!("[OK] Exported {} revm-confirmed bypasses to {}", report.confirmed_bypasses.len(), path.display());
                    }
                    if report.confirmed_bypasses.is_empty() {
                        println!("[PASS] Zero revm-confirmed policy bypasses found.");
                        ExitCode::SUCCESS
                    } else {
                        println!("[FAIL] Found {} revm-confirmed bypasses in {} ({} CEGIS queries).", report.confirmed_bypasses.len(), report.oracle_name, report.queries_issued);
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("[ERROR] CEGIS probe failed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::Ingest {
            rpc,
            address,
            out,
            pending_window,
            assume_wildcard,
        } => {
            match ingest::ingest_account_from_rpc(&rpc, &address, pending_window, assume_wildcard) {
                Ok((mut report, bundle_json)) => {
                    // Schema-check generated bundle against WorkflowBundle before writing
                    if let Err(e) = serde_json::from_value::<WorkflowBundle>(bundle_json.clone()) {
                        eprintln!("[ERROR] Generated bundle failed WorkflowBundle schema check: {e}");
                        return ExitCode::from(2);
                    }
                    if let Some(ref out_path) = out {
                        if let Err(e) = fs::write(out_path, serde_json::to_string_pretty(&bundle_json).unwrap()) {
                            eprintln!("[ERROR] Failed writing bundle to {}: {e}", out_path.display());
                            return ExitCode::from(2);
                        }
                        report.bundle_out_path = Some(out_path.to_string_lossy().to_string());
                    }
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    if report.delegate_address.is_some() {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("[ERROR] Live RPC ingest failed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::ScanErc7730 { path, limit } => {
            match healer_probe::erc7730_v2::scan_erc7730_v2_path(&path) {
                Ok(mut report) => {
                    let has_findings = report.total_findings > 0;
                    if limit > 0 && report.findings.len() > limit {
                        report.findings.truncate(limit);
                    }
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    if has_findings { ExitCode::from(1) } else { ExitCode::SUCCESS }
                }
                Err(e) => {
                    eprintln!("[ERROR] ERC-7730 v2 scan failed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::ProbeErc7730 { descriptor } => {
            let raw = match fs::read_to_string(&descriptor) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[ERROR] Failed to read descriptor {}: {e}", descriptor.display());
                    return ExitCode::from(2);
                }
            };
            let desc: Erc7730Descriptor = match serde_json::from_str(&raw) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("[ERROR] Invalid ERC-7730 descriptor JSON: {e}");
                    return ExitCode::from(2);
                }
            };
            match find_erc7730_rendering_collision(&desc) {
                Ok(Some(witness)) => {
                    println!("{}", serde_json::to_string_pretty(&witness).unwrap());
                    println!("[FAIL] Confirmed ERC-7730 rendering collision with distinct revm state effects.");
                    ExitCode::from(1)
                }
                Ok(None) => {
                    println!("[PASS] No ERC-7730 rendering collision found.");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[ERROR] ERC-7730 probe failed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        #[cfg(feature = "plugins")]
        Commands::Plugin { action } => match action {
            PluginCommands::List { plugins_dir } => {
                let reg = PluginRegistry::load_default(&plugins_dir);
                println!("{}", serde_json::to_string_pretty(&reg.list()).unwrap());
                ExitCode::SUCCESS
            }
            PluginCommands::Run {
                names,
                plugins_dir,
                workflow,
                tx_hex,
                trace,
                exec,
                timeout_ms,
            } => {
                let mut req = PluginRequest::empty();
                if let Some(wf_path) = workflow {
                    match load_bundle(&wf_path) {
                        Ok(b) => {
                            req.workflow_name = Some(b.name);
                            req.graph = Some(b.graph);
                            req.candidate_actions = b.candidate_actions;
                        }
                        Err(e) => {
                            eprintln!("[ERROR] {e}");
                            return ExitCode::from(2);
                        }
                    }
                }
                req.raw_tx_hex = tx_hex;
                req.trace_jsonl_path = trace.map(|p| p.to_string_lossy().to_string());

                if let Some(cmd) = exec {
                    match PluginRegistry::run_adhoc(&cmd, timeout_ms, &req) {
                        Ok(f) => {
                            println!("{}", serde_json::to_string_pretty(&f).unwrap());
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("[ERROR] External plugin failed: {e}");
                            ExitCode::from(2)
                        }
                    }
                } else {
                    let reg = PluginRegistry::load_default(&plugins_dir);
                    let selected: Vec<String> = names
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    match reg.run_selected(&selected, &req) {
                        Ok(findings) => {
                            println!("{}", serde_json::to_string_pretty(&findings).unwrap());
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("[ERROR] Plugin run failed: {e}");
                            ExitCode::from(2)
                        }
                    }
                }
            }
        },
        #[cfg(feature = "tui")]
        Commands::Tui {
            fixtures_dir,
            plugins_dir,
        } => match tui::run_tui(fixtures_dir, plugins_dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("[ERROR] TUI failed: {e}");
                ExitCode::from(2)
            }
        },
    }
}
