mod fuzzer;

use clap::{Parser, Subcommand};
use healer_graph::dual_cut::{DualCutVerdict, SinkArtifact, WorkflowGraph};
use healer_ir::codec::verify_three_view_refinement;
use healer_ml::{
    brief::{generate_advisory_triage, AdvisoryTriageReport},
    model::{train_from_jsonl, TriageModel},
};
use healer_prover::{
    bmc::{verify_workflow_end_to_end, BmcPolicy, BmcVerdict, CandidateAction, FullVerificationReport},
    evm_codec::{NaiveLegacyPolicyDecoder, StrictEvmTxDecoder},
};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(
    name = "healer",
    about = "HEALER — Formal Verification, Input Provenance & Severance CLI"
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
                    } else if report.graph_report.verdict == DualCutVerdict::NoCoverage && bmc_ok {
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
                    } else if (out.formal_verification.graph_report.verdict == DualCutVerdict::NoCoverage || out.formal_verification.bmc_verdict == BmcVerdict::NoCoverage) && !matches!(out.formal_verification.bmc_verdict, BmcVerdict::WitnessFound(_)) && out.formal_verification.graph_report.verdict != DualCutVerdict::Violated {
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
    }
}
