mod fuzzer;

use clap::{Parser, Subcommand};
use healer_graph::dual_cut::{DualCutVerdict, SinkArtifact, WorkflowGraph};
use healer_ir::codec::verify_three_view_refinement;
use healer_prover::{
    bmc::{verify_workflow_end_to_end, BmcPolicy, BmcVerdict, CandidateAction},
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

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Verify { workflow } => {
            let raw = match fs::read_to_string(&workflow) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[ERROR] Failed to read {}: {e}", workflow.display());
                    return ExitCode::from(2);
                }
            };
            let bundle: WorkflowBundle = match serde_json::from_str(&raw) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[ERROR] Invalid workflow bundle JSON: {e}");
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
    }
}
