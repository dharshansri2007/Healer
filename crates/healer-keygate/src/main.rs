use clap::{Parser, Subcommand};
use healer_keygate::{
    audit_p384_pem, audit_p384_sec1_hex,
    dlp::ScalarFinding,
    hsm::{read_pkcs11_inventory, verify_inventory_bijection, CeremonyManifest},
};
use std::{fs, path::PathBuf, process::ExitCode, time::Instant};

#[derive(Parser)]
#[command(name = "healer-keygate", about = "Cryptographic key-structure & HSM ceremony auditor")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Audit a P-384 public key against bounded positive and negated scalar intervals
    Scan {
        #[arg(long, conflicts_with = "pem")]
        sec1_hex: Option<String>,

        #[arg(long, conflicts_with = "sec1_hex")]
        pem: Option<PathBuf>,

        #[arg(long, default_value_t = 1_048_576)]
        bound: u64,
    },
    /// Dump all PKCS#11 objects currently present on an HSM token as JSON
    HsmDump {
        #[arg(long, default_value = "/usr/lib/softhsm/libsofthsm2.so")]
        module: PathBuf,

        #[arg(long)]
        token: String,

        #[arg(long)]
        pin: String,
    },
    /// Verify strict 1-to-1 bijection between live HSM objects and an approved manifest JSON
    HsmAudit {
        #[arg(long, default_value = "/usr/lib/softhsm/libsofthsm2.so")]
        module: PathBuf,

        #[arg(long)]
        token: String,

        #[arg(long)]
        pin: String,

        #[arg(long)]
        manifest: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            sec1_hex,
            pem,
            bound,
        } => {
            let start = Instant::now();
            let result = if let Some(hex_str) = sec1_hex {
                audit_p384_sec1_hex(&hex_str, bound)
            } else if let Some(path) = pem {
                match fs::read_to_string(&path) {
                    Ok(content) => audit_p384_pem(&content, bound),
                    Err(e) => {
                        eprintln!("[ERROR] Failed to read {}: {}", path.display(), e);
                        return ExitCode::from(2);
                    }
                }
            } else {
                eprintln!("[ERROR] Provide either --sec1-hex <HEX> or --pem <FILE>");
                return ExitCode::from(2);
            };

            let elapsed = start.elapsed();
            match result {
                Ok(Some(ScalarFinding::SmallPositive(d))) => {
                    println!("[FAIL] Weak scalar recovered: d = {} (elapsed: {:?})", d, elapsed);
                    ExitCode::from(1)
                }
                Ok(Some(ScalarFinding::SmallNegated(d))) => {
                    println!("[FAIL] Negated weak scalar recovered: d = n - {} (elapsed: {:?})", d, elapsed);
                    ExitCode::from(1)
                }
                Ok(None) => {
                    println!("[PASS] No scalar found within +/-{} (elapsed: {:?})", bound, elapsed);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[ERROR] {}", e);
                    ExitCode::from(2)
                }
            }
        }
        Commands::HsmDump { module, token, pin } => {
            match read_pkcs11_inventory(&module, &token, &pin) {
                Ok(records) => {
                    println!("{}", serde_json::to_string_pretty(&records).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[ERROR] {}", e);
                    ExitCode::from(2)
                }
            }
        }
        Commands::HsmAudit {
            module,
            token,
            pin,
            manifest,
        } => {
            let manifest_str = match fs::read_to_string(&manifest) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[ERROR] Failed to read manifest {}: {}", manifest.display(), e);
                    return ExitCode::from(2);
                }
            };
            let parsed_manifest: CeremonyManifest = match serde_json::from_str(&manifest_str) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("[ERROR] Invalid manifest JSON: {}", e);
                    return ExitCode::from(2);
                }
            };
            match read_pkcs11_inventory(&module, &token, &pin) {
                Ok(records) => {
                    let report = verify_inventory_bijection(&records, &parsed_manifest);
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    if report.is_clean() {
                        println!("[PASS] HSM inventory matches ceremony manifest 1-to-1.");
                        ExitCode::SUCCESS
                    } else {
                        println!("[FAIL] HSM inventory bijection violated.");
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("[ERROR] {}", e);
                    ExitCode::from(2)
                }
            }
        }
    }
}
