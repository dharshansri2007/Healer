use clap::{Parser, Subcommand};
use healer_keygate::{
    audit_p384_pem, audit_p384_sec1_hex,
    dlp::{BabyTable, ScalarFinding},
    hsm::{read_pkcs11_inventory, verify_inventory_bijection, CeremonyManifest},
};
use std::{
    env, fs,
    io::{self, Read},
    path::PathBuf,
    process::ExitCode,
    time::Instant,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "healer-keygate",
    about = "Cryptographic key-structure & HSM ceremony auditor"
)]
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

        #[arg(long, default_value_t = 256)]
        max_memory_mb: u64,
    },
    /// Dump all PKCS#11 objects currently present on an HSM token as JSON
    HsmDump {
        #[arg(long, default_value = "/usr/lib/softhsm/libsofthsm2.so")]
        module: PathBuf,

        #[arg(long)]
        token: String,

        /// Environment variable containing the HSM user PIN (avoids argv exposure)
        #[arg(long, default_value = "HEALER_HSM_PIN")]
        pin_env: String,

        /// Read HSM user PIN from stdin instead of environment variable
        #[arg(long, default_value_t = false)]
        pin_stdin: bool,
    },
    /// Verify strict 1-to-1 bijection + DLP weak-key audit between live HSM objects and a manifest
    HsmAudit {
        #[arg(long, default_value = "/usr/lib/softhsm/libsofthsm2.so")]
        module: PathBuf,

        #[arg(long)]
        token: String,

        /// Environment variable containing the HSM user PIN (avoids argv exposure)
        #[arg(long, default_value = "HEALER_HSM_PIN")]
        pin_env: String,

        /// Read HSM user PIN from stdin instead of environment variable
        #[arg(long, default_value_t = false)]
        pin_stdin: bool,

        #[arg(long)]
        manifest: PathBuf,

        /// DLP search bound applied to every P-384 public key observed on the HSM
        #[arg(long, default_value_t = 1_048_576)]
        dlp_bound: u64,

        #[arg(long, default_value_t = 256)]
        max_memory_mb: u64,
    },
}

fn load_pin(pin_env: &str, pin_stdin: bool) -> Result<Zeroizing<String>, String> {
    if pin_stdin {
        let mut buf = Zeroizing::new(String::new());
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read PIN from stdin: {e}"))?;
        let trimmed = Zeroizing::new(buf.trim().to_string());
        if trimmed.is_empty() {
            return Err("PIN read from stdin was empty".into());
        }
        Ok(trimmed)
    } else {
        let raw = env::var(pin_env).map_err(|_| {
            format!("HSM PIN not set in env var '{pin_env}' (or pass --pin-stdin)")
        })?;
        Ok(Zeroizing::new(raw))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            sec1_hex,
            pem,
            bound,
            max_memory_mb,
        } => {
            let start = Instant::now();
            let result = if let Some(hex_str) = sec1_hex {
                audit_p384_sec1_hex(&hex_str, bound, max_memory_mb)
            } else if let Some(path) = pem {
                match fs::read_to_string(&path) {
                    Ok(content) => audit_p384_pem(&content, bound, max_memory_mb),
                    Err(e) => {
                        eprintln!("[ERROR] Failed to read {}: {e}", path.display());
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
                    println!("[FAIL] Weak scalar recovered: d = {d} (elapsed: {elapsed:?})");
                    ExitCode::from(1)
                }
                Ok(Some(ScalarFinding::SmallNegated(d))) => {
                    println!(
                        "[FAIL] Negated weak scalar recovered: d = n - {d} (elapsed: {elapsed:?})"
                    );
                    ExitCode::from(1)
                }
                Ok(None) => {
                    println!("[PASS] No scalar found within +/-{bound} (elapsed: {elapsed:?})");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::HsmDump {
            module,
            token,
            pin_env,
            pin_stdin,
        } => {
            let pin = match load_pin(&pin_env, pin_stdin) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return ExitCode::from(2);
                }
            };
            match read_pkcs11_inventory(&module, &token, pin) {
                Ok(records) => {
                    println!("{}", serde_json::to_string_pretty(&records).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::HsmAudit {
            module,
            token,
            pin_env,
            pin_stdin,
            manifest,
            dlp_bound,
            max_memory_mb,
        } => {
            let pin = match load_pin(&pin_env, pin_stdin) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    return ExitCode::from(2);
                }
            };
            let manifest_str = match fs::read_to_string(&manifest) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[ERROR] Failed to read manifest {}: {e}", manifest.display());
                    return ExitCode::from(2);
                }
            };
            let parsed_manifest: CeremonyManifest = match serde_json::from_str(&manifest_str) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("[ERROR] Invalid manifest JSON: {e}");
                    return ExitCode::from(2);
                }
            };
            let dlp_table = match BabyTable::new(dlp_bound, max_memory_mb) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("[ERROR] Failed to initialize DLP table: {e}");
                    return ExitCode::from(2);
                }
            };
            match read_pkcs11_inventory(&module, &token, pin) {
                Ok(records) => {
                    match verify_inventory_bijection(&records, &parsed_manifest, Some(&dlp_table)) {
                        Ok(report) => {
                            println!("{}", serde_json::to_string_pretty(&report).unwrap());
                            if report.is_clean() {
                                println!(
                                    "[PASS] HSM inventory matches manifest 1-to-1 and passed DLP scan ({} keys scanned).",
                                    report.dlp_scanned_keys
                                );
                                ExitCode::SUCCESS
                            } else {
                                println!("[FAIL] HSM ceremony audit violated.");
                                ExitCode::from(1)
                            }
                        }
                        Err(e) => {
                            eprintln!("[ERROR] {e}");
                            ExitCode::from(2)
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    ExitCode::from(2)
                }
            }
        }
    }
}
