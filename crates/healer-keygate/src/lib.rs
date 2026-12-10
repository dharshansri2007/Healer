pub mod dlp;
pub mod hsm;

use dlp::{BabyTable, DlpError, ScalarFinding};
use p384::{pkcs8::DecodePublicKey, PublicKey};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum KeyGateError {
    #[error("invalid hex encoding: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("invalid SEC1 P-384 public key: {0}")]
    InvalidSec1(String),
    #[error("invalid PEM SPKI P-384 public key: {0}")]
    InvalidPem(String),
    #[error("DLP error: {0}")]
    Dlp(#[from] DlpError),
}

pub fn audit_p384_sec1_hex(
    pubkey_hex: &str,
    bound: u64,
    max_memory_mb: u64,
) -> Result<Option<ScalarFinding>, KeyGateError> {
    let bytes = hex::decode(pubkey_hex.trim())?;
    let pk = PublicKey::from_sec1_bytes(&bytes)
        .map_err(|e| KeyGateError::InvalidSec1(e.to_string()))?;
    let table = BabyTable::new(bound, max_memory_mb)?;
    Ok(table.search(pk.to_projective()))
}

pub fn audit_p384_pem(
    pem_str: &str,
    bound: u64,
    max_memory_mb: u64,
) -> Result<Option<ScalarFinding>, KeyGateError> {
    let pk = PublicKey::from_public_key_pem(pem_str)
        .map_err(|e| KeyGateError::InvalidPem(e.to_string()))?;
    let table = BabyTable::new(bound, max_memory_mb)?;
    Ok(table.search(pk.to_projective()))
}
