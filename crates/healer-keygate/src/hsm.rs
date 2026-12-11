use crate::dlp::{BabyTable, ScalarFinding};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    object::{Attribute, AttributeType, ObjectClass},
    session::UserType,
    types::AuthPin,
};
use p384::PublicKey;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};
use thiserror::Error;
use zeroize::Zeroizing;

/// Canonical DER OID for secp384r1 / NIST P-384 (1.3.132.0.34).
pub const P384_OID_DER_HEX: &str = "06052b81040022";

fn default_true() -> bool {
    true
}

#[derive(Debug, Error)]
pub enum HsmError {
    #[error("PKCS#11 error: {0}")]
    Pkcs11(#[from] cryptoki::error::Error),
    #[error("token with label '{0}' not found in any initialized slot")]
    TokenNotFound(String),
    #[error("ambiguous token label '{0}' matched {1} slots")]
    AmbiguousTokenLabel(String, usize),
    #[error("duplicate manifest entry for key '{0}'")]
    DuplicateManifestEntry(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HsmObjectRecord {
    pub object_class: String,
    pub label: String,
    pub id_hex: String,
    pub extractable: Option<bool>,
    #[serde(default)]
    pub sensitive: Option<bool>,
    #[serde(default)]
    pub never_extractable: Option<bool>,
    #[serde(default)]
    pub local: Option<bool>,
    #[serde(default)]
    pub ec_params_hex: Option<String>,
    pub ec_point_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    pub object_class: String,
    pub label: String,
    pub id_hex: String,
    #[serde(default)]
    pub allow_extractable: bool,
    /// Defaults to true (fail-closed: HSM keys must be generated on-token unless explicitly opted out).
    #[serde(default = "default_true")]
    pub require_local: bool,
    #[serde(default)]
    pub expected_ec_params_hex: Option<String>,
    pub expected_ec_point_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CeremonyManifest {
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Default, Serialize)]
pub struct BijectionReport {
    pub dlp_scanned_keys: usize,
    pub unexpected_on_hsm: Vec<String>,
    pub missing_from_hsm: Vec<String>,
    pub policy_violations: Vec<String>,
    pub spki_mismatches: Vec<String>,
    pub weak_keys: Vec<String>,
    pub unscanned_private_keys: Vec<String>,
    pub unscanned_public_keys: Vec<String>,
}

impl BijectionReport {
    pub fn is_clean(&self) -> bool {
        self.unexpected_on_hsm.is_empty()
            && self.missing_from_hsm.is_empty()
            && self.policy_violations.is_empty()
            && self.spki_mismatches.is_empty()
            && self.weak_keys.is_empty()
            && self.unscanned_private_keys.is_empty()
            && self.unscanned_public_keys.is_empty()
    }
}

fn record_key(class: &str, label: &str, id_hex: &str) -> String {
    format!("{}:{}:{}", class, label, id_hex.to_lowercase())
}

fn id_pair_key(label: &str, id_hex: &str) -> String {
    format!("{}:{}", label, id_hex.to_lowercase())
}

/// Strictly decodes PKCS#11 CKA_EC_POINT (canonical DER OCTET STRING or raw SEC1 bytes)
/// into a validated on-curve P-384 PublicKey. Rejects non-minimal BER length encodings.
pub fn decode_pkcs11_ec_point(raw_hex: &str) -> Result<PublicKey, String> {
    let bytes = hex::decode(raw_hex.trim()).map_err(|e| format!("invalid hex: {e}"))?;

    // 1. Canonical DER OCTET STRING unwrapping: 0x04 <minimal-len> <sec1_bytes>
    if bytes.len() >= 2 && bytes[0] == 0x04 {
        let unwrapped = if bytes[1] < 0x80 {
            let len = bytes[1] as usize;
            if bytes.len() == 2 + len {
                Some(&bytes[2..])
            } else {
                None
            }
        } else if bytes[1] == 0x81 && bytes.len() >= 3 {
            let len = bytes[2] as usize;
            // DER requires 0x81 form ONLY when length >= 0x80 (rejects non-minimal BER like 04 81 61)
            if len >= 0x80 && bytes.len() == 3 + len {
                Some(&bytes[3..])
            } else {
                None
            }
        } else {
            None
        };

        if let Some(sec1) = unwrapped {
            if let Ok(pk) = PublicKey::from_sec1_bytes(sec1) {
                return Ok(pk);
            }
        }
    }

    // 2. Fallback to raw SEC1 bytes (49-byte compressed or 97-byte uncompressed)
    PublicKey::from_sec1_bytes(&bytes)
        .map_err(|e| format!("neither canonical DER-wrapped nor raw SEC1 P-384 point: {e}"))
}

/// Strict, fail-closed 1-to-1 bijection check + mandatory DLP coverage audit.
pub fn verify_inventory_bijection(
    observed: &[HsmObjectRecord],
    manifest: &CeremonyManifest,
    dlp_table: Option<&BabyTable>,
) -> Result<BijectionReport, HsmError> {
    let mut report = BijectionReport::default();

    let mut expected_map: HashMap<String, &ManifestEntry> = HashMap::new();
    for entry in &manifest.entries {
        let key = record_key(&entry.object_class, &entry.label, &entry.id_hex);
        if expected_map.insert(key.clone(), entry).is_some() {
            return Err(HsmError::DuplicateManifestEntry(key));
        }
    }

    let mut seen_keys: HashMap<String, usize> = HashMap::new();
    let mut scanned_pairs: HashSet<String> = HashSet::new();
    let mut private_keys: Vec<(String, String)> = Vec::new();
    let mut public_keys: Vec<(String, String)> = Vec::new();
    let mut pair_points: HashMap<String, PublicKey> = HashMap::new();

    for obj in observed {
        let key = record_key(&obj.object_class, &obj.label, &obj.id_hex);
        let pair = id_pair_key(&obj.label, &obj.id_hex);
        *seen_keys.entry(key.clone()).or_insert(0) += 1;

        if obj.object_class == "PRIVATE_KEY" {
            private_keys.push((key.clone(), pair.clone()));
        } else if obj.object_class == "PUBLIC_KEY" {
            public_keys.push((key.clone(), pair.clone()));
        }

        // Validate EC_PARAMS curve OID: fail closed if manifest pins it and HSM returns None
        let pinned_params = expected_map
            .get(&key)
            .and_then(|e| e.expected_ec_params_hex.as_deref());
        match (&obj.ec_params_hex, pinned_params) {
            (Some(actual_params), _) => {
                let expected_params = pinned_params.unwrap_or(P384_OID_DER_HEX);
                if !actual_params.trim().eq_ignore_ascii_case(expected_params.trim()) {
                    report.policy_violations.push(format!(
                        "{key} CKA_EC_PARAMS '{actual_params}' does not match expected '{expected_params}'"
                    ));
                }
            }
            (None, Some(expected_params)) => {
                report.policy_violations.push(format!(
                    "{key} missing CKA_EC_PARAMS on HSM (manifest pins '{expected_params}')"
                ));
            }
            (None, None) => {}
        }

        // Parse and validate CKA_EC_POINT on EVERY object that carries one (even if manifest doesn't pin)
        let parsed_actual_pk = obj.ec_point_hex.as_deref().map(decode_pkcs11_ec_point);
        if let Some(Err(e)) = &parsed_actual_pk {
            report
                .spki_mismatches
                .push(format!("{key} invalid/off-curve CKA_EC_POINT: {e}"));
        }

        if let Some(Ok(pk)) = &parsed_actual_pk {
            if let Some(prev_pk) = pair_points.get(&pair) {
                if prev_pk != pk {
                    report.spki_mismatches.push(format!(
                        "{key} CKA_EC_POINT disagrees with paired object for '{pair}'"
                    ));
                }
            } else {
                pair_points.insert(pair.clone(), *pk);
            }
            if let Some(table) = dlp_table {
                report.dlp_scanned_keys += 1;
                scanned_pairs.insert(pair);
                if let Some(finding) = table.search(pk.to_projective()) {
                    match finding {
                        ScalarFinding::SmallPositive(d) => report
                            .weak_keys
                            .push(format!("{key} has weak positive scalar d = {d}")),
                        ScalarFinding::SmallNegated(d) => report
                            .weak_keys
                            .push(format!("{key} has weak negated scalar d = n - {d}")),
                    }
                }
            }
        }

        match expected_map.get(&key) {
            None => {
                report.unexpected_on_hsm.push(key);
            }
            Some(entry) => {
                // Fail-closed private-key attribute verification
                if obj.object_class == "PRIVATE_KEY" && !entry.allow_extractable {
                    match obj.extractable {
                        Some(false) => {}
                        Some(true) => report.policy_violations.push(format!(
                            "{key} has CKA_EXTRACTABLE=true (forbidden by manifest)"
                        )),
                        None => report.policy_violations.push(format!(
                            "{key} failed to report CKA_EXTRACTABLE (fail-closed violation)"
                        )),
                    }
                    match obj.sensitive {
                        Some(true) => {}
                        Some(false) => report.policy_violations.push(format!(
                            "{key} has CKA_SENSITIVE=false on non-extractable private key"
                        )),
                        None => report.policy_violations.push(format!(
                            "{key} failed to report CKA_SENSITIVE (fail-closed violation)"
                        )),
                    }
                    match obj.never_extractable {
                        Some(true) => {}
                        Some(false) => report.policy_violations.push(format!(
                            "{key} has CKA_NEVER_EXTRACTABLE=false (key was previously extractable)"
                        )),
                        None => report.policy_violations.push(format!(
                            "{key} failed to report CKA_NEVER_EXTRACTABLE (fail-closed violation)"
                        )),
                    }
                }

                if entry.require_local && obj.local != Some(true) {
                    report.policy_violations.push(format!(
                        "{key} has CKA_LOCAL={:?} (manifest requires HSM-generated key)",
                        obj.local
                    ));
                }

                if let Some(expected_pt_hex) = &entry.expected_ec_point_hex {
                    match (decode_pkcs11_ec_point(expected_pt_hex), &parsed_actual_pk) {
                        (Ok(exp_pk), Some(Ok(act_pk))) => {
                            if exp_pk != *act_pk {
                                report.spki_mismatches.push(format!(
                                    "{key} EC_POINT mismatch: parsed P-384 public keys differ"
                                ));
                            }
                        }
                        (Err(e), _) => {
                            report.spki_mismatches.push(format!(
                                "{key} manifest expected_ec_point_hex invalid: {e}"
                            ));
                        }
                        (_, Some(Err(_))) => {} // Already recorded above
                        (_, None) => {
                            report
                                .spki_mismatches
                                .push(format!("{key} missing CKA_EC_POINT on HSM"));
                        }
                    }
                }
            }
        }
    }

    // Fail closed if DLP scanning was requested but any PRIVATE_KEY had no scanned public point
    if dlp_table.is_some() {
        for (priv_key, pair) in private_keys {
            if !scanned_pairs.contains(&pair) {
                report.unscanned_private_keys.push(priv_key);
            }
        }
        for (pub_key, pair) in public_keys {
            if !scanned_pairs.contains(&pair) {
                report.unscanned_public_keys.push(pub_key);
            }
        }
    }

    for (k, count) in &seen_keys {
        if *count > 1 {
            report
                .unexpected_on_hsm
                .push(format!("{k} (duplicate count: {count})"));
        }
    }

    for k in expected_map.keys() {
        if !seen_keys.contains_key(k) {
            report.missing_from_hsm.push(k.clone());
        }
    }

    Ok(report)
}

fn class_name(c: ObjectClass) -> String {
    if c == ObjectClass::PUBLIC_KEY {
        "PUBLIC_KEY".to_string()
    } else if c == ObjectClass::PRIVATE_KEY {
        "PRIVATE_KEY".to_string()
    } else if c == ObjectClass::SECRET_KEY {
        "SECRET_KEY".to_string()
    } else if c == ObjectClass::CERTIFICATE {
        "CERTIFICATE".to_string()
    } else {
        format!("{c:?}")
    }
}

/// Connects to any PKCS#11 shared library and dumps every object on the target token.
/// Zeroizes the PIN string in memory immediately after login.
pub fn read_pkcs11_inventory(
    module_path: &Path,
    token_label: &str,
    user_pin: Zeroizing<String>,
) -> Result<Vec<HsmObjectRecord>, HsmError> {
    let pkcs11 = Pkcs11::new(module_path)?;
    pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;

    let mut matching_slots = Vec::new();
    for slot in pkcs11.get_slots_with_token()? {
        let info = pkcs11.get_token_info(slot)?;
        if info.label().trim() == token_label.trim() {
            matching_slots.push(slot);
        }
    }
    if matching_slots.is_empty() {
        return Err(HsmError::TokenNotFound(token_label.to_string()));
    }
    if matching_slots.len() > 1 {
        return Err(HsmError::AmbiguousTokenLabel(
            token_label.to_string(),
            matching_slots.len(),
        ));
    }
    let slot = matching_slots[0];

    let session = pkcs11.open_ro_session(slot)?;
    let pin = AuthPin::new(user_pin.as_str().to_owned().into_boxed_str());
    drop(user_pin);
    session.login(UserType::User, Some(&pin))?;
    drop(pin);

    let handles = session.find_objects(&[])?;
    let mut records = Vec::with_capacity(handles.len());

    for handle in handles {
        let class_attrs = session.get_attributes(handle, &[AttributeType::Class])?;
        let obj_class = match class_attrs.first() {
            Some(Attribute::Class(c)) => class_name(*c),
            _ => "UNKNOWN".to_string(),
        };

        let mut label = String::new();
        if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::Label]) {
            if let Some(Attribute::Label(bytes)) = attrs.first() {
                label = String::from_utf8_lossy(bytes).trim().to_string();
            }
        }

        let mut id_hex = String::new();
        if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::Id]) {
            if let Some(Attribute::Id(bytes)) = attrs.first() {
                id_hex = hex::encode(bytes);
            }
        }

        let mut extractable = None;
        if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::Extractable]) {
            if let Some(Attribute::Extractable(flag)) = attrs.first() {
                extractable = Some(*flag);
            }
        }

        let mut sensitive = None;
        if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::Sensitive]) {
            if let Some(Attribute::Sensitive(flag)) = attrs.first() {
                sensitive = Some(*flag);
            }
        }

        let mut never_extractable = None;
        if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::NeverExtractable]) {
            if let Some(Attribute::NeverExtractable(flag)) = attrs.first() {
                never_extractable = Some(*flag);
            }
        }

        let mut local = None;
        if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::Local]) {
            if let Some(Attribute::Local(flag)) = attrs.first() {
                local = Some(*flag);
            }
        }

        let mut ec_params_hex = None;
        if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::EcParams]) {
            if let Some(Attribute::EcParams(bytes)) = attrs.first() {
                ec_params_hex = Some(hex::encode(bytes));
            }
        }

        let mut ec_point_hex = None;
        if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::EcPoint]) {
            if let Some(Attribute::EcPoint(bytes)) = attrs.first() {
                ec_point_hex = Some(hex::encode(bytes));
            }
        }

        records.push(HsmObjectRecord {
            object_class: obj_class,
            label,
            id_hex,
            extractable,
            sensitive,
            never_extractable,
            local,
            ec_params_hex,
            ec_point_hex,
        });
    }

    Ok(records)
}
