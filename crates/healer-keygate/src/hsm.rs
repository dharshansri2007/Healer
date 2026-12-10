use crate::dlp::{BabyTable, ScalarFinding};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    object::{Attribute, AttributeType, ObjectClass},
    session::UserType,
    types::AuthPin,
};
use p384::PublicKey;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, path::Path};
use thiserror::Error;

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
pub struct ManifestEntry {
    pub object_class: String,
    pub label: String,
    pub id_hex: String,
    pub allow_extractable: bool,
    #[serde(default)]
    pub require_local: bool,
    pub expected_ec_point_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CeremonyManifest {
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Default, Serialize)]
pub struct BijectionReport {
    pub unexpected_on_hsm: Vec<String>,
    pub missing_from_hsm: Vec<String>,
    pub policy_violations: Vec<String>,
    pub spki_mismatches: Vec<String>,
    pub weak_keys: Vec<String>,
}

impl BijectionReport {
    pub fn is_clean(&self) -> bool {
        self.unexpected_on_hsm.is_empty()
            && self.missing_from_hsm.is_empty()
            && self.policy_violations.is_empty()
            && self.spki_mismatches.is_empty()
            && self.weak_keys.is_empty()
    }
}

fn record_key(class: &str, label: &str, id_hex: &str) -> String {
    format!("{}:{}:{}", class, label, id_hex.to_lowercase())
}

/// Normalizes PKCS#11 CKA_EC_POINT (either DER-wrapped OCTET STRING or raw SEC1 bytes)
/// into a validated on-curve P-384 PublicKey.
pub fn decode_pkcs11_ec_point(raw_hex: &str) -> Result<PublicKey, String> {
    let bytes = hex::decode(raw_hex.trim()).map_err(|e| format!("invalid hex: {e}"))?;

    // 1. Try DER OCTET STRING unwrapping: 0x04 <len> <sec1_bytes>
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
            if bytes.len() == 3 + len {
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

    // 2. Fallback to raw SEC1 bytes (for vendors omitting DER wrapping)
    PublicKey::from_sec1_bytes(&bytes)
        .map_err(|e| format!("neither DER-wrapped nor raw SEC1 P-384 point: {e}"))
}

/// Strict, fail-closed 1-to-1 bijection check + optional BSGS DLP audit on every observed EC point.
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

    for obj in observed {
        let key = record_key(&obj.object_class, &obj.label, &obj.id_hex);
        *seen_keys.entry(key.clone()).or_insert(0) += 1;

        // Always run DLP check on any observed EC public point if a BabyTable is provided
        let parsed_actual_pk = obj
            .ec_point_hex
            .as_deref()
            .map(decode_pkcs11_ec_point);

        if let (Some(table), Some(Ok(pk))) = (dlp_table, &parsed_actual_pk) {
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
                    if obj.sensitive == Some(false) {
                        report.policy_violations.push(format!(
                            "{key} has CKA_SENSITIVE=false on non-extractable private key"
                        ));
                    }
                    if obj.never_extractable == Some(false) {
                        report.policy_violations.push(format!(
                            "{key} has CKA_NEVER_EXTRACTABLE=false (key was previously extractable)"
                        ));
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
                        (_, Some(Err(e))) => {
                            report.spki_mismatches.push(format!(
                                "{key} HSM CKA_EC_POINT invalid: {e}"
                            ));
                        }
                        (_, None) => {
                            report.spki_mismatches.push(format!(
                                "{key} missing CKA_EC_POINT on HSM"
                            ));
                        }
                    }
                }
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
pub fn read_pkcs11_inventory(
    module_path: &Path,
    token_label: &str,
    user_pin: &str,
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
    let pin = AuthPin::new(user_pin.to_string().into_boxed_str());
    session.login(UserType::User, Some(&pin))?;

    let handles = session.find_objects(&[])?;
    let mut records = Vec::with_capacity(handles.len());

    for handle in handles {
        let mut obj_class = "UNKNOWN".to_string();
        if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::Class]) {
            if let Some(Attribute::Class(c)) = attrs.first() {
                obj_class = class_name(*c);
            }
        }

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

#[cfg(test)]
mod tests {
    use super::*;
    use p384::elliptic_curve::sec1::ToSec1Point;
    use p384::{ProjectivePoint, Scalar};

    fn p384_raw_and_der(d: u64) -> (String, String) {
        let pt = ProjectivePoint::GENERATOR * Scalar::from(d);
        let raw = pt.to_sec1_point(false);
        let raw_bytes = raw.as_bytes();
        let mut der = Vec::with_capacity(2 + raw_bytes.len());
        der.push(0x04);
        der.push(raw_bytes.len() as u8);
        der.extend_from_slice(raw_bytes);
        (hex::encode(raw_bytes), hex::encode(der))
    }

    #[test]
    fn normalizes_der_and_raw_ec_points_equivalently() {
        let (raw_hex, der_hex) = p384_raw_and_der(0xdead_beef_cafe_1234);
        let manifest = CeremonyManifest {
            entries: vec![
                ManifestEntry {
                    object_class: "PRIVATE_KEY".into(),
                    label: "prod-key".into(),
                    id_hex: "01".into(),
                    allow_extractable: false,
                    require_local: true,
                    expected_ec_point_hex: None,
                },
                ManifestEntry {
                    object_class: "PUBLIC_KEY".into(),
                    label: "prod-key".into(),
                    id_hex: "01".into(),
                    allow_extractable: false,
                    require_local: false,
                    expected_ec_point_hex: Some(raw_hex),
                },
            ],
        };
        let observed = vec![
            HsmObjectRecord {
                object_class: "PRIVATE_KEY".into(),
                label: "prod-key".into(),
                id_hex: "01".into(),
                extractable: Some(false),
                sensitive: Some(true),
                never_extractable: Some(true),
                local: Some(true),
                ec_params_hex: None,
                ec_point_hex: None,
            },
            HsmObjectRecord {
                object_class: "PUBLIC_KEY".into(),
                label: "prod-key".into(),
                id_hex: "01".into(),
                extractable: None,
                sensitive: None,
                never_extractable: None,
                local: Some(true),
                ec_params_hex: None,
                ec_point_hex: Some(der_hex),
            },
        ];
        let table = BabyTable::new(1000, 64).unwrap();
        let report = verify_inventory_bijection(&observed, &manifest, Some(&table)).unwrap();
        assert!(report.is_clean(), "unexpected report: {report:?}");
    }

    #[test]
    fn fails_closed_on_missing_extractable_and_catches_weak_hsm_key() {
        let (_, der_hex_weak) = p384_raw_and_der(42);
        let manifest = CeremonyManifest {
            entries: vec![
                ManifestEntry {
                    object_class: "PRIVATE_KEY".into(),
                    label: "weak-key".into(),
                    id_hex: "01".into(),
                    allow_extractable: false,
                    require_local: true,
                    expected_ec_point_hex: None,
                },
                ManifestEntry {
                    object_class: "PUBLIC_KEY".into(),
                    label: "weak-key".into(),
                    id_hex: "01".into(),
                    allow_extractable: false,
                    require_local: false,
                    expected_ec_point_hex: Some(der_hex_weak.clone()),
                },
            ],
        };
        let observed = vec![
            HsmObjectRecord {
                object_class: "PRIVATE_KEY".into(),
                label: "weak-key".into(),
                id_hex: "01".into(),
                extractable: None, // Token refused attribute -> MUST fail closed
                sensitive: Some(true),
                never_extractable: Some(true),
                local: Some(false), // Imported key -> violates require_local
                ec_params_hex: None,
                ec_point_hex: None,
            },
            HsmObjectRecord {
                object_class: "PUBLIC_KEY".into(),
                label: "weak-key".into(),
                id_hex: "01".into(),
                extractable: None,
                sensitive: None,
                never_extractable: None,
                local: Some(false),
                ec_params_hex: None,
                ec_point_hex: Some(der_hex_weak),
            },
        ];
        let table = BabyTable::new(1000, 64).unwrap();
        let report = verify_inventory_bijection(&observed, &manifest, Some(&table)).unwrap();
        assert!(!report.is_clean());
        assert_eq!(report.policy_violations.len(), 2);
        assert_eq!(report.weak_keys.len(), 1);
    }
}
