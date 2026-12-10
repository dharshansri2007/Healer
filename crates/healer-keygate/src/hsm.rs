use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    object::{Attribute, AttributeType, ObjectClass},
    session::UserType,
    types::AuthPin,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, path::Path};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HsmError {
    #[error("PKCS#11 error: {0}")]
    Pkcs11(#[from] cryptoki::error::Error),
    #[error("token with label '{0}' not found in any initialized slot")]
    TokenNotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HsmObjectRecord {
    pub object_class: String,
    pub label: String,
    pub id_hex: String,
    pub extractable: Option<bool>,
    pub ec_point_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub object_class: String,
    pub label: String,
    pub id_hex: String,
    pub allow_extractable: bool,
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
}

impl BijectionReport {
    pub fn is_clean(&self) -> bool {
        self.unexpected_on_hsm.is_empty()
            && self.missing_from_hsm.is_empty()
            && self.policy_violations.is_empty()
            && self.spki_mismatches.is_empty()
    }
}

fn record_key(class: &str, label: &str, id_hex: &str) -> String {
    format!("{}:{}:{}", class, label, id_hex.to_lowercase())
}

/// Pure, deterministic 1-to-1 bijection check between observed HSM objects and a ceremony manifest.
pub fn verify_inventory_bijection(
    observed: &[HsmObjectRecord],
    manifest: &CeremonyManifest,
) -> BijectionReport {
    let mut report = BijectionReport::default();

    let mut expected_map: HashMap<String, &ManifestEntry> = HashMap::new();
    for entry in &manifest.entries {
        expected_map.insert(
            record_key(&entry.object_class, &entry.label, &entry.id_hex),
            entry,
        );
    }

    let mut seen_keys: HashMap<String, usize> = HashMap::new();

    for obj in observed {
        let key = record_key(&obj.object_class, &obj.label, &obj.id_hex);
        *seen_keys.entry(key.clone()).or_insert(0) += 1;

        match expected_map.get(&key) {
            None => {
                report.unexpected_on_hsm.push(key);
            }
            Some(entry) => {
                if obj.extractable == Some(true) && !entry.allow_extractable {
                    report.policy_violations.push(format!(
                        "{} has CKA_EXTRACTABLE=true (forbidden by manifest)",
                        key
                    ));
                }
                if let Some(expected_pt) = &entry.expected_ec_point_hex {
                    match &obj.ec_point_hex {
                        Some(actual_pt)
                            if actual_pt.eq_ignore_ascii_case(expected_pt.trim()) => {}
                        actual => {
                            report.spki_mismatches.push(format!(
                                "{} EC_POINT mismatch: expected {}, got {:?}",
                                key, expected_pt, actual
                            ));
                        }
                    }
                }
            }
        }
    }

    // Flag duplicate identical objects on the HSM
    for (k, count) in &seen_keys {
        if *count > 1 {
            report
                .unexpected_on_hsm
                .push(format!("{} (duplicate count: {})", k, count));
        }
    }

    // Flag approved manifest entries missing from the HSM
    for k in expected_map.keys() {
        if !seen_keys.contains_key(k) {
            report.missing_from_hsm.push(k.clone());
        }
    }

    report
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
        format!("{:?}", c)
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

    let mut target_slot = None;
    for slot in pkcs11.get_slots_with_token()? {
        let info = pkcs11.get_token_info(slot)?;
        if info.label().trim() == token_label.trim() {
            target_slot = Some(slot);
            break;
        }
    }
    let slot = target_slot.ok_or_else(|| HsmError::TokenNotFound(token_label.to_string()))?;

    let session = pkcs11.open_ro_session(slot)?;
    let pin = AuthPin::new(user_pin.to_string().into_boxed_str());
    session.login(UserType::User, Some(&pin))?;

    let handles = session.find_objects(&[])?;
    let mut records = Vec::with_capacity(handles.len());

    for handle in handles {
        // Query each attribute individually so vendor-specific omissions never abort the scan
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
            ec_point_hex,
        });
    }

    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> CeremonyManifest {
        CeremonyManifest {
            entries: vec![
                ManifestEntry {
                    object_class: "PRIVATE_KEY".into(),
                    label: "prod-signing-key".into(),
                    id_hex: "01".into(),
                    allow_extractable: false,
                    expected_ec_point_hex: None,
                },
                ManifestEntry {
                    object_class: "PUBLIC_KEY".into(),
                    label: "prod-signing-key".into(),
                    id_hex: "01".into(),
                    allow_extractable: false,
                    expected_ec_point_hex: Some("04aabbcc".into()),
                },
            ],
        }
    }

    #[test]
    fn passes_exact_bijection() {
        let observed = vec![
            HsmObjectRecord {
                object_class: "PRIVATE_KEY".into(),
                label: "prod-signing-key".into(),
                id_hex: "01".into(),
                extractable: Some(false),
                ec_point_hex: None,
            },
            HsmObjectRecord {
                object_class: "PUBLIC_KEY".into(),
                label: "prod-signing-key".into(),
                id_hex: "01".into(),
                extractable: None,
                ec_point_hex: Some("04aabbcc".into()),
            },
        ];
        assert!(verify_inventory_bijection(&observed, &sample_manifest()).is_clean());
    }

    #[test]
    fn catches_rogue_extra_key_and_extractable_violation() {
        let observed = vec![
            HsmObjectRecord {
                object_class: "PRIVATE_KEY".into(),
                label: "prod-signing-key".into(),
                id_hex: "01".into(),
                extractable: Some(true), // Policy violation
                ec_point_hex: None,
            },
            HsmObjectRecord {
                object_class: "PUBLIC_KEY".into(),
                label: "prod-signing-key".into(),
                id_hex: "01".into(),
                extractable: None,
                ec_point_hex: Some("04deadbeef".into()), // SPKI mismatch
            },
            HsmObjectRecord {
                object_class: "PRIVATE_KEY".into(),
                label: "rogue-test-key".into(), // Extra key
                id_hex: "02".into(),
                extractable: Some(true),
                ec_point_hex: None,
            },
        ];
        let report = verify_inventory_bijection(&observed, &sample_manifest());
        assert!(!report.is_clean());
        assert_eq!(report.unexpected_on_hsm.len(), 1);
        assert_eq!(report.policy_violations.len(), 1);
        assert_eq!(report.spki_mismatches.len(), 1);
    }
}
