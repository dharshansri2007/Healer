use healer_keygate::{dlp::*, hsm::*};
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
fn exhaustive_small_bounds_no_off_by_one() {
    for bound in 1u64..=80 {
        let table = BabyTable::new(bound, 64).unwrap();
        for d in 1..=bound {
            let q = ProjectivePoint::GENERATOR * Scalar::from(d);
            assert_eq!(table.search(q), Some(ScalarFinding::SmallPositive(d)));
            let qn = ProjectivePoint::GENERATOR * (-Scalar::from(d));
            assert_eq!(table.search(qn), Some(ScalarFinding::SmallNegated(d)));
        }
        for d in [bound + 1, bound + 2] {
            let q = ProjectivePoint::GENERATOR * Scalar::from(d);
            assert_eq!(table.search(q), None);
        }
    }
}

#[test]
fn rejects_dos_bound_and_memory_explosion_instantly() {
    assert!(matches!(
        BabyTable::new(u64::MAX, 256),
        Err(DlpError::BoundExceedsMax { .. })
    ));
    assert!(matches!(
        BabyTable::new(1u64 << 40, 128),
        Err(DlpError::MemoryBudgetExceeded { .. })
    ));
}

// Kills v2 K1: private-key-only inventory MUST fail closed when DLP is enabled
#[test]
fn kills_k1_unscanned_private_key_coverage_gap() {
    let m = CeremonyManifest {
        entries: vec![ManifestEntry {
            object_class: "PRIVATE_KEY".into(),
            label: "k".into(),
            id_hex: "01".into(),
            allow_extractable: false,
            require_local: true,
            expected_ec_params_hex: None,
            expected_ec_point_hex: None,
        }],
    };
    let obs = vec![HsmObjectRecord {
        object_class: "PRIVATE_KEY".into(),
        label: "k".into(),
        id_hex: "01".into(),
        extractable: Some(false),
        sensitive: Some(true),
        never_extractable: Some(true),
        local: Some(true),
        ec_params_hex: Some(P384_OID_DER_HEX.into()),
        ec_point_hex: None,
    }];
    let t = BabyTable::new(1000, 64).unwrap();
    let r = verify_inventory_bijection(&obs, &m, Some(&t)).unwrap();
    assert!(!r.is_clean());
    assert_eq!(r.dlp_scanned_keys, 0);
    assert_eq!(r.unscanned_private_keys.len(), 1);
}

// Kills v2 K2: garbage/wrong-curve CKA_EC_POINT fails even if manifest doesn't pin a point
#[test]
fn kills_k2_unpinned_garbage_ec_point() {
    let m = CeremonyManifest {
        entries: vec![ManifestEntry {
            object_class: "PUBLIC_KEY".into(),
            label: "k".into(),
            id_hex: "01".into(),
            allow_extractable: false,
            require_local: false,
            expected_ec_params_hex: None,
            expected_ec_point_hex: None,
        }],
    };
    let obs = vec![HsmObjectRecord {
        object_class: "PUBLIC_KEY".into(),
        label: "k".into(),
        id_hex: "01".into(),
        extractable: None,
        sensitive: None,
        never_extractable: None,
        local: Some(true),
        ec_params_hex: None,
        ec_point_hex: Some("deadbeef".into()),
    }];
    let t = BabyTable::new(1000, 64).unwrap();
    let r = verify_inventory_bijection(&obs, &m, Some(&t)).unwrap();
    assert!(!r.is_clean());
    assert_eq!(r.spki_mismatches.len(), 1);
}

// Kills v2 K3 & K5: fail-closed sensitive/never_extractable/local/ec_params + strict minimal DER
#[test]
fn kills_k3_fail_open_attributes_and_k5_non_minimal_ber() {
    let (raw_hex, der_hex) = p384_raw_and_der(0xdead_beef_1234_5678);
    let raw_bytes = hex::decode(&raw_hex).unwrap();
    let mut non_minimal_ber = vec![0x04, 0x81, raw_bytes.len() as u8];
    non_minimal_ber.extend(&raw_bytes);

    assert!(decode_pkcs11_ec_point(&der_hex).is_ok());
    assert!(decode_pkcs11_ec_point(&hex::encode(&non_minimal_ber)).is_err());

    let m_json = r#"{
        "entries": [{
            "object_class": "PRIVATE_KEY",
            "label": "k",
            "id_hex": "01"
        }]
    }"#;
    let m: CeremonyManifest = serde_json::from_str(m_json).unwrap();
    assert!(m.entries[0].require_local); // defaults to true

    let obs = vec![HsmObjectRecord {
        object_class: "PRIVATE_KEY".into(),
        label: "k".into(),
        id_hex: "01".into(),
        extractable: Some(false),
        sensitive: None,         // must fail closed
        never_extractable: None, // must fail closed
        local: Some(false),      // must fail closed
        ec_params_hex: Some("06082a8648ce3d030107".into()), // P-256 OID instead of P-384
        ec_point_hex: None,
    }];
    let r = verify_inventory_bijection(&obs, &m, None).unwrap();
    assert!(!r.is_clean());
    assert_eq!(r.policy_violations.len(), 4);
}

#[test]
fn kills_v4_poc4_missing_ec_params_and_unscanned_pubkey() {
    use healer_keygate::{dlp::BabyTable, hsm::*};

    let m = CeremonyManifest {
        entries: vec![ManifestEntry {
            object_class: "PUBLIC_KEY".into(),
            label: "k".into(),
            id_hex: "01".into(),
            allow_extractable: false,
            require_local: false,
            expected_ec_params_hex: Some(P384_OID_DER_HEX.into()),
            expected_ec_point_hex: None,
        }],
    };
    let obs = vec![HsmObjectRecord {
        object_class: "PUBLIC_KEY".into(),
        label: "k".into(),
        id_hex: "01".into(),
        extractable: None,
        sensitive: None,
        never_extractable: None,
        local: Some(true),
        ec_params_hex: None,
        ec_point_hex: None,
    }];
    let t = BabyTable::new(100, 64).unwrap();
    let r = verify_inventory_bijection(&obs, &m, Some(&t)).unwrap();
    assert!(!r.is_clean(), "missing pinned EC_PARAMS and unscanned PUBLIC_KEY must fail closed");
    assert_eq!(r.policy_violations.len(), 1);
    assert_eq!(r.unscanned_public_keys.len(), 1);
}
