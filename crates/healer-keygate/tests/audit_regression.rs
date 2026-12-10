use healer_keygate::{dlp::*, hsm::*};
use p384::{ProjectivePoint, Scalar};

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
        BabyTable::new(1u64 << 40, 1),
        Err(DlpError::MemoryBudgetExceeded { .. })
    ));
}

#[test]
fn rejects_duplicate_manifest_entries() {
    let manifest = CeremonyManifest {
        entries: vec![
            ManifestEntry {
                object_class: "PRIVATE_KEY".into(),
                label: "dup".into(),
                id_hex: "01".into(),
                allow_extractable: false,
                require_local: false,
                expected_ec_point_hex: None,
            },
            ManifestEntry {
                object_class: "PRIVATE_KEY".into(),
                label: "dup".into(),
                id_hex: "01".into(),
                allow_extractable: true,
                require_local: false,
                expected_ec_point_hex: None,
            },
        ],
    };
    let err = verify_inventory_bijection(&[], &manifest, None).unwrap_err();
    assert!(matches!(err, HsmError::DuplicateManifestEntry(_)));
}
