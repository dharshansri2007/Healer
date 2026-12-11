use healer_graph::dual_cut::*;
use healer_ir::{artifact::*, lattice::*};
use std::collections::{BTreeMap, BTreeSet};

fn s(x: &str) -> String {
    x.to_string()
}
fn e(a: &str, b: &str) -> (String, String) {
    (s(a), s(b))
}

fn ceiling() -> AuthLattice {
    AuthLattice::evm_only([EvmCap::NativeTransfer {
        to: None,
        max_wei: Some(1_000),
    }])
}

fn policies(c: AuthLattice) -> BTreeMap<String, AuthLattice> {
    let mut m = BTreeMap::new();
    m.insert(s("hsm_signer"), c);
    m
}

fn classes(list: &[&str]) -> BTreeMap<String, BTreeSet<String>> {
    let mut m = BTreeMap::new();
    m.insert(s("hsm_signer"), list.iter().map(|x| s(x)).collect());
    m
}

fn benign() -> SinkArtifact {
    SinkArtifact {
        sink: s("hsm_signer"),
        artifact_class: s("eip1559_transfer"),
        artifact: SignableArtifact {
            artifact_id: s("tx-ok"),
            issuer_key_id: s("k1"),
            granted_authority: ceiling(),
            persistence: PersistenceClass::SingleUseBearer { nonce: Some(1) },
            replay_scope: ReplayScope::Scoped(s("1")),
            revocation: RevocationMechanism::NonceSweep,
            revocation_authority: Some(s("defender_ops")),
        },
    }
}

#[test]
fn clean_content_validated_graph_holds() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        content_validating_peps: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: policies(ceiling()),
        sink_artifact_classes: classes(&["eip1559_transfer"]),
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
        ],
        ..Default::default()
    };
    let r = evaluate_dual_cut(&g, &[benign()]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Holds);
}

// Kills v2 G1: authz-only PEP without content validation MUST flag unvalidated_payload_bypasses
#[test]
fn kills_g1_direct_payload_through_authz_only_pep() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("authz_pep")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: policies(ceiling()),
        sink_artifact_classes: classes(&["eip1559_transfer"]),
        control_edges: vec![e("external_api", "authz_pep"), e("authz_pep", "hsm_signer")],
        ..Default::default()
    };
    let r = evaluate_dual_cut(&g, &[benign()]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Violated);
    assert_eq!(r.unvalidated_payload_bypasses.len(), 1);
}

// Kills v2 G2 / N1: persistent unrevocable artifact at ceiling MUST violate verdict
#[test]
fn kills_g2_persistence_and_revocation_enforced_in_verdict() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        content_validating_peps: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: policies(ceiling()),
        sink_artifact_classes: classes(&["eip1559_transfer"]),
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
        ],
        ..Default::default()
    };
    let persistent_bad = SinkArtifact {
        sink: s("hsm_signer"),
        artifact_class: s("eip1559_transfer"),
        artifact: SignableArtifact {
            artifact_id: s("a"),
            issuer_key_id: s("k"),
            granted_authority: ceiling(),
            persistence: PersistenceClass::PersistentState,
            replay_scope: ReplayScope::CrossDomainWildcard,
            revocation: RevocationMechanism::None,
            revocation_authority: None,
        },
    };
    let r = evaluate_dual_cut(&g, &[persistent_bad]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Violated);
    assert_eq!(r.persistence_violations.len(), 1);
}

// Kills v2 G3: untrusted node declared as sanitizer OR sanitizer owned by untrusted principal
#[test]
fn kills_g3_compromised_sanitizer() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        content_validating_peps: vec![s("policy_engine")],
        sanitizers: vec![s("external_api")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: policies(ceiling()),
        sink_artifact_classes: classes(&["eip1559_transfer"]),
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
        ],
        ..Default::default()
    };
    assert_eq!(
        evaluate_dual_cut(&g, &[benign()]).unwrap_err(),
        GraphError::CompromisedSanitizer(s("external_api"))
    );
}

// Kills v2 G4, G5, G6: empty threat model, Top ceiling, and whitespace/case alias drift
#[test]
fn kills_g4_g5_g6_validation_holes() {
    let g_empty_threat = WorkflowGraph {
        pep_gates: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: policies(ceiling()),
        sink_artifact_classes: classes(&["eip1559_transfer"]),
        control_edges: vec![e("policy_engine", "hsm_signer")],
        ..Default::default()
    };
    assert_eq!(
        evaluate_dual_cut(&g_empty_threat, &[benign()]).unwrap_err(),
        GraphError::EmptyThreatModel
    );

    let g_top = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        content_validating_peps: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: policies(AuthLattice::top()),
        sink_artifact_classes: classes(&["eip1559_transfer"]),
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
        ],
        ..Default::default()
    };
    assert_eq!(
        evaluate_dual_cut(&g_top, &[benign()]).unwrap_err(),
        GraphError::UnboundedPolicyCeiling(s("hsm_signer"))
    );

    let g_space_drift = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        content_validating_peps: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: policies(ceiling()),
        sink_artifact_classes: classes(&["eip1559_transfer"]),
        control_edges: vec![
            e("external_api", "hsm_signer "),
            e("policy_engine", "hsm_signer"),
        ],
        ..Default::default()
    };
    assert!(matches!(
        evaluate_dual_cut(&g_space_drift, &[benign()]).unwrap_err(),
        GraphError::InvalidNodeName(_)
    ));
}

// Kills v2 G7 & I3: per-class coverage + key bindings wired directly into graph verdict
#[test]
fn kills_g7_per_class_coverage_and_i3_graph_key_bindings() {
    let k = "arn:key/hot-wallet";
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        content_validating_peps: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: policies(AuthLattice {
            evm: CapSet::from_caps([EvmCap::NativeTransfer {
                to: None,
                max_wei: Some(1_000),
            }]),
            pki: CapSet::bottom(),
            cloud: CapSet::from_caps([CloudCap::KmsSign { key_arn: None }]),
            opaque: false,
        }),
        sink_artifact_classes: classes(&["eip1559_transfer", "kms_sign"]),
        key_bindings: vec![KeyBinding {
            key_arn: k.into(),
            may_sign: AuthLattice::evm_only([EvmCap::NativeTransfer {
                to: None,
                max_wei: None,
            }]),
        }],
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
        ],
        ..Default::default()
    };

    // Only covering 1 of 2 declared classes -> NoCoverage (kills G7)
    let partial = evaluate_dual_cut(&g, &[benign()]).unwrap();
    assert_eq!(partial.verdict, DualCutVerdict::NoCoverage);
    assert_eq!(
        partial.uncovered_classes,
        vec![(s("hsm_signer"), s("kms_sign"))]
    );

    // Covering kms_sign triggers KeyBinding expansion into unbounded EVM -> Violated (kills I3)
    let kms_art = SinkArtifact {
        sink: s("hsm_signer"),
        artifact_class: s("kms_sign"),
        artifact: SignableArtifact {
            artifact_id: s("kms-1"),
            issuer_key_id: s("k1"),
            granted_authority: AuthLattice::cloud_only([CloudCap::KmsSign {
                key_arn: Some(k.into()),
            }]),
            persistence: PersistenceClass::AtomicImmediate,
            replay_scope: ReplayScope::Scoped(s("1")),
            revocation: RevocationMechanism::None,
            revocation_authority: None,
        },
    };
    let full = evaluate_dual_cut(&g, &[benign(), kms_art]).unwrap();
    assert_eq!(full.verdict, DualCutVerdict::Violated);
    assert_eq!(full.artifact_escalations.len(), 1);
}

#[test]
fn kills_v4_poc1_and_poc2_rpc_taint_partial_top_and_unreachable_sink() {
    use healer_graph::dual_cut::*;
    use healer_ir::{artifact::*, lattice::*};
    use std::collections::{BTreeMap, BTreeSet};

    let s = |x: &str| x.to_string();

    // PoC 1: Direct RPC oracle taint without write_edge/read_edge MUST fail Dual-Cut
    let mut policies = BTreeMap::new();
    policies.insert(s("hsm"), AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(100) }]));
    let mut classes = BTreeMap::new();
    classes.insert(s("hsm"), BTreeSet::from([s("tx")]));
    let g_rpc = WorkflowGraph {
        untrusted_callers: vec![s("attacker_api")],
        pep_gates: vec![s("policy_engine")],
        content_validating_peps: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm")],
        sink_policies: policies.clone(),
        sink_artifact_classes: classes.clone(),
        control_edges: vec![
            (s("attacker_api"), s("policy_engine")),
            (s("policy_engine"), s("hsm")),
            (s("attacker_api"), s("price_oracle")),
            (s("policy_engine"), s("price_oracle")),
        ],
        ..Default::default()
    };
    let benign_art = SinkArtifact {
        sink: s("hsm"),
        artifact_class: s("tx"),
        artifact: SignableArtifact {
            artifact_id: s("1"),
            issuer_key_id: s("k1"),
            granted_authority: AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(100) }]),
            persistence: PersistenceClass::AtomicImmediate,
            replay_scope: ReplayScope::Scoped(s("1")),
            revocation: RevocationMechanism::None,
            revocation_authority: None,
        },
    };
    let rep_rpc = evaluate_dual_cut(&g_rpc, &[benign_art]).unwrap();
    assert_eq!(rep_rpc.verdict, DualCutVerdict::Violated);
    assert!(!rep_rpc.provenance_bypasses.is_empty());

    // PoC 2A: Partial single-domain CapSet::Top MUST be rejected as UnboundedPolicyCeiling
    let partial_top = AuthLattice {
        evm: CapSet::Top,
        pki: CapSet::bottom(),
        cloud: CapSet::bottom(),
        opaque: false,
    };
    assert!(partial_top.is_unbounded());

    // PoC 2B: Unreachable cron/cold_sink MUST still enforce policy ceilings & revocation
    let mut cold_pol = BTreeMap::new();
    cold_pol.insert(s("cold_sink"), AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(1) }]));
    let mut cold_cls = BTreeMap::new();
    cold_cls.insert(s("cold_sink"), BTreeSet::from([s("tx")]));
    let g_cold = WorkflowGraph {
        untrusted_callers: vec![s("Attacker")],
        pep_gates: vec![s("pep")],
        content_validating_peps: vec![s("pep")],
        sign_sinks: vec![s("cold_sink")],
        sink_policies: cold_pol,
        sink_artifact_classes: cold_cls,
        control_edges: vec![(s("Attacker"), s("pep")), (s("cron"), s("cold_sink"))],
        ..Default::default()
    };
    let bad_cold = SinkArtifact {
        sink: s("cold_sink"),
        artifact_class: s("tx"),
        artifact: SignableArtifact {
            artifact_id: s("a2"),
            issuer_key_id: s("k2"),
            granted_authority: AuthLattice::top(),
            persistence: PersistenceClass::PersistentState,
            replay_scope: ReplayScope::CrossDomainWildcard,
            revocation: RevocationMechanism::None,
            revocation_authority: Some(s("attacker")),
        },
    };
    let rep_cold = evaluate_dual_cut(&g_cold, &[bad_cold]).unwrap();
    assert_eq!(rep_cold.verdict, DualCutVerdict::Violated);
    assert!(!rep_cold.artifact_escalations.is_empty());
    assert!(!rep_cold.persistence_violations.is_empty());
}

#[test]
fn kills_v4_claude_gb_reachable_sanitizer_authority() {
    use healer_graph::dual_cut::*;
    use healer_ir::{artifact::*, lattice::*};
    use std::collections::{BTreeMap, BTreeSet};

    let s = |x: &str| x.to_string();
    let e = |a: &str, b: &str| (s(a), s(b));
    let ceil = AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(1_000) }]);
    let mut pol = BTreeMap::new();
    pol.insert(s("hsm_signer"), ceil.clone());
    let mut cls = BTreeMap::new();
    cls.insert(s("hsm_signer"), BTreeSet::from([s("eip1559_transfer")]));
    let mut auth = BTreeMap::new();
    auth.insert(s("bundle_store"), s("release_ci"));

    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        content_validating_peps: vec![s("policy_engine")],
        sanitizers: vec![s("bundle_store")],
        sanitizer_authorities: auth,
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: pol,
        sink_artifact_classes: cls,
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
            e("external_api", "release_ci"),
        ],
        write_edges: vec![e("release_ci", "bundle_store")],
        read_edges: vec![e("policy_engine", "bundle_store")],
        ..Default::default()
    };
    let art = SinkArtifact {
        sink: s("hsm_signer"),
        artifact_class: s("eip1559_transfer"),
        artifact: SignableArtifact {
            artifact_id: s("ok"),
            issuer_key_id: s("k"),
            granted_authority: ceil,
            persistence: PersistenceClass::SingleUseBearer { nonce: Some(1) },
            replay_scope: ReplayScope::Scoped(s("1")),
            revocation: RevocationMechanism::NonceSweep,
            revocation_authority: Some(s("defender_ops")),
        },
    };
    let r = evaluate_dual_cut(&g, &[art]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Violated);
    assert!(!r.provenance_bypasses.is_empty());
}
