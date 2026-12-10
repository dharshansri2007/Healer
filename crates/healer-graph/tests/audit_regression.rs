use healer_graph::dual_cut::*;
use healer_ir::{artifact::*, lattice::*};
use std::collections::BTreeMap;

fn s(x: &str) -> String {
    x.to_string()
}
fn e(a: &str, b: &str) -> (String, String) {
    (s(a), s(b))
}

fn default_policy() -> BTreeMap<String, AuthLattice> {
    let mut m = BTreeMap::new();
    m.insert(s("hsm_signer"), AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(1_000) }]));
    m
}

fn benign_artifact() -> SinkArtifact {
    SinkArtifact {
        sink: s("hsm_signer"),
        artifact: SignableArtifact {
            artifact_id: s("tx-ok"),
            issuer_key_id: s("k1"),
            granted_authority: AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(1_000) }]),
            persistence: PersistenceClass::SingleUseBearer { nonce: Some(1) },
            replay_scope: ReplayScope::Scoped(s("1")),
            revocation: RevocationMechanism::None,
                revocation_authority: None,
        },
    }
}

// FN-A: typo / alias drift in sink name MUST fail validation, not return Holds.
#[test]
fn kills_fn_a_misspelled_sink() {
    let mut policies = BTreeMap::new();
    policies.insert(s("HSM_Signer"), AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(1_000) }]));
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        sign_sinks: vec![s("HSM_Signer")],
        sink_policies: policies,
        control_edges: vec![e("external_api", "hsm_signer")],
        ..Default::default()
    };
    let err = evaluate_dual_cut(&g, &[]).unwrap_err();
    assert!(matches!(err, GraphError::DanglingNode { .. }));
}

// FN-B: node declared as both untrusted and PEP MUST fail validation.
#[test]
fn kills_fn_b_compromised_pep() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("policy_engine")],
        pep_gates: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: default_policy(),
        control_edges: vec![e("policy_engine", "hsm_signer")],
        ..Default::default()
    };
    let err = evaluate_dual_cut(&g, &[benign_artifact()]).unwrap_err();
    assert_eq!(err, GraphError::CompromisedPep(s("policy_engine")));
}

// FN-C: authz-only PEP does NOT sanitize payload data written to policy_cache.
#[test]
fn kills_fn_c_mediated_admin_write() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("authz_pep"), s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: default_policy(),
        control_edges: vec![
            e("external_api", "authz_pep"),
            e("authz_pep", "config_admin_svc"),
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
        ],
        write_edges: vec![e("config_admin_svc", "policy_cache")],
        read_edges: vec![e("policy_engine", "policy_cache")],
        ..Default::default()
    };
    let r = evaluate_dual_cut(&g, &[benign_artifact()]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Violated);
    assert!(!r.provenance_bypasses.is_empty());
}

// FN-D: taint propagates from tainted store across RPC control edge to writer.
#[test]
fn kills_fn_d_taint_through_rpc_arguments() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: default_policy(),
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
            e("scheduler", "config_writer"),
        ],
        write_edges: vec![
            e("external_api", "job_queue"),
            e("config_writer", "policy_cache"),
        ],
        read_edges: vec![
            e("scheduler", "job_queue"),
            e("policy_engine", "policy_cache"),
        ],
        ..Default::default()
    };
    let r = evaluate_dual_cut(&g, &[benign_artifact()]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Violated);
    assert!(!r.provenance_bypasses.is_empty());
}

// FN-E: PEP calls an oracle that reads a poisoned store.
#[test]
fn kills_fn_e_pep_callee_reads_tainted_store() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: default_policy(),
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
            e("policy_engine", "risk_oracle"),
            e("external_api", "ingest_worker"),
        ],
        write_edges: vec![e("ingest_worker", "risk_rules")],
        read_edges: vec![e("risk_oracle", "risk_rules")],
        ..Default::default()
    };
    let r = evaluate_dual_cut(&g, &[benign_artifact()]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Violated);
    assert_eq!(r.provenance_bypasses[0].tainted_node, "risk_oracle");
}

// FN-F: signing sink itself reads a tainted profile store.
#[test]
fn kills_fn_f_sink_reads_tainted_profile() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: default_policy(),
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
            e("external_api", "deploy_hook"),
        ],
        write_edges: vec![e("deploy_hook", "signer_profile")],
        read_edges: vec![e("hsm_signer", "signer_profile")],
        ..Default::default()
    };
    let r = evaluate_dual_cut(&g, &[benign_artifact()]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Violated);
    assert_eq!(r.sink_provenance_bypasses.len(), 1);
}

// FP-H: signature-verified bundle store declared as sanitizer is NOT falsely flagged.
#[test]
fn kills_fp_h_verified_bundle_declassifier() {
    let g = WorkflowGraph {
        untrusted_callers: vec![s("external_api")],
        pep_gates: vec![s("policy_engine")],
        sanitizers: vec![s("bundle_store")],
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: default_policy(),
        control_edges: vec![
            e("external_api", "policy_engine"),
            e("policy_engine", "hsm_signer"),
            e("external_api", "bundle_uploader"),
        ],
        write_edges: vec![e("bundle_uploader", "bundle_store")],
        read_edges: vec![e("policy_engine", "bundle_store")],
        ..Default::default()
    };
    let r = evaluate_dual_cut(&g, &[benign_artifact()]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Holds);
}

// FP-G: unreachable sink does not trigger false escalation; missing policy fails closed.
#[test]
fn kills_fp_g_and_missing_policy() {
    let g_unreachable = WorkflowGraph {
        sign_sinks: vec![s("hsm_signer")],
        sink_policies: default_policy(),
        control_edges: vec![e("internal_admin", "hsm_signer")],
        ..Default::default()
    };
    let escalated = SinkArtifact {
        sink: s("hsm_signer"),
        artifact: SignableArtifact {
            artifact_id: s("a1"),
            issuer_key_id: s("k"),
            granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation { delegate: Some("0xSweeper".into()), chain_id: Some(0) }]),
            persistence: PersistenceClass::PersistentState,
            replay_scope: ReplayScope::CrossDomainWildcard,
            revocation: RevocationMechanism::None,
                revocation_authority: None,
        },
    };
    let r = evaluate_dual_cut(&g_unreachable, &[escalated]).unwrap();
    assert_eq!(r.verdict, DualCutVerdict::Holds);
    assert!(r.artifact_escalations.is_empty());

    // Missing sink policy must fail closed
    let g_no_policy = WorkflowGraph {
        sign_sinks: vec![s("hsm_signer")],
        control_edges: vec![e("internal_admin", "hsm_signer")],
        ..Default::default()
    };
    assert_eq!(
        evaluate_dual_cut(&g_no_policy, &[]).unwrap_err(),
        GraphError::MissingSinkPolicy(s("hsm_signer"))
    );
}
