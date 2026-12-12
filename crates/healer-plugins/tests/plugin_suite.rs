use healer_graph::dual_cut::WorkflowGraph;
use healer_ir::{
    artifact::{DecodedPayload, PersistenceClass, ReplayScope, RevocationMechanism, ZERO_ADDRESS},
    lattice::{AuthLattice, EvmCap},
};
use healer_plugins::{protocol::PluginRequest, PluginRegistry};
use healer_prover::bmc::CandidateAction;
use std::{collections::BTreeMap, path::Path};

#[test]
fn runs_all_five_initial_plugins_rust_and_python_polyglot_together() {
    let plugins_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins");
    let reg = PluginRegistry::load_default(&plugins_dir);
    let list = reg.list();
    assert_eq!(list.len(), 9, "expected 4 Rust + Python + Ada/SPARK + Haskell + Elixir + F* plugins");

    let mut req = PluginRequest::empty();
    req.workflow_name = Some("eip7702_test".into());
    req.graph = Some(WorkflowGraph {
        untrusted_callers: vec!["rpc".into()],
        pep_gates: vec!["pep_a".into()],
        content_validating_peps: vec![],
        sanitizers: vec![],
        sanitizer_authorities: BTreeMap::new(),
        sign_sinks: vec!["hsm".into()],
        sink_policies: BTreeMap::new(),
        sink_artifact_classes: BTreeMap::new(),
        key_bindings: vec![],
        control_edges: vec![("rpc".into(), "pep_a".into()), ("pep_a".into(), "hsm".into())],
        write_edges: vec![],
        read_edges: vec![],
    });
    req.candidate_actions = vec![CandidateAction {
        id: "wildcard_7702".into(),
        account: Some("0x1111111111111111111111111111111111111111".into()),
        pending_nonces: vec![7, 8, 9],
        is_clear_delegation: false,
        payload: DecodedPayload {
            granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation {
                delegate: Some("0xdededededededededededededededededededede".into()),
                chain_id: None,
            }]),
            persistence: PersistenceClass::PersistentState,
            replay_scope: ReplayScope::CrossDomainWildcard,
            revocation: RevocationMechanism::ClearDelegation {
                target_address: ZERO_ADDRESS.into(),
            },
        },
    }];

    let findings = reg.run_selected(&["all".into()], &req).unwrap();
    assert_eq!(findings.len(), 9);
    assert!(findings.iter().all(|f| f.advisory_only));
    assert!(findings.iter().any(|f| f.plugin_name == "sheaf-gluing" && f.score > 0.0));
    assert!(findings.iter().any(|f| f.plugin_name == "authority-r0" && f.severity == "critical"));
    assert!(findings.iter().any(|f| f.plugin_name == "init-race" && f.severity == "high"));
    assert!(findings.iter().any(|f| f.plugin_name == "shapley-blast" && f.score == 1.0));
    assert!(findings.iter().any(|f| f.plugin_name == "cusum-drift" && f.language == "python3"));
    assert!(findings.iter().any(|f| f.plugin_name == "spark-bounds" && f.language == "ada-spark"));
    assert!(findings.iter().any(|f| f.plugin_name == "haskell-cutcheck" && f.language == "haskell"));
    assert!(findings.iter().any(|f| f.plugin_name == "elixir-race-sim" && f.language == "elixir-beam"));
    assert!(findings.iter().any(|f| f.plugin_name == "fstar-revocation" && f.language == "fstar"));
}
