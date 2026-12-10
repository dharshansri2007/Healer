use ascent::ascent;
use healer_ir::{artifact::SignableArtifact, lattice::AuthLattice};
use serde::{Deserialize, Serialize};

/// Input topology for Dual-Cut verification.
/// Completely domain-agnostic: works for cloud IAM, PKI, or Web3 signing pipelines.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct WorkflowGraph {
    pub untrusted_callers: Vec<String>,
    pub pep_gates: Vec<String>,
    pub sign_sinks: Vec<String>,
    /// Execution / RPC call edges: (caller, callee)
    pub control_edges: Vec<(String, String)>,
    /// Data mutation edges: (writer, target_store_or_config)
    pub write_edges: Vec<(String, String)>,
    /// Data dependency edges: (reader, source_store_or_config)
    pub read_edges: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlBypass {
    pub caller: String,
    pub sink: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceBypass {
    pub caller: String,
    pub tainted_input: String,
    pub pep_gate: String,
    pub sink: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct DualCutReport {
    pub control_bypasses: Vec<ControlBypass>,
    pub provenance_bypasses: Vec<ProvenanceBypass>,
    pub artifact_escalations: Vec<String>,
}

impl DualCutReport {
    pub fn dual_cut_holds(&self) -> bool {
        self.control_bypasses.is_empty()
            && self.provenance_bypasses.is_empty()
            && self.artifact_escalations.is_empty()
    }
}

ascent! {
    struct DualCutProgram;

    // Base EDB relations
    relation untrusted(String);
    relation pep_gate(String);
    relation sign_sink(String);
    relation control_edge(String, String);
    relation write_edge(String, String);
    relation read_edge(String, String);

    // Cut 1: Control-flow reachability that never passes through a PEP gate
    relation unmediated(String, String);
    unmediated(src, src) <-- untrusted(src), !pep_gate(src);
    unmediated(src, nxt) <-- unmediated(src, cur), control_edge(cur, nxt), !pep_gate(nxt);

    relation control_bypass(String, String);
    control_bypass(src, sink) <-- unmediated(src, sink), sign_sink(sink);

    // Cut 2: Multi-hop input-provenance taint propagation
    relation tainted(String, String);
    // Direct or unmediated-service write into a data/config store
    tainted(src, target) <-- unmediated(src, writer), write_edge(writer, target);
    // Transitive data pipeline propagation (proc reads tainted store and writes another)
    tainted(src, out_store) <-- tainted(src, in_store), read_edge(proc_node, in_store), write_edge(proc_node, out_store);

    // Which signing sinks a PEP gate governs
    relation pep_reaches(String, String);
    pep_reaches(pep, pep) <-- pep_gate(pep);
    pep_reaches(pep, nxt) <-- pep_reaches(pep, cur), control_edge(cur, nxt);

    // Provenance cut fails if a PEP governing a sink trusts any tainted input
    relation provenance_bypass(String, String, String, String);
    provenance_bypass(src, input, pep, sink) <--
        tainted(src, input),
        read_edge(pep, input),
        pep_gate(pep),
        pep_reaches(pep, sink),
        sign_sink(sink);
}

/// Evaluates both the Control-Flow Cut and the Input-Provenance Cut via Stratified Datalog,
/// and optionally checks minted artifacts against a policy ceiling from `healer-ir`.
pub fn evaluate_dual_cut(
    graph: &WorkflowGraph,
    artifacts: &[(SignableArtifact, AuthLattice)],
) -> DualCutReport {
    let mut prog = DualCutProgram::default();

    prog.untrusted = graph.untrusted_callers.iter().cloned().map(|x| (x,)).collect();
    prog.pep_gate = graph.pep_gates.iter().cloned().map(|x| (x,)).collect();
    prog.sign_sink = graph.sign_sinks.iter().cloned().map(|x| (x,)).collect();
    prog.control_edge = graph.control_edges.clone();
    prog.write_edge = graph.write_edges.clone();
    prog.read_edge = graph.read_edges.clone();

    prog.run();

    let mut report = DualCutReport::default();

    for (caller, sink) in prog.control_bypass {
        report.control_bypasses.push(ControlBypass { caller, sink });
    }
    report
        .control_bypasses
        .sort_by(|a, b| (&a.caller, &a.sink).cmp(&(&b.caller, &b.sink)));

    for (caller, tainted_input, pep_gate, sink) in prog.provenance_bypass {
        report.provenance_bypasses.push(ProvenanceBypass {
            caller,
            tainted_input,
            pep_gate,
            sink,
        });
    }
    report.provenance_bypasses.sort_by(|a, b| {
        (&a.caller, &a.tainted_input, &a.pep_gate, &a.sink).cmp(&(
            &b.caller,
            &b.tainted_input,
            &b.pep_gate,
            &b.sink,
        ))
    });

    for (artifact, ceiling) in artifacts {
        if artifact.exceeds_policy(ceiling) {
            report.artifact_escalations.push(format!(
                "artifact '{}' exceeds policy ceiling (outlives_pep={})",
                artifact.artifact_id,
                artifact.outlives_pep()
            ));
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use healer_ir::{
        artifact::{PersistenceClass, ReplayScope, RevocationMechanism},
        lattice::EvmCap,
    };

    #[test]
    fn passes_when_both_cuts_hold() {
        let graph = WorkflowGraph {
            untrusted_callers: vec!["external_api".into()],
            pep_gates: vec!["policy_engine".into()],
            sign_sinks: vec!["hsm_signer".into()],
            control_edges: vec![
                ("external_api".into(), "router".into()),
                ("router".into(), "policy_engine".into()),
                ("policy_engine".into(), "hsm_signer".into()),
            ],
            write_edges: vec![("admin_ci".into(), "immutable_policy_db".into())],
            read_edges: vec![("policy_engine".into(), "immutable_policy_db".into())],
        };

        let art = SignableArtifact {
            artifact_id: "tx-1".into(),
            issuer_key_id: "k1".into(),
            granted_authority: AuthLattice::evm_only([EvmCap::NativeTransfer]),
            persistence: PersistenceClass::Ephemeral,
            replay_scope: ReplayScope::Scoped("1".into()),
            revocation: RevocationMechanism::None,
        };
        let ceiling = AuthLattice::evm_only([EvmCap::NativeTransfer]);

        let report = evaluate_dual_cut(&graph, &[(art, ceiling)]);
        assert!(report.dual_cut_holds());
    }

    #[test]
    fn catches_control_flow_bypass_around_pep() {
        let graph = WorkflowGraph {
            untrusted_callers: vec!["external_api".into()],
            pep_gates: vec!["policy_engine".into()],
            sign_sinks: vec!["hsm_signer".into()],
            control_edges: vec![
                ("external_api".into(), "policy_engine".into()),
                ("policy_engine".into(), "hsm_signer".into()),
                // Shadow debug route skipping PEP
                ("external_api".into(), "legacy_worker".into()),
                ("legacy_worker".into(), "hsm_signer".into()),
            ],
            write_edges: vec![],
            read_edges: vec![],
        };

        let report = evaluate_dual_cut(&graph, &[]);
        assert!(!report.dual_cut_holds());
        assert_eq!(report.control_bypasses.len(), 1);
        assert_eq!(report.control_bypasses[0].sink, "hsm_signer");
    }

    #[test]
    fn catches_multi_hop_input_provenance_poisoning() {
        // Cut 1 (control flow) is 100% intact: all signing goes through policy_engine.
        // Cut 2 (provenance) fails: external_api -> unmediated_worker -> staging_db -> sync_job -> policy_cache -> policy_engine.
        let graph = WorkflowGraph {
            untrusted_callers: vec!["external_api".into()],
            pep_gates: vec!["policy_engine".into()],
            sign_sinks: vec!["hsm_signer".into()],
            control_edges: vec![
                ("external_api".into(), "policy_engine".into()),
                ("policy_engine".into(), "hsm_signer".into()),
                ("external_api".into(), "unmediated_worker".into()),
            ],
            write_edges: vec![
                ("unmediated_worker".into(), "staging_db".into()),
                ("sync_job".into(), "policy_cache".into()),
            ],
            read_edges: vec![
                ("sync_job".into(), "staging_db".into()),
                ("policy_engine".into(), "policy_cache".into()),
            ],
        };

        let report = evaluate_dual_cut(&graph, &[]);
        assert!(report.control_bypasses.is_empty());
        assert_eq!(report.provenance_bypasses.len(), 1);
        assert_eq!(report.provenance_bypasses[0].tainted_input, "policy_cache");
        assert_eq!(report.provenance_bypasses[0].pep_gate, "policy_engine");
    }

    #[test]
    fn ignores_unrelated_tainted_data_not_read_by_pep() {
        let graph = WorkflowGraph {
            untrusted_callers: vec!["external_api".into()],
            pep_gates: vec!["policy_engine".into()],
            sign_sinks: vec!["hsm_signer".into()],
            control_edges: vec![
                ("external_api".into(), "policy_engine".into()),
                ("policy_engine".into(), "hsm_signer".into()),
            ],
            // Untrusted caller writes to analytics logs, which PEP does NOT read
            write_edges: vec![("external_api".into(), "analytics_logs".into())],
            read_edges: vec![("policy_engine".into(), "signed_policy_bundle".into())],
        };

        let report = evaluate_dual_cut(&graph, &[]);
        assert!(report.dual_cut_holds());
    }
}
