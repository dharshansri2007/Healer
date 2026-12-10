use ascent::ascent;
use healer_ir::{artifact::SignableArtifact, lattice::AuthLattice};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GraphError {
    #[error("graph declares no sign_sinks")]
    NoSignSinks,
    #[error("dangling {role} node '{node}' does not appear in any graph edge")]
    DanglingNode { role: &'static str, node: String },
    #[error("compromised PEP: node '{0}' is declared as both untrusted and a PEP gate")]
    CompromisedPep(String),
    #[error("content-validating PEP '{0}' is not declared in pep_gates")]
    UnknownContentValidatingPep(String),
    #[error("sign_sink '{0}' is missing a policy ceiling in sink_policies")]
    MissingSinkPolicy(String),
    #[error("sink_policies contains undeclared sign_sink '{0}'")]
    UndeclaredPolicySink(String),
    #[error("artifact '{artifact_id}' references unknown sign_sink '{sink}'")]
    UnknownArtifactSink { artifact_id: String, sink: String },
}

/// Input topology for Dual-Cut verification.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct WorkflowGraph {
    pub untrusted_callers: Vec<String>,
    pub pep_gates: Vec<String>,
    /// Subset of `pep_gates` that validate payload content (not just caller authz).
    #[serde(default)]
    pub content_validating_peps: Vec<String>,
    /// Explicit declassifiers (e.g., signature-verified policy bundle stores).
    #[serde(default)]
    pub sanitizers: Vec<String>,
    pub sign_sinks: Vec<String>,
    /// Mandatory policy ceiling per signing sink.
    #[serde(default)]
    pub sink_policies: BTreeMap<String, AuthLattice>,
    /// Execution / RPC call edges: (caller, callee)
    pub control_edges: Vec<(String, String)>,
    /// Data mutation edges: (writer, target_store_or_config)
    pub write_edges: Vec<(String, String)>,
    /// Data dependency edges: (reader, source_store_or_config)
    pub read_edges: Vec<(String, String)>,
}

/// An artifact analyzed for a specific signing sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkArtifact {
    pub sink: String,
    pub artifact: SignableArtifact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DualCutVerdict {
    /// Both cuts hold, no reachable escalations, and every sink has analyzed artifacts.
    Holds,
    /// At least one control-flow, provenance, sink-read, or artifact-ceiling violation exists.
    Violated,
    /// No violations found, but one or more signing sinks had zero analyzed artifacts.
    NoCoverage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlBypass {
    pub caller: String,
    pub sink: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceBypass {
    pub caller: String,
    pub tainted_node: String,
    pub pep_gate: String,
    pub sink: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkProvenanceBypass {
    pub caller: String,
    pub tainted_node: String,
    pub sink: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DualCutReport {
    pub verdict: DualCutVerdict,
    pub control_bypasses: Vec<ControlBypass>,
    pub provenance_bypasses: Vec<ProvenanceBypass>,
    pub sink_provenance_bypasses: Vec<SinkProvenanceBypass>,
    pub artifact_escalations: Vec<String>,
    pub uncovered_sinks: Vec<String>,
}

ascent! {
    struct DualCutProgram;

    // Stratum 0: Base EDB relations
    relation untrusted(String);
    relation pep_gate(String);
    relation content_validating_pep(String);
    relation sanitizer(String);
    relation sign_sink(String);
    relation control_edge(String, String);
    relation write_edge(String, String);
    relation read_edge(String, String);

    // Stratum 1: Control-flow reachability & dependencies
    relation unmediated(String, String);
    unmediated(src, src) <-- untrusted(src), !pep_gate(src);
    unmediated(src, nxt) <-- unmediated(src, cur), control_edge(cur, nxt), !pep_gate(nxt);

    // Data-origin reachability: stops ONLY at content-validating PEPs or sanitizers
    relation caller_reaches(String, String);
    caller_reaches(src, src) <-- untrusted(src), !content_validating_pep(src), !sanitizer(src);
    caller_reaches(src, nxt) <--
        caller_reaches(src, cur),
        control_edge(cur, nxt),
        !content_validating_pep(nxt),
        !sanitizer(nxt);

    // Unconditional reachability from untrusted callers (for sink exposure)
    relation any_reaches(String, String);
    any_reaches(src, src) <-- untrusted(src);
    any_reaches(src, nxt) <-- any_reaches(src, cur), control_edge(cur, nxt);

    // Sinks governed by each PEP
    relation pep_reaches(String, String);
    pep_reaches(pep, pep) <-- pep_gate(pep);
    pep_reaches(pep, nxt) <-- pep_reaches(pep, cur), control_edge(cur, nxt);

    // Transitive decision dependencies of a PEP (the PEP itself + oracles/services it calls)
    relation pep_dep(String, String);
    pep_dep(pep, pep) <-- pep_gate(pep);
    pep_dep(pep, callee) <-- pep_dep(pep, cur), control_edge(cur, callee), !sign_sink(callee);

    // Transitive runtime dependencies of a signing sink
    relation sink_dep(String, String);
    sink_dep(sink, sink) <-- sign_sink(sink);
    sink_dep(sink, callee) <-- sink_dep(sink, cur), control_edge(cur, callee);

    // Stratum 2: Mutually recursive store + RPC taint propagation
    relation store_tainted(String, String);
    relation data_tainted(String, String);

    store_tainted(src, st) <-- caller_reaches(src, w), write_edge(w, st), !sanitizer(st);
    data_tainted(src, n) <-- store_tainted(src, st), read_edge(n, st), !sanitizer(n);
    data_tainted(src, c) <--
        data_tainted(src, p),
        control_edge(p, c),
        !content_validating_pep(c),
        !sanitizer(c);
    store_tainted(src, o) <-- data_tainted(src, w), write_edge(w, o), !sanitizer(o);

    // Stratum 3: Violations & Exposure
    relation control_bypass(String, String);
    control_bypass(src, sink) <-- unmediated(src, sink), sign_sink(sink);

    relation provenance_bypass(String, String, String, String);
    provenance_bypass(src, node, pep, sink) <--
        data_tainted(src, node),
        pep_dep(pep, node),
        pep_reaches(pep, sink),
        sign_sink(sink);

    relation sink_provenance_bypass(String, String, String);
    sink_provenance_bypass(src, node, sink) <--
        data_tainted(src, node),
        sink_dep(sink, node),
        sign_sink(sink);

    relation sink_reachable(String, String);
    sink_reachable(src, sink) <-- any_reaches(src, sink), sign_sink(sink);
}

fn validate_graph(graph: &WorkflowGraph, artifacts: &[SinkArtifact]) -> Result<(), GraphError> {
    if graph.sign_sinks.is_empty() {
        return Err(GraphError::NoSignSinks);
    }

    let mut edge_nodes: BTreeSet<&str> = BTreeSet::new();
    for (a, b) in graph
        .control_edges
        .iter()
        .chain(graph.write_edges.iter())
        .chain(graph.read_edges.iter())
    {
        edge_nodes.insert(a.as_str());
        edge_nodes.insert(b.as_str());
    }

    let check_declared = |role: &'static str, nodes: &[String]| -> Result<(), GraphError> {
        for n in nodes {
            if !edge_nodes.contains(n.as_str()) {
                return Err(GraphError::DanglingNode {
                    role,
                    node: n.clone(),
                });
            }
        }
        Ok(())
    };

    check_declared("untrusted_caller", &graph.untrusted_callers)?;
    check_declared("pep_gate", &graph.pep_gates)?;
    check_declared("sanitizer", &graph.sanitizers)?;
    check_declared("sign_sink", &graph.sign_sinks)?;

    let pep_set: BTreeSet<&str> = graph.pep_gates.iter().map(String::as_str).collect();
    for u in &graph.untrusted_callers {
        if pep_set.contains(u.as_str()) {
            return Err(GraphError::CompromisedPep(u.clone()));
        }
    }

    for cvp in &graph.content_validating_peps {
        if !pep_set.contains(cvp.as_str()) {
            return Err(GraphError::UnknownContentValidatingPep(cvp.clone()));
        }
    }

    let sink_set: BTreeSet<&str> = graph.sign_sinks.iter().map(String::as_str).collect();
    for sink in &graph.sign_sinks {
        if !graph.sink_policies.contains_key(sink) {
            return Err(GraphError::MissingSinkPolicy(sink.clone()));
        }
    }
    for policy_sink in graph.sink_policies.keys() {
        if !sink_set.contains(policy_sink.as_str()) {
            return Err(GraphError::UndeclaredPolicySink(policy_sink.clone()));
        }
    }

    for sa in artifacts {
        if !sink_set.contains(sa.sink.as_str()) {
            return Err(GraphError::UnknownArtifactSink {
                artifact_id: sa.artifact.artifact_id.clone(),
                sink: sa.sink.clone(),
            });
        }
    }

    Ok(())
}

/// Validates topology and evaluates Control-Flow Cut, Input-Provenance Cut,
/// Sink-Read Cut, and sink-bound Artifact Ceilings via Stratified Datalog.
pub fn evaluate_dual_cut(
    graph: &WorkflowGraph,
    artifacts: &[SinkArtifact],
) -> Result<DualCutReport, GraphError> {
    validate_graph(graph, artifacts)?;

    let mut prog = DualCutProgram::default();
    prog.untrusted = graph.untrusted_callers.iter().cloned().map(|x| (x,)).collect();
    prog.pep_gate = graph.pep_gates.iter().cloned().map(|x| (x,)).collect();
    prog.content_validating_pep = graph
        .content_validating_peps
        .iter()
        .cloned()
        .map(|x| (x,))
        .collect();
    prog.sanitizer = graph.sanitizers.iter().cloned().map(|x| (x,)).collect();
    prog.sign_sink = graph.sign_sinks.iter().cloned().map(|x| (x,)).collect();
    prog.control_edge = graph.control_edges.clone();
    prog.write_edge = graph.write_edges.clone();
    prog.read_edge = graph.read_edges.clone();

    prog.run();

    let mut control_bypasses: Vec<ControlBypass> = prog
        .control_bypass
        .into_iter()
        .map(|(caller, sink)| ControlBypass { caller, sink })
        .collect();
    control_bypasses.sort_by(|a, b| (&a.caller, &a.sink).cmp(&(&b.caller, &b.sink)));

    let mut provenance_bypasses: Vec<ProvenanceBypass> = prog
        .provenance_bypass
        .into_iter()
        .map(|(caller, tainted_node, pep_gate, sink)| ProvenanceBypass {
            caller,
            tainted_node,
            pep_gate,
            sink,
        })
        .collect();
    provenance_bypasses.sort_by(|a, b| {
        (&a.caller, &a.tainted_node, &a.pep_gate, &a.sink).cmp(&(
            &b.caller,
            &b.tainted_node,
            &b.pep_gate,
            &b.sink,
        ))
    });

    let mut sink_provenance_bypasses: Vec<SinkProvenanceBypass> = prog
        .sink_provenance_bypass
        .into_iter()
        .map(|(caller, tainted_node, sink)| SinkProvenanceBypass {
            caller,
            tainted_node,
            sink,
        })
        .collect();
    sink_provenance_bypasses.sort_by(|a, b| {
        (&a.caller, &a.tainted_node, &a.sink).cmp(&(&b.caller, &b.tainted_node, &b.sink))
    });

    let reachable_sinks: BTreeSet<String> = prog
        .sink_reachable
        .into_iter()
        .map(|(_, sink)| sink)
        .collect();

    let mut covered_sinks: BTreeSet<&str> = BTreeSet::new();
    let mut artifact_escalations = Vec::new();

    for sa in artifacts {
        covered_sinks.insert(sa.sink.as_str());
        if reachable_sinks.contains(&sa.sink) {
            let ceiling = &graph.sink_policies[&sa.sink];
            if sa.artifact.exceeds_policy(ceiling) {
                artifact_escalations.push(format!(
                    "sink '{}' artifact '{}' exceeds policy ceiling (outlives_pep={})",
                    sa.sink,
                    sa.artifact.artifact_id,
                    sa.artifact.outlives_pep()
                ));
            }
        }
    }

    let mut uncovered_sinks: Vec<String> = graph
        .sign_sinks
        .iter()
        .filter(|s| !covered_sinks.contains(s.as_str()))
        .cloned()
        .collect();
    uncovered_sinks.sort();

    let has_violation = !control_bypasses.is_empty()
        || !provenance_bypasses.is_empty()
        || !sink_provenance_bypasses.is_empty()
        || !artifact_escalations.is_empty();

    let verdict = if has_violation {
        DualCutVerdict::Violated
    } else if !uncovered_sinks.is_empty() {
        DualCutVerdict::NoCoverage
    } else {
        DualCutVerdict::Holds
    };

    Ok(DualCutReport {
        verdict,
        control_bypasses,
        provenance_bypasses,
        sink_provenance_bypasses,
        artifact_escalations,
        uncovered_sinks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use healer_ir::{
        artifact::{PersistenceClass, ReplayScope, RevocationMechanism},
        lattice::EvmCap,
    };

    fn transfer_art(id: &str) -> SinkArtifact {
        SinkArtifact {
            sink: "hsm_signer".into(),
            artifact: SignableArtifact {
                artifact_id: id.into(),
                issuer_key_id: "k1".into(),
                granted_authority: AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(1_000) }]),
                persistence: PersistenceClass::SingleUseBearer { nonce: Some(1) },
                replay_scope: ReplayScope::Scoped("1".into()),
                revocation: RevocationMechanism::None,
                revocation_authority: None,
            },
        }
    }

    #[test]
    fn passes_when_both_cuts_hold_with_coverage() {
        let mut sink_policies = BTreeMap::new();
        sink_policies.insert(
            "hsm_signer".into(),
            AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(1_000) }]),
        );

        let graph = WorkflowGraph {
            untrusted_callers: vec!["external_api".into()],
            pep_gates: vec!["policy_engine".into()],
            sign_sinks: vec!["hsm_signer".into()],
            sink_policies,
            control_edges: vec![
                ("external_api".into(), "router".into()),
                ("router".into(), "policy_engine".into()),
                ("policy_engine".into(), "hsm_signer".into()),
            ],
            write_edges: vec![("admin_ci".into(), "immutable_policy_db".into())],
            read_edges: vec![("policy_engine".into(), "immutable_policy_db".into())],
            ..Default::default()
        };

        let report = evaluate_dual_cut(&graph, &[transfer_art("tx-1")]).unwrap();
        assert_eq!(report.verdict, DualCutVerdict::Holds);
    }

    #[test]
    fn returns_no_coverage_when_artifacts_empty() {
        let mut sink_policies = BTreeMap::new();
        sink_policies.insert(
            "hsm_signer".into(),
            AuthLattice::evm_only([EvmCap::NativeTransfer { to: None, max_wei: Some(1_000) }]),
        );

        let graph = WorkflowGraph {
            untrusted_callers: vec!["external_api".into()],
            pep_gates: vec!["policy_engine".into()],
            sign_sinks: vec!["hsm_signer".into()],
            sink_policies,
            control_edges: vec![
                ("external_api".into(), "policy_engine".into()),
                ("policy_engine".into(), "hsm_signer".into()),
            ],
            ..Default::default()
        };

        let report = evaluate_dual_cut(&graph, &[]).unwrap();
        assert_eq!(report.verdict, DualCutVerdict::NoCoverage);
        assert_eq!(report.uncovered_sinks, vec!["hsm_signer"]);
    }
}
