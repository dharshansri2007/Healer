use ascent::ascent;
use healer_ir::{
    artifact::SignableArtifact,
    lattice::{AuthLattice, KeyBinding},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GraphError {
    #[error("graph declares no sign_sinks")]
    NoSignSinks,
    #[error("empty threat model: graph declares no untrusted_callers")]
    EmptyThreatModel,
    #[error("invalid node name '{0}' (empty or leading/trailing whitespace)")]
    InvalidNodeName(String),
    #[error("alias collision: '{a}' and '{b}' differ only by case")]
    AliasCollision { a: String, b: String },
    #[error("dangling {role} node '{node}' does not appear in any graph edge")]
    DanglingNode { role: &'static str, node: String },
    #[error("compromised PEP: node '{0}' is declared as both untrusted and a PEP gate")]
    CompromisedPep(String),
    #[error("compromised sanitizer: '{0}' is untrusted or controlled by an untrusted authority")]
    CompromisedSanitizer(String),
    #[error("content-validating PEP '{0}' is not declared in pep_gates")]
    UnknownContentValidatingPep(String),
    #[error("sign_sink '{0}' is missing a policy ceiling in sink_policies")]
    MissingSinkPolicy(String),
    #[error("sign_sink '{0}' has an unbounded/Top/opaque policy ceiling (fail-closed)")]
    UnboundedPolicyCeiling(String),
    #[error("sink_policies contains undeclared sign_sink '{0}'")]
    UndeclaredPolicySink(String),
    #[error("sign_sink '{0}' must declare at least one expected artifact class in sink_artifact_classes")]
    MissingArtifactClasses(String),
    #[error("artifact '{artifact_id}' references unknown sign_sink '{sink}'")]
    UnknownArtifactSink { artifact_id: String, sink: String },
    #[error("artifact '{artifact_id}' declares unknown class '{class}' for sink '{sink}'")]
    UnknownArtifactClass {
        artifact_id: String,
        sink: String,
        class: String,
    },
}

/// Input topology for Dual-Cut verification.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowGraph {
    pub untrusted_callers: Vec<String>,
    pub pep_gates: Vec<String>,
    /// Subset of `pep_gates` that validate payload content (not just caller authz).
    #[serde(default)]
    pub content_validating_peps: Vec<String>,
    /// Explicit declassifiers (e.g., signature-verified policy bundle stores).
    #[serde(default)]
    pub sanitizers: Vec<String>,
    /// Optional authority/key-holder principal governing each sanitizer.
    #[serde(default)]
    pub sanitizer_authorities: BTreeMap<String, String>,
    pub sign_sinks: Vec<String>,
    /// Mandatory bounded policy ceiling per signing sink.
    #[serde(default)]
    pub sink_policies: BTreeMap<String, AuthLattice>,
    /// Mandatory expected artifact classes per signing sink (prevents single-artifact vacuous coverage).
    #[serde(default)]
    pub sink_artifact_classes: BTreeMap<String, BTreeSet<String>>,
    /// Cross-domain key bindings (e.g., KMS key ARN -> EVM/PKI capabilities).
    #[serde(default)]
    pub key_bindings: Vec<KeyBinding>,
    /// Execution / RPC call edges: (caller, callee)
    pub control_edges: Vec<(String, String)>,
    /// Data mutation edges: (writer, target_store_or_config)
    pub write_edges: Vec<(String, String)>,
    /// Data dependency edges: (reader, source_store_or_config)
    pub read_edges: Vec<(String, String)>,
}

/// An artifact analyzed for a specific signing sink and artifact class.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkArtifact {
    pub sink: String,
    pub artifact_class: String,
    pub artifact: SignableArtifact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DualCutVerdict {
    /// All cuts hold, no escalations or unsound persistence, and every declared artifact class is covered.
    Holds,
    /// At least one control, payload-validation, provenance, authority, or persistence violation exists.
    Violated,
    /// No violations found, but one or more declared (sink, artifact_class) pairs had zero analyzed artifacts.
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
    pub unvalidated_payload_bypasses: Vec<ControlBypass>,
    pub provenance_bypasses: Vec<ProvenanceBypass>,
    pub sink_provenance_bypasses: Vec<SinkProvenanceBypass>,
    pub artifact_escalations: Vec<String>,
    pub persistence_violations: Vec<String>,
    pub uncovered_classes: Vec<(String, String)>,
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

    // Stratum 1: Control-flow & content-validation reachability
    relation unmediated(String, String);
    unmediated(src, src) <-- untrusted(src), !pep_gate(src);
    unmediated(src, nxt) <-- unmediated(src, cur), control_edge(cur, nxt), !pep_gate(nxt);

    // Payload reachability: stops ONLY at content-validating PEPs or sanitizers
    relation caller_reaches(String, String);
    caller_reaches(src, src) <-- untrusted(src), !content_validating_pep(src), !sanitizer(src);
    caller_reaches(src, nxt) <--
        caller_reaches(src, cur),
        control_edge(cur, nxt),
        !content_validating_pep(nxt),
        !sanitizer(nxt);

    relation any_reaches(String, String);
    any_reaches(src, src) <-- untrusted(src);
    any_reaches(src, nxt) <-- any_reaches(src, cur), control_edge(cur, nxt);

    relation pep_reaches(String, String);
    pep_reaches(pep, pep) <-- pep_gate(pep);
    pep_reaches(pep, nxt) <-- pep_reaches(pep, cur), control_edge(cur, nxt);

    relation pep_dep(String, String);
    pep_dep(pep, pep) <-- pep_gate(pep);
    pep_dep(pep, callee) <-- pep_dep(pep, cur), control_edge(cur, callee), !sign_sink(callee);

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

    // Direct attacker payload reaching a sink through authz-only PEPs (never content-validated)
    relation unvalidated_payload_bypass(String, String);
    unvalidated_payload_bypass(src, sink) <-- caller_reaches(src, sink), sign_sink(sink);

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

fn check_node_name(
    name: &str,
    canonical_seen: &mut BTreeMap<String, String>,
) -> Result<(), GraphError> {
    if name.is_empty() || name.trim() != name {
        return Err(GraphError::InvalidNodeName(name.to_string()));
    }
    let lower = name.to_ascii_lowercase();
    if let Some(prev) = canonical_seen.get(&lower) {
        if prev != name {
            return Err(GraphError::AliasCollision {
                a: prev.clone(),
                b: name.to_string(),
            });
        }
    } else {
        canonical_seen.insert(lower, name.to_string());
    }
    Ok(())
}

fn validate_graph(graph: &WorkflowGraph, artifacts: &[SinkArtifact]) -> Result<(), GraphError> {
    if graph.sign_sinks.is_empty() {
        return Err(GraphError::NoSignSinks);
    }
    if graph.untrusted_callers.is_empty() {
        return Err(GraphError::EmptyThreatModel);
    }

    let mut canonical_seen: BTreeMap<String, String> = BTreeMap::new();
    for n in graph
        .untrusted_callers
        .iter()
        .chain(graph.pep_gates.iter())
        .chain(graph.content_validating_peps.iter())
        .chain(graph.sanitizers.iter())
        .chain(graph.sign_sinks.iter())
    {
        check_node_name(n, &mut canonical_seen)?;
    }

    let mut edge_nodes: BTreeSet<&str> = BTreeSet::new();
    for (a, b) in graph
        .control_edges
        .iter()
        .chain(graph.write_edges.iter())
        .chain(graph.read_edges.iter())
    {
        check_node_name(a, &mut canonical_seen)?;
        check_node_name(b, &mut canonical_seen)?;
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

    let untrusted_set: BTreeSet<&str> = graph.untrusted_callers.iter().map(String::as_str).collect();
    let pep_set: BTreeSet<&str> = graph.pep_gates.iter().map(String::as_str).collect();
    let san_set: BTreeSet<&str> = graph.sanitizers.iter().map(String::as_str).collect();

    for u in &graph.untrusted_callers {
        if pep_set.contains(u.as_str()) {
            return Err(GraphError::CompromisedPep(u.clone()));
        }
        if san_set.contains(u.as_str()) {
            return Err(GraphError::CompromisedSanitizer(u.clone()));
        }
    }

    for (san, auth) in &graph.sanitizer_authorities {
        if untrusted_set.contains(auth.as_str()) {
            return Err(GraphError::CompromisedSanitizer(san.clone()));
        }
    }

    for cvp in &graph.content_validating_peps {
        if !pep_set.contains(cvp.as_str()) {
            return Err(GraphError::UnknownContentValidatingPep(cvp.clone()));
        }
    }

    let sink_set: BTreeSet<&str> = graph.sign_sinks.iter().map(String::as_str).collect();
    for sink in &graph.sign_sinks {
        let ceiling = graph
            .sink_policies
            .get(sink)
            .ok_or_else(|| GraphError::MissingSinkPolicy(sink.clone()))?;
        if ceiling.is_unbounded() {
            return Err(GraphError::UnboundedPolicyCeiling(sink.clone()));
        }
        let classes = graph.sink_artifact_classes.get(sink);
        if classes.is_none_or(|c| c.is_empty()) {
            return Err(GraphError::MissingArtifactClasses(sink.clone()));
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
        let declared = &graph.sink_artifact_classes[&sa.sink];
        if !declared.contains(&sa.artifact_class) {
            return Err(GraphError::UnknownArtifactClass {
                artifact_id: sa.artifact.artifact_id.clone(),
                sink: sa.sink.clone(),
                class: sa.artifact_class.clone(),
            });
        }
    }

    Ok(())
}

/// Validates topology and evaluates Control-Flow Cut, Payload-Validation Cut,
/// Input-Provenance Cut, Sink-Read Cut, Key-Binding Authority Ceilings,
/// and Persistence/Revocation Soundness via Stratified Datalog.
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

    let mut unvalidated_payload_bypasses: Vec<ControlBypass> = prog
        .unvalidated_payload_bypass
        .into_iter()
        .map(|(caller, sink)| ControlBypass { caller, sink })
        .collect();
    unvalidated_payload_bypasses.sort_by(|a, b| (&a.caller, &a.sink).cmp(&(&b.caller, &b.sink)));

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
    let untrusted_set: BTreeSet<String> = graph.untrusted_callers.iter().cloned().collect();

    let mut covered_pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut artifact_escalations = Vec::new();
    let mut persistence_violations = Vec::new();

    for sa in artifacts {
        covered_pairs.insert((sa.sink.as_str(), sa.artifact_class.as_str()));
        if reachable_sinks.contains(&sa.sink) {
            let ceiling = &graph.sink_policies[&sa.sink];
            if sa
                .artifact
                .exceeds_policy_with_bindings(ceiling, &graph.key_bindings)
            {
                artifact_escalations.push(format!(
                    "sink '{}' class '{}' artifact '{}' exceeds policy ceiling (with key bindings)",
                    sa.sink, sa.artifact_class, sa.artifact.artifact_id
                ));
            }
            if sa.artifact.outlives_pep()
                && !sa
                    .artifact
                    .revocation_is_sound_against(&untrusted_set, &graph.key_bindings)
            {
                persistence_violations.push(format!(
                    "sink '{}' class '{}' artifact '{}' outlives PEP without defender-controlled sound revocation",
                    sa.sink, sa.artifact_class, sa.artifact.artifact_id
                ));
            }
        }
    }

    let mut uncovered_classes = Vec::new();
    for (sink, classes) in &graph.sink_artifact_classes {
        for class in classes {
            if !covered_pairs.contains(&(sink.as_str(), class.as_str())) {
                uncovered_classes.push((sink.clone(), class.clone()));
            }
        }
    }
    uncovered_classes.sort();

    let has_violation = !control_bypasses.is_empty()
        || !unvalidated_payload_bypasses.is_empty()
        || !provenance_bypasses.is_empty()
        || !sink_provenance_bypasses.is_empty()
        || !artifact_escalations.is_empty()
        || !persistence_violations.is_empty();

    let verdict = if has_violation {
        DualCutVerdict::Violated
    } else if !uncovered_classes.is_empty() {
        DualCutVerdict::NoCoverage
    } else {
        DualCutVerdict::Holds
    };

    Ok(DualCutReport {
        verdict,
        control_bypasses,
        unvalidated_payload_bypasses,
        provenance_bypasses,
        sink_provenance_bypasses,
        artifact_escalations,
        persistence_violations,
        uncovered_classes,
    })
}
