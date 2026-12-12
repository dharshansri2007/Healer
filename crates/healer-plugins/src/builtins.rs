use crate::protocol::{DiagnosticPlugin, PluginFinding, PluginMetadata, PluginRequest};
use healer_ir::{
    artifact::{PersistenceClass, ReplayScope},
    codec::verify_three_view_refinement,
};
use healer_prover::evm_codec::{NaiveLegacyPolicyDecoder, StrictEvmTxDecoder};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Plugin 1: Čech H^1 Multi-View Gluing Obstruction (Policy, Signer, Verifier, Human UI)
pub struct SheafGluingPlugin;

impl DiagnosticPlugin for SheafGluingPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            name: "sheaf-gluing".into(),
            language: "rust".into(),
            kind: "builtin-rust".into(),
            description: "Computes Cech H^1 gluing obstructions across Policy, Signer, Verifier, and Human UI views".into(),
        }
    }

    fn analyze(&self, req: &PluginRequest) -> Result<PluginFinding, String> {
        let mut obstructions = Vec::new();

        if let Some(ref raw_hex) = req.raw_tx_hex {
            let cleaned = raw_hex.trim().trim_start_matches("0x");
            if let Ok(bytes) = hex::decode(cleaned) {
                let v = verify_three_view_refinement(
                    &bytes,
                    &NaiveLegacyPolicyDecoder,
                    &StrictEvmTxDecoder,
                    &StrictEvmTxDecoder,
                    false,
                );
                if !v.is_safe() {
                    obstructions.push(json!({
                        "edge": ["policy_view", "signer_verifier_view"],
                        "coboundary": format!("{v:?}")
                    }));
                }
            }
        }

        if let Some(ref g) = req.graph {
            let no_content_pep = g.content_validating_peps.is_empty();
            for act in &req.candidate_actions {
                let persistent = act.payload.persistence == PersistenceClass::PersistentState;
                let wildcard = act.payload.replay_scope == ReplayScope::CrossDomainWildcard;
                if no_content_pep && (persistent || wildcard) {
                    obstructions.push(json!({
                        "action_id": act.id,
                        "edge": ["policy_pep_view", "evm_execution_view"],
                        "reason": "PEP lacks content validation while execution view grants persistent/wildcard authority"
                    }));
                }
            }
        }

        let h1_rank = obstructions.len();
        let (severity, score) = if h1_rank == 0 {
            ("info", 0.0)
        } else {
            ("high", (h1_rank as f64 / (h1_rank as f64 + 1.0)).min(1.0))
        };

        Ok(PluginFinding {
            plugin_name: "sheaf-gluing".into(),
            language: "rust".into(),
            advisory_only: true,
            severity: severity.into(),
            score,
            summary: if h1_rank == 0 {
                "Global section exists (H^1 = 0): all inspected views glue cleanly.".into()
            } else {
                format!("Non-trivial Cech H^1 gluing obstruction (rank {h1_rank}): views disagree on authority.")
            },
            details: json!({ "h1_obstruction_rank": h1_rank, "obstructions": obstructions }),
        })
    }
}

/// Plugin 2: Epidemic Spectral Radius (R0) of Authority Spread
pub struct AuthorityR0Plugin;

impl DiagnosticPlugin for AuthorityR0Plugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            name: "authority-r0".into(),
            language: "rust".into(),
            kind: "builtin-rust".into(),
            description: "Computes spectral radius R0 of authority amplification across workflow graph & cross-chain wildcards".into(),
        }
    }

    fn analyze(&self, req: &PluginRequest) -> Result<PluginFinding, String> {
        let Some(ref g) = req.graph else {
            return Ok(PluginFinding {
                plugin_name: "authority-r0".into(),
                language: "rust".into(),
                advisory_only: true,
                severity: "info".into(),
                score: 0.0,
                summary: "No workflow graph supplied; R0 = 0.0 (Subcritical).".into(),
                details: json!({ "r0": 0.0, "regime": "Subcritical" }),
            });
        };

        let mut nodes: BTreeSet<String> = BTreeSet::new();
        for n in g.untrusted_callers.iter().chain(&g.pep_gates).chain(&g.sanitizers).chain(&g.sign_sinks) {
            nodes.insert(n.clone());
        }
        for (u, v) in g.control_edges.iter().chain(&g.write_edges).chain(&g.read_edges) {
            nodes.insert(u.clone());
            nodes.insert(v.clone());
        }
        let idx_map: BTreeMap<String, usize> = nodes.iter().enumerate().map(|(i, n)| (n.clone(), i)).collect();
        let n = idx_map.len().max(1);
        let mut mat = vec![vec![0.0f64; n]; n];

        let content_peps: BTreeSet<&str> = g.content_validating_peps.iter().map(String::as_str).collect();
        let sinks: BTreeSet<&str> = g.sign_sinks.iter().map(String::as_str).collect();

        // Out-degree normalized transmission; content-validating PEPs sever unvalidated flow (0.0)
        let mut out_deg: BTreeMap<&str, usize> = BTreeMap::new();
        for (u, _) in g.control_edges.iter().chain(&g.write_edges).chain(&g.read_edges) {
            *out_deg.entry(u.as_str()).or_insert(0) += 1;
        }
        let mut unvalidated_edges = 0usize;
        let mut content_pep_blocks = 0usize;
        for (u, v) in g.control_edges.iter().chain(&g.write_edges).chain(&g.read_edges) {
            if let (Some(&i), Some(&j)) = (idx_map.get(u), idx_map.get(v)) {
                if content_peps.contains(u.as_str()) || content_peps.contains(v.as_str()) {
                    content_pep_blocks += 1;
                } else {
                    unvalidated_edges += 1;
                    let deg = (*out_deg.get(u.as_str()).unwrap_or(&1)).max(1) as f64;
                    mat[j][i] = mat[j][i].max(1.0 / deg);
                }
            }
        }

        // Structurally derived sink amplification: pending nonce window + cross-chain fanout
        let mut pending_nonces_total = 0usize;
        let mut chain_fanout = 1.0f64;
        let mut has_persistent = false;
        for act in &req.candidate_actions {
            pending_nonces_total += act.pending_nonces.len();
            if act.payload.persistence == PersistenceClass::PersistentState {
                has_persistent = true;
            }
            if act.payload.replay_scope == ReplayScope::CrossDomainWildcard {
                chain_fanout = 2.0; // >=2 EVM chains reachable under chain_id=0 wildcard
            }
        }
        let sink_amp = if has_persistent || chain_fanout > 1.0 {
            (1.0 + (pending_nonces_total as f64) * 0.25) * chain_fanout
        } else {
            0.0
        };
        for s in &sinks {
            if let Some(&i) = idx_map.get(*s) {
                mat[i][i] = mat[i][i].max(sink_amp);
            }
        }

        // 30-step power iteration for dominant eigenvalue (spectral radius R0)
        let mut v = vec![1.0 / (n as f64).sqrt(); n];
        let mut r0 = 0.0;
        for _ in 0..30 {
            let mut next = vec![0.0; n];
            for i in 0..n {
                for j in 0..n {
                    next[i] += mat[i][j] * v[j];
                }
            }
            let norm: f64 = next.iter().map(|x| x * x).sum::<f64>().sqrt();
            if norm < 1e-12 {
                r0 = 0.0;
                break;
            }
            r0 = norm;
            for i in 0..n {
                v[i] = next[i] / norm;
            }
        }

        let regime = if r0 >= 1.0 { "Supercritical" } else { "Subcritical" };
        let severity = if r0 >= 1.5 { "critical" } else if r0 >= 1.0 { "high" } else { "low" };

        Ok(PluginFinding {
            plugin_name: "authority-r0".into(),
            language: "rust".into(),
            advisory_only: true,
            severity: severity.into(),
            score: (r0 / 2.5).min(1.0),
            summary: format!("Authority spread spectral radius R0 = {r0:.2} ({regime})."),
            details: json!({ "r0": (r0 * 1000.0).round() / 1000.0, "regime": regime, "nodes": n, "unvalidated_edges": unvalidated_edges, "content_pep_blocks": content_pep_blocks, "pending_nonces_total": pending_nonces_total, "chain_fanout": chain_fanout }),
        })
    }
}

/// Plugin 3: EIP-7702 Delegate `initialize()` Front-Run Window Detector
pub struct InitRacePlugin;

impl DiagnosticPlugin for InitRacePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            name: "init-race".into(),
            language: "rust".into(),
            kind: "builtin-rust".into(),
            description: "Flags EIP-7702 code delegations exposed to unguarded initialize() front-running".into(),
        }
    }

    fn analyze(&self, req: &PluginRequest) -> Result<PluginFinding, String> {
        let mut vulnerable_actions = Vec::new();

        for act in &req.candidate_actions {
            let payload_json = serde_json::to_string(&act.payload).unwrap_or_default();
            let is_delegation = payload_json.contains("CodeDelegation")
                || act.payload.persistence == PersistenceClass::PersistentState;
            let has_atomic_init_guard = act.id.to_lowercase().contains("initwithsig")
                || act.id.to_lowercase().contains("entrypoint");
            if is_delegation && !act.is_clear_delegation && !has_atomic_init_guard {
                vulnerable_actions.push(json!({
                    "action_id": act.id,
                    "reason": "EIP-7702 delegation installs code without initcode or EntryPoint/initWithSig guard"
                }));
            }
        }

        if let Some(ref raw_hex) = req.raw_tx_hex {
            let lower = raw_hex.to_lowercase();
            // Selector 0x8129fc1c = initialize()
            if lower.contains("8129fc1c") {
                vulnerable_actions.push(json!({
                    "raw_tx_selector": "0x8129fc1c",
                    "reason": "Calldata invokes unparameterized initialize() susceptible to mempool front-running"
                }));
            }
        }

        let count = vulnerable_actions.len();
        Ok(PluginFinding {
            plugin_name: "init-race".into(),
            language: "rust".into(),
            advisory_only: true,
            severity: if count > 0 { "high" } else { "info" }.into(),
            score: if count > 0 { 0.85 } else { 0.0 },
            summary: if count == 0 {
                "No unguarded EIP-7702 initialize() front-run windows detected.".into()
            } else {
                format!("Detected {count} EIP-7702 delegation(s) exposed to post-delegation initialize() front-running.")
            },
            details: json!({ "findings": vulnerable_actions }),
        })
    }
}

/// Plugin 4: Game-Theoretic Shapley Criticality Attribution for Workflow PEPs
pub struct ShapleyBlastPlugin;

fn reaches_sink_without(
    g: &healer_graph::dual_cut::WorkflowGraph,
    active_peps: &BTreeSet<&str>,
) -> bool {
    let sinks: BTreeSet<&str> = g.sign_sinks.iter().map(String::as_str).collect();
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (u, v) in g.control_edges.iter().chain(&g.write_edges).chain(&g.read_edges) {
        adj.entry(u.as_str()).or_default().push(v.as_str());
    }
    let mut q: VecDeque<&str> = g.untrusted_callers.iter().map(String::as_str).collect();
    let mut seen: BTreeSet<&str> = q.iter().copied().collect();
    while let Some(cur) = q.pop_front() {
        if active_peps.contains(cur) {
            continue;
        }
        if sinks.contains(cur) {
            return true;
        }
        if let Some(nexts) = adj.get(cur) {
            for &nx in nexts {
                if seen.insert(nx) {
                    q.push_back(nx);
                }
            }
        }
    }
    false
}

impl DiagnosticPlugin for ShapleyBlastPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            name: "shapley-blast".into(),
            language: "rust".into(),
            kind: "builtin-rust".into(),
            description: "Computes exact Shapley criticality scores for PEPs in WorkflowGraph".into(),
        }
    }

    fn analyze(&self, req: &PluginRequest) -> Result<PluginFinding, String> {
        let Some(ref g) = req.graph else {
            return Ok(PluginFinding {
                plugin_name: "shapley-blast".into(),
                language: "rust".into(),
                advisory_only: true,
                severity: "info".into(),
                score: 0.0,
                summary: "No workflow graph supplied for Shapley PEP attribution.".into(),
                details: json!({ "shapley_scores": {} }),
            });
        };

        let peps: Vec<&str> = g.pep_gates.iter().take(12).map(String::as_str).collect();
        let m = peps.len();
        if m == 0 {
            return Ok(PluginFinding {
                plugin_name: "shapley-blast".into(),
                language: "rust".into(),
                advisory_only: true,
                severity: "high".into(),
                score: 1.0,
                summary: "Workflow has zero PEP gates; full blast radius is unmitigated.".into(),
                details: json!({ "shapley_scores": {} }),
            });
        }

        let fact = |k: usize| -> f64 { (1..=k).fold(1.0, |acc, x| acc * (x as f64)) };
        let total_fact = fact(m);
        let mut phi = vec![0.0f64; m];

        for mask in 0usize..(1usize << m) {
            let s_size = mask.count_ones() as usize;
            let mut s_set: BTreeSet<&str> = BTreeSet::new();
            for i in 0..m {
                if (mask & (1 << i)) != 0 {
                    s_set.insert(peps[i]);
                }
            }
            // Characteristic function v(S) = 1.0 if S blocks untrusted callers from all sinks, else 0.0
            let v_s = if reaches_sink_without(g, &s_set) { 0.0 } else { 1.0 };

            for i in 0..m {
                if (mask & (1 << i)) == 0 {
                    let mut s_with_i = s_set.clone();
                    s_with_i.insert(peps[i]);
                    let v_si = if reaches_sink_without(g, &s_with_i) { 0.0 } else { 1.0 };
                    let weight = (fact(s_size) * fact(m - s_size - 1)) / total_fact;
                    phi[i] += weight * (v_si - v_s);
                }
            }
        }

        let mut scores = BTreeMap::new();
        let mut max_phi = 0.0f64;
        for (i, &pep) in peps.iter().enumerate() {
            let val = (phi[i] * 1000.0).round() / 1000.0;
            max_phi = max_phi.max(val);
            scores.insert(pep.to_string(), val);
        }

        Ok(PluginFinding {
            plugin_name: "shapley-blast".into(),
            language: "rust".into(),
            advisory_only: true,
            severity: if max_phi >= 0.5 { "medium" } else { "info" }.into(),
            score: max_phi,
            summary: format!("Computed exact Shapley criticality across {m} PEP gate(s) (max concentration = {max_phi:.3})."),
            details: json!({ "shapley_scores": scores }),
        })
    }
}
