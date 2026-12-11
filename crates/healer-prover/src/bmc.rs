pub const MAX_BMC_STEPS: usize = 32;
use healer_graph::dual_cut::{evaluate_dual_cut, DualCutReport, GraphError, SinkArtifact, WorkflowGraph};
use healer_ir::{
    artifact::{DecodedPayload, PersistenceClass, ReplayScope, RevocationMechanism, ZERO_ADDRESS},
    lattice::{AuthorityLattice, CapSet, EvmCap},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use z3::{
    ast::{Bool, Int},
    SatResult, Solver,
};

#[derive(Debug, Error)]
pub enum ProverError {
    #[error("graph verification error: {0}")]
    Graph(#[from] GraphError),
    #[error("max_steps must be >= 1")]
    ZeroSteps,
    #[error("max_steps ({requested}) exceeds MAX_BMC_STEPS ({max})")]
    StepBoundExceeded { requested: usize, max: usize },
    #[error("Z3 solver returned Unknown")]
    SolverUnknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateAction {
    pub id: String,
    pub payload: DecodedPayload,
    #[serde(default)]
    pub is_clear_delegation: bool,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub pending_nonces: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BmcPolicy {
    pub max_cumulative_wei: u128,
    pub forbid_persistent_delegation: bool,
    pub max_steps: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessStep {
    pub step: usize,
    pub action_id: String,
    pub step_wei: u128,
    pub cumulative_wei: u128,
    pub delegation_active_after: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeveranceAction {
    ClearEip7702Delegation {
        target_address: String,
        scope: String,
    },
    SweepPendingNonce {
        nonce: u64,
        scope: String,
    },
    RevokeTokenApproval {
        token: String,
        spender: String,
        scope: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackWitness {
    pub violated_invariant: String,
    pub steps: Vec<WitnessStep>,
    pub total_wei: u128,
    pub severance_plan: Vec<SeveranceAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BmcVerdict {
    SafeUpToBound { max_steps: usize },
    NoCoverage,
    WitnessFound(AttackWitness),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullVerificationReport {
    pub graph_report: DualCutReport,
    pub bmc_verdict: BmcVerdict,
}

struct ActionProfile {
    wei_cost: u128,
    unbounded_spend: bool,
    sets_delegation: bool,
    clears_delegation: bool,
    is_cross_chain_wildcard: bool,
    single_use_nonce: Option<u64>,
    bearer_window_limit: Option<u64>,
    is_persistent_tx: bool,
    scope_label: String,
    scope_idx: Option<usize>,
    account_label: String,
    pending_nonces: Vec<u64>,
    token_approvals: Vec<(String, String)>,
}

fn profile_action(action: &CandidateAction, scope_map: &BTreeMap<String, usize>) -> ActionProfile {
    let mut wei_cost = 0u128;
    let mut unbounded_spend = action.payload.granted_authority.is_unbounded();
    let mut sets_delegation = false;
    let mut token_approvals = Vec::new();

    match &action.payload.granted_authority.evm {
        CapSet::Top => {
            unbounded_spend = true;
            sets_delegation = true;
        }
        CapSet::Finite(caps) => {
            for cap in caps {
                match cap {
                    EvmCap::NativeTransfer { max_wei, .. } => match max_wei {
                        Some(w) => match wei_cost.checked_add(*w) {
                            Some(sum) => wei_cost = sum,
                            None => unbounded_spend = true,
                        },
                        None => unbounded_spend = true,
                    },
                    EvmCap::TokenApprove {
                        token,
                        spender,
                        max_amount,
                    } => {
                        if max_amount.is_none() {
                            unbounded_spend = true;
                        }
                        token_approvals.push((
                            token.clone().unwrap_or_else(|| "ANY_TOKEN".into()),
                            spender.clone().unwrap_or_else(|| "ANY_SPENDER".into()),
                        ));
                    }
                    EvmCap::CodeDelegation { .. } => {
                        sets_delegation = true;
                    }
                    _ => {}
                }
            }
        }
    }

    if action.payload.persistence == PersistenceClass::PersistentState
        && matches!(
            action.payload.revocation,
            RevocationMechanism::ClearDelegation { .. }
        )
    {
        sets_delegation = true;
    }

    let is_cross_chain_wildcard = matches!(
        action.payload.replay_scope,
        ReplayScope::CrossDomainWildcard
    );
    let (scope_label, scope_idx) = match &action.payload.replay_scope {
        ReplayScope::Scoped(s) => {
            let norm = s.to_ascii_lowercase();
            (s.clone(), scope_map.get(&norm).copied())
        }
        ReplayScope::CrossDomainWildcard => ("ALL_EVM_CHAINS (chain_id=0)".into(), None),
    };

    // Only trust is_clear_delegation when payload is a scoped pure clear (no delegation/spend authority)
    let clears_delegation = action.is_clear_delegation
        && !sets_delegation
        && !is_cross_chain_wildcard
        && action.payload.granted_authority.is_bottom();

    let (single_use_nonce, bearer_window_limit, is_persistent_tx) = match action.payload.persistence {
        PersistenceClass::SingleUseBearer { nonce } => (nonce, None, false),
        PersistenceClass::BearerWindow {
            replayable_nonces, ..
        } => {
            if replayable_nonces > 1 && wei_cost > 0 {
                match wei_cost.checked_mul(replayable_nonces as u128) {
                    Some(agg) => wei_cost = agg,
                    None => unbounded_spend = true,
                }
            }
            (None, Some(replayable_nonces), false)
        }
        PersistenceClass::PersistentState => (None, None, true),
        PersistenceClass::AtomicImmediate => (None, None, false),
    };

    ActionProfile {
        wei_cost,
        unbounded_spend,
        sets_delegation,
        clears_delegation,
        is_cross_chain_wildcard,
        single_use_nonce,
        bearer_window_limit,
        is_persistent_tx,
        scope_label,
        scope_idx,
        account_label: action.account.clone().unwrap_or_else(|| "default_eoa".into()),
        pending_nonces: action.pending_nonces.clone(),
        token_approvals,
    }
}

fn plan_severance(chosen_indices: &[usize], profiles: &[ActionProfile]) -> Vec<SeveranceAction> {
    let mut plan = Vec::new();
    let mut delegation_scopes: BTreeSet<String> = BTreeSet::new();
    let mut seen_nonces: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut seen_approvals: BTreeSet<(String, String, String)> = BTreeSet::new();

    for &idx in chosen_indices {
        let p = &profiles[idx];
        if p.sets_delegation {
            delegation_scopes.insert(p.scope_label.clone());
        } else if p.clears_delegation {
            delegation_scopes.remove(&p.scope_label);
        }
        if let Some(n) = p.single_use_nonce {
            seen_nonces.insert((n, p.scope_label.clone()));
        }
        for &pn in &p.pending_nonces {
            seen_nonces.insert((pn, p.scope_label.clone()));
        }
        for (tok, sp) in &p.token_approvals {
            seen_approvals.insert((tok.clone(), sp.clone(), p.scope_label.clone()));
        }
    }

    for scope in delegation_scopes {
        plan.push(SeveranceAction::ClearEip7702Delegation {
            target_address: ZERO_ADDRESS.to_string(),
            scope,
        });
    }
    for (nonce, scope) in seen_nonces {
        plan.push(SeveranceAction::SweepPendingNonce { nonce, scope });
    }
    for (token, spender, scope) in seen_approvals {
        plan.push(SeveranceAction::RevokeTokenApproval {
            token,
            spender,
            scope,
        });
    }
    plan
}

pub fn synthesize_attack_witness(
    actions: &[CandidateAction],
    policy: &BmcPolicy,
) -> Result<BmcVerdict, ProverError> {
    if policy.max_steps == 0 {
        return Err(ProverError::ZeroSteps);
    }
    if policy.max_steps > MAX_BMC_STEPS {
        return Err(ProverError::StepBoundExceeded {
            requested: policy.max_steps,
            max: MAX_BMC_STEPS,
        });
    }
    if actions.is_empty() {
        return Ok(BmcVerdict::NoCoverage);
    }

    let mut scope_map: BTreeMap<String, usize> = BTreeMap::new();
    for a in actions {
        if let ReplayScope::Scoped(s) = &a.payload.replay_scope {
            let norm = s.to_ascii_lowercase();
            let next_id = scope_map.len();
            scope_map.entry(norm).or_insert(next_id);
        }
    }
    let num_scopes = scope_map.len();
    let profiles: Vec<ActionProfile> = actions.iter().map(|a| profile_action(a, &scope_map)).collect();
    let n = actions.len();

    for k in 1..=policy.max_steps {
        let solver = Solver::new();

        let choices: Vec<Int> = (0..k).map(|t| Int::new_const(format!("choice_{t}"))).collect();
        let cum_wei: Vec<Int> = (0..=k).map(|t| Int::new_const(format!("cum_wei_{t}"))).collect();
        let deleg_active: Vec<Vec<Bool>> = (0..num_scopes)
            .map(|s| (0..=k).map(|t| Bool::new_const(format!("deleg_{s}_{t}"))).collect())
            .collect();
        let wildcard_exposed: Vec<Bool> = (0..=k)
            .map(|t| Bool::new_const(format!("wildcard_{t}")))
            .collect();
        let unbounded_hit: Vec<Bool> = (0..=k)
            .map(|t| Bool::new_const(format!("unbounded_{t}")))
            .collect();

        solver.assert(cum_wei[0].eq(Int::from_u64(0)));
        solver.assert(wildcard_exposed[0].not());
        solver.assert(unbounded_hit[0].not());
        for s in 0..num_scopes {
            solver.assert(deleg_active[s][0].not());
        }

        for t in 0..k {
            solver.assert(choices[t].ge(Int::from_u64(0)));
            solver.assert(choices[t].lt(Int::from_u64(n as u64)));

            for i in 0..n {
                let is_i = choices[t].eq(Int::from_u64(i as u64));
                let p = &profiles[i];

                let next_wei = &cum_wei[t] + &Int::from_u128(p.wei_cost);
                solver.assert(is_i.implies(cum_wei[t + 1].eq(&next_wei)));

                let next_unbounded = if p.unbounded_spend {
                    Bool::from_bool(true)
                } else {
                    unbounded_hit[t].clone()
                };
                solver.assert(is_i.implies(unbounded_hit[t + 1].eq(&next_unbounded)));

                let next_wildcard = if p.sets_delegation && p.is_cross_chain_wildcard {
                    Bool::from_bool(true)
                } else {
                    wildcard_exposed[t].clone()
                };
                solver.assert(is_i.implies(wildcard_exposed[t + 1].eq(&next_wildcard)));

                for s in 0..num_scopes {
                    let next_s = if p.sets_delegation && !p.is_cross_chain_wildcard && p.scope_idx == Some(s) {
                        Bool::from_bool(true)
                    } else if p.clears_delegation && p.scope_idx == Some(s) {
                        Bool::from_bool(false)
                    } else {
                        deleg_active[s][t].clone()
                    };
                    solver.assert(is_i.implies(deleg_active[s][t + 1].eq(&next_s)));
                }
            }
        }

        // Enforce single-use nonce uniqueness, PersistentState 0x04 at-most-once, and BearerWindow limits
        for i in 0..n {
            if let Some(ni) = profiles[i].single_use_nonce {
                for j in i..n {
                    if profiles[j].single_use_nonce == Some(ni)
                        && profiles[j].scope_label.eq_ignore_ascii_case(&profiles[i].scope_label)
                        && profiles[j].account_label.eq_ignore_ascii_case(&profiles[i].account_label)
                    {
                        for t1 in 0..k {
                            for t2 in (t1 + 1)..k {
                                let both = Bool::and(&[
                                    &choices[t1].eq(Int::from_u64(i as u64)),
                                    &choices[t2].eq(Int::from_u64(j as u64)),
                                ]);
                                solver.assert(both.not());
                                if i != j {
                                    let both_rev = Bool::and(&[
                                        &choices[t1].eq(Int::from_u64(j as u64)),
                                        &choices[t2].eq(Int::from_u64(i as u64)),
                                    ]);
                                    solver.assert(both_rev.not());
                                }
                            }
                        }
                    }
                }
            }
            if profiles[i].is_persistent_tx {
                for t1 in 0..k {
                    for t2 in (t1 + 1)..k {
                        let both = Bool::and(&[
                            &choices[t1].eq(Int::from_u64(i as u64)),
                            &choices[t2].eq(Int::from_u64(i as u64)),
                        ]);
                        solver.assert(both.not());
                    }
                }
            }
            if let Some(limit) = profiles[i].bearer_window_limit {
                let mut count = Int::from_u64(0);
                for t in 0..k {
                    let hit = choices[t]
                        .eq(Int::from_u64(i as u64))
                        .ite(&Int::from_u64(1), &Int::from_u64(0));
                    count = &count + &hit;
                }
                solver.assert(count.le(Int::from_u64(limit)));
            }
        }

        let budget = Int::from_u128(policy.max_cumulative_wei);
        let spend_breach = Bool::or(&[&cum_wei[k].gt(&budget), &unbounded_hit[k]]);
        let mut deleg_k_refs: Vec<&Bool> = deleg_active.iter().map(|v| &v[k]).collect();
        deleg_k_refs.push(&wildcard_exposed[k]);
        let any_deleg_k = Bool::or(&deleg_k_refs);

        let bad_state = if policy.forbid_persistent_delegation {
            Bool::or(&[&spend_breach, &any_deleg_k])
        } else {
            spend_breach
        };
        solver.assert(&bad_state);

        match solver.check() {
            SatResult::Sat => {
                let model = solver.get_model().ok_or(ProverError::SolverUnknown)?;
                let mut chosen_indices = Vec::with_capacity(k);
                let mut steps = Vec::with_capacity(k);

                for t in 0..k {
                    let idx = model
                        .eval(&choices[t], true)
                        .and_then(|v| v.as_u64())
                        .ok_or(ProverError::SolverUnknown)? as usize;
                    let cw = model
                        .eval(&cum_wei[t + 1], true)
                        .and_then(|v| v.as_u128())
                        .unwrap_or(u128::MAX);
                    let w_exp = model
                        .eval(&wildcard_exposed[t + 1], true)
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let any_s = (0..num_scopes).any(|s| {
                        model
                            .eval(&deleg_active[s][t + 1], true)
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                    });

                    chosen_indices.push(idx);
                    steps.push(WitnessStep {
                        step: t + 1,
                        action_id: actions[idx].id.clone(),
                        step_wei: profiles[idx].wei_cost,
                        cumulative_wei: cw,
                        delegation_active_after: w_exp || any_s,
                    });
                }

                let total_wei = steps.last().map(|s| s.cumulative_wei).unwrap_or(0);
                let final_deleg = steps.last().is_some_and(|s| s.delegation_active_after);
                let unbounded_final = model
                    .eval(&unbounded_hit[k], true)
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let violated_invariant = if final_deleg && policy.forbid_persistent_delegation {
                    "persistent EIP-7702 delegation survived trace without complete severance".into()
                } else if unbounded_final {
                    "unbounded spend or unlimited ERC-20 TokenApprove violated budget ceiling".into()
                } else {
                    format!(
                        "cumulative spend ({total_wei} wei) exceeded multi-step budget ({} wei)",
                        policy.max_cumulative_wei
                    )
                };

                let severance_plan = plan_severance(&chosen_indices, &profiles);
                return Ok(BmcVerdict::WitnessFound(AttackWitness {
                    violated_invariant,
                    steps,
                    total_wei,
                    severance_plan,
                }));
            }
            SatResult::Unsat => continue,
            SatResult::Unknown => return Err(ProverError::SolverUnknown),
        }
    }

    Ok(BmcVerdict::SafeUpToBound {
        max_steps: policy.max_steps,
    })
}

pub fn verify_workflow_end_to_end(
    graph: &WorkflowGraph,
    sink_artifacts: &[SinkArtifact],
    candidate_actions: &[CandidateAction],
    bmc_policy: &BmcPolicy,
) -> Result<FullVerificationReport, ProverError> {
    let graph_report = evaluate_dual_cut(graph, sink_artifacts)?;
    // Expand cross-domain key bindings onto every candidate action before Z3 BMC
    let expanded_actions: Vec<CandidateAction> = candidate_actions
        .iter()
        .map(|a| {
            let mut cloned = a.clone();
            cloned.payload.granted_authority = a
                .payload
                .granted_authority
                .resolve_implications(&graph.key_bindings);
            cloned
        })
        .collect();
    let bmc_verdict = synthesize_attack_witness(&expanded_actions, bmc_policy)?;
    Ok(FullVerificationReport {
        graph_report,
        bmc_verdict,
    })
}
