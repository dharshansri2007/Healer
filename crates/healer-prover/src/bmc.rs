use healer_graph::dual_cut::{evaluate_dual_cut, DualCutReport, GraphError, SinkArtifact, WorkflowGraph};
use healer_ir::{
    artifact::{DecodedPayload, PersistenceClass, ReplayScope, RevocationMechanism, ZERO_ADDRESS},
    lattice::{CapSet, EvmCap},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
    #[error("Z3 solver returned Unknown")]
    SolverUnknown,
}

/// Candidate action derived from a decoded binary transaction/artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateAction {
    pub id: String,
    pub payload: DecodedPayload,
    /// True if this action explicitly executes a defender ClearDelegation(0x000...000).
    #[serde(default)]
    pub is_clear_delegation: bool,
}

/// Multi-step security invariant checked by Z3 Bounded Model Checking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BmcPolicy {
    /// Maximum cumulative native Wei permitted across the entire k-step trace.
    pub max_cumulative_wei: u128,
    /// If true, ending the trace with an active persistent EIP-7702 delegation is a violation.
    pub forbid_persistent_delegation: bool,
    /// Maximum number of sequential steps to unroll.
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
    scope_label: String,
}

fn profile_action(action: &CandidateAction) -> ActionProfile {
    let mut wei_cost = 0u128;
    let mut unbounded_spend = action.payload.granted_authority.opaque;
    let mut sets_delegation = false;

    match &action.payload.granted_authority.evm {
        CapSet::Top => {
            unbounded_spend = true;
            sets_delegation = true;
        }
        CapSet::Finite(caps) => {
            for cap in caps {
                match cap {
                    EvmCap::NativeTransfer { max_wei, .. } => match max_wei {
                        Some(w) => wei_cost = wei_cost.saturating_add(*w),
                        None => unbounded_spend = true,
                    },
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
    let scope_label = match &action.payload.replay_scope {
        ReplayScope::Scoped(s) => s.clone(),
        ReplayScope::CrossDomainWildcard => "ALL_EVM_CHAINS (chain_id=0)".into(),
    };
    let single_use_nonce = match action.payload.persistence {
        PersistenceClass::SingleUseBearer { nonce } => nonce,
        _ => None,
    };

    ActionProfile {
        wei_cost,
        unbounded_spend,
        sets_delegation,
        clears_delegation: action.is_clear_delegation,
        is_cross_chain_wildcard,
        single_use_nonce,
        scope_label,
    }
}

/// Deterministic severance planner: emits the exact minimal remediation actions
/// required to neutralize all persistent delegations and pending bearer nonces in a witness.
fn plan_severance(
    chosen_indices: &[usize],
    actions: &[CandidateAction],
    profiles: &[ActionProfile],
) -> Vec<SeveranceAction> {
    let mut plan = Vec::new();
    let mut delegation_scopes: BTreeSet<String> = BTreeSet::new();
    let mut seen_nonces: BTreeSet<(u64, String)> = BTreeSet::new();

    for &idx in chosen_indices {
        let p = &profiles[idx];
        let _ = &actions[idx];
        if p.sets_delegation {
            delegation_scopes.insert(p.scope_label.clone());
        } else if p.clears_delegation {
            delegation_scopes.remove(&p.scope_label);
        }
        if let Some(n) = p.single_use_nonce {
            seen_nonces.insert((n, p.scope_label.clone()));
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

    plan
}

/// Uses Z3 Bounded Model Checking to synthesize a shortest multi-step attack witness
/// violating either the cumulative spend budget or the persistent delegation invariant.
pub fn synthesize_attack_witness(
    actions: &[CandidateAction],
    policy: &BmcPolicy,
) -> Result<BmcVerdict, ProverError> {
    if policy.max_steps == 0 {
        return Err(ProverError::ZeroSteps);
    }
    if actions.is_empty() {
        return Ok(BmcVerdict::SafeUpToBound {
            max_steps: policy.max_steps,
        });
    }

    let profiles: Vec<ActionProfile> = actions.iter().map(profile_action).collect();
    let n = actions.len();

    // Iterative deepening over trace length k = 1..=max_steps guarantees a shortest witness.
    for k in 1..=policy.max_steps {
        let solver = Solver::new();

        // choice[t] in 0..n selects which CandidateAction executes at step t
        let choices: Vec<Int> = (0..k)
            .map(|t| Int::new_const(format!("choice_{t}")))
            .collect();
        let cum_wei: Vec<Int> = (0..=k)
            .map(|t| Int::new_const(format!("cum_wei_{t}")))
            .collect();
        let deleg_active: Vec<Bool> = (0..=k)
            .map(|t| Bool::new_const(format!("deleg_active_{t}")))
            .collect();
        let wildcard_exposed: Vec<Bool> = (0..=k)
            .map(|t| Bool::new_const(format!("wildcard_exposed_{t}")))
            .collect();
        let unbounded_hit: Vec<Bool> = (0..=k)
            .map(|t| Bool::new_const(format!("unbounded_hit_{t}")))
            .collect();

        // Initial state at t = 0
        solver.assert(cum_wei[0].eq(Int::from_u64(0)));
        solver.assert(deleg_active[0].not());
        solver.assert(wildcard_exposed[0].not());
        solver.assert(unbounded_hit[0].not());

        for t in 0..k {
            solver.assert(choices[t].ge(Int::from_u64(0)));
            solver.assert(choices[t].lt(Int::from_u64(n as u64)));

            // Transition constraints for each candidate action i
            for i in 0..n {
                let is_i = choices[t].eq(Int::from_u64(i as u64));
                let p = &profiles[i];

                // Spend transition
                let step_cost = Int::from_u128(p.wei_cost);
                let next_wei = &cum_wei[t] + &step_cost;
                solver.assert(is_i.implies(cum_wei[t + 1].eq(&next_wei)));

                // Unbounded spend flag
                let next_unbounded = if p.unbounded_spend {
                    Bool::from_bool(true)
                } else {
                    unbounded_hit[t].clone()
                };
                solver.assert(is_i.implies(unbounded_hit[t + 1].eq(&next_unbounded)));

                // Delegation transition:
                // - Setting delegation activates persistent state (and wildcard if chain_id=0).
                // - Clearing delegation resets single-chain delegation, but cannot erase a wildcard
                //   that already exposed all other EVM chains.
                let next_deleg = if p.sets_delegation {
                    Bool::from_bool(true)
                } else if p.clears_delegation {
                    wildcard_exposed[t].clone()
                } else {
                    deleg_active[t].clone()
                };
                solver.assert(is_i.implies(deleg_active[t + 1].eq(&next_deleg)));

                let next_wildcard = if p.sets_delegation && p.is_cross_chain_wildcard {
                    Bool::from_bool(true)
                } else {
                    wildcard_exposed[t].clone()
                };
                solver.assert(is_i.implies(wildcard_exposed[t + 1].eq(&next_wildcard)));
            }
        }

        // Enforce EVM single-use nonce uniqueness: two steps cannot execute actions
        // sharing the same (nonce, scope) pair.
        for i in 0..n {
            if let Some(ni) = profiles[i].single_use_nonce {
                for j in i..n {
                    if profiles[j].single_use_nonce == Some(ni)
                        && profiles[j].scope_label == profiles[i].scope_label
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
        }

        // Bad-state goal at step k: cumulative spend exceeded OR unbounded spend OR persistent delegation survived
        let budget = Int::from_u128(policy.max_cumulative_wei);
        let spend_breach = Bool::or(&[&cum_wei[k].gt(&budget), &unbounded_hit[k]]);
        let bad_state = if policy.forbid_persistent_delegation {
            Bool::or(&[&spend_breach, &deleg_active[k]])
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
                    let da = model
                        .eval(&deleg_active[t + 1], true)
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);

                    chosen_indices.push(idx);
                    steps.push(WitnessStep {
                        step: t + 1,
                        action_id: actions[idx].id.clone(),
                        step_wei: profiles[idx].wei_cost,
                        cumulative_wei: cw,
                        delegation_active_after: da,
                    });
                }

                let total_wei = steps.last().map(|s| s.cumulative_wei).unwrap_or(0);
                let final_deleg = steps.last().is_some_and(|s| s.delegation_active_after);
                let violated_invariant = if final_deleg && policy.forbid_persistent_delegation {
                    "persistent EIP-7702 delegation survived trace without complete severance"
                        .into()
                } else {
                    format!(
                        "cumulative spend ({total_wei} wei) exceeded multi-step budget ({} wei)",
                        policy.max_cumulative_wei
                    )
                };

                let severance_plan = plan_severance(&chosen_indices, actions, &profiles);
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

/// Runs Layer 3 Dual-Cut graph verification followed by Layer 4 Z3 Bounded Model Checking.
pub fn verify_workflow_end_to_end(
    graph: &WorkflowGraph,
    sink_artifacts: &[SinkArtifact],
    candidate_actions: &[CandidateAction],
    bmc_policy: &BmcPolicy,
) -> Result<FullVerificationReport, ProverError> {
    let graph_report = evaluate_dual_cut(graph, sink_artifacts)?;
    let bmc_verdict = synthesize_attack_witness(candidate_actions, bmc_policy)?;
    Ok(FullVerificationReport {
        graph_report,
        bmc_verdict,
    })
}
