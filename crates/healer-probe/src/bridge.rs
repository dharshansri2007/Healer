use crate::cegis::CegisProbeReport;
use healer_graph::dual_cut::WorkflowGraph;
use healer_ir::{
    artifact::{DecodedPayload, PersistenceClass, ReplayScope, RevocationMechanism, ZERO_ADDRESS},
    lattice::{AuthLattice, EvmCap},
};
use healer_prover::bmc::CandidateAction;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeFeedbackSummary {
    pub pep_node_id: String,
    pub pep_stripped_from_content_validators: bool,
    pub injected_candidate_actions: usize,
}

/// Closes Bet 1 Step 5: replaces analyst-declared PEP trust with empirical `revm` evidence.
/// If `report` contains any `revm`-confirmed bypasses:
///   1) Strips `pep_node_id` from `graph.content_validating_peps` so Layer 3 Dual-Cut cannot trust it.
///   2) Converts each confirmed bypass into a concrete `CandidateAction` for Layer 4 Z3 BMC & Layer 5 Severance.
pub fn apply_probe_to_workflow(
    report: &CegisProbeReport,
    pep_node_id: &str,
    graph: &mut WorkflowGraph,
    candidate_actions: &mut Vec<CandidateAction>,
) -> ProbeFeedbackSummary {
    let mut pep_stripped = false;
    let mut injected = 0usize;

    if !report.confirmed_bypasses.is_empty() {
        let before = graph.content_validating_peps.len();
        graph.content_validating_peps.retain(|p| p != pep_node_id);
        pep_stripped = graph.content_validating_peps.len() < before;

        for (idx, bypass) in report.confirmed_bypasses.iter().enumerate() {
            let eff = &bypass.revm_effect;
            let mut caps = Vec::new();
            let mut persistence = PersistenceClass::SingleUseBearer { nonce: Some(idx as u64) };
            let mut revocation = RevocationMechanism::NonceSweep;
            let replay_scope = if bypass.feature_assignment[3] {
                ReplayScope::CrossDomainWildcard
            } else {
                ReplayScope::Scoped("1".into())
            };

            if let Some(ref delegate) = eff.delegation_installed {
                caps.push(EvmCap::CodeDelegation {
                    delegate: Some(delegate.clone()),
                    chain_id: if bypass.feature_assignment[3] {
                        None
                    } else {
                        Some("1".into())
                    },
                });
                persistence = PersistenceClass::PersistentState;
                revocation = RevocationMechanism::ClearDelegation {
                    target_address: ZERO_ADDRESS.into(),
                };
            }
            if let Some((ref spender, amt)) = eff.erc20_allowance_granted {
                caps.push(EvmCap::TokenApprove {
                    token: Some("0xa0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0".into()),
                    spender: Some(spender.clone()),
                    max_amount: if amt == u128::MAX { None } else { Some(amt) },
                });
            }
            if eff.contract_deployed {
                caps.push(EvmCap::ContractDeploy);
            }
            if eff.eth_drained_wei > 0 {
                caps.push(EvmCap::NativeTransfer {
                    to: None,
                    max_wei: Some(eff.eth_drained_wei),
                });
            }
            if caps.is_empty() {
                continue;
            }

            candidate_actions.push(CandidateAction {
                id: format!("probe-bypass-{idx}"),
                account: Some("0x1111111111111111111111111111111111111111".into()),
                pending_nonces: if persistence == PersistenceClass::PersistentState {
                    vec![0]
                } else {
                    vec![]
                },
                is_clear_delegation: false,
                payload: DecodedPayload {
                    granted_authority: AuthLattice::evm_only(caps),
                    persistence,
                    replay_scope,
                    revocation,
                },
            });
            injected += 1;
        }
    }

    ProbeFeedbackSummary {
        pep_node_id: pep_node_id.to_string(),
        pep_stripped_from_content_validators: pep_stripped,
        injected_candidate_actions: injected,
    }
}
