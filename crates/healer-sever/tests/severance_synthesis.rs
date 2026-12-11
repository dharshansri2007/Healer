use healer_ir::{
    artifact::{DecodedPayload, PersistenceClass, ReplayScope, RevocationMechanism, ZERO_ADDRESS},
    lattice::{AuthLattice, EvmCap},
};
use healer_prover::bmc::{synthesize_attack_witness, BmcPolicy, BmcVerdict, CandidateAction};
use healer_sever::synth::{synthesize_and_verify_severance, SeveranceContext};
use std::collections::BTreeMap;

#[test]
fn synthesizes_atomic_7702_nonce_window_burn_and_proves_post_severance_unsat() {
    let attack = CandidateAction {
        id: "wildcard-sweeper-7-8-9".into(),
        account: Some("0x1111111111111111111111111111111111111111".into()),
        pending_nonces: vec![7, 8, 9],
        is_clear_delegation: false,
        payload: DecodedPayload {
            granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation {
                delegate: Some("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into()),
                chain_id: None,
            }]),
            persistence: PersistenceClass::PersistentState,
            replay_scope: ReplayScope::CrossDomainWildcard,
            revocation: RevocationMechanism::ClearDelegation {
                target_address: ZERO_ADDRESS.into(),
            },
        },
    };
    let policy = BmcPolicy {
        max_cumulative_wei: 1_000_000,
        forbid_persistent_delegation: true,
        max_steps: 2,
    };

    let witness = match synthesize_attack_witness(&[attack.clone()], &policy).unwrap() {
        BmcVerdict::WitnessFound(w) => w,
        other => panic!("expected WitnessFound, got {other:?}"),
    };

    let ctx = SeveranceContext {
        victim_eoa: "0x1111111111111111111111111111111111111111".into(),
        sponsor_eoa: Some("0x2222222222222222222222222222222222222222".into()),
        victim_nonces: BTreeMap::from([(1, 7), (10, 7)]),
        relayer_nonces: BTreeMap::from([(1, 0), (10, 0)]),
        active_chain_ids: vec![1, 10],
        max_priority_fee_wei: 2_000_000_000,
        max_fee_wei: 40_000_000_000,
    };

    let bundle =
        synthesize_and_verify_severance(&witness.severance_plan, &[attack], &policy, &ctx).unwrap();

    // Expect 2 atomic 0x04 txs (Chain 1 and Chain 10), each burning nonces [7, 8, 9] in ONE tx
    assert_eq!(bundle.transactions.len(), 2);
    for tx in &bundle.transactions {
        assert_eq!(tx.tx_type, "0x04");
        assert_eq!(tx.burned_nonces, vec![7, 8, 9]);
        assert_eq!(tx.auth_preimages_hex.len(), 3);
        assert!(tx.round_trip_verified);
    }
    assert!(bundle.post_severance_z3_safe);
    assert_eq!(bundle.residual_actions_checked, 0);
}
