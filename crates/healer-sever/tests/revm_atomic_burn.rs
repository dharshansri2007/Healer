use healer_ir::{
    artifact::{DecodedPayload, PersistenceClass, ReplayScope, RevocationMechanism, ZERO_ADDRESS},
    lattice::{AuthLattice, EvmCap},
};
use healer_prover::bmc::{synthesize_attack_witness, BmcPolicy, BmcVerdict, CandidateAction};
use healer_sever::{
    evm_sim::prove_atomic_7702_burn_in_revm,
    synth::{synthesize_and_verify_severance, SeveranceContext},
};
use revm::primitives::Address;
use std::collections::BTreeMap;

#[test]
fn revm_proves_single_atomic_0x04_burn_neutralizes_presigned_window() {
    let victim = Address::repeat_byte(0x11);
    let sponsor = Address::repeat_byte(0x22);
    let attacker_relayer = Address::repeat_byte(0x33);
    let malicious_delegate = Address::repeat_byte(0xde);

    // 1. Synthesize Z3 severance bundle for attacker holding pre-signed nonces [7, 8, 9]
    let attack = CandidateAction {
        id: "wildcard-sweeper-7-8-9".into(),
        account: Some(format!("{victim:#x}")),
        pending_nonces: vec![7, 8, 9],
        is_clear_delegation: false,
        payload: DecodedPayload {
            granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation {
                delegate: Some(format!("{malicious_delegate:#x}")),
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
        victim_eoa: format!("{victim:#x}"),
        sponsor_eoa: Some(format!("{sponsor:#x}")),
        victim_nonces: BTreeMap::from([(1, 7)]),
        relayer_nonces: BTreeMap::from([(1, 0)]),
        active_chain_ids: vec![1],
        max_priority_fee_wei: 1_000_000_000,
        max_fee_wei: 2_000_000_000,
    };
    let bundle =
        synthesize_and_verify_severance(&witness.severance_plan, &[attack], &policy, &ctx).unwrap();
    let burned = &bundle.transactions[0].burned_nonces;
    assert_eq!(burned, &[7, 8, 9]);

    // 2. Execute defender's single atomic 0x04 burn [7, 8, 9] in revm, then attacker's replay [7, 8, 9]
    let proof = prove_atomic_7702_burn_in_revm(
        1,
        victim,
        sponsor,
        attacker_relayer,
        malicious_delegate,
        7,
        burned,
        &[7, 8, 9],
    )
    .unwrap();
    assert_eq!(proof.victim_nonce_after_burn, 10);
    assert_eq!(proof.victim_delegation_after_burn, None);
    assert_eq!(proof.victim_nonce_after_attacker_replay, 10);
    assert_eq!(proof.victim_delegation_after_attacker_replay, None);
    assert!(proof.attacker_neutralized);

    // 3. Negative control: if defender only cleared nonce [7], attacker's pre-signed nonce 8/9 RE-DELEGATES!
    let naive_proof = prove_atomic_7702_burn_in_revm(
        1,
        victim,
        sponsor,
        attacker_relayer,
        malicious_delegate,
        7,
        &[7],
        &[7, 8, 9],
    )
    .unwrap();
    assert_eq!(naive_proof.victim_nonce_after_burn, 8);
    assert!(!naive_proof.attacker_neutralized);
    assert!(naive_proof.victim_delegation_after_attacker_replay.is_some());
}

#[test]
fn w2_h3_measures_atomic_7702_burn_gas_curve_up_to_100_tuples() {
    let victim = Address::repeat_byte(0x11);
    let sponsor = Address::repeat_byte(0x22);
    let attacker_relayer = Address::repeat_byte(0x33);
    let malicious_delegate = Address::repeat_byte(0xde);

    let mut prev_gas = 0u64;
    for batch_len in [1usize, 5, 10, 25, 50, 100] {
        let nonces: Vec<u64> = (7..(7 + batch_len as u64)).collect();
        let proof = prove_atomic_7702_burn_in_revm(
            1,
            victim,
            sponsor,
            attacker_relayer,
            malicious_delegate,
            7,
            &nonces,
            &nonces,
        )
        .unwrap();
        println!(
            "W2-H3 batch_len={batch_len:3} | gas_used={:7} | per_tuple~={:5} | neutralized={}",
            proof.gas_used_by_burn,
            proof.gas_used_by_burn / (batch_len as u64),
            proof.attacker_neutralized
        );
        assert!(proof.attacker_neutralized);
        assert!(proof.gas_used_by_burn > prev_gas);
        prev_gas = proof.gas_used_by_burn;
    }
}
