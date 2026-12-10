use healer_graph::dual_cut::{DualCutVerdict, SinkArtifact, WorkflowGraph};
use healer_ir::{
    artifact::{SignableArtifact, ZERO_ADDRESS},
    codec::{verify_three_view_refinement, ArtifactDecoder, EquivalenceVerdict},
    lattice::{AuthLattice, EvmCap},
};
use healer_prover::{
    bmc::{
        synthesize_attack_witness, verify_workflow_end_to_end, BmcPolicy, BmcVerdict,
        CandidateAction, SeveranceAction,
    },
    evm_codec::{encode_rlp, rlp_u64, NaiveLegacyPolicyDecoder, RlpItem, StrictEvmTxDecoder},
};
use std::collections::{BTreeMap, BTreeSet};

fn addr(byte: u8) -> RlpItem {
    RlpItem::Bytes(vec![byte; 20])
}

fn build_eip1559_transfer(chain_id: u64, nonce: u64, value_wei: u64) -> Vec<u8> {
    let tx = RlpItem::List(vec![
        rlp_u64(chain_id),
        rlp_u64(nonce),
        rlp_u64(1),
        rlp_u64(2),
        rlp_u64(21_000),
        addr(0x22),
        rlp_u64(value_wei),
        RlpItem::Bytes(Vec::new()),
        RlpItem::List(Vec::new()),
    ]);
    let mut raw = vec![0x02];
    raw.extend_from_slice(&encode_rlp(&tx));
    raw
}

fn build_eip7702_setcode(auth_chain_id: u64, delegate_byte: u8, nonce: u64) -> Vec<u8> {
    let auth_tuple = RlpItem::List(vec![
        rlp_u64(auth_chain_id),
        addr(delegate_byte),
        rlp_u64(nonce),
    ]);
    let tx = RlpItem::List(vec![
        rlp_u64(1),
        rlp_u64(nonce),
        rlp_u64(1),
        rlp_u64(2),
        rlp_u64(100_000),
        addr(0x11),
        rlp_u64(0),
        RlpItem::Bytes(Vec::new()),
        RlpItem::List(Vec::new()),
        RlpItem::List(vec![auth_tuple]),
    ]);
    let mut raw = vec![0x04];
    raw.extend_from_slice(&encode_rlp(&tx));
    raw
}

#[test]
fn z3_catches_multi_tx_smurfing_and_enforces_nonce_uniqueness() {
    let tx1 = StrictEvmTxDecoder
        .decode(&build_eip1559_transfer(1, 10, 400))
        .unwrap();
    let tx2 = StrictEvmTxDecoder
        .decode(&build_eip1559_transfer(1, 11, 400))
        .unwrap();
    let tx3 = StrictEvmTxDecoder
        .decode(&build_eip1559_transfer(1, 12, 400))
        .unwrap();

    let policy = BmcPolicy {
        max_cumulative_wei: 1_000,
        forbid_persistent_delegation: true,
        max_steps: 4,
    };

    // With 3 distinct nonces (10, 11, 12), Z3 synthesizes a 3-step smurfing witness (1200 > 1000)
    let actions = vec![
        CandidateAction { id: "tx-n10".into(), payload: tx1.clone(), is_clear_delegation: false },
        CandidateAction { id: "tx-n11".into(), payload: tx2.clone(), is_clear_delegation: false },
        CandidateAction { id: "tx-n12".into(), payload: tx3, is_clear_delegation: false },
    ];
    let verdict = synthesize_attack_witness(&actions, &policy).unwrap();
    match verdict {
        BmcVerdict::WitnessFound(w) => {
            assert_eq!(w.steps.len(), 3);
            assert_eq!(w.total_wei, 1_200);
            assert_eq!(w.severance_plan.len(), 3);
        }
        other => panic!("expected smurfing witness, got {other:?}"),
    }

    // With only 2 distinct nonces (max 800 wei), Z3 MUST prove SafeUpToBound (no replay of same nonce!)
    let two_nonces = vec![
        CandidateAction { id: "tx-n10".into(), payload: tx1, is_clear_delegation: false },
        CandidateAction { id: "tx-n11".into(), payload: tx2, is_clear_delegation: false },
    ];
    assert_eq!(
        synthesize_attack_witness(&two_nonces, &policy).unwrap(),
        BmcVerdict::SafeUpToBound { max_steps: 4 }
    );
}

#[test]
fn end_to_end_eip7702_binary_differential_graph_and_z3_severance() {
    let raw_0x04 = build_eip7702_setcode(0, 0xde, 5);

    // 1. Layer 2 + Layer 4 binary Three-View differential catches naive policy engine
    let diff = verify_three_view_refinement(
        &raw_0x04,
        &NaiveLegacyPolicyDecoder,
        &StrictEvmTxDecoder,
        &StrictEvmTxDecoder,
        false,
    );
    assert!(matches!(
        diff,
        EquivalenceVerdict::PolicyUnderApproximation { .. }
    ));

    // 2. Decode real binary 0x04 payload into SA-IR and feed into Layer 3 Graph + Layer 4 Z3
    let decoded = StrictEvmTxDecoder.decode(&raw_0x04).unwrap();
    let mut sink_policies = BTreeMap::new();
    sink_policies.insert(
        "hsm_signer".into(),
        AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: None,
            max_wei: Some(500),
        }]),
    );
    let mut sink_artifact_classes = BTreeMap::new();
    sink_artifact_classes.insert(
        "hsm_signer".into(),
        BTreeSet::from(["eip7702_setcode".into()]),
    );

    let graph = WorkflowGraph {
        untrusted_callers: vec!["external_api".into()],
        pep_gates: vec!["policy_engine".into()],
        content_validating_peps: vec!["policy_engine".into()],
        sign_sinks: vec!["hsm_signer".into()],
        sink_policies,
        sink_artifact_classes,
        control_edges: vec![
            ("external_api".into(), "policy_engine".into()),
            ("policy_engine".into(), "hsm_signer".into()),
        ],
        ..Default::default()
    };

    let sink_artifact = SinkArtifact {
        sink: "hsm_signer".into(),
        artifact_class: "eip7702_setcode".into(),
        artifact: SignableArtifact {
            artifact_id: "tx-0x04-sweeper".into(),
            issuer_key_id: "hot-wallet-01".into(),
            granted_authority: decoded.granted_authority.clone(),
            persistence: decoded.persistence.clone(),
            replay_scope: decoded.replay_scope.clone(),
            revocation: decoded.revocation.clone(),
            revocation_authority: None,
        },
    };

    let report = verify_workflow_end_to_end(
        &graph,
        &[sink_artifact],
        &[CandidateAction {
            id: "eip7702-wildcard-sweeper".into(),
            payload: decoded,
            is_clear_delegation: false,
        }],
        &BmcPolicy {
            max_cumulative_wei: 1_000,
            forbid_persistent_delegation: true,
            max_steps: 2,
        },
    )
    .unwrap();

    assert_eq!(report.graph_report.verdict, DualCutVerdict::Violated);
    assert_eq!(report.graph_report.artifact_escalations.len(), 1);
    assert_eq!(report.graph_report.persistence_violations.len(), 1);

    match report.bmc_verdict {
        BmcVerdict::WitnessFound(w) => {
            assert_eq!(w.steps.len(), 1);
            assert!(w.steps[0].delegation_active_after);
            assert_eq!(
                w.severance_plan,
                vec![SeveranceAction::ClearEip7702Delegation {
                    target_address: ZERO_ADDRESS.to_string(),
                    scope: "ALL_EVM_CHAINS (chain_id=0)".into(),
                }]
            );
        }
        other => panic!("expected EIP-7702 persistence witness, got {other:?}"),
    }
}
