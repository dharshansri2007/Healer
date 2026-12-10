use healer_ir::{artifact::*, codec::*, lattice::*};

// Kills Claude's lattice_contractcall_hides_token_approve PoC:
// A narrowed ContractCall ceiling (specific selector) MUST reject both TokenApprove
// and wildcard-selector ContractCall.
#[test]
fn kills_contract_call_hiding_token_approve() {
    let narrow_ceiling = AuthLattice::evm_only([EvmCap::ContractCall {
        target: Some("0xRouter".into()),
        selector: Some("0x38ed1739".into()), // swapExactTokensForTokens only
    }]);

    let approve = AuthLattice::evm_only([EvmCap::TokenApprove {
        token: Some("0xUSDC".into()),
        spender: Some("0xAttacker".into()),
        max_amount: None,
    }]);
    let wildcard_call = AuthLattice::evm_only([EvmCap::ContractCall {
        target: Some("0xRouter".into()),
        selector: None,
    }]);

    assert!(!approve.leq(&narrow_ceiling));
    assert!(!wildcard_call.leq(&narrow_ceiling));
}

// Kills Claude's lattice_cannot_express_kms_sign_implies_evm_authority PoC
#[test]
fn kills_kms_sign_cross_domain_blindspot() {
    let bindings = vec![KeyBinding {
        key_arn: "arn:aws:kms:ap-south-1:999:key/ca-and-evm".into(),
        may_sign: AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: None,
            max_wei: None,
        }]),
    }];
    let kms_only = AuthLattice::cloud_only([CloudCap::KmsSign {
        key_arn: Some("arn:aws:kms:ap-south-1:999:key/ca-and-evm".into()),
    }]);
    let restricted_evm = AuthLattice::evm_only([EvmCap::NativeTransfer {
        to: Some("0xTreasury".into()),
        max_wei: Some(1000),
    }]);

    assert!(!kms_only.resolve_implications(&bindings).leq(&restricted_evm));
}

// Verifies refinement catches policy under-approximation while allowing safe narrowing
#[test]
fn refinement_distinguishes_safe_narrowing_from_escalation() {
    struct FixedDecoder(SignableArtifact);
    impl ArtifactDecoder for FixedDecoder {
        fn name(&self) -> &'static str {
            "fixed"
        }
        fn decode(&self, _raw: &[u8]) -> Result<SignableArtifact, String> {
            Ok(self.0.clone())
        }
    }

    let make = |max_wei: Option<u128>| SignableArtifact {
        artifact_id: "id".into(),
        issuer_key_id: "k".into(),
        granted_authority: AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: Some("0xVault".into()),
            max_wei,
        }]),
        persistence: PersistenceClass::SingleUseBearer { nonce: Some(1) },
        replay_scope: ReplayScope::Scoped("1".into()),
        revocation: RevocationMechanism::NonceSweep,
        revocation_authority: Some("k".into()),
    };

    // Safe refinement: policy permits up to 1000, signer/verifier execute 500
    let p_wide = FixedDecoder(make(Some(1000)));
    let s_narrow = FixedDecoder(make(Some(500)));
    let v_narrow = FixedDecoder(make(Some(500)));
    let ok = verify_three_view_refinement(b"x", &p_wide, &s_narrow, &v_narrow, false);
    assert!(ok.is_safe());
    assert!(matches!(ok, EquivalenceVerdict::SafeRefinement { .. }));

    // Critical escalation: policy thinks max is 500, signer/verifier execute unbounded
    let p_narrow = FixedDecoder(make(Some(500)));
    let s_unbounded = FixedDecoder(make(None));
    let v_unbounded = FixedDecoder(make(None));
    let bad = verify_three_view_refinement(b"x", &p_narrow, &s_unbounded, &v_unbounded, false);
    assert!(!bad.is_safe());
    assert!(matches!(
        bad,
        EquivalenceVerdict::PolicyUnderApproximation { .. }
    ));
}
