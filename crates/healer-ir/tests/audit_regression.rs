use healer_ir::{artifact::*, codec::*, lattice::*};
use std::collections::BTreeSet;

fn nt(to: Option<&str>, max: Option<u128>) -> EvmCap {
    EvmCap::NativeTransfer {
        to: to.map(String::from),
        max_wei: max,
    }
}

struct Fixed(DecodedPayload);
impl ArtifactDecoder for Fixed {
    fn name(&self) -> &'static str {
        "fixed"
    }
    fn decode(&self, _: &[u8]) -> Result<DecodedPayload, String> {
        Ok(self.0.clone())
    }
}

// Kills v2 I1: resolve_implications is order-independent fixpoint
#[test]
fn kills_i1_order_dependent_key_bindings() {
    let (a, b) = ("arn:key/A".to_string(), "arn:key/B".to_string());
    let bind_a = KeyBinding {
        key_arn: a.clone(),
        may_sign: AuthLattice::cloud_only([CloudCap::KmsSign {
            key_arn: Some(b.clone()),
        }]),
    };
    let bind_b = KeyBinding {
        key_arn: b.clone(),
        may_sign: AuthLattice::evm_only([nt(None, None)]),
    };
    let holder = AuthLattice::cloud_only([CloudCap::KmsSign { key_arn: Some(a) }]);
    let ceiling = AuthLattice::cloud_only([CloudCap::KmsSign { key_arn: None }]);

    assert!(!holder
        .resolve_implications(&[bind_a.clone(), bind_b.clone()])
        .leq(&ceiling));
    assert!(!holder
        .resolve_implications(&[bind_b, bind_a])
        .leq(&ceiling));
}

// Kills v2 I2: true GLB meet and canonical equality (antisymmetry)
#[test]
fn kills_i2_meet_glb_and_antisymmetry() {
    let a = AuthLattice::evm_only([nt(None, Some(100))]);
    let b = AuthLattice::evm_only([nt(Some("0xV"), None)]);
    let c = AuthLattice::evm_only([nt(Some("0xV"), Some(100))]);
    let m = a.meet(&b);
    assert!(c.leq(&m) && m.leq(&c) && m == c);

    let x = AuthLattice::evm_only([nt(Some("0xV"), Some(100))]);
    let y = AuthLattice::evm_only([nt(Some("0xV"), Some(100)), nt(Some("0xV"), Some(50))]);
    assert!(x.leq(&y) && y.leq(&x) && x == y);
}

// Kills v2 I4: strict zero-address, domain-matching, non-empty & non-untrusted authority
#[test]
fn kills_i4_shallow_revocation_soundness() {
    let untrusted = BTreeSet::from(["attacker-key".to_string()]);
    let base = SignableArtifact {
        artifact_id: "a".into(),
        issuer_key_id: "k".into(),
        granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation {
            delegate: Some("0xSweeper".into()),
            chain_id: Some("0".into()),
        }]),
        persistence: PersistenceClass::PersistentState,
        replay_scope: ReplayScope::CrossDomainWildcard,
        revocation: RevocationMechanism::ClearDelegation {
            target_address: "0xAttackerSweeper2".into(),
        },
        revocation_authority: Some("attacker-key".into()),
    };
    assert!(!base.revocation_is_sound_against(&untrusted, &[]));

    let mismatch = SignableArtifact {
        revocation: RevocationMechanism::CrlOrOcsp,
        revocation_authority: Some("defender".into()),
        ..base.clone()
    };
    assert!(!mismatch.revocation_is_sound_against(&untrusted, &[]));

    let empty_auth = SignableArtifact {
        revocation: RevocationMechanism::ClearDelegation {
            target_address: ZERO_ADDRESS.into(),
        },
        revocation_authority: Some(String::new()),
        ..base
    };
    assert!(!empty_auth.revocation_is_sound_against(&untrusted, &[]));
}

// Kills v2 I5 & I6: persistence refinement, canonical semantic eq, and revocation check
#[test]
fn kills_i5_and_i6_three_view_refinement_and_revocation() {
    let auth = AuthLattice::evm_only([nt(Some("0xV"), Some(100))]);
    let p = Fixed(DecodedPayload {
        granted_authority: auth.clone(),
        persistence: PersistenceClass::BearerWindow {
            valid_until_epoch: None,
            replayable_nonces: 5,
        },
        replay_scope: ReplayScope::Scoped("1".into()),
        revocation: RevocationMechanism::NonceSweep,
    });
    let sv = Fixed(DecodedPayload {
        granted_authority: auth.clone(),
        persistence: PersistenceClass::AtomicImmediate,
        replay_scope: ReplayScope::Scoped("1".into()),
        revocation: RevocationMechanism::NonceSweep,
    });
    let v = verify_three_view_refinement(b"x", &p, &sv, &sv, false);
    assert!(v.is_safe());
    assert!(matches!(v, EquivalenceVerdict::SafeRefinement { .. }));

    // Redundant narrower cap must NOT cause SignerVerifierDivergence
    let redundant = AuthLattice::evm_only([nt(Some("0xV"), Some(100)), nt(Some("0xV"), Some(50))]);
    let s1 = Fixed(DecodedPayload {
        granted_authority: auth.clone(),
        persistence: PersistenceClass::AtomicImmediate,
        replay_scope: ReplayScope::Scoped("1".into()),
        revocation: RevocationMechanism::None,
    });
    let v1 = Fixed(DecodedPayload {
        granted_authority: redundant,
        persistence: PersistenceClass::AtomicImmediate,
        replay_scope: ReplayScope::Scoped("1".into()),
        revocation: RevocationMechanism::None,
    });
    assert!(matches!(
        verify_three_view_refinement(b"x", &s1, &s1, &v1, false),
        EquivalenceVerdict::Equivalent(_)
    ));

    // Disagreement on revocation MUST be flagged (I6)
    let p_rev = Fixed(DecodedPayload {
        granted_authority: auth.clone(),
        persistence: PersistenceClass::SingleUseBearer { nonce: Some(1) },
        replay_scope: ReplayScope::Scoped("1".into()),
        revocation: RevocationMechanism::NonceSweep,
    });
    let sv_no_rev = Fixed(DecodedPayload {
        granted_authority: auth,
        persistence: PersistenceClass::SingleUseBearer { nonce: Some(1) },
        replay_scope: ReplayScope::Scoped("1".into()),
        revocation: RevocationMechanism::None,
    });
    let bad = verify_three_view_refinement(b"x", &p_rev, &sv_no_rev, &sv_no_rev, false);
    assert!(!bad.is_safe());
    assert!(matches!(
        bad,
        EquivalenceVerdict::PolicyUnderApproximation { .. }
    ));
}

#[test]
fn kills_v4_poc3_opaque_policy_and_atomic_refinement() {
    use healer_ir::{artifact::*, codec::*, lattice::*};

    struct Dec(DecodedPayload);
    impl ArtifactDecoder for Dec {
        fn name(&self) -> &'static str { "d" }
        fn decode(&self, _: &[u8]) -> Result<DecodedPayload, String> { Ok(self.0.clone()) }
    }

    let opaque_policy = Dec(DecodedPayload {
        granted_authority: AuthLattice::opaque_top(),
        persistence: PersistenceClass::PersistentState,
        replay_scope: ReplayScope::CrossDomainWildcard,
        revocation: RevocationMechanism::None,
    });
    let attacker_drain = Dec(DecodedPayload {
        granted_authority: AuthLattice::evm_only([EvmCap::NativeTransfer { to: Some("0xDead".into()), max_wei: None }]),
        persistence: PersistenceClass::PersistentState,
        replay_scope: ReplayScope::CrossDomainWildcard,
        revocation: RevocationMechanism::None,
    });
    assert!(!verify_three_view_refinement(b"x", &opaque_policy, &attacker_drain, &attacker_drain, false).is_safe());

    let p_bearer = Dec(DecodedPayload {
        granted_authority: AuthLattice::bottom(),
        persistence: PersistenceClass::BearerWindow { valid_until_epoch: None, replayable_nonces: 2 },
        replay_scope: ReplayScope::Scoped("1".into()),
        revocation: RevocationMechanism::NonceSweep,
    });
    let sv_atomic = Dec(DecodedPayload {
        granted_authority: AuthLattice::bottom(),
        persistence: PersistenceClass::AtomicImmediate,
        replay_scope: ReplayScope::Scoped("1".into()),
        revocation: RevocationMechanism::None,
    });
    assert!(verify_three_view_refinement(b"x", &p_bearer, &sv_atomic, &sv_atomic, false).is_safe());
}
