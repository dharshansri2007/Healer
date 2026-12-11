use crate::{
    artifact::{DecodedPayload, PersistenceClass, RevocationMechanism},
    lattice::AuthorityLattice,
};

pub trait ArtifactDecoder {
    fn name(&self) -> &'static str;
    fn decode(&self, raw: &[u8]) -> Result<DecodedPayload, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EquivalenceVerdict {
    Equivalent(DecodedPayload),
    SafeRefinement {
        policy: DecodedPayload,
        effective: DecodedPayload,
    },
    RejectedByAll,
    OpaqueEscalation,
    AcceptanceMismatch {
        policy_ok: bool,
        signer_ok: bool,
        verifier_ok: bool,
    },
    PolicyUnderApproximation {
        policy: DecodedPayload,
        signer: DecodedPayload,
        verifier: DecodedPayload,
    },
    SignerVerifierDivergence {
        signer: DecodedPayload,
        verifier: DecodedPayload,
    },
}

impl EquivalenceVerdict {
    pub fn is_safe(&self) -> bool {
        matches!(
            self,
            EquivalenceVerdict::Equivalent(_)
                | EquivalenceVerdict::SafeRefinement { .. }
                | EquivalenceVerdict::RejectedByAll
        )
    }
}

fn revocation_eq(a: &RevocationMechanism, b: &RevocationMechanism) -> bool {
    match (a, b) {
        (
            RevocationMechanism::ClearDelegation { target_address: x },
            RevocationMechanism::ClearDelegation { target_address: y },
        ) => x.eq_ignore_ascii_case(y),
        _ => a == b,
    }
}

pub fn verify_three_view_refinement(
    raw: &[u8],
    policy: &dyn ArtifactDecoder,
    signer: &dyn ArtifactDecoder,
    verifier: &dyn ArtifactDecoder,
    opaque_signer_fallback: bool,
) -> EquivalenceVerdict {
    let p = policy.decode(raw);
    let s = signer.decode(raw);
    let v = verifier.decode(raw);

    match (p, s, v) {
        (Ok(pa), Ok(sa), Ok(va)) => {
            let pn = pa.canonicalize();
            let sn = sa.canonicalize();
            let vn = va.canonicalize();

            if pn.granted_authority.is_unbounded() {
                return EquivalenceVerdict::PolicyUnderApproximation {
                    policy: pn,
                    signer: sn,
                    verifier: vn,
                };
            }

            if !sn.semantically_eq(&vn) {
                return EquivalenceVerdict::SignerVerifierDivergence {
                    signer: sn,
                    verifier: vn,
                };
            }

            if pn.semantically_eq(&vn) {
                return EquivalenceVerdict::Equivalent(vn);
            }

            let authority_ok = vn.granted_authority.leq(&pn.granted_authority);
            let persistence_ok = vn.persistence.leq(&pn.persistence);
            let scope_ok = vn.replay_scope.leq(&pn.replay_scope);
            let revocation_ok = matches!(vn.persistence, PersistenceClass::AtomicImmediate)
                || revocation_eq(&vn.revocation, &pn.revocation);

            if authority_ok && persistence_ok && scope_ok && revocation_ok {
                EquivalenceVerdict::SafeRefinement {
                    policy: pn,
                    effective: vn,
                }
            } else {
                EquivalenceVerdict::PolicyUnderApproximation {
                    policy: pn,
                    signer: sn,
                    verifier: vn,
                }
            }
        }
        (Err(_), Err(_), Err(_)) => {
            if opaque_signer_fallback {
                EquivalenceVerdict::OpaqueEscalation
            } else {
                EquivalenceVerdict::RejectedByAll
            }
        }
        (pr, sr, vr) => EquivalenceVerdict::AcceptanceMismatch {
            policy_ok: pr.is_ok(),
            signer_ok: sr.is_ok(),
            verifier_ok: vr.is_ok(),
        },
    }
}
