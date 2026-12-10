use crate::{artifact::DecodedPayload, lattice::AuthorityLattice};

/// Decoder interface returning ONLY wire-level semantics derivable from raw bytes.
pub trait ArtifactDecoder {
    fn name(&self) -> &'static str;
    fn decode(&self, raw: &[u8]) -> Result<DecodedPayload, String>;
}

/// Outcome of Three-View Refinement verification on identical raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EquivalenceVerdict {
    /// Policy, Signer, and Verifier agree semantically on authority, persistence, scope, and revocation.
    Equivalent(DecodedPayload),
    /// Signer and Verifier agree semantically, and are strictly within Policy's approved envelope.
    SafeRefinement {
        policy: DecodedPayload,
        effective: DecodedPayload,
    },
    /// All three views rejected the bytes AND the signer does not fall back to opaque signing.
    RejectedByAll,
    /// CRITICAL: All three views failed to parse, but signer falls back to raw opaque digest signing.
    OpaqueEscalation,
    /// Views disagree on syntactic validity.
    AcceptanceMismatch {
        policy_ok: bool,
        signer_ok: bool,
        verifier_ok: bool,
    },
    /// CRITICAL: Signer or Verifier widens authority, persistence, scope, or breaks revocation vs Policy.
    PolicyUnderApproximation {
        policy: DecodedPayload,
        signer: DecodedPayload,
        verifier: DecodedPayload,
    },
    /// Signer and Verifier disagree semantically with each other on what the bytes mean.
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

/// Feeds identical raw bytes into Policy, Signer, and Verifier decoders,
/// comparing canonicalized semantics under refinement on authority, persistence, scope, and revocation.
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
            let revocation_ok = vn.revocation == pn.revocation;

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
