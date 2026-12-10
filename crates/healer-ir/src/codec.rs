use crate::{
    artifact::{NormalizedSemantics, SignableArtifact},
    lattice::AuthorityLattice,
};

/// Generic decoder interface representing one parser in the signing pipeline.
pub trait ArtifactDecoder {
    fn name(&self) -> &'static str;
    fn decode(&self, raw: &[u8]) -> Result<SignableArtifact, String>;
}

/// Outcome of Three-View Refinement verification on identical raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EquivalenceVerdict {
    /// Policy, Signer, and Verifier agree on normalized semantics (context IDs may differ).
    Equivalent(NormalizedSemantics),
    /// Signer and Verifier agree, and their granted authority is strictly within Policy's view.
    SafeRefinement {
        policy: NormalizedSemantics,
        effective: NormalizedSemantics,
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
    /// CRITICAL: Signer or Verifier grants authority/scope NOT approved by the Policy view.
    PolicyUnderApproximation {
        policy: NormalizedSemantics,
        signer: NormalizedSemantics,
        verifier: NormalizedSemantics,
    },
    /// Signer and Verifier disagree with each other on what the bytes mean.
    SignerVerifierDivergence {
        signer: NormalizedSemantics,
        verifier: NormalizedSemantics,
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
/// comparing normalized semantics under refinement rather than raw struct equality.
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
            let pn = pa.normalized();
            let sn = sa.normalized();
            let vn = va.normalized();

            if sn != vn {
                return EquivalenceVerdict::SignerVerifierDivergence {
                    signer: sn,
                    verifier: vn,
                };
            }

            if pn == vn {
                return EquivalenceVerdict::Equivalent(vn);
            }

            // Refinement check: effective authority must stay within policy's approved authority,
            // and neither persistence nor replay_scope may silently widen beyond policy.
            let authority_refined = vn.granted_authority.leq(&pn.granted_authority);
            let scope_matches = vn.replay_scope == pn.replay_scope;
            let persistence_matches = vn.persistence == pn.persistence;

            if authority_refined && scope_matches && persistence_matches {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        artifact::{PersistenceClass, ReplayScope, RevocationMechanism},
        lattice::{AuthLattice, EvmCap},
    };

    struct JsonDecoder(&'static str, &'static str);
    impl ArtifactDecoder for JsonDecoder {
        fn name(&self) -> &'static str {
            self.0
        }
        fn decode(&self, raw: &[u8]) -> Result<SignableArtifact, String> {
            let mut art: SignableArtifact =
                serde_json::from_slice(raw).map_err(|e| e.to_string())?;
            // Simulate honest decoders assigning different local context IDs
            art.artifact_id = format!("{}-{}", self.1, art.artifact_id);
            Ok(art)
        }
    }

    fn sample_art() -> SignableArtifact {
        SignableArtifact {
            artifact_id: "tx-42".into(),
            issuer_key_id: "signer-a".into(),
            granted_authority: AuthLattice::evm_only([EvmCap::NativeTransfer {
                to: Some("0xVault".into()),
                max_wei: Some(100),
            }]),
            persistence: PersistenceClass::SingleUseBearer { nonce: Some(7) },
            replay_scope: ReplayScope::Scoped("1".into()),
            revocation: RevocationMechanism::NonceSweep,
            revocation_authority: Some("signer-a".into()),
        }
    }

    #[test]
    fn ignores_context_id_noise_across_honest_decoders() {
        let bytes = serde_json::to_vec(&sample_art()).unwrap();
        let p = JsonDecoder("policy", "pol");
        let s = JsonDecoder("signer", "sig");
        let v = JsonDecoder("verifier", "ver");

        let verdict = verify_three_view_refinement(&bytes, &p, &s, &v, false);
        assert!(verdict.is_safe());
        assert!(matches!(verdict, EquivalenceVerdict::Equivalent(_)));
    }

    #[test]
    fn treats_unparseable_bytes_as_opaque_escalation_when_signer_is_opaque() {
        let p = JsonDecoder("policy", "p");
        let s = JsonDecoder("signer", "s");
        let v = JsonDecoder("verifier", "v");

        assert_eq!(
            verify_three_view_refinement(b"raw-32-byte-digest", &p, &s, &v, false),
            EquivalenceVerdict::RejectedByAll
        );
        let opaque = verify_three_view_refinement(b"raw-32-byte-digest", &p, &s, &v, true);
        assert!(!opaque.is_safe());
        assert_eq!(opaque, EquivalenceVerdict::OpaqueEscalation);
    }
}
