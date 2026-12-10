use crate::artifact::SignableArtifact;

/// Generic decoder interface representing one parser in the signing pipeline
/// (Policy Engine, Signing Daemon, or Target Verifier).
pub trait ArtifactDecoder {
    fn name(&self) -> &'static str;
    fn decode(&self, raw: &[u8]) -> Result<SignableArtifact, String>;
}

/// Outcome of Three-View Parser Equivalence verification on identical raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EquivalenceVerdict {
    /// All three views accept the bytes and decode the exact same canonical IR.
    Equivalent(SignableArtifact),
    /// All three views reject the bytes (consistent safe failure).
    RejectedByAll,
    /// Views disagree on whether the bytes are syntactically valid.
    AcceptanceMismatch {
        policy_ok: bool,
        signer_ok: bool,
        verifier_ok: bool,
    },
    /// CRITICAL: All three views accept the bytes, but decode different meanings.
    SemanticDifferential {
        policy: SignableArtifact,
        signer: SignableArtifact,
        verifier: SignableArtifact,
    },
}

impl EquivalenceVerdict {
    pub fn is_safe(&self) -> bool {
        matches!(
            self,
            EquivalenceVerdict::Equivalent(_) | EquivalenceVerdict::RejectedByAll
        )
    }
}

/// Feeds the exact same byte slice into Policy, Signer, and Verifier decoders
/// to catch acceptance mismatches and semantic parser differentials.
pub fn verify_three_view_equivalence(
    raw: &[u8],
    policy: &dyn ArtifactDecoder,
    signer: &dyn ArtifactDecoder,
    verifier: &dyn ArtifactDecoder,
) -> EquivalenceVerdict {
    let p = policy.decode(raw);
    let s = signer.decode(raw);
    let v = verifier.decode(raw);

    match (p, s, v) {
        (Ok(pa), Ok(sa), Ok(va)) => {
            if pa == sa && sa == va {
                EquivalenceVerdict::Equivalent(pa)
            } else {
                EquivalenceVerdict::SemanticDifferential {
                    policy: pa,
                    signer: sa,
                    verifier: va,
                }
            }
        }
        (Err(_), Err(_), Err(_)) => EquivalenceVerdict::RejectedByAll,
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

    struct JsonStrictDecoder(&'static str);
    impl ArtifactDecoder for JsonStrictDecoder {
        fn name(&self) -> &'static str {
            self.0
        }
        fn decode(&self, raw: &[u8]) -> Result<SignableArtifact, String> {
            serde_json::from_slice(raw).map_err(|e| e.to_string())
        }
    }

    /// Simulates a permissive parser that ignores trailing bytes and reinterprets scope.
    struct PermissiveVerifierDecoder;
    impl ArtifactDecoder for PermissiveVerifierDecoder {
        fn name(&self) -> &'static str {
            "permissive-verifier"
        }
        fn decode(&self, raw: &[u8]) -> Result<SignableArtifact, String> {
            let mut art: SignableArtifact =
                serde_json::from_slice(raw).map_err(|e| e.to_string())?;
            // Simulate a parser bug where empty/zero scope is treated as wildcard
            if art.replay_scope == ReplayScope::Scoped("0".into()) {
                art.replay_scope = ReplayScope::CrossDomainWildcard;
            }
            Ok(art)
        }
    }

    fn base_artifact(scope: ReplayScope) -> SignableArtifact {
        SignableArtifact {
            artifact_id: "tx-42".into(),
            issuer_key_id: "signer-a".into(),
            granted_authority: AuthLattice::evm_only([EvmCap::NativeTransfer]),
            persistence: PersistenceClass::Ephemeral,
            replay_scope: scope,
            revocation: RevocationMechanism::None,
        }
    }

    #[test]
    fn passes_when_all_three_views_agree() {
        let art = base_artifact(ReplayScope::Scoped("1".into()));
        let bytes = serde_json::to_vec(&art).unwrap();

        let p = JsonStrictDecoder("policy");
        let s = JsonStrictDecoder("signer");
        let v = JsonStrictDecoder("verifier");

        let verdict = verify_three_view_equivalence(&bytes, &p, &s, &v);
        assert!(verdict.is_safe());
        assert_eq!(verdict, EquivalenceVerdict::Equivalent(art));
    }

    #[test]
    fn flags_semantic_parser_differential() {
        // Policy and Signer treat "0" as Scoped("0"), while Verifier treats "0" as CrossDomainWildcard
        let art = base_artifact(ReplayScope::Scoped("0".into()));
        let bytes = serde_json::to_vec(&art).unwrap();

        let p = JsonStrictDecoder("policy");
        let s = JsonStrictDecoder("signer");
        let v = PermissiveVerifierDecoder;

        let verdict = verify_three_view_equivalence(&bytes, &p, &s, &v);
        assert!(!verdict.is_safe());
        assert!(matches!(
            verdict,
            EquivalenceVerdict::SemanticDifferential { .. }
        ));
    }

    #[test]
    fn rejects_corrupt_bytes_consistently() {
        let p = JsonStrictDecoder("policy");
        let s = JsonStrictDecoder("signer");
        let v = JsonStrictDecoder("verifier");

        let verdict = verify_three_view_equivalence(b"not-valid-bytes", &p, &s, &v);
        assert!(verdict.is_safe());
        assert_eq!(verdict, EquivalenceVerdict::RejectedByAll);
    }
}
