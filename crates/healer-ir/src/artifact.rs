use crate::lattice::{AuthLattice, AuthorityLattice, KeyBinding};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IrError {
    #[error("artifact JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// How long a signed artifact retains authority after minting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PersistenceClass {
    /// Consumed synchronously inside the same atomic call (no bearer replay).
    AtomicImmediate,
    /// Pre-signed single-use bearer (e.g., signed EVM tx) valid until its nonce is consumed.
    SingleUseBearer { nonce: Option<u64> },
    /// Pre-signed bearer capability valid across multiple uses until expiry or nonce exhaustion.
    BearerWindow {
        valid_until_epoch: Option<u64>,
        replayable_nonces: u64,
    },
    /// Mutates durable on-chain, PKI, or cloud state until explicitly revoked or cleared.
    PersistentState,
}

/// Domain/chain replay boundary of a signed artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayScope {
    Scoped(String),
    CrossDomainWildcard,
}

/// Mechanism required to sever authority once minted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationMechanism {
    None,
    /// Invalidates unapplied pre-signed nonces (does NOT clear already-applied EIP-7702 code).
    NonceSweep,
    /// Explicitly clears applied delegation state (e.g., EIP-7702 clear-to-zero-address).
    ClearDelegation { target_address: String },
    CrlOrOcsp,
    IamGrantRevoke,
}

/// Normalized security-relevant semantics compared by Three-View verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedSemantics {
    pub granted_authority: AuthLattice,
    pub persistence: PersistenceClass,
    pub replay_scope: ReplayScope,
}

/// Canonical Signable Authority IR (SA-IR) node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignableArtifact {
    pub artifact_id: String,
    pub issuer_key_id: String,
    pub granted_authority: AuthLattice,
    pub persistence: PersistenceClass,
    pub replay_scope: ReplayScope,
    pub revocation: RevocationMechanism,
    /// Principal or key authorized to execute the revocation mechanism (if any).
    #[serde(default)]
    pub revocation_authority: Option<String>,
}

impl SignableArtifact {
    pub fn normalized(&self) -> NormalizedSemantics {
        NormalizedSemantics {
            granted_authority: self.granted_authority.clone(),
            persistence: self.persistence.clone(),
            replay_scope: self.replay_scope.clone(),
        }
    }

    pub fn to_json(&self) -> Result<String, IrError> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn from_json(s: &str) -> Result<Self, IrError> {
        Ok(serde_json::from_str(s)?)
    }

    /// Returns true if the artifact's effective authority (including cross-domain key bindings)
    /// exceeds the approved policy ceiling.
    pub fn exceeds_policy(&self, policy_ceiling: &AuthLattice) -> bool {
        !self.granted_authority.leq(policy_ceiling)
    }

    pub fn exceeds_policy_with_bindings(
        &self,
        policy_ceiling: &AuthLattice,
        bindings: &[KeyBinding],
    ) -> bool {
        let effective = self.granted_authority.resolve_implications(bindings);
        !effective.leq(policy_ceiling)
    }

    /// Returns true if the artifact can survive past the PEP without a valid revocation path.
    pub fn outlives_pep(&self) -> bool {
        !matches!(self.persistence, PersistenceClass::AtomicImmediate)
            || matches!(self.replay_scope, ReplayScope::CrossDomainWildcard)
    }

    /// Verifies that the declared revocation mechanism is actually capable of severing
    /// the artifact's persistence class (e.g., NonceSweep cannot sever PersistentState).
    pub fn revocation_is_sound(&self) -> bool {
        match (&self.persistence, &self.revocation) {
            (PersistenceClass::AtomicImmediate, _) => true,
            (PersistenceClass::SingleUseBearer { .. }, RevocationMechanism::NonceSweep) => true,
            (PersistenceClass::BearerWindow { .. }, RevocationMechanism::NonceSweep) => true,
            (
                PersistenceClass::PersistentState,
                RevocationMechanism::ClearDelegation { .. }
                | RevocationMechanism::CrlOrOcsp
                | RevocationMechanism::IamGrantRevoke,
            ) => self.revocation_authority.is_some(),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::EvmCap;

    #[test]
    fn flags_invalid_nonce_sweep_on_persistent_state() {
        let bad_revocation = SignableArtifact {
            artifact_id: "eip7702-1".into(),
            issuer_key_id: "key-01".into(),
            granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation {
                delegate: Some("0xSweeper".into()),
                chain_id: Some(0),
            }]),
            persistence: PersistenceClass::PersistentState,
            replay_scope: ReplayScope::CrossDomainWildcard,
            revocation: RevocationMechanism::NonceSweep, // Wrong for applied delegation
            revocation_authority: Some("key-01".into()),
        };

        assert!(bad_revocation.outlives_pep());
        assert!(!bad_revocation.revocation_is_sound());

        let good_revocation = SignableArtifact {
            revocation: RevocationMechanism::ClearDelegation {
                target_address: "0x0000000000000000000000000000000000000000".into(),
            },
            ..bad_revocation
        };
        assert!(good_revocation.revocation_is_sound());
    }
}
