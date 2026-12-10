use crate::lattice::{AuthLattice, AuthorityLattice};
use serde::{Deserialize, Serialize};

/// How long a signed artifact retains authority after minting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PersistenceClass {
    /// Consumed in a single atomic execution.
    Ephemeral,
    /// Pre-signed bearer capability valid until expiry or nonce exhaustion.
    BearerWindow {
        valid_until_epoch: Option<u64>,
        replayable_nonces: u64,
    },
    /// Mutates durable on-chain, PKI, or cloud state until explicitly revoked.
    PersistentState,
}

/// Domain/chain replay boundary of a signed artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayScope {
    /// Bound to a single chain ID, account, or tenant identifier.
    Scoped(String),
    /// Replayable across multiple chains, accounts, or tenants (e.g., wildcard scope).
    CrossDomainWildcard,
}

/// Mechanism required to sever authority once minted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationMechanism {
    None,
    NonceSweep,
    CrlOrOcsp,
    IamGrantRevoke,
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
}

impl SignableArtifact {
    /// Returns true if the artifact mints any authority above the approved policy ceiling.
    pub fn exceeds_policy(&self, policy_ceiling: &AuthLattice) -> bool {
        !self.granted_authority.leq(policy_ceiling)
    }

    /// Returns true if the minted bearer artifact can outlive the Policy Enforcement Point.
    pub fn outlives_pep(&self) -> bool {
        matches!(
            self.persistence,
            PersistenceClass::BearerWindow { .. } | PersistenceClass::PersistentState
        ) || matches!(self.replay_scope, ReplayScope::CrossDomainWildcard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::EvmCap;

    #[test]
    fn detects_policy_escalation_and_pep_survival() {
        let ceiling = AuthLattice::evm_only([EvmCap::NativeTransfer]);

        let escalated = SignableArtifact {
            artifact_id: "art-001".into(),
            issuer_key_id: "key-01".into(),
            granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation]),
            persistence: PersistenceClass::PersistentState,
            replay_scope: ReplayScope::CrossDomainWildcard,
            revocation: RevocationMechanism::NonceSweep,
        };

        assert!(escalated.exceeds_policy(&ceiling));
        assert!(escalated.outlives_pep());
    }
}
