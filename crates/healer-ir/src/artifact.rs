use crate::lattice::{AuthLattice, AuthorityLattice, CapSet, EvmCap, KeyBinding};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

pub const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum IrError {
    #[error("artifact JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// How long a signed artifact retains authority after minting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PersistenceClass {
    AtomicImmediate,
    SingleUseBearer { nonce: Option<u64> },
    BearerWindow {
        valid_until_epoch: Option<u64>,
        replayable_nonces: u64,
    },
    PersistentState,
}

impl PersistenceClass {
    fn rank(&self) -> u8 {
        match self {
            PersistenceClass::AtomicImmediate => 0,
            PersistenceClass::SingleUseBearer { .. } => 1,
            PersistenceClass::BearerWindow { .. } => 2,
            PersistenceClass::PersistentState => 3,
        }
    }

    pub fn leq(&self, other: &Self) -> bool {
        if self.rank() != other.rank() {
            return self.rank() < other.rank();
        }
        match (self, other) {
            (PersistenceClass::AtomicImmediate, PersistenceClass::AtomicImmediate) => true,
            (
                PersistenceClass::SingleUseBearer { nonce: n1 },
                PersistenceClass::SingleUseBearer { nonce: n2 },
            ) => n2.is_none() || n1 == n2,
            (
                PersistenceClass::BearerWindow {
                    valid_until_epoch: e1,
                    replayable_nonces: r1,
                },
                PersistenceClass::BearerWindow {
                    valid_until_epoch: e2,
                    replayable_nonces: r2,
                },
            ) => {
                let epoch_ok = match (e1, e2) {
                    (_, None) => true,
                    (Some(a), Some(b)) => a <= b,
                    (None, Some(_)) => false,
                };
                r1 <= r2 && epoch_ok
            }
            (PersistenceClass::PersistentState, PersistenceClass::PersistentState) => true,
            _ => false,
        }
    }
}

/// Domain/chain replay boundary of a signed artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayScope {
    Scoped(String),
    CrossDomainWildcard,
}

impl ReplayScope {
    pub fn leq(&self, other: &Self) -> bool {
        match (self, other) {
            (_, ReplayScope::CrossDomainWildcard) => true,
            (ReplayScope::Scoped(a), ReplayScope::Scoped(b)) => a.eq_ignore_ascii_case(b),
            (ReplayScope::CrossDomainWildcard, ReplayScope::Scoped(_)) => false,
        }
    }
}

/// Mechanism required to sever authority once minted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationMechanism {
    None,
    NonceSweep,
    ClearDelegation { target_address: String },
    CrlOrOcsp,
    IamGrantRevoke,
}

/// Pure wire-level semantics extractable from raw bytes alone (no context IDs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodedPayload {
    pub granted_authority: AuthLattice,
    pub persistence: PersistenceClass,
    pub replay_scope: ReplayScope,
    pub revocation: RevocationMechanism,
}

impl DecodedPayload {
    pub fn canonicalize(&self) -> Self {
        Self {
            granted_authority: self.granted_authority.canonicalize(),
            persistence: self.persistence.clone(),
            replay_scope: self.replay_scope.clone(),
            revocation: self.revocation.clone(),
        }
    }

    pub fn semantically_eq(&self, other: &Self) -> bool {
        self.granted_authority.semantically_eq(&other.granted_authority)
            && self.persistence == other.persistence
            && self.replay_scope == other.replay_scope
            && self.revocation == other.revocation
    }
}

/// Canonical Signable Authority IR (SA-IR) node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignableArtifact {
    pub artifact_id: String,
    pub issuer_key_id: String,
    pub granted_authority: AuthLattice,
    pub persistence: PersistenceClass,
    pub replay_scope: ReplayScope,
    pub revocation: RevocationMechanism,
    #[serde(default)]
    pub revocation_authority: Option<String>,
}

impl SignableArtifact {
    pub fn payload(&self) -> DecodedPayload {
        DecodedPayload {
            granted_authority: self.granted_authority.canonicalize(),
            persistence: self.persistence.clone(),
            replay_scope: self.replay_scope.clone(),
            revocation: self.revocation.clone(),
        }
    }

    pub fn to_json(&self) -> Result<String, IrError> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn from_json(s: &str) -> Result<Self, IrError> {
        Ok(serde_json::from_str(s)?)
    }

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

    pub fn outlives_pep(&self) -> bool {
        !matches!(self.persistence, PersistenceClass::AtomicImmediate)
            || matches!(self.replay_scope, ReplayScope::CrossDomainWildcard)
    }

    pub fn revocation_is_sound_against(
        &self,
        untrusted_principals: &BTreeSet<String>,
        bindings: &[KeyBinding],
    ) -> bool {
        if !self.outlives_pep() {
            return true;
        }

        let Some(auth) = self.revocation_authority.as_deref() else {
            return false;
        };
        let auth = auth.trim();
        if auth.is_empty()
            || untrusted_principals
                .iter()
                .any(|u| u.trim().eq_ignore_ascii_case(auth))
        {
            return false;
        }

        let effective = self.granted_authority.resolve_implications(bindings);
        if effective.is_unbounded() {
            return false;
        }

        match (&self.persistence, &self.revocation) {
            (
                PersistenceClass::SingleUseBearer { .. } | PersistenceClass::BearerWindow { .. },
                RevocationMechanism::NonceSweep,
            ) => {
                !effective.evm.is_bottom()
                    && effective.pki.is_bottom()
                    && effective.cloud.is_bottom()
                    && !matches!(self.replay_scope, ReplayScope::CrossDomainWildcard)
            }
            (
                PersistenceClass::PersistentState,
                RevocationMechanism::ClearDelegation { target_address },
            ) => {
                let has_code_delegation = match &effective.evm {
                    CapSet::Top => false,
                    CapSet::Finite(caps) => caps
                        .iter()
                        .any(|c| matches!(c, EvmCap::CodeDelegation { .. })),
                };
                target_address.eq_ignore_ascii_case(ZERO_ADDRESS)
                    && has_code_delegation
                    && effective.pki.is_bottom()
                    && effective.cloud.is_bottom()
                    && !matches!(self.replay_scope, ReplayScope::CrossDomainWildcard)
            }
            (PersistenceClass::PersistentState, RevocationMechanism::CrlOrOcsp) => {
                !effective.pki.is_bottom()
                    && effective.evm.is_bottom()
                    && effective.cloud.is_bottom()
            }
            (PersistenceClass::PersistentState, RevocationMechanism::IamGrantRevoke) => {
                !effective.cloud.is_bottom()
                    && effective.evm.is_bottom()
                    && effective.pki.is_bottom()
            }
            _ => false,
        }
    }

    pub fn revocation_is_sound(&self) -> bool {
        self.revocation_is_sound_against(&BTreeSet::new(), &[])
    }
}
