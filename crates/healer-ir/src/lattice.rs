use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Partial order on individual parameterized capabilities.
/// `self.subsumed_by(other)` is true iff every concrete action permitted by `self`
/// is also permitted by `other`.
pub trait Subsumes {
    fn subsumed_by(&self, other: &Self) -> bool;
}

fn opt_eq_subsumes<T: PartialEq>(child: &Option<T>, parent: &Option<T>) -> bool {
    match parent {
        None => true, // Wildcard parent subsumes any specific or wildcard child
        Some(p) => child.as_ref() == Some(p),
    }
}

fn max_u128_subsumes(child: &Option<u128>, parent: &Option<u128>) -> bool {
    match (child, parent) {
        (_, None) => true,
        (Some(c), Some(p)) => c <= p,
        (None, Some(_)) => false,
    }
}

fn max_u8_subsumes(child: &Option<u8>, parent: &Option<u8>) -> bool {
    match (child, parent) {
        (_, None) => true,
        (Some(c), Some(p)) => c <= p,
        (None, Some(_)) => false,
    }
}

/// Core algebraic interface for a bounded authority lattice.
pub trait AuthorityLattice: Sized + PartialEq + Eq + Clone {
    fn bottom() -> Self;
    fn top() -> Self;
    fn leq(&self, other: &Self) -> bool;
    fn join(&self, other: &Self) -> Self;
    fn meet(&self, other: &Self) -> Self;

    fn is_bottom(&self) -> bool {
        *self == Self::bottom()
    }
}

/// Bounded powerset lattice with per-capability subsumption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapSet<T: Ord> {
    Finite(BTreeSet<T>),
    Top,
}

impl<T: Ord + Clone + Subsumes> CapSet<T> {
    pub fn from_caps<I: IntoIterator<Item = T>>(iter: I) -> Self {
        CapSet::Finite(iter.into_iter().collect())
    }

    pub fn contains_subsumed(&self, cap: &T) -> bool {
        match self {
            CapSet::Top => true,
            CapSet::Finite(set) => set.iter().any(|p| cap.subsumed_by(p)),
        }
    }
}

impl<T: Ord + Clone + Subsumes> AuthorityLattice for CapSet<T> {
    fn bottom() -> Self {
        CapSet::Finite(BTreeSet::new())
    }

    fn top() -> Self {
        CapSet::Top
    }

    fn leq(&self, other: &Self) -> bool {
        match (self, other) {
            (_, CapSet::Top) => true,
            (CapSet::Top, CapSet::Finite(_)) => false,
            (CapSet::Finite(a), CapSet::Finite(b)) => {
                a.iter().all(|c| b.iter().any(|p| c.subsumed_by(p)))
            }
        }
    }

    fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (CapSet::Top, _) | (_, CapSet::Top) => CapSet::Top,
            (CapSet::Finite(a), CapSet::Finite(b)) => {
                CapSet::Finite(a.union(b).cloned().collect())
            }
        }
    }

    fn meet(&self, other: &Self) -> Self {
        match (self, other) {
            (CapSet::Top, x) | (x, CapSet::Top) => x.clone(),
            (CapSet::Finite(a), CapSet::Finite(b)) => {
                let mut out = BTreeSet::new();
                for x in a {
                    for y in b {
                        if x.subsumed_by(y) {
                            out.insert(x.clone());
                        } else if y.subsumed_by(x) {
                            out.insert(y.clone());
                        }
                    }
                }
                CapSet::Finite(out)
            }
        }
    }
}

/// ERC-20 approve(address,uint256) 4-byte selector.
pub const ERC20_APPROVE_SELECTOR: &str = "0x095ea7b3";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EvmCap {
    NativeTransfer {
        to: Option<String>,
        max_wei: Option<u128>,
    },
    TokenApprove {
        token: Option<String>,
        spender: Option<String>,
        max_amount: Option<u128>,
    },
    ContractCall {
        target: Option<String>,
        selector: Option<String>,
    },
    CodeDelegation {
        delegate: Option<String>,
        chain_id: Option<u64>,
    },
    NonceInvalidation,
}

impl Subsumes for EvmCap {
    fn subsumed_by(&self, other: &Self) -> bool {
        match (self, other) {
            (
                EvmCap::NativeTransfer { to: t1, max_wei: w1 },
                EvmCap::NativeTransfer { to: t2, max_wei: w2 },
            ) => opt_eq_subsumes(t1, t2) && max_u128_subsumes(w1, w2),
            (
                EvmCap::TokenApprove {
                    token: k1,
                    spender: s1,
                    max_amount: a1,
                },
                EvmCap::TokenApprove {
                    token: k2,
                    spender: s2,
                    max_amount: a2,
                },
            ) => opt_eq_subsumes(k1, k2) && opt_eq_subsumes(s1, s2) && max_u128_subsumes(a1, a2),
            // A TokenApprove is subsumed by a ContractCall only if the ContractCall allows
            // the same token target AND either any selector (None) or the ERC-20 approve selector.
            (
                EvmCap::TokenApprove { token, .. },
                EvmCap::ContractCall { target, selector },
            ) => {
                let sel_allows_approve = match selector {
                    None => true,
                    Some(s) => s.eq_ignore_ascii_case(ERC20_APPROVE_SELECTOR),
                };
                opt_eq_subsumes(token, target) && sel_allows_approve
            }
            (
                EvmCap::ContractCall {
                    target: t1,
                    selector: s1,
                },
                EvmCap::ContractCall {
                    target: t2,
                    selector: s2,
                },
            ) => opt_eq_subsumes(t1, t2) && opt_eq_subsumes(s1, s2),
            (
                EvmCap::CodeDelegation {
                    delegate: d1,
                    chain_id: c1,
                },
                EvmCap::CodeDelegation {
                    delegate: d2,
                    chain_id: c2,
                },
            ) => opt_eq_subsumes(d1, d2) && opt_eq_subsumes(c1, c2),
            (EvmCap::NonceInvalidation, EvmCap::NonceInvalidation) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PkiCap {
    LeafIssue {
        eku: Option<String>,
        name_constraint: Option<String>,
    },
    IntermediateCaSign {
        eku: Option<String>,
        max_path_len: Option<u8>,
    },
    CrlSign,
    OcspSign,
    CrossSign {
        target_ca: Option<String>,
    },
}

impl Subsumes for PkiCap {
    fn subsumed_by(&self, other: &Self) -> bool {
        match (self, other) {
            (
                PkiCap::LeafIssue {
                    eku: e1,
                    name_constraint: n1,
                },
                PkiCap::LeafIssue {
                    eku: e2,
                    name_constraint: n2,
                },
            ) => opt_eq_subsumes(e1, e2) && opt_eq_subsumes(n1, n2),
            (
                PkiCap::IntermediateCaSign {
                    eku: e1,
                    max_path_len: p1,
                },
                PkiCap::IntermediateCaSign {
                    eku: e2,
                    max_path_len: p2,
                },
            ) => opt_eq_subsumes(e1, e2) && max_u8_subsumes(p1, p2),
            (PkiCap::CrlSign, PkiCap::CrlSign) => true,
            (PkiCap::OcspSign, PkiCap::OcspSign) => true,
            (
                PkiCap::CrossSign { target_ca: c1 },
                PkiCap::CrossSign { target_ca: c2 },
            ) => opt_eq_subsumes(c1, c2),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CloudCap {
    KmsSign { key_arn: Option<String> },
    RoleAssume { role_arn: Option<String> },
    PolicyAttach { policy_arn: Option<String> },
    GrantCreate { key_arn: Option<String> },
    KeyScheduleDelete { key_arn: Option<String> },
}

impl Subsumes for CloudCap {
    fn subsumed_by(&self, other: &Self) -> bool {
        match (self, other) {
            (CloudCap::KmsSign { key_arn: a }, CloudCap::KmsSign { key_arn: b })
            | (CloudCap::GrantCreate { key_arn: a }, CloudCap::GrantCreate { key_arn: b })
            | (
                CloudCap::KeyScheduleDelete { key_arn: a },
                CloudCap::KeyScheduleDelete { key_arn: b },
            ) => opt_eq_subsumes(a, b),
            (CloudCap::RoleAssume { role_arn: a }, CloudCap::RoleAssume { role_arn: b }) => {
                opt_eq_subsumes(a, b)
            }
            (
                CloudCap::PolicyAttach { policy_arn: a },
                CloudCap::PolicyAttach { policy_arn: b },
            ) => opt_eq_subsumes(a, b),
            _ => false,
        }
    }
}

/// Declares what cross-domain authority a physical/cloud signing key controls.
/// Example: an AWS KMS key ARN that backs an EVM hot wallet or a PKI intermediate CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBinding {
    pub key_arn: String,
    pub may_sign: AuthLattice,
}

/// Authority Lattice across EVM, PKI, and Cloud, with explicit `opaque` top flag
/// for unparsed/raw-digest signing operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthLattice {
    pub evm: CapSet<EvmCap>,
    pub pki: CapSet<PkiCap>,
    pub cloud: CapSet<CloudCap>,
    /// True when the signer signs raw opaque digests without structural verification.
    #[serde(default)]
    pub opaque: bool,
}

impl AuthLattice {
    pub fn evm_only<I: IntoIterator<Item = EvmCap>>(caps: I) -> Self {
        Self {
            evm: CapSet::from_caps(caps),
            pki: CapSet::bottom(),
            cloud: CapSet::bottom(),
            opaque: false,
        }
    }

    pub fn pki_only<I: IntoIterator<Item = PkiCap>>(caps: I) -> Self {
        Self {
            evm: CapSet::bottom(),
            pki: CapSet::from_caps(caps),
            cloud: CapSet::bottom(),
            opaque: false,
        }
    }

    pub fn cloud_only<I: IntoIterator<Item = CloudCap>>(caps: I) -> Self {
        Self {
            evm: CapSet::bottom(),
            pki: CapSet::bottom(),
            cloud: CapSet::from_caps(caps),
            opaque: false,
        }
    }

    pub fn opaque_top() -> Self {
        Self::top()
    }

    /// Expands cross-domain implications: if this lattice grants `CloudCap::KmsSign`
    /// on a key bound in `bindings`, the key's `may_sign` authority is joined in.
    pub fn resolve_implications(&self, bindings: &[KeyBinding]) -> Self {
        let mut expanded = self.clone();
        if expanded.opaque {
            return Self::top();
        }
        for binding in bindings {
            let needed = CloudCap::KmsSign {
                key_arn: Some(binding.key_arn.clone()),
            };
            if expanded.cloud.contains_subsumed(&needed) {
                expanded = expanded.join(&binding.may_sign);
            }
        }
        expanded
    }
}

impl AuthorityLattice for AuthLattice {
    fn bottom() -> Self {
        Self {
            evm: CapSet::bottom(),
            pki: CapSet::bottom(),
            cloud: CapSet::bottom(),
            opaque: false,
        }
    }

    fn top() -> Self {
        Self {
            evm: CapSet::top(),
            pki: CapSet::top(),
            cloud: CapSet::top(),
            opaque: true,
        }
    }

    fn leq(&self, other: &Self) -> bool {
        if other.opaque {
            return true;
        }
        if self.opaque {
            return false;
        }
        self.evm.leq(&other.evm) && self.pki.leq(&other.pki) && self.cloud.leq(&other.cloud)
    }

    fn join(&self, other: &Self) -> Self {
        if self.opaque || other.opaque {
            return Self::top();
        }
        Self {
            evm: self.evm.join(&other.evm),
            pki: self.pki.join(&other.pki),
            cloud: self.cloud.join(&other.cloud),
            opaque: false,
        }
    }

    fn meet(&self, other: &Self) -> Self {
        if self.opaque {
            return other.clone();
        }
        if other.opaque {
            return self.clone();
        }
        Self {
            evm: self.evm.meet(&other.evm),
            pki: self.pki.meet(&other.pki),
            cloud: self.cloud.meet(&other.cloud),
            opaque: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_lattice_axioms_and_parameter_subsumption() {
        let narrow_transfer = AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: Some("0xVault".into()),
            max_wei: Some(1_000),
        }]);
        let broad_transfer = AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: Some("0xVault".into()),
            max_wei: Some(10_000),
        }]);
        let any_transfer = AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: None,
            max_wei: None,
        }]);

        assert!(narrow_transfer.leq(&broad_transfer));
        assert!(!broad_transfer.leq(&narrow_transfer));
        assert!(broad_transfer.leq(&any_transfer));
        assert_eq!(narrow_transfer.meet(&broad_transfer), narrow_transfer);
    }

    #[test]
    fn resolves_kms_sign_into_evm_authority_via_key_binding() {
        let key_arn = "arn:aws:kms:us-east-1:111122223333:key/evm-hot-wallet";
        let bindings = vec![KeyBinding {
            key_arn: key_arn.into(),
            may_sign: AuthLattice::evm_only([EvmCap::CodeDelegation {
                delegate: None,
                chain_id: None,
            }]),
        }];

        let holder = AuthLattice::cloud_only([CloudCap::KmsSign {
            key_arn: Some(key_arn.into()),
        }]);
        let evm_ceiling = AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: None,
            max_wei: Some(500),
        }]);

        let effective = holder.resolve_implications(&bindings);
        assert!(!effective.leq(&evm_ceiling));
        assert!(effective.evm.contains_subsumed(&EvmCap::CodeDelegation {
            delegate: Some("0xSweeper".into()),
            chain_id: Some(0),
        }));
    }
}
