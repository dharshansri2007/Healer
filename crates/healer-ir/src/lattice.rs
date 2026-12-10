use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Partial order on individual parameterized capabilities.
pub trait Subsumes {
    fn subsumed_by(&self, other: &Self) -> bool;
}

/// Pairwise greatest lower bound on individual capabilities.
pub trait CapMeet: Sized {
    fn cap_meet(&self, other: &Self) -> Option<Self>;
}

fn opt_eq_subsumes<T: PartialEq>(child: &Option<T>, parent: &Option<T>) -> bool {
    match parent {
        None => true,
        Some(p) => child.as_ref() == Some(p),
    }
}

fn opt_str_subsumes(child: &Option<String>, parent: &Option<String>) -> bool {
    match parent {
        None => true,
        Some(p) => child.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(p)),
    }
}

fn opt_str_meet(a: &Option<String>, b: &Option<String>) -> Option<Option<String>> {
    match (a, b) {
        (None, x) | (x, None) => Some(x.clone()),
        (Some(x), Some(y)) if x.eq_ignore_ascii_case(y) => Some(Some(x.clone())),
        _ => None,
    }
}

fn opt_eq_meet<T: PartialEq + Clone>(a: &Option<T>, b: &Option<T>) -> Option<Option<T>> {
    match (a, b) {
        (None, x) | (x, None) => Some(x.clone()),
        (Some(x), Some(y)) if x == y => Some(Some(x.clone())),
        _ => None,
    }
}

fn max_u128_subsumes(child: &Option<u128>, parent: &Option<u128>) -> bool {
    match (child, parent) {
        (_, None) => true,
        (Some(c), Some(p)) => c <= p,
        (None, Some(_)) => false,
    }
}

fn min_opt_u128(a: &Option<u128>, b: &Option<u128>) -> Option<u128> {
    match (a, b) {
        (None, x) | (x, None) => *x,
        (Some(x), Some(y)) => Some((*x).min(*y)),
    }
}

fn max_u8_subsumes(child: &Option<u8>, parent: &Option<u8>) -> bool {
    match (child, parent) {
        (_, None) => true,
        (Some(c), Some(p)) => c <= p,
        (None, Some(_)) => false,
    }
}

fn min_opt_u8(a: &Option<u8>, b: &Option<u8>) -> Option<u8> {
    match (a, b) {
        (None, x) | (x, None) => *x,
        (Some(x), Some(y)) => Some((*x).min(*y)),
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
        self.leq(&Self::bottom())
    }

    fn semantically_eq(&self, other: &Self) -> bool {
        self.leq(other) && other.leq(self)
    }
}

/// Bounded powerset lattice with per-capability subsumption and canonicalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapSet<T: Ord> {
    Finite(BTreeSet<T>),
    Top,
}

impl<T: Ord + Clone + Subsumes> CapSet<T> {
    /// Constructs a canonicalized CapSet (redundant narrower capabilities removed).
    pub fn from_caps<I: IntoIterator<Item = T>>(iter: I) -> Self {
        CapSet::Finite(iter.into_iter().collect()).canonicalize()
    }

    pub fn canonicalize(&self) -> Self {
        match self {
            CapSet::Top => CapSet::Top,
            CapSet::Finite(set) => {
                let items: Vec<T> = set.iter().cloned().collect();
                let mut kept = BTreeSet::new();
                for (i, x) in items.iter().enumerate() {
                    let dominated = items.iter().enumerate().any(|(j, y)| {
                        if i == j {
                            return false;
                        }
                        if x.subsumed_by(y) {
                            if y.subsumed_by(x) {
                                j < i
                            } else {
                                true
                            }
                        } else {
                            false
                        }
                    });
                    if !dominated {
                        kept.insert(x.clone());
                    }
                }
                CapSet::Finite(kept)
            }
        }
    }

    pub fn contains_subsumed(&self, cap: &T) -> bool {
        match self {
            CapSet::Top => true,
            CapSet::Finite(set) => set.iter().any(|p| cap.subsumed_by(p)),
        }
    }
}

impl<T: Ord + Clone + Subsumes + CapMeet> AuthorityLattice for CapSet<T> {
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
                CapSet::Finite(a.union(b).cloned().collect()).canonicalize()
            }
        }
    }

    fn meet(&self, other: &Self) -> Self {
        match (self, other) {
            (CapSet::Top, x) | (x, CapSet::Top) => x.canonicalize(),
            (CapSet::Finite(a), CapSet::Finite(b)) => {
                let mut out = BTreeSet::new();
                for x in a {
                    for y in b {
                        if let Some(glb) = x.cap_meet(y) {
                            out.insert(glb);
                        }
                    }
                }
                CapSet::Finite(out).canonicalize()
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
            ) => opt_str_subsumes(t1, t2) && max_u128_subsumes(w1, w2),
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
            ) => {
                opt_str_subsumes(k1, k2)
                    && opt_str_subsumes(s1, s2)
                    && max_u128_subsumes(a1, a2)
            }
            (
                EvmCap::TokenApprove { token, .. },
                EvmCap::ContractCall { target, selector },
            ) => {
                let sel_ok = selector
                    .as_deref()
                    .is_none_or(|s| s.eq_ignore_ascii_case(ERC20_APPROVE_SELECTOR));
                opt_str_subsumes(token, target) && sel_ok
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
            ) => opt_str_subsumes(t1, t2) && opt_str_subsumes(s1, s2),
            (
                EvmCap::CodeDelegation {
                    delegate: d1,
                    chain_id: c1,
                },
                EvmCap::CodeDelegation {
                    delegate: d2,
                    chain_id: c2,
                },
            ) => opt_str_subsumes(d1, d2) && opt_eq_subsumes(c1, c2),
            (EvmCap::NonceInvalidation, EvmCap::NonceInvalidation) => true,
            _ => false,
        }
    }
}

impl CapMeet for EvmCap {
    fn cap_meet(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (
                EvmCap::NativeTransfer { to: t1, max_wei: w1 },
                EvmCap::NativeTransfer { to: t2, max_wei: w2 },
            ) => Some(EvmCap::NativeTransfer {
                to: opt_str_meet(t1, t2)?,
                max_wei: min_opt_u128(w1, w2),
            }),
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
            ) => Some(EvmCap::TokenApprove {
                token: opt_str_meet(k1, k2)?,
                spender: opt_str_meet(s1, s2)?,
                max_amount: min_opt_u128(a1, a2),
            }),
            (
                EvmCap::TokenApprove {
                    token,
                    spender,
                    max_amount,
                },
                EvmCap::ContractCall { target, selector },
            )
            | (
                EvmCap::ContractCall { target, selector },
                EvmCap::TokenApprove {
                    token,
                    spender,
                    max_amount,
                },
            ) => {
                let sel_ok = selector
                    .as_deref()
                    .is_none_or(|s| s.eq_ignore_ascii_case(ERC20_APPROVE_SELECTOR));
                if !sel_ok {
                    return None;
                }
                Some(EvmCap::TokenApprove {
                    token: opt_str_meet(token, target)?,
                    spender: spender.clone(),
                    max_amount: *max_amount,
                })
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
            ) => Some(EvmCap::ContractCall {
                target: opt_str_meet(t1, t2)?,
                selector: opt_str_meet(s1, s2)?,
            }),
            (
                EvmCap::CodeDelegation {
                    delegate: d1,
                    chain_id: c1,
                },
                EvmCap::CodeDelegation {
                    delegate: d2,
                    chain_id: c2,
                },
            ) => Some(EvmCap::CodeDelegation {
                delegate: opt_str_meet(d1, d2)?,
                chain_id: opt_eq_meet(c1, c2)?,
            }),
            (EvmCap::NonceInvalidation, EvmCap::NonceInvalidation) => {
                Some(EvmCap::NonceInvalidation)
            }
            _ => None,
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
            ) => opt_str_subsumes(e1, e2) && opt_str_subsumes(n1, n2),
            (
                PkiCap::IntermediateCaSign {
                    eku: e1,
                    max_path_len: p1,
                },
                PkiCap::IntermediateCaSign {
                    eku: e2,
                    max_path_len: p2,
                },
            ) => opt_str_subsumes(e1, e2) && max_u8_subsumes(p1, p2),
            (PkiCap::CrlSign, PkiCap::CrlSign) => true,
            (PkiCap::OcspSign, PkiCap::OcspSign) => true,
            (
                PkiCap::CrossSign { target_ca: c1 },
                PkiCap::CrossSign { target_ca: c2 },
            ) => opt_str_subsumes(c1, c2),
            _ => false,
        }
    }
}

impl CapMeet for PkiCap {
    fn cap_meet(&self, other: &Self) -> Option<Self> {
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
            ) => Some(PkiCap::LeafIssue {
                eku: opt_str_meet(e1, e2)?,
                name_constraint: opt_str_meet(n1, n2)?,
            }),
            (
                PkiCap::IntermediateCaSign {
                    eku: e1,
                    max_path_len: p1,
                },
                PkiCap::IntermediateCaSign {
                    eku: e2,
                    max_path_len: p2,
                },
            ) => Some(PkiCap::IntermediateCaSign {
                eku: opt_str_meet(e1, e2)?,
                max_path_len: min_opt_u8(p1, p2),
            }),
            (PkiCap::CrlSign, PkiCap::CrlSign) => Some(PkiCap::CrlSign),
            (PkiCap::OcspSign, PkiCap::OcspSign) => Some(PkiCap::OcspSign),
            (
                PkiCap::CrossSign { target_ca: c1 },
                PkiCap::CrossSign { target_ca: c2 },
            ) => Some(PkiCap::CrossSign {
                target_ca: opt_str_meet(c1, c2)?,
            }),
            _ => None,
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
            ) => opt_str_subsumes(a, b),
            (CloudCap::RoleAssume { role_arn: a }, CloudCap::RoleAssume { role_arn: b }) => {
                opt_str_subsumes(a, b)
            }
            (
                CloudCap::PolicyAttach { policy_arn: a },
                CloudCap::PolicyAttach { policy_arn: b },
            ) => opt_str_subsumes(a, b),
            _ => false,
        }
    }
}

impl CapMeet for CloudCap {
    fn cap_meet(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (CloudCap::KmsSign { key_arn: a }, CloudCap::KmsSign { key_arn: b }) => {
                Some(CloudCap::KmsSign {
                    key_arn: opt_str_meet(a, b)?,
                })
            }
            (CloudCap::GrantCreate { key_arn: a }, CloudCap::GrantCreate { key_arn: b }) => {
                Some(CloudCap::GrantCreate {
                    key_arn: opt_str_meet(a, b)?,
                })
            }
            (
                CloudCap::KeyScheduleDelete { key_arn: a },
                CloudCap::KeyScheduleDelete { key_arn: b },
            ) => Some(CloudCap::KeyScheduleDelete {
                key_arn: opt_str_meet(a, b)?,
            }),
            (CloudCap::RoleAssume { role_arn: a }, CloudCap::RoleAssume { role_arn: b }) => {
                Some(CloudCap::RoleAssume {
                    role_arn: opt_str_meet(a, b)?,
                })
            }
            (
                CloudCap::PolicyAttach { policy_arn: a },
                CloudCap::PolicyAttach { policy_arn: b },
            ) => Some(CloudCap::PolicyAttach {
                policy_arn: opt_str_meet(a, b)?,
            }),
            _ => None,
        }
    }
}

/// Declares what cross-domain authority a physical/cloud signing key controls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBinding {
    pub key_arn: String,
    pub may_sign: AuthLattice,
}

/// Authority Lattice across EVM, PKI, and Cloud, with explicit `opaque` top flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthLattice {
    pub evm: CapSet<EvmCap>,
    pub pki: CapSet<PkiCap>,
    pub cloud: CapSet<CloudCap>,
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

    pub fn is_unbounded(&self) -> bool {
        self.opaque
            || (self.evm == CapSet::Top && self.pki == CapSet::Top && self.cloud == CapSet::Top)
    }

    pub fn canonicalize(&self) -> Self {
        if self.opaque {
            return Self::top();
        }
        Self {
            evm: self.evm.canonicalize(),
            pki: self.pki.canonicalize(),
            cloud: self.cloud.canonicalize(),
            opaque: false,
        }
    }

    /// Order-independent fixpoint expansion of cross-domain key bindings.
    /// Terminates even under cyclic bindings (A -> B -> A).
    pub fn resolve_implications(&self, bindings: &[KeyBinding]) -> Self {
        let mut expanded = self.canonicalize();
        if expanded.opaque {
            return Self::top();
        }
        loop {
            let mut changed = false;
            for binding in bindings {
                let needed = CloudCap::KmsSign {
                    key_arn: Some(binding.key_arn.clone()),
                };
                if expanded.cloud.contains_subsumed(&needed) {
                    let next = expanded.join(&binding.may_sign);
                    if !next.semantically_eq(&expanded) {
                        expanded = next;
                        changed = true;
                        if expanded.opaque {
                            return Self::top();
                        }
                    }
                }
            }
            if !changed {
                break;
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
            return other.canonicalize();
        }
        if other.opaque {
            return self.canonicalize();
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
    fn enforces_glb_meet_and_antisymmetry() {
        let a = AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: None,
            max_wei: Some(100),
        }]);
        let b = AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: Some("0xV".into()),
            max_wei: None,
        }]);
        let c = AuthLattice::evm_only([EvmCap::NativeTransfer {
            to: Some("0xV".into()),
            max_wei: Some(100),
        }]);

        let m = a.meet(&b);
        assert!(c.leq(&m) && m.leq(&c));
        assert_eq!(m, c);
    }

    #[test]
    fn resolves_chained_and_cyclic_bindings_as_fixpoint() {
        let a = "arn:key/A".to_string();
        let b = "arn:key/B".to_string();
        let bind_a = KeyBinding {
            key_arn: a.clone(),
            may_sign: AuthLattice::cloud_only([CloudCap::KmsSign {
                key_arn: Some(b.clone()),
            }]),
        };
        let bind_b = KeyBinding {
            key_arn: b.clone(),
            may_sign: AuthLattice::evm_only([EvmCap::NativeTransfer {
                to: None,
                max_wei: None,
            }])
            .join(&AuthLattice::cloud_only([CloudCap::KmsSign {
                key_arn: Some(a.clone()),
            }])),
        };
        let holder = AuthLattice::cloud_only([CloudCap::KmsSign { key_arn: Some(a) }]);
        let ab = holder.resolve_implications(&[bind_a.clone(), bind_b.clone()]);
        let ba = holder.resolve_implications(&[bind_b, bind_a]);
        assert!(ab.semantically_eq(&ba));
        assert_eq!(ab, ba);
    }
}
