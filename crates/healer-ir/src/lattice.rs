use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Core algebraic interface for a bounded authority lattice.
pub trait AuthorityLattice: Sized + PartialEq + Eq + Clone {
    /// Least element (no authority).
    fn bottom() -> Self;
    /// Greatest element (unbounded/wildcard authority).
    fn top() -> Self;
    /// Partial order: returns true iff every authority in `self` is permitted by `other`.
    fn leq(&self, other: &Self) -> bool;
    /// Least upper bound (union of authorities).
    fn join(&self, other: &Self) -> Self;
    /// Greatest lower bound (intersection of authorities).
    fn meet(&self, other: &Self) -> Self;

    fn is_bottom(&self) -> bool {
        *self == Self::bottom()
    }
}

/// Bounded powerset lattice over an arbitrary capability type `T`.
/// `Top` models wildcard / unbounded authority (e.g., `*` policy or full key control).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapSet<T: Ord> {
    Finite(BTreeSet<T>),
    Top,
}

impl<T: Ord + Clone> CapSet<T> {
    pub fn from_caps<I: IntoIterator<Item = T>>(iter: I) -> Self {
        CapSet::Finite(iter.into_iter().collect())
    }

    pub fn contains(&self, cap: &T) -> bool {
        match self {
            CapSet::Top => true,
            CapSet::Finite(set) => set.contains(cap),
        }
    }
}

impl<T: Ord + Clone> AuthorityLattice for CapSet<T> {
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
            (CapSet::Finite(a), CapSet::Finite(b)) => a.is_subset(b),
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
                CapSet::Finite(a.intersection(b).cloned().collect())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EvmCap {
    NativeTransfer,
    TokenApprove,
    ContractCall,
    CodeDelegation,
    NonceInvalidation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PkiCap {
    LeafIssue,
    IntermediateCaSign,
    CrlSign,
    OcspSign,
    CrossSign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CloudCap {
    KmsSign,
    RoleAssume,
    PolicyAttach,
    GrantCreate,
    KeyScheduleDelete,
}

/// Sorted Product Lattice: L_Auth = L_EVM x L_PKI x L_Cloud.
/// Domains remain strictly isolated; comparisons and joins are component-wise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthLattice {
    pub evm: CapSet<EvmCap>,
    pub pki: CapSet<PkiCap>,
    pub cloud: CapSet<CloudCap>,
}

impl AuthLattice {
    pub fn evm_only<I: IntoIterator<Item = EvmCap>>(caps: I) -> Self {
        Self {
            evm: CapSet::from_caps(caps),
            pki: CapSet::bottom(),
            cloud: CapSet::bottom(),
        }
    }

    pub fn pki_only<I: IntoIterator<Item = PkiCap>>(caps: I) -> Self {
        Self {
            evm: CapSet::bottom(),
            pki: CapSet::from_caps(caps),
            cloud: CapSet::bottom(),
        }
    }

    pub fn cloud_only<I: IntoIterator<Item = CloudCap>>(caps: I) -> Self {
        Self {
            evm: CapSet::bottom(),
            pki: CapSet::bottom(),
            cloud: CapSet::from_caps(caps),
        }
    }
}

impl AuthorityLattice for AuthLattice {
    fn bottom() -> Self {
        Self {
            evm: CapSet::bottom(),
            pki: CapSet::bottom(),
            cloud: CapSet::bottom(),
        }
    }

    fn top() -> Self {
        Self {
            evm: CapSet::top(),
            pki: CapSet::top(),
            cloud: CapSet::top(),
        }
    }

    fn leq(&self, other: &Self) -> bool {
        self.evm.leq(&other.evm) && self.pki.leq(&other.pki) && self.cloud.leq(&other.cloud)
    }

    fn join(&self, other: &Self) -> Self {
        Self {
            evm: self.evm.join(&other.evm),
            pki: self.pki.join(&other.pki),
            cloud: self.cloud.join(&other.cloud),
        }
    }

    fn meet(&self, other: &Self) -> Self {
        Self {
            evm: self.evm.meet(&other.evm),
            pki: self.pki.meet(&other.pki),
            cloud: self.cloud.meet(&other.cloud),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_lattice_axioms_across_elements() {
        let a = AuthLattice::evm_only([EvmCap::NativeTransfer]);
        let b = AuthLattice::evm_only([EvmCap::TokenApprove]);
        let c = AuthLattice::cloud_only([CloudCap::KmsSign]);
        let top = AuthLattice::top();
        let bot = AuthLattice::bottom();

        for x in [&a, &b, &c, &top, &bot] {
            // Reflexivity & bounds
            assert!(x.leq(x));
            assert!(bot.leq(x));
            assert!(x.leq(&top));
            assert_eq!(x.join(&bot), *x);
            assert_eq!(x.meet(&top), *x);
        }

        // Incomparability of distinct capabilities
        assert!(!a.leq(&b));
        assert!(!b.leq(&a));

        // Join is least upper bound, meet is greatest lower bound
        let ab = a.join(&b);
        assert!(a.leq(&ab) && b.leq(&ab));
        assert_eq!(ab.meet(&a), a);
        assert_eq!(ab.meet(&b), b);
        assert_eq!(a.meet(&b), bot);
    }

    #[test]
    fn preserves_strict_domain_isolation() {
        let evm_all = AuthLattice {
            evm: CapSet::top(),
            pki: CapSet::bottom(),
            cloud: CapSet::bottom(),
        };
        let pki_leaf = AuthLattice::pki_only([PkiCap::LeafIssue]);

        // Unbounded EVM authority still cannot authorize a single PKI action
        assert!(!pki_leaf.leq(&evm_all));
        assert_eq!(evm_all.meet(&pki_leaf), AuthLattice::bottom());
    }
}
