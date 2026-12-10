use p384::elliptic_curve::{sec1::ToSec1Point, Group};
use p384::{ProjectivePoint, Scalar};
use rayon::prelude::*;
use std::collections::HashMap;
use thiserror::Error;

/// Hard upper bound to prevent accidental CPU/RAM exhaustion (m = 2^20 ~ 1M entries).
pub const MAX_SAFE_BOUND: u64 = 1u64 << 40;
/// Conservative memory estimate per HashMap<[u8; 49], u64> entry including load factor.
const ESTIMATED_BYTES_PER_ENTRY: u64 = 96;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DlpError {
    #[error("bound must be >= 1")]
    ZeroBound,
    #[error("bound {bound} exceeds hard safety cap {max}")]
    BoundExceedsMax { bound: u64, max: u64 },
    #[error("bound {bound} requires ~{estimated_mb} MB (exceeds limit {limit_mb} MB)")]
    MemoryBudgetExceeded {
        bound: u64,
        estimated_mb: u64,
        limit_mb: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarFinding {
    /// Target equals +d * G with 1 <= d <= bound.
    SmallPositive(u64),
    /// Target equals (n - d) * G = -d * G with 1 <= d <= bound.
    SmallNegated(u64),
}

fn point_key(point: &ProjectivePoint) -> Option<[u8; 49]> {
    if bool::from(point.is_identity()) {
        return None;
    }
    let encoded = point.to_sec1_point(true);
    let bytes = encoded.as_bytes();
    if bytes.len() != 49 {
        return None;
    }
    let mut key = [0u8; 49];
    key.copy_from_slice(bytes);
    Some(key)
}

fn ceil_sqrt(n: u64) -> u64 {
    let mut m = (n as f64).sqrt().ceil() as u64;
    while m.saturating_mul(m) < n {
        m += 1;
    }
    m.max(1)
}

/// Reusable BSGS baby-step table built once per bound and shared across batch/HSM scans.
pub struct BabyTable {
    bound: u64,
    m: u64,
    giant_step: ProjectivePoint,
    table: HashMap<[u8; 49], u64>,
}

impl BabyTable {
    pub fn new(bound: u64, max_memory_mb: u64) -> Result<Self, DlpError> {
        if bound == 0 {
            return Err(DlpError::ZeroBound);
        }
        if bound > MAX_SAFE_BOUND {
            return Err(DlpError::BoundExceedsMax {
                bound,
                max: MAX_SAFE_BOUND,
            });
        }

        let m = ceil_sqrt(bound);
        let estimated_bytes = m.saturating_mul(ESTIMATED_BYTES_PER_ENTRY);
        let limit_bytes = max_memory_mb.saturating_mul(1024 * 1024);
        if estimated_bytes > limit_bytes {
            return Err(DlpError::MemoryBudgetExceeded {
                bound,
                estimated_mb: estimated_bytes.div_ceil(1024 * 1024),
                limit_mb: max_memory_mb,
            });
        }

        // Build HashMap directly without holding a duplicate Vec<..> in memory
        let mut table = HashMap::with_capacity(m as usize);
        let g = ProjectivePoint::GENERATOR;
        let mut cur = g;
        for j in 1..m {
            if let Some(k) = point_key(&cur) {
                table.insert(k, j);
            }
            cur += g;
        }

        let giant_step = g * Scalar::from(m);

        Ok(Self {
            bound,
            m,
            giant_step,
            table,
        })
    }

    pub fn bound(&self) -> u64 {
        self.bound
    }

    /// Searches for d in [1, self.bound] such that target == +d*G or target == -d*G.
    pub fn search(&self, target: ProjectivePoint) -> Option<ScalarFinding> {
        if bool::from(target.is_identity()) {
            return None;
        }

        // i = 0 check (covers 1 <= d < m)
        if let Some(k) = point_key(&target) {
            if let Some(&j) = self.table.get(&k) {
                if j <= self.bound {
                    return Some(ScalarFinding::SmallPositive(j));
                }
            }
        }
        let neg_target = -target;
        if let Some(k) = point_key(&neg_target) {
            if let Some(&j) = self.table.get(&k) {
                if j <= self.bound {
                    return Some(ScalarFinding::SmallNegated(j));
                }
            }
        }

        let max_i = self.bound / self.m;
        if max_i == 0 {
            return None;
        }

        // Parallel giant steps across available CPU cores
        let chunk_size = (max_i / (rayon::current_num_threads() as u64 * 4)).max(64);
        let num_chunks = max_i.div_ceil(chunk_size);

        (0..num_chunks).into_par_iter().find_map_any(|chunk_idx| {
            let start_i = chunk_idx * chunk_size + 1;
            let end_i = ((chunk_idx + 1) * chunk_size).min(max_i);
            let offset = self.giant_step * Scalar::from(start_i);
            let mut r_pos = target - offset;
            let mut r_neg = neg_target - offset;

            for i in start_i..=end_i {
                let base = i * self.m;

                if bool::from(r_pos.is_identity()) && base <= self.bound {
                    return Some(ScalarFinding::SmallPositive(base));
                }
                if bool::from(r_neg.is_identity()) && base <= self.bound {
                    return Some(ScalarFinding::SmallNegated(base));
                }

                if let Some(k) = point_key(&r_pos) {
                    if let Some(&j) = self.table.get(&k) {
                        let d = base + j;
                        if d <= self.bound {
                            return Some(ScalarFinding::SmallPositive(d));
                        }
                    }
                }
                if let Some(k) = point_key(&r_neg) {
                    if let Some(&j) = self.table.get(&k) {
                        let d = base + j;
                        if d <= self.bound {
                            return Some(ScalarFinding::SmallNegated(d));
                        }
                    }
                }

                r_pos -= self.giant_step;
                r_neg -= self.giant_step;
            }
            None
        })
    }
}

/// Convenience one-shot search using a 256 MB memory budget.
pub fn search_bounded_p384(target: ProjectivePoint, bound: u64) -> Result<Option<ScalarFinding>, DlpError> {
    let table = BabyTable::new(bound, 256)?;
    Ok(table.search(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_boundary_and_midrange_positive_scalars() {
        let table = BabyTable::new(10_000, 64).unwrap();
        for d in [1u64, 2, 99, 100, 101, 5432, 10_000] {
            let q = ProjectivePoint::GENERATOR * Scalar::from(d);
            assert_eq!(table.search(q), Some(ScalarFinding::SmallPositive(d)));
        }
    }

    #[test]
    fn finds_negated_weak_scalars() {
        let table = BabyTable::new(10_000, 64).unwrap();
        for d in [1u64, 42, 100, 9999, 10_000] {
            let q = ProjectivePoint::GENERATOR * (-Scalar::from(d));
            assert_eq!(table.search(q), Some(ScalarFinding::SmallNegated(d)));
        }
    }

    #[test]
    fn passes_high_entropy_scalar_outside_bound() {
        let q = ProjectivePoint::GENERATOR * Scalar::from(0xdead_beef_cafe_f00du64);
        assert_eq!(search_bounded_p384(q, 10_000).unwrap(), None);
    }

    #[test]
    fn rejects_identity_zero_and_oversized_bounds_cleanly() {
        assert_eq!(
            BabyTable::new(0, 64).err(),
            Some(DlpError::ZeroBound)
        );
        assert!(matches!(
            BabyTable::new(u64::MAX, 256).err(),
            Some(DlpError::BoundExceedsMax { .. })
        ));
        let table = BabyTable::new(100, 64).unwrap();
        assert_eq!(table.search(ProjectivePoint::IDENTITY), None);
    }
}
