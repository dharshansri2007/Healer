use p384::elliptic_curve::Group;
use p384::{elliptic_curve::sec1::ToSec1Point, ProjectivePoint, Scalar};
use rayon::prelude::*;
use std::collections::HashMap;

/// Result of a bounded discrete-logarithm check on a public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScalarFinding {
    /// Private scalar `d` lies in `[1, bound]` such that `d * G == Q`.
    SmallPositive(u64),
    /// Private scalar lies at `n - d` (negated small scalar) such that `(-d) * G == Q`.
    SmallNegated(u64),
}

/// Extracts the 48-byte X-coordinate of a non-identity P-384 point.
/// Using only X matches both +P and -P simultaneously.
#[inline]
fn x_coord_key(point: &ProjectivePoint) -> Option<[u8; 48]> {
    if bool::from(point.is_identity()) {
        return None;
    }
    let sec1 = point.to_sec1_point(true);
    let bytes = sec1.as_bytes();
    if bytes.len() != 49 {
        return None;
    }
    let mut x = [0u8; 48];
    x.copy_from_slice(&bytes[1..49]);
    Some(x)
}

/// Exact algebraic check ensuring zero false positives.
#[inline]
fn verify_candidate(target: &ProjectivePoint, d: u64) -> Option<ScalarFinding> {
    if d == 0 {
        return None;
    }
    let s = Scalar::from(d);
    if ProjectivePoint::GENERATOR * s == *target {
        return Some(ScalarFinding::SmallPositive(d));
    }
    if ProjectivePoint::GENERATOR * (-s) == *target {
        return Some(ScalarFinding::SmallNegated(d));
    }
    None
}

/// Searches for a private scalar `d` in `[1, bound]` or `n - d` using
/// parallel Baby-Step Giant-Step (O(sqrt(bound)) time and space).
pub fn search_bounded_p384(target: ProjectivePoint, bound: u64) -> Option<ScalarFinding> {
    if bound == 0 || bool::from(target.is_identity()) {
        return None;
    }

    // m = ceil(sqrt(bound)), minimum 1
    let m = ((bound as f64).sqrt().ceil() as u64).max(1);
    let chunk_size: u64 = 128;

    // 1. Build Baby-Step Table in parallel: x_coord(j * G) -> j for j in 1..m
    let num_baby_chunks = (m.saturating_sub(1) + chunk_size - 1) / chunk_size;
    let baby_entries: Vec<([u8; 48], u64)> = (0..num_baby_chunks)
        .into_par_iter()
        .flat_map_iter(|chunk_idx| {
            let start_j = 1 + chunk_idx * chunk_size;
            let end_j = (start_j + chunk_size).min(m);
            let mut local = Vec::with_capacity((end_j - start_j) as usize);
            let mut cur = ProjectivePoint::GENERATOR * Scalar::from(start_j);
            for j in start_j..end_j {
                if let Some(x) = x_coord_key(&cur) {
                    local.push((x, j));
                }
                cur += ProjectivePoint::GENERATOR;
            }
            local
        })
        .collect();

    let mut baby_table: HashMap<[u8; 48], u64> = HashMap::with_capacity(baby_entries.len());
    for (x, j) in baby_entries {
        baby_table.insert(x, j);
    }

    // 2. Parallel Giant Steps over i in 0..=max_i, checking both +target and -target
    let max_i = bound / m;
    let neg_m_g = -(ProjectivePoint::GENERATOR * Scalar::from(m));
    let neg_target = -target;
    let num_giant_chunks = (max_i + 1 + chunk_size - 1) / chunk_size;

    (0..num_giant_chunks).into_par_iter().find_map_any(|chunk_idx| {
        let start_i = chunk_idx * chunk_size;
        let end_i = (start_i + chunk_size).min(max_i + 1);

        let offset = ProjectivePoint::GENERATOR * Scalar::from(start_i * m);
        let mut r_pos = target - offset;
        let mut r_neg = neg_target - offset;

        for i in start_i..end_i {
            let base = i * m;

            // Check exact multiples of m (j = 0)
            if bool::from(r_pos.is_identity()) || bool::from(r_neg.is_identity()) {
                if let Some(found) = verify_candidate(&target, base) {
                    return Some(found);
                }
            }

            // Check +target and -target against baby-step X-coordinates
            for r in [&r_pos, &r_neg] {
                if let Some(x) = x_coord_key(r) {
                    if let Some(&j) = baby_table.get(&x) {
                        for cand in [base.saturating_add(j), base.saturating_sub(j)] {
                            if cand <= bound {
                                if let Some(found) = verify_candidate(&target, cand) {
                                    return Some(found);
                                }
                            }
                        }
                    }
                }
            }

            r_pos += neg_m_g;
            r_neg += neg_m_g;
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_boundary_and_midrange_positive_scalars() {
        let bound = 100_000;
        for d in [1u64, 2, 315, 316, 317, 54_321, 99_999, 100_000] {
            let q = ProjectivePoint::GENERATOR * Scalar::from(d);
            assert_eq!(
                search_bounded_p384(q, bound),
                Some(ScalarFinding::SmallPositive(d))
            );
        }
    }

    #[test]
    fn finds_negated_weak_scalars() {
        let bound = 100_000;
        for d in [1u64, 19, 77_777, 100_000] {
            let q = ProjectivePoint::GENERATOR * (-Scalar::from(d));
            assert_eq!(
                search_bounded_p384(q, bound),
                Some(ScalarFinding::SmallNegated(d))
            );
        }
    }

    #[test]
    fn passes_high_entropy_scalar_outside_bound() {
        // Large ~192-bit scalar well outside any small-interval bound
        let large = Scalar::from(u64::MAX) * Scalar::from(u64::MAX) * Scalar::from(u64::MAX);
        let q = ProjectivePoint::GENERATOR * large;
        assert_eq!(search_bounded_p384(q, 50_000), None);
    }

    #[test]
    fn rejects_identity_and_zero_bound_cleanly() {
        assert_eq!(search_bounded_p384(ProjectivePoint::IDENTITY, 1000), None);
        let q = ProjectivePoint::GENERATOR * Scalar::from(5u64);
        assert_eq!(search_bounded_p384(q, 0), None);
    }
}
