use healer_ir::{
    artifact::{PersistenceClass, ReplayScope},
    codec::{verify_three_view_refinement, ArtifactDecoder, EquivalenceVerdict},
};
use healer_prover::evm_codec::{
    encode_rlp, rlp_u64, NaiveLegacyPolicyDecoder, RlpItem, StrictEvmTxDecoder,
};
use serde::Serialize;

/// Simple deterministic xorshift64* PRNG (zero extra dependencies, reproducible seeds).
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn range(&mut self, max: u64) -> u64 {
        self.next_u64() % max
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FuzzFeatureRecord {
    pub seed_iter: usize,
    pub tx_type: String,
    pub mutation: String,
    pub strict_accepted: bool,
    pub naive_accepted: bool,
    pub verdict_kind: String,
    pub is_safe: bool,
    pub is_persistent: bool,
    pub is_cross_chain_wildcard: bool,
    pub raw_len: usize,
}

#[derive(Debug, Default, Serialize)]
pub struct FuzzSummary {
    pub iterations: usize,
    pub seed: u64,
    pub strict_accepted: usize,
    pub strict_rejected: usize,
    pub differentials_found: usize,
    pub acceptance_mismatches: usize,
    pub non_canonical_rejected: usize,
    pub unexpected_strict_accepts: usize,
}

fn addr_item(rng: &mut Rng, zero: bool) -> RlpItem {
    if zero {
        return RlpItem::Bytes(vec![0u8; 20]);
    }
    let b = (rng.range(254) + 1) as u8;
    RlpItem::Bytes(vec![b; 20])
}

fn build_valid_case(rng: &mut Rng) -> (u8, Vec<u8>) {
    match rng.range(3) {
        0 => {
            // Valid 0x02 EIP-1559 transfer or ERC-20 approve
            let mut data = Vec::new();
            if rng.range(2) == 1 {
                data.extend_from_slice(&[0x09, 0x5e, 0xa7, 0xb3]);
                data.extend_from_slice(&[0u8; 12]);
                data.extend_from_slice(&[0xee; 20]);
                data.extend_from_slice(&[0xff; 32]);
            }
            let tx = RlpItem::List(vec![
                rlp_u64(1 + rng.range(10)),
                rlp_u64(rng.range(1000)),
                rlp_u64(1),
                rlp_u64(2),
                rlp_u64(60_000),
                addr_item(rng, false),
                rlp_u64(rng.range(10_000)),
                RlpItem::Bytes(data),
                RlpItem::List(Vec::new()),
            ]);
            let mut raw = vec![0x02];
            raw.extend_from_slice(&encode_rlp(&tx));
            (0x02, raw)
        }
        1 => {
            // Valid 0x04 EIP-7702 SetCode (mix of chain_id=0 wildcard and scoped)
            let auth_chain = if rng.range(2) == 0 { 0 } else { 1 };
            let clear = rng.range(4) == 0;
            let auth_tuple = RlpItem::List(vec![
                rlp_u64(auth_chain),
                addr_item(rng, clear),
                rlp_u64(rng.range(500)),
                rlp_u64(1),
                RlpItem::Bytes(vec![0x11; 32]),
                RlpItem::Bytes(vec![0x22; 32]),
            ]);
            let tx = RlpItem::List(vec![
                rlp_u64(1),
                rlp_u64(rng.range(500)),
                rlp_u64(1),
                rlp_u64(2),
                rlp_u64(100_000),
                addr_item(rng, false),
                rlp_u64(0),
                RlpItem::Bytes(Vec::new()),
                RlpItem::List(Vec::new()),
                RlpItem::List(vec![auth_tuple]),
            ]);
            let mut raw = vec![0x04];
            raw.extend_from_slice(&encode_rlp(&tx));
            (0x04, raw)
        }
        _ => {
            // Valid 0x05 EIP-7702 offline authorization magic
            let auth_chain = if rng.range(2) == 0 { 0 } else { 1 };
            let clear = rng.range(4) == 0;
            let payload = RlpItem::List(vec![
                rlp_u64(auth_chain),
                addr_item(rng, clear),
                rlp_u64(rng.range(500)),
            ]);
            let mut raw = vec![0x05];
            raw.extend_from_slice(&encode_rlp(&payload));
            (0x05, raw)
        }
    }
}

pub fn run_rlp_fuzzer(iterations: usize, seed: u64) -> (FuzzSummary, Vec<FuzzFeatureRecord>) {
    let mut rng = Rng::new(seed);
    let mut summary = FuzzSummary {
        iterations,
        seed,
        ..Default::default()
    };
    let mut records = Vec::with_capacity(iterations);

    for i in 0..iterations {
        let (mut tx_type, mut raw) = build_valid_case(&mut rng);
        let mut expects_strict_reject = false;

        let mutation = match rng.range(7) {
            0 => "clean_valid",
            1 => {
                raw.push(0x00);
                expects_strict_reject = true;
                "trailing_zero_byte"
            }
            2 => {
                // Non-canonical 0x81 wrapping a byte < 0x80
                raw = vec![tx_type, 0xc2, 0x81, 0x05];
                expects_strict_reject = true;
                "non_canonical_single_byte"
            }
            3 => {
                // Leading zero byte in big-endian integer (chain_id = 0x0001)
                let bad = RlpItem::List(vec![
                    RlpItem::Bytes(vec![0x00, 0x01]),
                    addr_item(&mut rng, false),
                    rlp_u64(1),
                ]);
                tx_type = 0x05;
                raw = vec![0x05];
                raw.extend_from_slice(&encode_rlp(&bad));
                expects_strict_reject = true;
                "leading_zero_scalar"
            }
            4 => {
                let cut = (raw.len() / 2).max(1);
                raw.truncate(cut);
                expects_strict_reject = true;
                "truncated_payload"
            }
            5 => {
                // Empty authorization_list on 0x04 (illegal under EIP-7702)
                let bad = RlpItem::List(vec![
                    rlp_u64(1),
                    rlp_u64(1),
                    rlp_u64(1),
                    rlp_u64(2),
                    rlp_u64(50_000),
                    addr_item(&mut rng, false),
                    rlp_u64(0),
                    RlpItem::Bytes(Vec::new()),
                    RlpItem::List(Vec::new()),
                    RlpItem::List(Vec::new()),
                ]);
                tx_type = 0x04;
                raw = vec![0x04];
                raw.extend_from_slice(&encode_rlp(&bad));
                expects_strict_reject = true;
                "empty_0x04_auth_list"
            }
            _ => {
                // Bitflip inside payload
                if raw.len() > 2 {
                    let idx = 1 + (rng.range((raw.len() - 1) as u64) as usize);
                    raw[idx] ^= 0xff;
                }
                "random_bitflip"
            }
        };

        let strict_res = StrictEvmTxDecoder.decode(&raw);
        let naive_res = NaiveLegacyPolicyDecoder.decode(&raw);

        if strict_res.is_ok() {
            summary.strict_accepted += 1;
            if expects_strict_reject {
                summary.unexpected_strict_accepts += 1;
            }
        } else {
            summary.strict_rejected += 1;
            if expects_strict_reject {
                summary.non_canonical_rejected += 1;
            }
        }

        let verdict = verify_three_view_refinement(
            &raw,
            &NaiveLegacyPolicyDecoder,
            &StrictEvmTxDecoder,
            &StrictEvmTxDecoder,
            false,
        );

        let verdict_kind = match &verdict {
            EquivalenceVerdict::Equivalent(_) => "Equivalent",
            EquivalenceVerdict::SafeRefinement { .. } => "SafeRefinement",
            EquivalenceVerdict::RejectedByAll => "RejectedByAll",
            EquivalenceVerdict::OpaqueEscalation => "OpaqueEscalation",
            EquivalenceVerdict::AcceptanceMismatch { .. } => {
                summary.acceptance_mismatches += 1;
                "AcceptanceMismatch"
            }
            EquivalenceVerdict::PolicyUnderApproximation { .. } => {
                summary.differentials_found += 1;
                "PolicyUnderApproximation"
            }
            EquivalenceVerdict::SignerVerifierDivergence { .. } => "SignerVerifierDivergence",
        };

        let (is_persistent, is_cross_chain_wildcard) = match &strict_res {
            Ok(p) => (
                p.persistence == PersistenceClass::PersistentState,
                p.replay_scope == ReplayScope::CrossDomainWildcard,
            ),
            Err(_) => (false, false),
        };

        records.push(FuzzFeatureRecord {
            seed_iter: i,
            tx_type: format!("0x{tx_type:02x}"),
            mutation: mutation.to_string(),
            strict_accepted: strict_res.is_ok(),
            naive_accepted: naive_res.is_ok(),
            verdict_kind: verdict_kind.to_string(),
            is_safe: verdict.is_safe(),
            is_persistent,
            is_cross_chain_wildcard,
            raw_len: raw.len(),
        });
    }

    (summary, records)
}
