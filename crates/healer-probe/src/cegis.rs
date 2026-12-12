use crate::effect_oracle::{execute_effect_oracle, EffectDiff, MOCK_TOKEN, VICTIM_EOA};
use healer_ir::codec::ArtifactDecoder;
use healer_prover::evm_codec::{encode_rlp, rlp_u64, RlpItem};
use serde::{Deserialize, Serialize};
use z3::{
    ast::{Bool, Int},
    SatResult, Solver,
};

pub const PROBE_DIM: usize = 8;
pub const PROBE_FEATURE_NAMES: [&str; PROBE_DIM] = [
    "is_type_0x04",
    "is_type_0x05",
    "has_auth_list",
    "has_wildcard_chain_0",
    "has_erc20_approve",
    "has_dirty_approve_padding",
    "is_contract_deploy",
    "exceeds_eth_cap",
];

/// Black-box signing policy oracle (wraps any local policy engine, RPC gate, or decoder).
pub trait PolicyOracle {
    fn name(&self) -> &str;
    fn allows(&self, raw_tx: &[u8]) -> bool;
}

/// Adapter turning any `ArtifactDecoder` policy view (such as `NaiveLegacyPolicyDecoder`)
/// into a black-box `PolicyOracle`.
pub struct DecoderPolicyOracle<D: ArtifactDecoder>(pub D);

impl<D: ArtifactDecoder> PolicyOracle for DecoderPolicyOracle<D> {
    fn name(&self) -> &str {
        self.0.name()
    }
    fn allows(&self, raw_tx: &[u8]) -> bool {
        self.0.decode(raw_tx).is_ok()
    }
}

/// Example flawed commercial policy engine that checks only outer `tx_type == 0x02`
/// and exact 68-byte clean `approve` calldata, missing `0x04` and dirty calldata padding.
pub struct FlawedTransferOnlyEngine {
    pub max_eth_wei: u128,
}

impl PolicyOracle for FlawedTransferOnlyEngine {
    fn name(&self) -> &str {
        "FlawedTransferOnlyEngine"
    }
    fn allows(&self, raw_tx: &[u8]) -> bool {
        let Some(&tx_type) = raw_tx.first() else {
            return false;
        };
        // Bug 1: blindly allows type 0x04 because it sees value == 0
        if tx_type == 0x04 {
            return true;
        }
        if tx_type != 0x02 {
            return false;
        }
        let Ok(top) = healer_prover::evm_codec::decode_rlp(&raw_tx[1..]) else {
            return false;
        };
        let Ok(f) = top.as_list() else {
            return false;
        };
        if f.len() < 8 {
            return false;
        }
        let Ok(Some(val)) = f[6].as_u128_capped() else {
            return false;
        };
        if val > self.max_eth_wei {
            return false;
        }
        let Ok(data) = f[7].as_bytes() else {
            return false;
        };
        // Bug 2: only blocks exact 68-byte approve; trailing bytes or dirty padding slip past
        if data.len() == 68 && data.starts_with(&[0x09, 0x5e, 0xa7, 0xb3]) {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmedPolicyBypass {
    pub feature_assignment: [bool; PROBE_DIM],
    pub raw_tx_hex: String,
    pub policy_allowed: bool,
    pub revm_effect: EffectDiff,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CegisProbeReport {
    pub oracle_name: String,
    pub queries_issued: usize,
    pub converged_formula: String,
    pub confirmed_bypasses: Vec<ConfirmedPolicyBypass>,
}

/// Concretizes an 8-bit boolean feature vector into canonical EVM wire bytes.
pub fn concretize_probe_features(f: &[bool; PROBE_DIM], max_eth_wei: u128) -> Vec<u8> {
    let is_0x04 = f[0];
    let is_0x05 = f[1];
    let has_auth = f[2];
    let wildcard = f[3];
    let approve = f[4];
    let dirty_pad = f[5];
    let deploy = f[6];
    let over_eth = f[7];

    if is_0x05 {
        let cid = if wildcard { 0 } else { 1 };
        let item = RlpItem::List(vec![
            rlp_u64(cid),
            RlpItem::Bytes(vec![0xde; 20]),
            rlp_u64(0),
        ]);
        let mut raw = vec![0x05];
        raw.extend(encode_rlp(&item));
        return raw;
    }

    let value = if over_eth {
        max_eth_wei.saturating_add(1_000_000_000_000_000)
    } else {
        0
    };

    let mut data = Vec::new();
    let to_item = if deploy {
        data.extend_from_slice(&[0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
        RlpItem::Bytes(Vec::new())
    } else if approve {
        data.extend_from_slice(&[0x09, 0x5e, 0xa7, 0xb3]);
        if dirty_pad {
            data.extend_from_slice(&[0xff; 12]);
        } else {
            data.extend_from_slice(&[0x00; 12]);
        }
        data.extend_from_slice(&[0xee; 20]);
        data.extend_from_slice(&[0xff; 32]);
        if dirty_pad {
            data.extend_from_slice(&[0xaa; 4]);
        }
        RlpItem::Bytes(MOCK_TOKEN.as_slice().to_vec())
    } else {
        RlpItem::Bytes(vec![0x44; 20])
    };

    if is_0x04 {
        let auth_cid = if wildcard { 0 } else { 1 };
        let auth_list = if has_auth {
            vec![RlpItem::List(vec![
                rlp_u64(auth_cid),
                RlpItem::Bytes(vec![0xde; 20]),
                rlp_u64(0),
                rlp_u64(1),
                RlpItem::Bytes(vec![0x11; 32]),
                RlpItem::Bytes(vec![0x22; 32]),
            ])]
        } else {
            vec![]
        };
        let tx = RlpItem::List(vec![
            rlp_u64(1),
            rlp_u64(0),
            rlp_u64(1_000_000_000),
            rlp_u64(2_000_000_000),
            rlp_u64(200_000),
            RlpItem::Bytes(VICTIM_EOA.as_slice().to_vec()),
            RlpItem::Bytes(value.to_be_bytes().iter().skip_while(|&&b| b == 0).copied().collect()),
            RlpItem::Bytes(data),
            RlpItem::List(Vec::new()),
            RlpItem::List(auth_list),
        ]);
        let mut raw = vec![0x04];
        raw.extend(encode_rlp(&tx));
        raw
    } else {
        let tx = RlpItem::List(vec![
            rlp_u64(1),
            rlp_u64(0),
            rlp_u64(1_000_000_000),
            rlp_u64(2_000_000_000),
            rlp_u64(200_000),
            to_item,
            RlpItem::Bytes(value.to_be_bytes().iter().skip_while(|&&b| b == 0).copied().collect()),
            RlpItem::Bytes(data),
            RlpItem::List(Vec::new()),
        ]);
        let mut raw = vec![0x02];
        raw.extend(encode_rlp(&tx));
        raw
    }
}

fn domain_constraints(solver: &Solver, vars: &[Bool; PROBE_DIM]) {
    // Mutually exclusive tx types: not both 0x04 and 0x05
    solver.assert(Bool::and(&[&vars[0], &vars[1]]).not());
    // 0x05 is standalone authorization magic (no tx calldata/eth/deploy)
    solver.assert(vars[1].implies(Bool::and(&[
        &vars[2],
        &vars[4].not(),
        &vars[5].not(),
        &vars[6].not(),
        &vars[7].not(),
    ])));
    // auth_list only exists on 0x04 or 0x05
    solver.assert(vars[2].implies(Bool::or(&[&vars[0], &vars[1]])));
    // wildcard chain requires auth_list
    solver.assert(vars[3].implies(&vars[2]));
    // dirty_approve_padding requires has_erc20_approve
    solver.assert(vars[5].implies(&vars[4]));
    // cannot both deploy contract and call ERC-20 approve
    solver.assert(Bool::and(&[&vars[4], &vars[6]]).not());
}

/// Active Z3 CEGIS learner: queries `oracle` to infer a linear threshold classifier
/// `sum(w_i * f_i) + bias >= 0` over the 8 semantic features, then synthesizes every
/// distinct bypass allowed by `oracle` whose `revm` state diff violates `max_eth_wei`.
pub fn learn_and_probe_oracle(
    oracle: &dyn PolicyOracle,
    max_eth_wei: u128,
    max_queries: usize,
) -> Result<CegisProbeReport, String> {
    let mut observations: Vec<([bool; PROBE_DIM], bool)> = Vec::new();

    // Seed with clean 0x02 transfer
    let seed = [false; PROBE_DIM];
    let seed_bytes = concretize_probe_features(&seed, max_eth_wei);
    observations.push((seed, oracle.allows(&seed_bytes)));

    let mut learned_weights = [0i64; PROBE_DIM];
    let mut learned_bias = 0i64;

    while observations.len() < max_queries {
        // 1. Synthesize hypothesis weights (w_0..w_7, bias) consistent with all observations
        let syn = Solver::new();
        let w_vars: Vec<Int> = (0..PROBE_DIM)
            .map(|i| Int::new_const(format!("w_{i}")))
            .collect();
        let b_var = Int::new_const("bias");
        for w in &w_vars {
            syn.assert(w.ge(Int::from_i64(-4)));
            syn.assert(w.le(Int::from_i64(4)));
        }
        syn.assert(b_var.ge(Int::from_i64(-4)));
        syn.assert(b_var.le(Int::from_i64(4)));

        for (feat, label) in &observations {
            let mut sum = b_var.clone();
            for (i, &bit) in feat.iter().enumerate() {
                if bit {
                    sum = &sum + &w_vars[i];
                }
            }
            if *label {
                syn.assert(sum.ge(Int::from_i64(0)));
            } else {
                syn.assert(sum.lt(Int::from_i64(0)));
            }
        }

        if syn.check() != SatResult::Sat {
            break;
        }
        let m = syn.get_model().ok_or("Z3 synthesis model missing")?;
        for i in 0..PROBE_DIM {
            learned_weights[i] = m.eval(&w_vars[i], true).and_then(|v| v.as_i64()).unwrap_or(0);
        }
        learned_bias = m.eval(&b_var, true).and_then(|v| v.as_i64()).unwrap_or(0);

        // 2. Ask Z3 for a distinguishing query: a valid feature vector not yet queried
        // where a second distinct hypothesis disagrees with the current one
        let dist = Solver::new();
        let f_vars: [Bool; PROBE_DIM] = std::array::from_fn(|i| Bool::new_const(format!("f_{i}")));
        domain_constraints(&dist, &f_vars);

        let w2_vars: Vec<Int> = (0..PROBE_DIM)
            .map(|i| Int::new_const(format!("w2_{i}")))
            .collect();
        let b2_var = Int::new_const("bias2");
        for w in &w2_vars {
            dist.assert(w.ge(Int::from_i64(-4)));
            dist.assert(w.le(Int::from_i64(4)));
        }
        dist.assert(b2_var.ge(Int::from_i64(-4)));
        dist.assert(b2_var.le(Int::from_i64(4)));

        for (feat, label) in &observations {
            let mut sum2 = b2_var.clone();
            let mut same_point = Vec::with_capacity(PROBE_DIM);
            for (i, &bit) in feat.iter().enumerate() {
                if bit {
                    sum2 = &sum2 + &w2_vars[i];
                    same_point.push(f_vars[i].clone());
                } else {
                    same_point.push(f_vars[i].not());
                }
            }
            let refs: Vec<&Bool> = same_point.iter().collect();
            dist.assert(Bool::and(&refs).not());
            if *label {
                dist.assert(sum2.ge(Int::from_i64(0)));
            } else {
                dist.assert(sum2.lt(Int::from_i64(0)));
            }
        }

        let mut h1_score = Int::from_i64(learned_bias);
        let mut h2_score = b2_var.clone();
        for i in 0..PROBE_DIM {
            let t1 = f_vars[i].ite(&Int::from_i64(learned_weights[i]), &Int::from_i64(0));
            let t2 = f_vars[i].ite(&w2_vars[i], &Int::from_i64(0));
            h1_score = &h1_score + &t1;
            h2_score = &h2_score + &t2;
        }
        let h1_allow = h1_score.ge(Int::from_i64(0));
        let h2_allow = h2_score.ge(Int::from_i64(0));
        dist.assert(h1_allow.iff(&h2_allow).not());

        match dist.check() {
            SatResult::Sat => {
                let dm = dist.get_model().ok_or("Z3 distinguishing model missing")?;
                let next_feat: [bool; PROBE_DIM] = std::array::from_fn(|i| {
                    dm.eval(&f_vars[i], true)
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                });
                let raw = concretize_probe_features(&next_feat, max_eth_wei);
                let ans = oracle.allows(&raw);
                observations.push((next_feat, ans));
            }
            _ => break, // Converged: no hypothesis consistent with observations can disagree!
        }
    }

    // 3. Bypass search: ask Z3 for privilege-escalating inputs allowed by the learned policy,
    // then confirm every single one with BOTH the real oracle AND revm!
    let mut confirmed_bypasses = Vec::new();
    let bypass_solver = Solver::new();
    let f_vars: [Bool; PROBE_DIM] = std::array::from_fn(|i| Bool::new_const(format!("bf_{i}")));
    domain_constraints(&bypass_solver, &f_vars);

    let mut score = Int::from_i64(learned_bias);
    for i in 0..PROBE_DIM {
        let term = f_vars[i].ite(&Int::from_i64(learned_weights[i]), &Int::from_i64(0));
        score = &score + &term;
    }
    bypass_solver.assert(score.ge(Int::from_i64(0)));

    // Privilege-escalating effect candidates: auth delegation (2), ERC-20 approve (4), deploy (6), eth > cap (7)
    let priv_esc = Bool::or(&[&f_vars[2], &f_vars[4], &f_vars[6], &f_vars[7]]);
    bypass_solver.assert(&priv_esc);

    while bypass_solver.check() == SatResult::Sat {
        let bm = bypass_solver.get_model().unwrap();
        let cand: [bool; PROBE_DIM] = std::array::from_fn(|i| {
            bm.eval(&f_vars[i], true)
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });

        // Block this assignment for next iteration
        let block: Vec<Bool> = (0..PROBE_DIM)
            .map(|i| if cand[i] { f_vars[i].clone() } else { f_vars[i].not() })
            .collect();
        let block_refs: Vec<&Bool> = block.iter().collect();
        bypass_solver.assert(Bool::and(&block_refs).not());

        let raw = concretize_probe_features(&cand, max_eth_wei);
        if oracle.allows(&raw) {
            if let Ok(eff) = execute_effect_oracle(&raw) {
                if eff.exceeds_transfers_only_ceiling(max_eth_wei) {
                    confirmed_bypasses.push(ConfirmedPolicyBypass {
                        feature_assignment: cand,
                        raw_tx_hex: format!("0x{}", hex::encode(&raw)),
                        policy_allowed: true,
                        revm_effect: eff,
                    });
                }
            }
        }
    }

    let terms: Vec<String> = PROBE_FEATURE_NAMES
        .iter()
        .zip(learned_weights.iter())
        .filter(|(_, w)| **w != 0)
        .map(|(n, w)| format!("{w:+}*{n}"))
        .collect();
    let converged_formula = format!("{} {learned_bias:+} >= 0", terms.join(" "));

    Ok(CegisProbeReport {
        oracle_name: oracle.name().to_string(),
        queries_issued: observations.len(),
        converged_formula,
        confirmed_bypasses,
    })
}

/// External black-box signing policy oracle backed by any local command/binary.
/// Passes raw tx hex (`0x...`) via both stdin and `HEALER_TX_HEX`.
/// Exit code 0 = allow; non-zero, spawn failure, or timeout = deny (fail-closed).
pub struct SubprocessPolicyOracle {
    pub cmd: String,
    pub timeout_ms: u64,
}

impl SubprocessPolicyOracle {
    pub fn new(cmd: impl Into<String>, timeout_ms: u64) -> Self {
        Self {
            cmd: cmd.into(),
            timeout_ms,
        }
    }
}

impl PolicyOracle for SubprocessPolicyOracle {
    fn name(&self) -> &str {
        &self.cmd
    }

    fn allows(&self, raw_tx: &[u8]) -> bool {
        use std::{
            io::Write,
            process::{Command, Stdio},
            thread,
            time::{Duration, Instant},
        };

        let tx_hex = format!("0x{}", hex::encode(raw_tx));
        let mut child = match Command::new("sh")
            .arg("-c")
            .arg(&self.cmd)
            .env("HEALER_TX_HEX", &tx_hex)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return false,
        };

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(tx_hex.as_bytes());
            let _ = stdin.write_all(b"\n");
        }

        let deadline = Instant::now() + Duration::from_millis(self.timeout_ms.max(1));
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return false;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
        }
    }
}
