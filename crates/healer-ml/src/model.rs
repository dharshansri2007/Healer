use healer_graph::dual_cut::DualCutVerdict;
use healer_prover::bmc::{BmcVerdict, FullVerificationReport};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const FEATURE_DIM: usize = 10;
pub const FEATURE_NAMES: [&str; FEATURE_DIM] = [
    "is_0x04_setcode",
    "is_0x05_auth_magic",
    "strict_accepted",
    "acceptance_mismatch",
    "policy_under_approximation",
    "is_persistent_state",
    "is_cross_chain_wildcard",
    "graph_bypass_count_norm",
    "authority_or_persistence_violation_norm",
    "z3_witness_found",
];

#[derive(Debug, Error)]
pub enum MlError {
    #[error("dataset is empty; cannot train triage model")]
    EmptyDataset,
    #[error("JSON parse error at line {line}: {source}")]
    JsonLine {
        line: usize,
        source: serde_json::Error,
    },
    #[error("model weight dimension mismatch: expected {expected}, got {got}")]
    DimensionMismatch { expected: usize, got: usize },
}

/// Input row matching `healer fuzz-rlp --out-dataset` JSONL schema.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrainingTraceRow {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageModel {
    pub version: String,
    pub feature_names: Vec<String>,
    pub weights: Vec<f64>,
    pub bias: f64,
    pub training_samples: usize,
    pub validation_accuracy: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeverityTier {
    Low,
    Medium,
    High,
    Critical,
}

fn sigmoid(z: f64) -> f64 {
    if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let ez = z.exp();
        ez / (1.0 + ez)
    }
}

/// Deterministic Fisher-Yates shuffle using xorshift64* so train/val splits are reproducible
/// and evenly mix fuzzer traces with structural Layer 3/4 anchors.
fn deterministic_shuffle<T>(slice: &mut [T], seed: u64) {
    let mut state = if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed };
    for i in (1..slice.len()).rev() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let r = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let j = (r as usize) % (i + 1);
        slice.swap(i, j);
    }
}

impl TrainingTraceRow {
    pub fn to_features(&self) -> [f64; FEATURE_DIM] {
        let is_0x04 = if self.tx_type == "0x04" { 1.0 } else { 0.0 };
        let is_0x05 = if self.tx_type == "0x05" { 1.0 } else { 0.0 };
        let strict_acc = if self.strict_accepted { 1.0 } else { 0.0 };
        let acc_mismatch = if self.verdict_kind == "AcceptanceMismatch" {
            1.0
        } else {
            0.0
        };
        let under_approx = if self.verdict_kind == "PolicyUnderApproximation" {
            1.0
        } else {
            0.0
        };
        let persistent = if self.is_persistent { 1.0 } else { 0.0 };
        let wildcard = if self.is_cross_chain_wildcard {
            1.0
        } else {
            0.0
        };

        [
            is_0x04,
            is_0x05,
            strict_acc,
            acc_mismatch,
            under_approx,
            persistent,
            wildcard,
            0.0,
            if under_approx > 0.0 { 1.0 } else { 0.0 },
            0.0,
        ]
    }

    pub fn is_high_priority_label(&self) -> f64 {
        if !self.is_safe || (self.strict_accepted && self.is_persistent && self.is_cross_chain_wildcard)
        {
            1.0
        } else {
            0.0
        }
    }
}

pub fn features_from_verification_report(report: &FullVerificationReport) -> [f64; FEATURE_DIM] {
    let gr = &report.graph_report;
    let bypass_count = (gr.control_bypasses.len()
        + gr.unvalidated_payload_bypasses.len()
        + gr.provenance_bypasses.len()
        + gr.sink_provenance_bypasses.len()) as f64;
    let violation_count = (gr.artifact_escalations.len() + gr.persistence_violations.len()) as f64;

    let z3_witness = matches!(report.bmc_verdict, BmcVerdict::WitnessFound(_));
    let has_persistence = !gr.persistence_violations.is_empty() || z3_witness;
    let has_wildcard = gr
        .persistence_violations
        .iter()
        .any(|s| s.contains("outlives PEP"))
        || match &report.bmc_verdict {
            BmcVerdict::WitnessFound(w) => w
                .severance_plan
                .iter()
                .any(|s| format!("{s:?}").contains("chain_id=0")),
            _ => false,
        };

    [
        0.0,
        0.0,
        1.0,
        0.0,
        if !gr.artifact_escalations.is_empty() {
            1.0
        } else {
            0.0
        },
        if has_persistence { 1.0 } else { 0.0 },
        if has_wildcard { 1.0 } else { 0.0 },
        (bypass_count / 3.0).min(1.0),
        (violation_count / 3.0).min(1.0),
        if z3_witness { 1.0 } else { 0.0 },
    ]
}

/// Trains a pure-Rust L2-regularized logistic triage model on JSONL fuzzer traces
/// plus structural workflow witness anchors, shuffled deterministically before 80/20 split.
pub fn train_from_jsonl(jsonl_content: &str) -> Result<TriageModel, MlError> {
    let mut dataset: Vec<([f64; FEATURE_DIM], f64)> = Vec::new();

    for (idx, line) in jsonl_content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: TrainingTraceRow =
            serde_json::from_str(trimmed).map_err(|source| MlError::JsonLine {
                line: idx + 1,
                source,
            })?;
        dataset.push((row.to_features(), row.is_high_priority_label()));
    }

    if dataset.is_empty() {
        return Err(MlError::EmptyDataset);
    }

    let anchors: [([f64; FEATURE_DIM], f64); 6] = [
        ([0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], 0.0), // Clean verified workflow
        ([0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.5, 0.0, 0.0], 1.0), // Graph bypass
        ([0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.5, 0.0], 1.0), // Authority/persistence violation
        ([0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0], 1.0), // Z3 witness found
        ([0.0, 0.0, 1.0, 0.0, 1.0, 1.0, 1.0, 0.5, 1.0, 1.0], 1.0), // Full EIP-7702 + Z3 critical
        ([0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], 0.0), // Rejected benign
    ];
    for _ in 0..80 {
        dataset.extend_from_slice(&anchors);
    }

    deterministic_shuffle(&mut dataset, 0x517c_c1b7_2722_0a95);

    let split = ((dataset.len() * 4) / 5).max(1);
    let (train_set, val_set) = dataset.split_at(split);

    let mut weights = [0.0f64; FEATURE_DIM];
    let mut bias = 0.0f64;
    let lr = 0.5;
    let l2 = 1e-4;
    let epochs = 600;
    let n_train = train_set.len() as f64;

    for _ in 0..epochs {
        let mut grad_w = [0.0f64; FEATURE_DIM];
        let mut grad_b = 0.0f64;

        for (x, y) in train_set {
            let mut z = bias;
            for j in 0..FEATURE_DIM {
                z += weights[j] * x[j];
            }
            let err = sigmoid(z) - y;
            grad_b += err;
            for j in 0..FEATURE_DIM {
                grad_w[j] += err * x[j];
            }
        }

        bias -= lr * (grad_b / n_train);
        for j in 0..FEATURE_DIM {
            weights[j] -= lr * ((grad_w[j] / n_train) + l2 * weights[j]);
        }
    }

    let eval_set = if val_set.is_empty() { train_set } else { val_set };
    let mut correct = 0usize;
    for (x, y) in eval_set {
        let mut z = bias;
        for j in 0..FEATURE_DIM {
            z += weights[j] * x[j];
        }
        let pred = if sigmoid(z) >= 0.5 { 1.0 } else { 0.0 };
        if (pred - y).abs() < 1e-6 {
            correct += 1;
        }
    }
    let validation_accuracy = correct as f64 / eval_set.len() as f64;

    Ok(TriageModel {
        version: "healer-ml-triage-v1".into(),
        feature_names: FEATURE_NAMES.iter().map(|s| (*s).to_string()).collect(),
        weights: weights.to_vec(),
        bias,
        training_samples: train_set.len(),
        validation_accuracy,
    })
}

impl TriageModel {
    pub fn predict_probability(&self, features: &[f64; FEATURE_DIM]) -> Result<f64, MlError> {
        if self.weights.len() != FEATURE_DIM {
            return Err(MlError::DimensionMismatch {
                expected: FEATURE_DIM,
                got: self.weights.len(),
            });
        }
        let mut z = self.bias;
        for j in 0..FEATURE_DIM {
            z += self.weights[j] * features[j];
        }
        Ok(sigmoid(z))
    }

    pub fn score_report(
        &self,
        report: &FullVerificationReport,
    ) -> Result<(u8, f64, SeverityTier), MlError> {
        let features = features_from_verification_report(report);
        let prob = self.predict_probability(&features)?;
        let mut score = (prob * 100.0).round().clamp(0.0, 100.0) as u8;

        let formally_violated = report.graph_report.verdict == DualCutVerdict::Violated
            || matches!(report.bmc_verdict, BmcVerdict::WitnessFound(_));

        if formally_violated && score < 75 {
            score = 75;
        }

        let tier = match score {
            90..=100 => SeverityTier::Critical,
            75..=89 => SeverityTier::High,
            40..=74 => SeverityTier::Medium,
            _ => SeverityTier::Low,
        };

        Ok((score, prob, tier))
    }
}
