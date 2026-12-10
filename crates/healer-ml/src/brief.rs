use crate::model::{MlError, SeverityTier, TriageModel};
use healer_graph::dual_cut::DualCutVerdict;
use healer_prover::bmc::{BmcVerdict, FullVerificationReport, SeveranceAction};
use serde::Serialize;

/// Strictly non-decisional Layer 6 advisory output.
/// Formal verdict fields remain untouched and authoritative.
#[derive(Debug, Clone, Serialize)]
pub struct AdvisoryTriageReport {
    pub authoritative_graph_verdict: DualCutVerdict,
    pub authoritative_bmc_safe: bool,
    pub advisory_priority_score: u8,
    pub advisory_probability: f64,
    pub advisory_severity: SeverityTier,
    pub executive_summary: String,
    pub grounded_findings: Vec<String>,
    pub recommended_remediation: Vec<String>,
}

/// Produces a deterministic, citation-grounded incident brief from a verified Layer 3+4 report.
pub fn generate_advisory_triage(
    workflow_name: &str,
    report: &FullVerificationReport,
    model: &TriageModel,
) -> Result<AdvisoryTriageReport, MlError> {
    let (score, prob, tier) = model.score_report(report)?;
    let gr = &report.graph_report;
    let bmc_safe = matches!(report.bmc_verdict, BmcVerdict::SafeUpToBound { .. });

    let mut findings = Vec::new();
    let mut remediation = Vec::new();

    for cb in &gr.control_bypasses {
        findings.push(format!(
            "[Control-Flow Cut] Untrusted caller '{}' reaches signing sink '{}' without passing any PEP gate.",
            cb.caller, cb.sink
        ));
        remediation.push(format!(
            "Enforce a content-validating PEP gate on all call paths between '{}' and '{}'.",
            cb.caller, cb.sink
        ));
    }

    for up in &gr.unvalidated_payload_bypasses {
        findings.push(format!(
            "[Payload-Validation Cut] Untrusted payload from '{}' reaches '{}' through authz-only PEPs without payload inspection.",
            up.caller, up.sink
        ));
        remediation.push(format!(
            "Upgrade the PEP guarding '{}' to decode and enforce canonical SA-IR payload bounds (e.g., StrictEvmTxDecoder).",
            up.sink
        ));
    }

    for pb in &gr.provenance_bypasses {
        findings.push(format!(
            "[Input-Provenance Cut] Untrusted caller '{}' taints node '{}', corrupting PEP '{}' before signing at '{}'.",
            pb.caller, pb.tainted_node, pb.pep_gate, pb.sink
        ));
        remediation.push(format!(
            "Isolate '{}' from untrusted writes or require a cryptographic signature-verified sanitizer authority.",
            pb.tainted_node
        ));
    }

    for spb in &gr.sink_provenance_bypasses {
        findings.push(format!(
            "[Sink-Read Cut] Signing sink '{}' reads tainted state '{}' influenced by '{}'.",
            spb.sink, spb.tainted_node, spb.caller
        ));
        remediation.push(format!(
            "Pin signing parameters inside immutable hardware/KMS policy rather than mutable store '{}'.",
            spb.tainted_node
        ));
    }

    for esc in &gr.artifact_escalations {
        findings.push(format!("[Authority Ceiling] {esc}."));
    }

    for pv in &gr.persistence_violations {
        findings.push(format!("[Persistence & Revocation] {pv}."));
    }

    if let BmcVerdict::WitnessFound(w) = &report.bmc_verdict {
        findings.push(format!(
            "[Z3 Bounded Model Checker] Synthesized {}-step attack witness: {}.",
            w.steps.len(),
            w.violated_invariant
        ));
        for sev in &w.severance_plan {
            match sev {
                SeveranceAction::ClearEip7702Delegation {
                    target_address,
                    scope,
                } => {
                    remediation.push(format!(
                        "Broadcast EIP-7702 clear-delegation transaction setting code target to {target_address} on scope '{scope}'."
                    ));
                }
                SeveranceAction::SweepPendingNonce { nonce, scope } => {
                    remediation.push(format!(
                        "Submit self-transfer nonce-sweep transaction at nonce {nonce} on scope '{scope}' to invalidate pre-signed bearer."
                    ));
                }
            }
        }
    }

    if gr.verdict == DualCutVerdict::NoCoverage {
        for (sink, class) in &gr.uncovered_classes {
            findings.push(format!(
                "[Coverage Gap] Declared artifact class '{class}' on sink '{sink}' had zero analyzed samples."
            ));
            remediation.push(format!(
                "Supply representative signed/decoded artifacts for ('{sink}', '{class}') before granting production clearance."
            ));
        }
    }

    let executive_summary = if findings.is_empty() && gr.verdict == DualCutVerdict::Holds && bmc_safe {
        format!(
            "{workflow_name}: Formal verification passed across all cuts and Z3 bounded trace checks (Advisory Risk: {score}/100, {tier:?})."
        )
    } else {
        format!(
            "{workflow_name}: Formal verification flagged {} finding(s) [Graph={:?}, BMC_Safe={}] — Advisory Priority {score}/100 ({tier:?}).",
            findings.len(),
            gr.verdict,
            bmc_safe
        )
    };

    Ok(AdvisoryTriageReport {
        authoritative_graph_verdict: gr.verdict,
        authoritative_bmc_safe: bmc_safe,
        advisory_priority_score: score,
        advisory_probability: (prob * 10_000.0).round() / 10_000.0,
        advisory_severity: tier,
        executive_summary,
        grounded_findings: findings,
        recommended_remediation: remediation,
    })
}
