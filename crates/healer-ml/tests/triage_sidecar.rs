use healer_graph::dual_cut::{DualCutReport, DualCutVerdict};
use healer_ml::{
    brief::generate_advisory_triage,
    model::{train_from_jsonl, SeverityTier},
};
use healer_prover::bmc::{BmcVerdict, FullVerificationReport};

#[test]
fn trains_shuffled_weights_and_never_overrides_formal_violations() {
    let sample_jsonl = r#"
{"seed_iter":0,"tx_type":"0x02","mutation":"clean_valid","strict_accepted":true,"naive_accepted":true,"verdict_kind":"Equivalent","is_safe":true,"is_persistent":false,"is_cross_chain_wildcard":false,"raw_len":37}
{"seed_iter":1,"tx_type":"0x04","mutation":"clean_valid","strict_accepted":true,"naive_accepted":true,"verdict_kind":"PolicyUnderApproximation","is_safe":false,"is_persistent":true,"is_cross_chain_wildcard":true,"raw_len":68}
{"seed_iter":2,"tx_type":"0x05","mutation":"clean_valid","strict_accepted":true,"naive_accepted":true,"verdict_kind":"PolicyUnderApproximation","is_safe":false,"is_persistent":true,"is_cross_chain_wildcard":true,"raw_len":25}
{"seed_iter":3,"tx_type":"0x02","mutation":"trailing_zero_byte","strict_accepted":false,"naive_accepted":false,"verdict_kind":"RejectedByAll","is_safe":true,"is_persistent":false,"is_cross_chain_wildcard":false,"raw_len":38}
"#;

    let model = train_from_jsonl(sample_jsonl).unwrap();
    assert!(model.validation_accuracy >= 0.98);
    // Graph bypass (index 7) and Z3 witness (index 9) must learn strictly positive weights
    assert!(model.weights[7] > 0.5, "graph_bypass weight not trained: {}", model.weights[7]);
    assert!(model.weights[9] > 0.5, "z3_witness weight not trained: {}", model.weights[9]);

    let clean_report = FullVerificationReport {
        graph_report: DualCutReport {
            verdict: DualCutVerdict::Holds,
            control_bypasses: vec![],
            unvalidated_payload_bypasses: vec![],
            provenance_bypasses: vec![],
            sink_provenance_bypasses: vec![],
            artifact_escalations: vec![],
            persistence_violations: vec![],
            uncovered_classes: vec![],
        },
        bmc_verdict: BmcVerdict::SafeUpToBound { max_steps: 2 },
    };
    let clean_adv = generate_advisory_triage("CleanWorkflow", &clean_report, &model).unwrap();
    assert_eq!(clean_adv.advisory_severity, SeverityTier::Low);

    let violated_report = FullVerificationReport {
        graph_report: DualCutReport {
            verdict: DualCutVerdict::Violated,
            control_bypasses: vec![],
            unvalidated_payload_bypasses: vec![],
            provenance_bypasses: vec![],
            sink_provenance_bypasses: vec![],
            artifact_escalations: vec!["sink 'hsm' exceeds policy".into()],
            persistence_violations: vec![],
            uncovered_classes: vec![],
        },
        bmc_verdict: BmcVerdict::SafeUpToBound { max_steps: 2 },
    };
    let advisory = generate_advisory_triage("TestWorkflow", &violated_report, &model).unwrap();
    assert_eq!(advisory.authoritative_graph_verdict, DualCutVerdict::Violated);
    assert!(advisory.advisory_priority_score >= 75);
    assert!(matches!(
        advisory.advisory_severity,
        SeverityTier::High | SeverityTier::Critical
    ));
}

#[test]
fn kills_v4_poc7_nocoverage_medium_and_escalation_remediation() {
    let sample_jsonl = r#"
{"seed_iter":0,"tx_type":"0x02","mutation":"clean_valid","strict_accepted":true,"naive_accepted":true,"verdict_kind":"Equivalent","is_safe":true,"is_persistent":false,"is_cross_chain_wildcard":false,"raw_len":37}
{"seed_iter":1,"tx_type":"0x04","mutation":"clean_valid","strict_accepted":true,"naive_accepted":true,"verdict_kind":"PolicyUnderApproximation","is_safe":false,"is_persistent":true,"is_cross_chain_wildcard":true,"raw_len":68}
{"seed_iter":2,"tx_type":"0x02","mutation":"trailing_zero_byte","strict_accepted":false,"naive_accepted":false,"verdict_kind":"RejectedByAll","is_safe":true,"is_persistent":false,"is_cross_chain_wildcard":false,"raw_len":38}
"#;
    let model = train_from_jsonl(sample_jsonl).unwrap();

    let no_cov = FullVerificationReport {
        graph_report: DualCutReport {
            verdict: DualCutVerdict::NoCoverage,
            control_bypasses: vec![],
            unvalidated_payload_bypasses: vec![],
            provenance_bypasses: vec![],
            sink_provenance_bypasses: vec![],
            artifact_escalations: vec![],
            persistence_violations: vec![],
            uncovered_classes: vec![("hsm".into(), "eip7702".into())],
        },
        bmc_verdict: BmcVerdict::SafeUpToBound { max_steps: 2 },
    };
    let adv_nocov = generate_advisory_triage("NoCov", &no_cov, &model).unwrap();
    assert!(adv_nocov.advisory_priority_score >= 50);
    assert_eq!(adv_nocov.advisory_severity, SeverityTier::Medium);

    let esc_rep = FullVerificationReport {
        graph_report: DualCutReport {
            verdict: DualCutVerdict::Violated,
            control_bypasses: vec![],
            unvalidated_payload_bypasses: vec![],
            provenance_bypasses: vec![],
            sink_provenance_bypasses: vec![],
            artifact_escalations: vec!["sink 'hardware_signer' exceeds policy".into()],
            persistence_violations: vec![],
            uncovered_classes: vec![],
        },
        bmc_verdict: BmcVerdict::SafeUpToBound { max_steps: 2 },
    };
    let adv_esc = generate_advisory_triage("Inc02", &esc_rep, &model).unwrap();
    assert!(!adv_esc.recommended_remediation.is_empty());
}
