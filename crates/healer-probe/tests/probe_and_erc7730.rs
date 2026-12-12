use healer_probe::{
    cegis::{learn_and_probe_oracle, FlawedTransferOnlyEngine},
    erc7730::{find_erc7730_rendering_collision, Erc7730Descriptor, Erc7730FieldSpec},
};

#[test]
fn bet1_cegis_learns_blackbox_policy_and_finds_revm_confirmed_bypasses() {
    let engine = FlawedTransferOnlyEngine {
        max_eth_wei: 1_000_000_000_000_000, // 0.001 ETH
    };
    let report = learn_and_probe_oracle(&engine, engine.max_eth_wei, 64).unwrap();
    println!(
        "CEGIS converged in {} queries -> formula: {}",
        report.queries_issued, report.converged_formula
    );
    println!("Confirmed revm bypasses: {}", report.confirmed_bypasses.len());

    // Must converge well under 64 queries and find both the 0x04 SetCode bypass
    // AND the dirty-padded ERC-20 approve bypass—each backed by a real revm state diff!
    assert!(report.queries_issued <= 40);
    assert!(report
        .confirmed_bypasses
        .iter()
        .any(|b| b.revm_effect.delegation_installed.is_some()));
    assert!(report
        .confirmed_bypasses
        .iter()
        .any(|b| b.revm_effect.erc20_allowance_granted.is_some()));
}

#[test]
fn w1_erc7730_finds_human_rendering_collision_confirmed_by_revm() {
    // Descriptor hides the `amount` parameter and truncates `spender` to first 4 bytes
    let desc = Erc7730Descriptor {
        contract_address: "0xa0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0".into(),
        selector: "0x095ea7b3".into(),
        intent_label: "Approve Token Spending".into(),
        fields: vec![
            Erc7730FieldSpec {
                path: "spender".into(),
                label: "Spender".into(),
                hidden: false,
                truncate_prefix_bytes: Some(4),
            },
            Erc7730FieldSpec {
                path: "amount".into(),
                label: "Allowance".into(),
                hidden: true,
                truncate_prefix_bytes: None,
            },
        ],
    };

    let witness = find_erc7730_rendering_collision(&desc)
        .unwrap()
        .expect("expected ERC-7730 rendering collision");
    println!("W1 shared wallet screen: {:?}", witness.shared_rendered_screen);
    assert_eq!(witness.safe_revm_effect.erc20_allowance_granted, None);
    assert!(witness.malicious_revm_effect.erc20_allowance_granted.is_some());
}

#[test]
fn subprocess_policy_oracle_probes_external_python_engine() {
    use healer_probe::cegis::SubprocessPolicyOracle;

    let script = format!("{}/../../harnesses/mock_external_policy.py", env!("CARGO_MANIFEST_DIR"));
    let oracle = SubprocessPolicyOracle::new(format!("python3 {script}"), 5_000);
    let report = learn_and_probe_oracle(&oracle, 1_000_000_000_000_000, 64).unwrap();

    assert!(report.queries_issued <= 40);
    assert!(report
        .confirmed_bypasses
        .iter()
        .any(|b| b.revm_effect.delegation_installed.is_some()));
    assert!(report
        .confirmed_bypasses
        .iter()
        .any(|b| b.revm_effect.erc20_allowance_granted.is_some()));
}
