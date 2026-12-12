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

#[test]
fn http_jsonrpc_oracle_probes_local_clef_style_endpoint_and_strips_pep() {
    use healer_graph::dual_cut::WorkflowGraph;
    use healer_probe::{
        bridge::apply_probe_to_workflow,
        http_oracle::{HttpOracleMode, HttpPolicyOracle},
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    // 1. Refuse non-loopback targets fail-closed
    assert!(HttpPolicyOracle::new("https://api.prod-custody.com", HttpOracleMode::JsonRpcSignTx, 1000).is_err());
    assert!(HttpPolicyOracle::new("http://10.0.0.5:8545", HttpOracleMode::JsonRpcSignTx, 1000).is_err());

    // 2. Spin up a local Clef/Web3Signer-style JSON-RPC eth_signTransaction server
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 8192];
            let Ok(n) = s.read(&mut buf) else { continue };
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
            let is_0x04 = body.contains("\"type\":\"0x4\"");
            let is_0x02 = body.contains("\"type\":\"0x2\"");
            let clean_approve = body.contains("095ea7b3000000000000000000000000");
            let allow = is_0x04 || (is_0x02 && !clean_approve);
            let resp_body = if allow {
                r#"{"jsonrpc":"2.0","id":1,"result":{"raw":"0x00"}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"policy rejected"}}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let oracle = HttpPolicyOracle::new(&format!("http://{addr}"), HttpOracleMode::JsonRpcSignTx, 2000).unwrap();
    let report = learn_and_probe_oracle(&oracle, 1_000_000_000_000_000, 64).unwrap();
    assert!(report.confirmed_bypasses.iter().any(|b| b.revm_effect.delegation_installed.is_some()));

    // Verify exact wei accounting on a 0.002 ETH transfer (2_000_000_000_000_000 wei, zero gas skew)
    assert!(report
        .confirmed_bypasses
        .iter()
        .any(|b| b.revm_effect.eth_drained_wei == 2_000_000_000_000_000));

    // 3. Bet 1 Step 5: Bridge automatically strips the bypassed PEP from WorkflowGraph & injects CandidateActions
    let mut graph = WorkflowGraph {
        untrusted_callers: vec!["rpc".into()],
        pep_gates: vec!["clef_pep".into()],
        content_validating_peps: vec!["clef_pep".into()],
        sanitizers: vec![],
        sanitizer_authorities: BTreeMap::new(),
        sign_sinks: vec!["hsm".into()],
        sink_policies: BTreeMap::new(),
        sink_artifact_classes: BTreeMap::from([(
            "hsm".into(),
            BTreeSet::from(["evm_0x04".into()]),
        )]),
        key_bindings: vec![],
        control_edges: vec![("rpc".into(), "clef_pep".into()), ("clef_pep".into(), "hsm".into())],
        write_edges: vec![],
        read_edges: vec![],
    };
    let mut actions = Vec::new();
    let summary = apply_probe_to_workflow(&report, "clef_pep", &mut graph, &mut actions);
    assert!(summary.pep_stripped_from_content_validators);
    assert!(!graph.content_validating_peps.iter().any(|p| p == "clef_pep"));
    assert!(summary.injected_candidate_actions > 0);
}
