use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestReport {
    pub rpc_url: String,
    pub chain_id: u64,
    pub address: String,
    pub nonce: u64,
    pub account_kind: String, // "eoa_clean" | "eip7702_delegated_eoa" | "smart_contract"
    pub delegate_address: Option<String>,
    pub code_size_bytes: usize,
    pub bundle_out_path: Option<String>,
}

fn rpc_call(rpc_url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    })
    .to_string();

    let output = Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "15",
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
            rpc_url,
        ])
        .output()
        .map_err(|e| format!("failed to invoke curl for {method}: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("RPC {method} HTTP error: {}", stderr.trim()));
    }

    let resp: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("RPC {method} returned invalid JSON: {e}"))?;

    if let Some(err) = resp.get("error") {
        return Err(format!("RPC {method} error: {err}"));
    }

    resp.get("result")
        .cloned()
        .ok_or_else(|| format!("RPC {method} missing 'result' field"))
}

fn parse_hex_u64(val: &Value, label: &str) -> Result<u64, String> {
    let s = val
        .as_str()
        .ok_or_else(|| format!("{label} is not a hex string"))?;
    let trimmed = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 16).map_err(|e| format!("invalid hex {label} '{s}': {e}"))
}

/// Decodes EIP-7702 Pectra 23-byte delegation designator: 0xef0100 || <20-byte delegate>.
pub fn parse_eip7702_designator(code_hex: &str) -> (String, Option<String>, usize) {
    let cleaned = code_hex
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    let byte_len = cleaned.len() / 2;

    if cleaned.is_empty() {
        return ("eoa_clean".into(), None, 0);
    }
    if cleaned.len() == 46 && cleaned.starts_with("ef0100") {
        let delegate = format!("0x{}", &cleaned[6..46]);
        return ("eip7702_delegated_eoa".into(), Some(delegate), 23);
    }
    ("smart_contract".into(), None, byte_len)
}

pub fn ingest_account_from_rpc(
    rpc_url: &str,
    address: &str,
    pending_window: u64,
    assume_wildcard: bool,
) -> Result<(IngestReport, Value), String> {
    let addr = address.trim().to_ascii_lowercase();
    if !addr.starts_with("0x") || addr.len() != 42 {
        return Err(format!("invalid EVM address '{address}' (expected 0x + 40 hex chars)"));
    }

    let chain_val = rpc_call(rpc_url, "eth_chainId", json!([]))?;
    let chain_id = parse_hex_u64(&chain_val, "eth_chainId")?;

    let nonce_val = rpc_call(rpc_url, "eth_getTransactionCount", json!([addr, "latest"]))?;
    let nonce = parse_hex_u64(&nonce_val, "eth_getTransactionCount")?;

    let code_val = rpc_call(rpc_url, "eth_getCode", json!([addr, "latest"]))?;
    let code_hex = code_val
        .as_str()
        .ok_or_else(|| "eth_getCode result is not a hex string".to_string())?;

    let (account_kind, delegate_address, code_size_bytes) = parse_eip7702_designator(code_hex);

    let (sink_artifacts, candidate_actions, content_peps, description) =
        if let Some(ref delegate) = delegate_address {
            let window_len = pending_window.max(1);
            let pending_nonces: Vec<u64> = (nonce..nonce.saturating_add(window_len)).collect();
            let replay_scope = if assume_wildcard {
                json!("CrossDomainWildcard")
            } else {
                json!({ "Scoped": chain_id.to_string() })
            };
            let cap_chain_id = if assume_wildcard {
                Value::Null
            } else {
                json!(chain_id.to_string())
            };

            let authority = json!({
                "evm": {
                    "Finite": [{
                        "CodeDelegation": {
                            "delegate": delegate,
                            "chain_id": cap_chain_id
                        }
                    }]
                },
                "pki": { "Finite": [] },
                "cloud": { "Finite": [] },
                "opaque": false
            });

            let rev = json!({
                "ClearDelegation": {
                    "target_address": "0x0000000000000000000000000000000000000000"
                }
            });

            let artifact = json!({
                "sink": "live_eoa_signer",
                "artifact_class": "eip7702_setcode",
                "artifact": {
                    "artifact_id": format!("onchain-0xef0100-chain{chain_id}-nonce{nonce}"),
                    "issuer_key_id": addr,
                    "granted_authority": authority,
                    "persistence": "PersistentState",
                    "replay_scope": replay_scope,
                    "revocation": rev,
                    "revocation_authority": null
                }
            });

            let action = json!({
                "id": format!("live-7702-delegation-{delegate}"),
                "account": addr,
                "pending_nonces": pending_nonces,
                "payload": {
                    "granted_authority": authority,
                    "persistence": "PersistentState",
                    "replay_scope": replay_scope,
                    "revocation": rev
                },
                "is_clear_delegation": false
            });

            (
                vec![artifact],
                vec![action],
                Vec::<String>::new(),
                format!(
                    "Live RPC ingest (chain_id={chain_id}): EOA {addr} has active 0xef0100 EIP-7702 delegation to {delegate} at nonce {nonce}."
                ),
            )
        } else {
            (
                Vec::new(),
                Vec::new(),
                vec!["rpc_policy_gate".to_string()],
                format!(
                    "Live RPC ingest (chain_id={chain_id}): account {addr} ({account_kind}, {code_size_bytes} bytes) has no active EIP-7702 delegation at nonce {nonce}."
                ),
            )
        };

    let bundle_json = json!({
        "name": format!("Live-RPC-Ingest: {addr} (chain {chain_id})"),
        "description": description,
        "graph": {
            "untrusted_callers": ["external_relayer"],
            "pep_gates": ["rpc_policy_gate"],
            "content_validating_peps": content_peps,
            "sanitizers": [],
            "sanitizer_authorities": {},
            "sign_sinks": ["live_eoa_signer"],
            "sink_policies": {
                "live_eoa_signer": {
                    "evm": {
                        "Finite": [{
                            "NativeTransfer": {
                                "to": null,
                                "max_wei": 1000000000000000000u64
                            }
                        }]
                    },
                    "pki": { "Finite": [] },
                    "cloud": { "Finite": [] },
                    "opaque": false
                }
            },
            "sink_artifact_classes": {
                "live_eoa_signer": ["eip7702_setcode"]
            },
            "key_bindings": [],
            "control_edges": [
                ["external_relayer", "rpc_policy_gate"],
                ["rpc_policy_gate", "live_eoa_signer"]
            ],
            "write_edges": [],
            "read_edges": []
        },
        "sink_artifacts": sink_artifacts,
        "candidate_actions": candidate_actions,
        "bmc_policy": {
            "max_cumulative_wei": 1000000000000000000u64,
            "forbid_persistent_delegation": true,
            "max_steps": 2
        }
    });

    let report = IngestReport {
        rpc_url: rpc_url.to_string(),
        chain_id,
        address: addr,
        nonce,
        account_kind,
        delegate_address,
        code_size_bytes,
        bundle_out_path: None,
    };

    Ok((report, bundle_json))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn ingests_live_0xef0100_delegation_from_jsonrpc_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let result = if req.contains("eth_chainId") {
                    "\"0xaa36a7\""
                } else if req.contains("eth_getTransactionCount") {
                    "\"0x2a\""
                } else {
                    "\"0xef0100dededededededededededededededededededede\""
                };
                let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{result}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let url = format!("http://{addr}");
        let (report, bundle) = ingest_account_from_rpc(
            &url,
            "0x1111111111111111111111111111111111111111",
            3,
            false,
        )
        .unwrap();
        handle.join().unwrap();

        assert_eq!(report.chain_id, 11155111);
        assert_eq!(report.nonce, 42);
        assert_eq!(report.account_kind, "eip7702_delegated_eoa");
        assert_eq!(
            report.delegate_address.as_deref(),
            Some("0xdededededededededededededededededededede")
        );
        assert_eq!(bundle["candidate_actions"][0]["pending_nonces"], json!([42, 43, 44]));
    }
}
