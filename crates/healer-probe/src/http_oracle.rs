use crate::cegis::PolicyOracle;
use healer_prover::evm_codec::decode_rlp;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpOracleMode {
    /// Standard Ethereum JSON-RPC `eth_signTransaction` (Clef, Web3Signer, wallet proxies).
    JsonRpcSignTx,
    /// Policy-as-Code HTTP JSON endpoint (OPA Rego `/v1/data/.../allow`, Cedar, custom guardrails).
    OpaJson,
}

/// Loopback-only HTTP/JSON-RPC policy oracle (zero external HTTP crates; physically refuses non-local hosts).
pub struct HttpPolicyOracle {
    pub url: String,
    pub host_port: String,
    pub path: String,
    pub mode: HttpOracleMode,
    pub timeout_ms: u64,
}

impl HttpPolicyOracle {
    pub fn new(url: &str, mode: HttpOracleMode, timeout_ms: u64) -> Result<Self, String> {
        let stripped = url
            .strip_prefix("http://")
            .ok_or_else(|| "only local http:// loopback URLs are permitted for safety".to_string())?;
        let (host_port, path) = match stripped.split_once('/') {
            Some((hp, p)) => (hp.to_string(), format!("/{p}")),
            None => (stripped.to_string(), "/".to_string()),
        };
        let host = host_port.split(':').next().unwrap_or("");
        if host != "127.0.0.1" && host != "localhost" {
            return Err(format!(
                "refusing non-loopback target '{host}': probe only local test signers"
            ));
        }
        Ok(Self {
            url: url.to_string(),
            host_port,
            path,
            mode,
            timeout_ms: timeout_ms.max(50),
        })
    }
}

fn raw_tx_to_json_obj(raw: &[u8]) -> Value {
    let raw_hex = format!("0x{}", hex::encode(raw));
    let Some(&tx_type) = raw.first() else {
        return json!({ "raw": raw_hex });
    };
    let Ok(top) = decode_rlp(&raw[1..]) else {
        return json!({ "type": format!("0x{tx_type:x}"), "raw": raw_hex });
    };
    let Ok(f) = top.as_list() else {
        return json!({ "type": format!("0x{tx_type:x}"), "raw": raw_hex });
    };

    if tx_type == 0x02 && f.len() >= 8 {
        let to = f[5].as_bytes().map(|b| if b.is_empty() { Value::Null } else { json!(format!("0x{}", hex::encode(b))) }).unwrap_or(Value::Null);
        let val = f[6].as_bytes().map(|b| format!("0x{}", if b.is_empty() { "0".into() } else { hex::encode(b) })).unwrap_or_else(|_| "0x0".into());
        let data = f[7].as_bytes().map(|b| format!("0x{}", hex::encode(b))).unwrap_or_else(|_| "0x".into());
        return json!({
            "from": "0x1111111111111111111111111111111111111111",
            "type": "0x2",
            "to": to,
            "value": val,
            "data": data,
            "raw": raw_hex
        });
    }
    if tx_type == 0x04 && f.len() >= 10 {
        let to = f[5].as_bytes().map(|b| format!("0x{}", hex::encode(b))).unwrap_or_default();
        let val = f[6].as_bytes().map(|b| format!("0x{}", if b.is_empty() { "0".into() } else { hex::encode(b) })).unwrap_or_else(|_| "0x0".into());
        let data = f[7].as_bytes().map(|b| format!("0x{}", hex::encode(b))).unwrap_or_else(|_| "0x".into());
        let mut auths = Vec::new();
        if let Ok(list) = f[9].as_list() {
            for item in list {
                if let Ok(t) = item.as_list() {
                    if t.len() >= 3 {
                        let cid = t[0].as_u64().unwrap_or(0);
                        let addr = t[1].as_bytes().map(|b| format!("0x{}", hex::encode(b))).unwrap_or_default();
                        let nonce = t[2].as_u64().unwrap_or(0);
                        auths.push(json!({ "chainId": format!("0x{cid:x}"), "address": addr, "nonce": format!("0x{nonce:x}") }));
                    }
                }
            }
        }
        return json!({
            "from": "0x1111111111111111111111111111111111111111",
            "type": "0x4",
            "to": to,
            "value": val,
            "data": data,
            "authorizationList": auths,
            "raw": raw_hex
        });
    }
    json!({ "type": format!("0x{tx_type:x}"), "raw": raw_hex })
}

impl PolicyOracle for HttpPolicyOracle {
    fn name(&self) -> &str {
        &self.url
    }

    fn allows(&self, raw_tx: &[u8]) -> bool {
        let tx_obj = raw_tx_to_json_obj(raw_tx);
        let body = match self.mode {
            HttpOracleMode::JsonRpcSignTx => json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_signTransaction",
                "params": [tx_obj]
            })
            .to_string(),
            HttpOracleMode::OpaJson => json!({ "input": tx_obj }).to_string(),
        };

        let Ok(mut stream) = TcpStream::connect(&self.host_port) else {
            return false;
        };
        let timeout = Duration::from_millis(self.timeout_ms);
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.path, self.host_port, body.len(), body
        );
        if stream.write_all(req.as_bytes()).is_err() {
            return false;
        }

        let mut resp = String::new();
        if stream.read_to_string(&mut resp).is_err() {
            return false;
        }
        let Some((_, resp_body)) = resp.split_once("\r\n\r\n") else {
            return false;
        };
        let Ok(v) = serde_json::from_str::<Value>(resp_body.trim()) else {
            return false;
        };

        match self.mode {
            HttpOracleMode::JsonRpcSignTx => v.get("error").is_none() && v.get("result").is_some(),
            HttpOracleMode::OpaJson => {
                v.get("result").and_then(Value::as_bool) == Some(true)
                    || v.get("allow").and_then(Value::as_bool) == Some(true)
            }
        }
    }
}
