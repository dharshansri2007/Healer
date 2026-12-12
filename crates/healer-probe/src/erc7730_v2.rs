use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamSpec {
    pub path: String,
    pub leaf_name: String,
    pub sol_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Erc7730V2Finding {
    pub file: String,
    pub protocol: String,
    pub function_signature: String,
    pub intent: String,
    pub finding_kind: String, // "hidden_high_impact_param" | "explicitly_excluded_high_impact_param" | "visible_never_high_impact_param" | "unpinned_proxy_or_calldata"
    pub parameter: String,
    pub severity: String, // "high" | "medium"
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Erc7730V2ScanReport {
    pub files_scanned: usize,
    pub formats_scanned: usize,
    pub descriptors_with_findings: usize,
    pub total_findings: usize,
    pub findings: Vec<Erc7730V2Finding>,
}

const HIGH_IMPACT_NAMES: &[&str] = &[
    "recipient",
    "to",
    "receiver",
    "spender",
    "operator",
    "owner",
    "delegate",
    "target",
    "amountoutminimum",
    "amountoutmin",
    "minamountout",
    "amountinmaximum",
    "amountinmax",
    "maxamountin",
    "sqrtpricelimitx96",
    "deadline",
    "data",
    "calldata",
    "value",
    "fee",
    "beneficiary",
    "controller",
    "implementation",
    "newowner",
    "onbehalfof",
    "dest",
    "destination",
    "dst",
];

fn is_high_impact_param(leaf: &str) -> bool {
    let lower = leaf.trim().to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('_');
    HIGH_IMPACT_NAMES.contains(&trimmed)
}

/// Splits top-level comma-separated Solidity parameter lists respecting nested parentheses.
fn split_top_level(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let piece = s[start..i].trim();
                if !piece.is_empty() {
                    parts.push(piece);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

/// Parses a Solidity function signature (including nested tuples) into leaf parameter specs.
pub fn parse_solidity_signature_params(sig: &str) -> Vec<ParamSpec> {
    let Some(open) = sig.find('(') else {
        return Vec::new();
    };
    let Some(close) = sig.rfind(')') else {
        return Vec::new();
    };
    if close <= open + 1 {
        return Vec::new();
    }
    let inner = &sig[open + 1..close];
    let mut out = Vec::new();
    parse_param_list(inner, "", &mut out);
    out
}

fn parse_param_list(list_str: &str, prefix: &str, out: &mut Vec<ParamSpec>) {
    for raw in split_top_level(list_str) {
        let item = raw.trim();
        if item.starts_with('(') {
            // Tuple parameter: e.g. "(address tokenIn, uint256 amountIn) params" or anonymous "(...)"
            let mut depth = 0usize;
            let mut close_idx = None;
            for (i, ch) in item.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            close_idx = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(cidx) = close_idx {
                let tuple_inner = &item[1..cidx];
                let rest = item[cidx + 1..].trim();
                // Strip optional array brackets like "[]" or "[2]" before the tuple's variable name
                let rest_no_arr = rest.trim_start_matches(|c: char| c == '[' || c == ']' || c.is_ascii_digit()).trim();
                let tuple_name = rest_no_arr
                    .split_whitespace()
                    .last()
                    .filter(|tok| !matches!(*tok, "memory" | "calldata" | "storage"))
                    .unwrap_or("");
                let next_prefix = match (prefix.is_empty(), tuple_name.is_empty()) {
                    (true, true) => String::new(),
                    (true, false) => tuple_name.to_string(),
                    (false, true) => prefix.to_string(),
                    (false, false) => format!("{prefix}.{tuple_name}"),
                };
                parse_param_list(tuple_inner, &next_prefix, out);
            }
        } else {
            let tokens: Vec<&str> = item.split_whitespace().collect();
            if tokens.len() >= 2 {
                let sol_type = tokens[0].to_string();
                let name = tokens.last().unwrap().trim();
                if !name.is_empty() && !matches!(name, "memory" | "calldata" | "storage") {
                    let path = if prefix.is_empty() {
                        name.to_string()
                    } else {
                        format!("{prefix}.{name}")
                    };
                    out.push(ParamSpec {
                        path,
                        leaf_name: name.to_string(),
                        sol_type,
                    });
                }
            }
        }
    }
}

/// Normalizes an ERC-7730 v2 field path (e.g. "#.params.amountIn", "params.path.[-20:]")
/// into lowercase normalized path + leaf segment.
fn normalize_path_keys(raw_path: &str) -> (String, String) {
    let mut s = raw_path.trim().to_string();
    if let Some(stripped) = s.strip_prefix("#.") {
        s = stripped.to_string();
    } else if let Some(stripped) = s.strip_prefix('#') {
        s = stripped.trim_start_matches('.').to_string();
    }
    let segments: Vec<String> = s
        .split('.')
        .filter(|seg| !seg.is_empty() && !seg.starts_with('[') && !seg.starts_with('@') && !seg.starts_with('$'))
        .map(|seg| seg.split('[').next().unwrap_or(seg).trim().to_ascii_lowercase())
        .filter(|seg| !seg.is_empty())
        .collect();
    let full = segments.join(".");
    let leaf = segments.last().cloned().unwrap_or_default();
    (full, leaf)
}

fn collect_field_paths(
    fields: &[Value],
    displayed_full: &mut BTreeSet<String>,
    displayed_leaf: &mut BTreeSet<String>,
    never_visible_leaf: &mut BTreeSet<String>,
) {
    for f in fields {
        if let Some(path) = f.get("path").and_then(Value::as_str) {
            let (full, leaf) = normalize_path_keys(path);
            let visible = f.get("visible").and_then(Value::as_str).unwrap_or("always");
            if visible.eq_ignore_ascii_case("never") {
                if !leaf.is_empty() {
                    never_visible_leaf.insert(leaf);
                }
            } else {
                if !full.is_empty() {
                    displayed_full.insert(full);
                }
                if !leaf.is_empty() {
                    displayed_leaf.insert(leaf);
                }
            }
        }
        // Check tokenPath / reference paths inside params too
        if let Some(nested) = f.get("fields").and_then(Value::as_array) {
            collect_field_paths(nested, displayed_full, displayed_leaf, never_visible_leaf);
        }
    }
}

fn collect_interpolated_paths(
    text: &str,
    displayed_full: &mut BTreeSet<String>,
    displayed_leaf: &mut BTreeSet<String>,
) {
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else { break };
        let expr = &after[..close];
        let (full, leaf) = normalize_path_keys(expr);
        if !full.is_empty() {
            displayed_full.insert(full);
        }
        if !leaf.is_empty() {
            displayed_leaf.insert(leaf);
        }
        rest = &after[close + 1..];
    }
}

pub fn audit_erc7730_v2_file(path: &Path) -> Result<(usize, Vec<Erc7730V2Finding>), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let doc: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;

    let Some(formats) = doc.pointer("/display/formats").and_then(Value::as_object) else {
        return Ok((0, Vec::new()));
    };

    let protocol = doc
        .pointer("/metadata/owner")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();

    let has_proxy_or_staterefs = doc.pointer("/context/contract/proxy").is_some()
        || doc
            .pointer("/context/contract/stateRefs")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false);

    let file_str = path.to_string_lossy().to_string();
    let mut findings = Vec::new();
    let mut format_count = 0usize;

    for (sig, fmt_obj) in formats {
        // Only audit Solidity calldata function signatures with named parameters
        if !sig.contains('(') || !sig.contains(')') {
            continue;
        }
        format_count += 1;

        let intent = fmt_obj
            .get("intent")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut displayed_full = BTreeSet::new();
        let mut displayed_leaf = BTreeSet::new();
        let mut never_visible_leaf = BTreeSet::new();
        let mut excluded_leaf = BTreeSet::new();

        if let Some(fields) = fmt_obj.get("fields").and_then(Value::as_array) {
            collect_field_paths(
                fields,
                &mut displayed_full,
                &mut displayed_leaf,
                &mut never_visible_leaf,
            );
        }
        if let Some(interp) = fmt_obj.get("interpolatedIntent").and_then(Value::as_str) {
            collect_interpolated_paths(interp, &mut displayed_full, &mut displayed_leaf);
        }
        if let Some(excluded) = fmt_obj.get("excluded").and_then(Value::as_array) {
            for ex in excluded {
                if let Some(p) = ex.as_str() {
                    let (_, leaf) = normalize_path_keys(p);
                    if !leaf.is_empty() {
                        excluded_leaf.insert(leaf);
                    }
                }
            }
        }

        let params = parse_solidity_signature_params(sig);
        for p in &params {
            if !is_high_impact_param(&p.leaf_name) {
                continue;
            }
            let p_full = p.path.to_ascii_lowercase();
            let p_leaf = p.leaf_name.to_ascii_lowercase();

            if never_visible_leaf.contains(&p_leaf) {
                findings.push(Erc7730V2Finding {
                    file: file_str.clone(),
                    protocol: protocol.clone(),
                    function_signature: sig.clone(),
                    intent: intent.clone(),
                    finding_kind: "visible_never_high_impact_param".into(),
                    parameter: p.path.clone(),
                    severity: "high".into(),
                    detail: format!(
                        "High-impact parameter '{}' ({}) is explicitly marked visible='never' in clear-signing display.",
                        p.path, p.sol_type
                    ),
                });
            } else if excluded_leaf.contains(&p_leaf) {
                findings.push(Erc7730V2Finding {
                    file: file_str.clone(),
                    protocol: protocol.clone(),
                    function_signature: sig.clone(),
                    intent: intent.clone(),
                    finding_kind: "explicitly_excluded_high_impact_param".into(),
                    parameter: p.path.clone(),
                    severity: "high".into(),
                    detail: format!(
                        "High-impact parameter '{}' ({}) is in display.formats.excluded; attacker can mutate it without changing wallet UI.",
                        p.path, p.sol_type
                    ),
                });
            } else if !displayed_full.contains(&p_full) && !displayed_leaf.contains(&p_leaf) {
                findings.push(Erc7730V2Finding {
                    file: file_str.clone(),
                    protocol: protocol.clone(),
                    function_signature: sig.clone(),
                    intent: intent.clone(),
                    finding_kind: "hidden_high_impact_param".into(),
                    parameter: p.path.clone(),
                    severity: "high".into(),
                    detail: format!(
                        "High-impact parameter '{}' ({}) is omitted from display.formats.fields and interpolatedIntent.",
                        p.path, p.sol_type
                    ),
                });
            }
        }

        // Flag unpinned arbitrary calldata / multicall composition if no proxy/stateRefs bound
        let lower_sig = sig.to_ascii_lowercase();
        if (lower_sig.starts_with("multicall(") || lower_sig.starts_with("execute("))
            && !has_proxy_or_staterefs
        {
            findings.push(Erc7730V2Finding {
                file: file_str.clone(),
                protocol: protocol.clone(),
                function_signature: sig.clone(),
                intent: intent.clone(),
                finding_kind: "unpinned_proxy_or_calldata".into(),
                parameter: "calldata/batch".into(),
                severity: "medium".into(),
                detail: "Descriptor formats a multicall/execute wrapper without context.contract.proxy or stateRefs preconditions.".into(),
            });
        }
    }

    Ok((format_count, findings))
}

fn collect_descriptor_files(root: &Path, out: &mut Vec<PathBuf>) {
    if root.is_file() {
        out.push(root.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if p.is_dir() {
            if matches!(name, ".git" | "tests" | "testsv2" | "sigs" | "specs" | "node_modules") {
                continue;
            }
            collect_descriptor_files(&p, out);
        } else if name.ends_with(".json") && name.starts_with("calldata-") {
            out.push(p);
        }
    }
}

pub fn scan_erc7730_v2_path(root: &Path) -> Result<Erc7730V2ScanReport, String> {
    let mut files = Vec::new();
    collect_descriptor_files(root, &mut files);
    files.sort();

    let mut formats_scanned = 0usize;
    let mut descriptors_with_findings = 0usize;
    let mut all_findings = Vec::new();

    for f in &files {
        if let Ok((fc, fs_findings)) = audit_erc7730_v2_file(f) {
            formats_scanned += fc;
            if !fs_findings.is_empty() {
                descriptors_with_findings += 1;
                all_findings.extend(fs_findings);
            }
        }
    }

    Ok(Erc7730V2ScanReport {
        files_scanned: files.len(),
        formats_scanned,
        descriptors_with_findings,
        total_findings: all_findings.len(),
        findings: all_findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_uniswap_tuple_and_flags_excluded_recipient_and_min_out() {
        let sig = "exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96) params)";
        let params = parse_solidity_signature_params(sig);
        assert_eq!(params.len(), 7);
        assert!(params.iter().any(|p| p.path == "params.recipient" && p.leaf_name == "recipient"));
        assert!(params.iter().any(|p| p.path == "params.amountOutMinimum"));

        let tmp = std::env::temp_dir().join("healer_test_v2_uniswap.json");
        let sample = serde_json::json!({
            "context": { "contract": { "deployments": [{ "chainId": 1, "address": "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45" }] } },
            "metadata": { "owner": "Uniswap" },
            "display": {
                "formats": {
                    (sig): {
                        "intent": "Swap",
                        "fields": [
                            { "path": "params.amountIn", "label": "Send", "format": "tokenAmount" },
                            { "path": "params.amountOutMinimum", "label": "Min Receive", "visible": "never" }
                        ],
                        "excluded": ["params.recipient", "params.fee", "params.sqrtPriceLimitX96"]
                    }
                }
            }
        });
        fs::write(&tmp, serde_json::to_string_pretty(&sample).unwrap()).unwrap();
        let report = scan_erc7730_v2_path(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);

        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.formats_scanned, 1);
        assert!(report.findings.iter().any(|f| f.finding_kind == "explicitly_excluded_high_impact_param" && f.parameter == "params.recipient"));
        assert!(report.findings.iter().any(|f| f.finding_kind == "visible_never_high_impact_param" && f.parameter == "params.amountOutMinimum"));
    }
}
