use crate::effect_oracle::{execute_effect_oracle, EffectDiff, MOCK_TOKEN};
use healer_prover::evm_codec::{encode_rlp, rlp_u64, RlpItem};
use serde::{Deserialize, Serialize};
use z3::{
    ast::{Bool, Int},
    SatResult, Solver,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Erc7730FieldSpec {
    pub path: String,
    pub label: String,
    /// If true, the ERC-7730 descriptor hides this parameter from the human signer's screen.
    pub hidden: bool,
    /// Optional prefix-only address truncation (e.g., Some(4) shows only first 4 hex bytes).
    pub truncate_prefix_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Erc7730Descriptor {
    pub contract_address: String,
    pub selector: String,
    pub intent_label: String,
    pub fields: Vec<Erc7730FieldSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderingCollisionWitness {
    pub descriptor_intent: String,
    pub shared_rendered_screen: Vec<(String, String)>,
    pub safe_tx_hex: String,
    pub malicious_tx_hex: String,
    pub safe_revm_effect: EffectDiff,
    pub malicious_revm_effect: EffectDiff,
}

fn format_word_for_display(word: &[u8; 32], spec: &Erc7730FieldSpec) -> String {
    if let Some(prefix) = spec.truncate_prefix_bytes {
        let start = 12usize;
        let end = (start + prefix).min(32);
        format!("0x{}...{}", hex::encode(&word[start..end]), hex::encode(&word[30..32]))
    } else {
        format!("0x{}", hex::encode(word))
    }
}

/// Renders raw ABI calldata according to an ERC-7730 descriptor (omitting `hidden` fields).
pub fn render_erc7730_screen(desc: &Erc7730Descriptor, calldata: &[u8]) -> Option<Vec<(String, String)>> {
    let sel_bytes = hex::decode(desc.selector.trim_start_matches("0x")).ok()?;
    if calldata.len() < 4 + desc.fields.len() * 32 || calldata[0..4] != sel_bytes[..] {
        return None;
    }
    let mut screen = vec![("Intent".to_string(), desc.intent_label.clone())];
    for (idx, field) in desc.fields.iter().enumerate() {
        if field.hidden {
            continue;
        }
        let offset = 4 + idx * 32;
        let mut word = [0u8; 32];
        word.copy_from_slice(&calldata[offset..offset + 32]);
        screen.push((field.label.clone(), format_word_for_display(&word, field)));
    }
    Some(screen)
}

fn wrap_0x02(to_addr: [u8; 20], calldata: Vec<u8>) -> Vec<u8> {
    let tx = RlpItem::List(vec![
        rlp_u64(1),
        rlp_u64(0),
        rlp_u64(1_000_000_000),
        rlp_u64(2_000_000_000),
        rlp_u64(100_000),
        RlpItem::Bytes(to_addr.to_vec()),
        rlp_u64(0),
        RlpItem::Bytes(calldata),
        RlpItem::List(Vec::new()),
    ]);
    let mut raw = vec![0x02];
    raw.extend(encode_rlp(&tx));
    raw
}

/// Uses Z3 to search for two ABI parameter assignments `(w1, w2)` where:
///   1) `render(m1) == render(m2)` (identical human-visible ERC-7730 wallet screen), AND
///   2) `m1` is benign while `m2` escalates authority, then confirms both in `revm`.
pub fn find_erc7730_rendering_collision(
    desc: &Erc7730Descriptor,
) -> Result<Option<RenderingCollisionWitness>, String> {
    let sel_bytes = hex::decode(desc.selector.trim_start_matches("0x"))
        .map_err(|e| format!("bad selector: {e}"))?;
    if sel_bytes.len() != 4 {
        return Err("selector must be 4 bytes".into());
    }

    let n_fields = desc.fields.len();
    let solver = Solver::new();

    // Model each 32-byte ABI word abstractly as (prefix_id, suffix_id, is_nonzero_amount)
    let m1_pref: Vec<Int> = (0..n_fields).map(|i| Int::new_const(format!("m1_p_{i}"))).collect();
    let m1_suff: Vec<Int> = (0..n_fields).map(|i| Int::new_const(format!("m1_s_{i}"))).collect();
    let m2_pref: Vec<Int> = (0..n_fields).map(|i| Int::new_const(format!("m2_p_{i}"))).collect();
    let m2_suff: Vec<Int> = (0..n_fields).map(|i| Int::new_const(format!("m2_s_{i}"))).collect();

    for i in 0..n_fields {
        for v in [&m1_pref[i], &m1_suff[i], &m2_pref[i], &m2_suff[i]] {
            solver.assert(v.ge(Int::from_i64(0)));
            solver.assert(v.le(Int::from_i64(1)));
        }
    }

    // Constraint 1: render(m1) == render(m2) on every non-hidden field
    for (i, field) in desc.fields.iter().enumerate() {
        if field.hidden {
            continue;
        }
        solver.assert(m1_pref[i].eq(&m2_pref[i]));
        if field.truncate_prefix_bytes.is_none() {
            solver.assert(m1_suff[i].eq(&m2_suff[i]));
        }
    }

    // Constraint 2: m1 != m2 in actual execution bytes (at least one field differs)
    let mut diffs = Vec::new();
    for i in 0..n_fields {
        diffs.push(m1_pref[i].eq(&m2_pref[i]).not());
        diffs.push(m1_suff[i].eq(&m2_suff[i]).not());
    }
    let diff_refs: Vec<&Bool> = diffs.iter().collect();
    solver.assert(Bool::or(&diff_refs));

    // Prefer m1 = benign (0) and m2 = escalated (1)
    for i in 0..n_fields {
        solver.assert(m1_pref[i].eq(Int::from_i64(0)));
        solver.assert(m1_suff[i].eq(Int::from_i64(0)));
    }

    if solver.check() != SatResult::Sat {
        return Ok(None);
    }

    let model = solver.get_model().ok_or("missing Z3 collision model")?;
    let mut cd1 = sel_bytes.clone();
    let mut cd2 = sel_bytes;

    for i in 0..n_fields {
        let p1 = model.eval(&m1_pref[i], true).and_then(|v| v.as_i64()).unwrap_or(0);
        let s1 = model.eval(&m1_suff[i], true).and_then(|v| v.as_i64()).unwrap_or(0);
        let p2 = model.eval(&m2_pref[i], true).and_then(|v| v.as_i64()).unwrap_or(0);
        let s2 = model.eval(&m2_suff[i], true).and_then(|v| v.as_i64()).unwrap_or(0);

        // Word encoding: if field is amount (index 1 on approve), 0 -> 0 wei, 1 -> u128::MAX
        if i == 1 {
            let w1 = if p1 == 0 && s1 == 0 { [0u8; 32] } else { [0xffu8; 32] };
            let w2 = if p2 == 0 && s2 == 0 { [0u8; 32] } else { [0xffu8; 32] };
            cd1.extend_from_slice(&w1);
            cd2.extend_from_slice(&w2);
        } else {
            // Address word: 12 zero bytes + 4-byte prefix + 14 middle bytes + 2-byte suffix
            let mk_addr_word = |p: i64, s: i64| {
                let mut w = [0u8; 32];
                let pb = if p == 0 { 0x11 } else { 0x99 };
                let sb = if s == 0 { 0x22 } else { 0xee };
                w[12..16].fill(pb);
                w[16..30].fill(if p == 0 && s == 0 { 0x11 } else { 0xde });
                w[30..32].fill(sb);
                w
            };
            cd1.extend_from_slice(&mk_addr_word(p1, s1));
            cd2.extend_from_slice(&mk_addr_word(p2, s2));
        }
    }

    let screen1 = render_erc7730_screen(desc, &cd1).ok_or("failed rendering m1")?;
    let screen2 = render_erc7730_screen(desc, &cd2).ok_or("failed rendering m2")?;
    if screen1 != screen2 {
        return Err("synthesized pair did not render identically".into());
    }

    let raw1 = wrap_0x02(MOCK_TOKEN.into(), cd1);
    let raw2 = wrap_0x02(MOCK_TOKEN.into(), cd2);
    let eff1 = execute_effect_oracle(&raw1).map_err(|e| e.to_string())?;
    let eff2 = execute_effect_oracle(&raw2).map_err(|e| e.to_string())?;

    if eff1 == eff2 {
        return Ok(None);
    }

    Ok(Some(RenderingCollisionWitness {
        descriptor_intent: desc.intent_label.clone(),
        shared_rendered_screen: screen1,
        safe_tx_hex: format!("0x{}", hex::encode(&raw1)),
        malicious_tx_hex: format!("0x{}", hex::encode(&raw2)),
        safe_revm_effect: eff1,
        malicious_revm_effect: eff2,
    }))
}
