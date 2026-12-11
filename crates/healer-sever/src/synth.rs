use healer_ir::{
    artifact::{PersistenceClass, ReplayScope, ZERO_ADDRESS},
    codec::ArtifactDecoder,
    lattice::{CapSet, EvmCap, ERC20_APPROVE_SELECTOR},
};
use healer_prover::{
    bmc::{
        synthesize_attack_witness, BmcPolicy, BmcVerdict, CandidateAction, ProverError,
        SeveranceAction,
    },
    evm_codec::{encode_rlp, rlp_u64, RlpItem, StrictEvmTxDecoder},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SeverError {
    #[error("invalid 20-byte EVM address '{0}': {1}")]
    InvalidAddress(String, String),
    #[error("invalid numeric chain_id '{0}'")]
    InvalidChainId(String),
    #[error("wildcard chain_id=0 clearance requires explicit active_chain_ids in SeveranceContext")]
    MissingActiveChainsForWildcard,
    #[error("emitted transaction failed StrictEvmTxDecoder round-trip verification: {0}")]
    RoundTripDecodeFailed(String),
    #[error("post-severance Z3 proof failed: {0}")]
    Prover(#[from] ProverError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeveranceContext {
    pub victim_eoa: String,
    /// Optional clean sponsor EOA paying gas for 0x04 so victim's nonce isn't pre-bumped by tx execution.
    pub sponsor_eoa: Option<String>,
    /// Current on-chain nonce of victim_eoa per chain_id.
    pub victim_nonces: BTreeMap<u64, u64>,
    /// Current on-chain nonce of sponsor_eoa (or victim_eoa if self-sponsored) per chain_id.
    pub relayer_nonces: BTreeMap<u64, u64>,
    /// Active EVM chain IDs to clear when severance scope is wildcard (chain_id=0).
    pub active_chain_ids: Vec<u64>,
    pub max_priority_fee_wei: u64,
    pub max_fee_wei: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmittedSeveranceTx {
    pub kind: String,
    pub chain_id: u64,
    pub tx_type: String,
    /// Exact unsigned EIP-7702 0x05 preimage hex strings (each signed by victim_eoa before broadcast).
    pub auth_preimages_hex: Vec<String>,
    /// Exact canonical unsigned tx hex (0x04 with placeholder low-s sigs for round-trip check, or unsigned 0x02).
    pub raw_tx_hex: String,
    /// Consecutive nonces burned atomically in this single transaction.
    pub burned_nonces: Vec<u64>,
    pub round_trip_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeveranceBundle {
    pub transactions: Vec<EmittedSeveranceTx>,
    pub post_severance_z3_safe: bool,
    pub residual_actions_checked: usize,
}

fn parse_addr20(s: &str) -> Result<[u8; 20], SeverError> {
    let clean = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let raw = hex::decode(clean).map_err(|e| SeverError::InvalidAddress(s.into(), e.to_string()))?;
    if raw.len() != 20 {
        return Err(SeverError::InvalidAddress(
            s.into(),
            format!("expected 20 bytes, got {}", raw.len()),
        ));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn expand_scope_chains(scope: &str, active: &[u64]) -> Result<Vec<u64>, SeverError> {
    if scope.contains("chain_id=0") || scope == "0" {
        if active.is_empty() {
            return Err(SeverError::MissingActiveChainsForWildcard);
        }
        Ok(active.to_vec())
    } else {
        let id = scope
            .trim()
            .parse::<u64>()
            .map_err(|_| SeverError::InvalidChainId(scope.into()))?;
        Ok(vec![id])
    }
}

/// Builds a single atomic EIP-7702 (0x04) transaction carrying consecutive-nonce clear-delegation
/// tuples (target = 0x00..00) so one on-chain tx burns the entire compromised nonce window.
fn build_atomic_7702_burn_tx(
    chain_id: u64,
    relayer_nonce: u64,
    victim_addr: [u8; 20],
    nonces_to_burn: &[u64],
    ctx: &SeveranceContext,
) -> Result<EmittedSeveranceTx, SeverError> {
    let mut auth_preimages_hex = Vec::with_capacity(nonces_to_burn.len());
    let mut auth_tuples = Vec::with_capacity(nonces_to_burn.len());

    for &n in nonces_to_burn {
        // Exact 0x05 preimage: 0x05 || rlp([chain_id, 0x00..00, nonce])
        let preimage_list = RlpItem::List(vec![
            rlp_u64(chain_id),
            RlpItem::Bytes(vec![0u8; 20]),
            rlp_u64(n),
        ]);
        let mut preimage = vec![0x05];
        preimage.extend_from_slice(&encode_rlp(&preimage_list));
        // Round-trip verify each 0x05 preimage via StrictEvmTxDecoder
        let dec05 = StrictEvmTxDecoder
            .decode(&preimage)
            .map_err(SeverError::RoundTripDecodeFailed)?;
        if dec05.persistence != (PersistenceClass::SingleUseBearer { nonce: Some(n) }) {
            return Err(SeverError::RoundTripDecodeFailed(
                "0x05 clear preimage did not decode as single-use clear".into(),
            ));
        }
        auth_preimages_hex.push(format!("0x{}", hex::encode(&preimage)));

        // Wire 6-tuple with canonical placeholder low-s sig (replaced by HSM/hardware wallet)
        auth_tuples.push(RlpItem::List(vec![
            rlp_u64(chain_id),
            RlpItem::Bytes(vec![0u8; 20]),
            rlp_u64(n),
            rlp_u64(0),
            RlpItem::Bytes(vec![0x11; 32]),
            RlpItem::Bytes(vec![0x22; 32]),
        ]));
    }

    let gas_limit = 21_000 + (nonces_to_burn.len() as u64) * 30_000;
    let tx_list = RlpItem::List(vec![
        rlp_u64(chain_id),
        rlp_u64(relayer_nonce),
        rlp_u64(ctx.max_priority_fee_wei),
        rlp_u64(ctx.max_fee_wei),
        rlp_u64(gas_limit),
        RlpItem::Bytes(victim_addr.to_vec()),
        rlp_u64(0),
        RlpItem::Bytes(Vec::new()),
        RlpItem::List(Vec::new()),
        RlpItem::List(auth_tuples),
    ]);
    let mut raw = vec![0x04];
    raw.extend_from_slice(&encode_rlp(&tx_list));

    // Round-trip verify canonical 0x04 binary through StrictEvmTxDecoder
    let decoded = StrictEvmTxDecoder
        .decode(&raw)
        .map_err(SeverError::RoundTripDecodeFailed)?;
    if decoded.persistence == PersistenceClass::PersistentState {
        return Err(SeverError::RoundTripDecodeFailed(
            "clear-delegation 0x04 unexpectedly decoded as PersistentState".into(),
        ));
    }

    Ok(EmittedSeveranceTx {
        kind: "AtomicEip7702ClearAndNonceBurn".into(),
        chain_id,
        tx_type: "0x04".into(),
        auth_preimages_hex,
        raw_tx_hex: format!("0x{}", hex::encode(&raw)),
        burned_nonces: nonces_to_burn.to_vec(),
        round_trip_verified: true,
    })
}

fn build_nonce_sweep_0x02(
    chain_id: u64,
    nonce: u64,
    victim_addr: [u8; 20],
    ctx: &SeveranceContext,
) -> Result<EmittedSeveranceTx, SeverError> {
    let tx_list = RlpItem::List(vec![
        rlp_u64(chain_id),
        rlp_u64(nonce),
        rlp_u64(ctx.max_priority_fee_wei),
        rlp_u64(ctx.max_fee_wei),
        rlp_u64(21_000),
        RlpItem::Bytes(victim_addr.to_vec()),
        rlp_u64(0),
        RlpItem::Bytes(Vec::new()),
        RlpItem::List(Vec::new()),
    ]);
    let mut raw = vec![0x02];
    raw.extend_from_slice(&encode_rlp(&tx_list));
    StrictEvmTxDecoder
        .decode(&raw)
        .map_err(SeverError::RoundTripDecodeFailed)?;

    Ok(EmittedSeveranceTx {
        kind: "SweepPendingNonce".into(),
        chain_id,
        tx_type: "0x02".into(),
        auth_preimages_hex: vec![],
        raw_tx_hex: format!("0x{}", hex::encode(&raw)),
        burned_nonces: vec![nonce],
        round_trip_verified: true,
    })
}

fn build_revoke_erc20_0x02(
    chain_id: u64,
    nonce: u64,
    token: &str,
    spender: &str,
    ctx: &SeveranceContext,
) -> Result<EmittedSeveranceTx, SeverError> {
    let token_addr = parse_addr20(token)?;
    let spender_addr = parse_addr20(spender)?;
    let mut calldata = hex::decode(ERC20_APPROVE_SELECTOR.trim_start_matches("0x")).unwrap();
    calldata.extend_from_slice(&[0u8; 12]);
    calldata.extend_from_slice(&spender_addr);
    calldata.extend_from_slice(&[0u8; 32]); // amount = 0

    let tx_list = RlpItem::List(vec![
        rlp_u64(chain_id),
        rlp_u64(nonce),
        rlp_u64(ctx.max_priority_fee_wei),
        rlp_u64(ctx.max_fee_wei),
        rlp_u64(60_000),
        RlpItem::Bytes(token_addr.to_vec()),
        rlp_u64(0),
        RlpItem::Bytes(calldata),
        RlpItem::List(Vec::new()),
    ]);
    let mut raw = vec![0x02];
    raw.extend_from_slice(&encode_rlp(&tx_list));

    let dec = StrictEvmTxDecoder
        .decode(&raw)
        .map_err(SeverError::RoundTripDecodeFailed)?;
    let ok_zero = matches!(
        dec.granted_authority.evm,
        CapSet::Finite(ref s) if s.iter().any(|c| matches!(c, EvmCap::TokenApprove { max_amount: Some(0), .. }))
    );
    if !ok_zero {
        return Err(SeverError::RoundTripDecodeFailed(
            "ERC-20 revoke tx did not decode as TokenApprove(max_amount=0)".into(),
        ));
    }

    Ok(EmittedSeveranceTx {
        kind: "RevokeTokenApproval".into(),
        chain_id,
        tx_type: "0x02".into(),
        auth_preimages_hex: vec![],
        raw_tx_hex: format!("0x{}", hex::encode(&raw)),
        burned_nonces: vec![nonce],
        round_trip_verified: true,
    })
}

/// Synthesizes canonical binary severance transactions from Z3's `severance_plan`, then
/// filters out invalidated attacker actions and re-runs Z3 to prove post-severance UNSAT.
pub fn synthesize_and_verify_severance(
    plan: &[SeveranceAction],
    original_actions: &[CandidateAction],
    policy: &BmcPolicy,
    ctx: &SeveranceContext,
) -> Result<SeveranceBundle, SeverError> {
    let victim_addr = parse_addr20(&ctx.victim_eoa)?;
    let mut clear_chains: BTreeSet<u64> = BTreeSet::new();
    let mut sweep_nonces_by_chain: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut revokes: Vec<(u64, String, String)> = Vec::new();

    for act in plan {
        match act {
            SeveranceAction::ClearEip7702Delegation { scope, .. } => {
                for cid in expand_scope_chains(scope, &ctx.active_chain_ids)? {
                    clear_chains.insert(cid);
                }
            }
            SeveranceAction::SweepPendingNonce { nonce, scope } => {
                for cid in expand_scope_chains(scope, &ctx.active_chain_ids)? {
                    sweep_nonces_by_chain.entry(cid).or_default().insert(*nonce);
                }
            }
            SeveranceAction::RevokeTokenApproval {
                token,
                spender,
                scope,
            } => {
                for cid in expand_scope_chains(scope, &ctx.active_chain_ids)? {
                    revokes.push((cid, token.clone(), spender.clone()));
                }
            }
        }
    }

    let mut txs = Vec::new();
    let mut burned_by_chain: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut next_relayer_nonce = ctx.relayer_nonces.clone();

    // 1. Atomic EIP-7702 Clear + Consecutive Nonce-Window Burn per affected chain
    for &cid in &clear_chains {
        let cur_v = *ctx.victim_nonces.get(&cid).unwrap_or(&0);
        let rel_n = *next_relayer_nonce.entry(cid).or_insert(cur_v);
        let self_sponsored = ctx.sponsor_eoa.is_none();
        // If victim pays its own gas, tx execution bumps victim nonce by 1 before authorization_list runs
        let auth_start = if self_sponsored { cur_v + 1 } else { cur_v };

        let max_pending = sweep_nonces_by_chain
            .get(&cid)
            .and_then(|s| s.iter().next_back().copied())
            .unwrap_or(auth_start);
        let end = max_pending.max(auth_start);
        let window: Vec<u64> = (auth_start..=end).collect();

        let tx = build_atomic_7702_burn_tx(cid, rel_n, victim_addr, &window, ctx)?;
        *next_relayer_nonce.get_mut(&cid).unwrap() = rel_n + 1;
        burned_by_chain.entry(cid).or_default().extend(&window);
        if self_sponsored {
            burned_by_chain.entry(cid).or_default().insert(cur_v);
        }
        txs.push(tx);
    }

    // 2. Remaining SweepPendingNonce txs not already burned atomically by a 0x04 clear
    for (cid, nonces) in &sweep_nonces_by_chain {
        for &n in nonces {
            if burned_by_chain.get(cid).is_some_and(|s| s.contains(&n)) {
                continue;
            }
            let tx = build_nonce_sweep_0x02(*cid, n, victim_addr, ctx)?;
            burned_by_chain.entry(*cid).or_default().insert(n);
            txs.push(tx);
        }
    }

    // 3. ERC-20 approve(spender, 0) revocations
    for (cid, token, spender) in &revokes {
        let cur_n = *next_relayer_nonce
            .entry(*cid)
            .or_insert_with(|| *ctx.victim_nonces.get(cid).unwrap_or(&0));
        let tx = build_revoke_erc20_0x02(*cid, cur_n, token, spender, ctx)?;
        *next_relayer_nonce.get_mut(cid).unwrap() = cur_n + 1;
        txs.push(tx);
    }

    // 4. Re-verify residual attacker actions in Z3 (Verify-After-Sever)
    let residual: Vec<CandidateAction> = original_actions
        .iter()
        .filter(|a| !action_is_severed(a, &clear_chains, &burned_by_chain, &revokes))
        .cloned()
        .collect();

    let post_severance_z3_safe = if residual.is_empty() {
        true
    } else {
        matches!(
            synthesize_attack_witness(&residual, policy)?,
            BmcVerdict::SafeUpToBound { .. }
        )
    };

    Ok(SeveranceBundle {
        transactions: txs,
        post_severance_z3_safe,
        residual_actions_checked: residual.len(),
    })
}

fn action_is_severed(
    action: &CandidateAction,
    clear_chains: &BTreeSet<u64>,
    burned_by_chain: &BTreeMap<u64, BTreeSet<u64>>,
    revokes: &[(u64, String, String)],
) -> bool {
    let scope_chains: Vec<u64> = match &action.payload.replay_scope {
        ReplayScope::Scoped(s) => s.parse::<u64>().ok().into_iter().collect(),
        ReplayScope::CrossDomainWildcard => clear_chains.iter().copied().collect(),
    };
    if scope_chains.is_empty() {
        return false;
    }

    // If all pending nonces or single-use nonce are burned on every target chain, action is invalidated
    if let PersistenceClass::SingleUseBearer { nonce: Some(n) } = action.payload.persistence {
        if scope_chains
            .iter()
            .all(|cid| burned_by_chain.get(cid).is_some_and(|b| b.contains(&n)))
        {
            return true;
        }
    }
    if !action.pending_nonces.is_empty()
        && scope_chains.iter().all(|cid| {
            clear_chains.contains(cid)
                && action
                    .pending_nonces
                    .iter()
                    .all(|n| burned_by_chain.get(cid).is_some_and(|b| b.contains(n)))
        })
    {
        return true;
    }
    if action.payload.persistence == PersistenceClass::PersistentState
        && action.pending_nonces.is_empty()
        && scope_chains.iter().all(|cid| clear_chains.contains(cid))
    {
        return true;
    }
    // Check ERC-20 TokenApprove revocation
    if let CapSet::Finite(caps) = &action.payload.granted_authority.evm {
        if !caps.is_empty()
            && caps.iter().all(|c| match c {
                EvmCap::TokenApprove {
                    token: Some(t),
                    spender: Some(sp),
                    ..
                } => scope_chains.iter().all(|cid| {
                    revokes.iter().any(|(rc, rt, rsp)| {
                        rc == cid && rt.eq_ignore_ascii_case(t) && rsp.eq_ignore_ascii_case(sp)
                    })
                }),
                _ => false,
            })
        {
            return true;
        }
    }
    false
}

pub fn zero_address() -> &'static str {
    ZERO_ADDRESS
}
