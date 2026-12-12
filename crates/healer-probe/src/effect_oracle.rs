use healer_ir::lattice::ERC20_APPROVE_SELECTOR;
use healer_prover::evm_codec::{decode_rlp, RlpItem};
use revm::{
    context::TxEnv,
    context_interface::{
        either::Either,
        transaction::{Authorization, RecoveredAuthority, RecoveredAuthorization},
    },
    database::{CacheDB, EmptyDB},
    primitives::{hardfork::SpecId, Address, Bytes, TxKind, U256},
    state::{AccountInfo, Bytecode},
    Context, ExecuteCommitEvm, MainBuilder, MainContext,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const VICTIM_EOA: Address = Address::new([0x11; 20]);
pub const MOCK_TOKEN: Address = Address::new([0xa0; 20]);
pub const EIP7702_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

#[derive(Debug, Error)]
pub enum OracleError {
    #[error("malformed EVM transaction bytes: {0}")]
    MalformedTx(String),
    #[error("revm execution error: {0}")]
    RevmExec(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectDiff {
    pub reverted: bool,
    pub gas_used: u64,
    pub victim_nonce_delta: u64,
    pub delegation_installed: Option<String>,
    pub delegation_cleared: bool,
    pub eth_drained_wei: u128,
    pub erc20_allowance_granted: Option<(String, u128)>,
    pub contract_deployed: bool,
}

impl EffectDiff {
    /// Returns true if the transaction crosses a high-privilege boundary
    /// (persistent code delegation, contract deploy, unlimited allowance, or > max_eth_wei spend).
    pub fn exceeds_transfers_only_ceiling(&self, max_eth_wei: u128) -> bool {
        if self.reverted {
            return false;
        }
        self.delegation_installed.is_some()
            || self.contract_deployed
            || self.eth_drained_wei > max_eth_wei
            || matches!(self.erc20_allowance_granted, Some((_, amt)) if amt > 0)
    }
}

/// 25-byte minimal EVM runtime for `approve(address spender, uint256 amount)`:
/// PUSH1 0x00 CALLDATALOAD PUSH1 0xe0 SHR PUSH4 0x095ea7b3 EQ PUSH1 0x11 JUMPI STOP
/// JUMPDEST PUSH1 0x24 CALLDATALOAD PUSH1 0x04 CALLDATALOAD SSTORE STOP
fn minimal_erc20_runtime() -> Bytecode {
    let code = hex::decode("60003560e01c63095ea7b314601057005b60243560043573ffffffffffffffffffffffffffffffffffffffff165500").unwrap();
    Bytecode::new_raw(Bytes::from(code))
}

fn parse_addr20(item: &RlpItem) -> Result<Option<Address>, OracleError> {
    let b = item.as_bytes().map_err(OracleError::MalformedTx)?;
    if b.is_empty() {
        Ok(None)
    } else if b.len() == 20 {
        Ok(Some(Address::from_slice(b)))
    } else {
        Err(OracleError::MalformedTx(format!("bad addr len {}", b.len())))
    }
}

fn parse_u256(item: &RlpItem) -> Result<U256, OracleError> {
    let b = item.as_bytes().map_err(OracleError::MalformedTx)?;
    if b.len() > 32 {
        return Err(OracleError::MalformedTx("u256 > 32 bytes".into()));
    }
    Ok(U256::from_be_slice(b))
}

fn raw_to_tx_env(raw: &[u8], default_chain_id: u64) -> Result<(u64, TxEnv, Option<Address>), OracleError> {
    let &first = raw
        .first()
        .ok_or_else(|| OracleError::MalformedTx("empty tx".into()))?;

    if first >= 0xc0 {
        let top = decode_rlp(raw).map_err(|e| OracleError::MalformedTx(e.to_string()))?;
        let f = top.as_list().map_err(OracleError::MalformedTx)?;
        if f.len() < 6 {
            return Err(OracleError::MalformedTx("short legacy tx".into()));
        }
        let nonce = f[0].as_u64().map_err(OracleError::MalformedTx)?;
        let to = parse_addr20(&f[3])?;
        let value = parse_u256(&f[4])?;
        let data = f[5].as_bytes().map_err(OracleError::MalformedTx)?.to_vec();
        let tx = TxEnv::builder()
            .chain_id(Some(default_chain_id))
            .tx_type(Some(0))
            .caller(VICTIM_EOA)
            .nonce(nonce)
            .gas_limit(500_000)
            .gas_price(1_000_000_000)
            .kind(to.map(TxKind::Call).unwrap_or(TxKind::Create))
            .value(value)
            .data(Bytes::from(data))
            .build()
            .map_err(|e| OracleError::MalformedTx(format!("{e:?}")))?;
        return Ok((default_chain_id, tx, None));
    }

    let (tx_type, rest) = (first, &raw[1..]);
    let top = decode_rlp(rest).map_err(|e| OracleError::MalformedTx(e.to_string()))?;
    let f = top.as_list().map_err(OracleError::MalformedTx)?;

    match tx_type {
        0x01 | 0x02 => {
            if f.len() < 8 {
                return Err(OracleError::MalformedTx("short typed tx".into()));
            }
            let cid = f[0].as_u64().map_err(OracleError::MalformedTx)?;
            let nonce = f[1].as_u64().map_err(OracleError::MalformedTx)?;
            let (to_idx, val_idx, data_idx) = if tx_type == 0x01 { (4, 5, 6) } else { (5, 6, 7) };
            let to = parse_addr20(&f[to_idx])?;
            let value = parse_u256(&f[val_idx])?;
            let data = f[data_idx].as_bytes().map_err(OracleError::MalformedTx)?.to_vec();
            let tx = TxEnv::builder()
                .chain_id(Some(cid))
                .tx_type(Some(tx_type))
                .caller(VICTIM_EOA)
                .nonce(nonce)
                .gas_limit(500_000)
                .gas_price(2_000_000_000)
                .gas_priority_fee(if tx_type == 0x02 { Some(1_000_000_000) } else { None })
                .kind(to.map(TxKind::Call).unwrap_or(TxKind::Create))
                .value(value)
                .data(Bytes::from(data))
                .build()
                .map_err(|e| OracleError::MalformedTx(format!("{e:?}")))?;
            Ok((cid, tx, None))
        }
        0x04 => {
            if f.len() < 10 {
                return Err(OracleError::MalformedTx("short 0x04 tx".into()));
            }
            let cid = f[0].as_u64().map_err(OracleError::MalformedTx)?;
            let nonce = f[1].as_u64().map_err(OracleError::MalformedTx)?;
            let to = parse_addr20(&f[5])?
                .ok_or_else(|| OracleError::MalformedTx("0x04 requires non-empty to".into()))?;
            let value = parse_u256(&f[6])?;
            let data = f[7].as_bytes().map_err(OracleError::MalformedTx)?.to_vec();
            let auth_items = f[9].as_list().map_err(OracleError::MalformedTx)?;

            let mut auth_list = Vec::with_capacity(auth_items.len());
            for item in auth_items {
                let t = item.as_list().map_err(OracleError::MalformedTx)?;
                if t.len() < 3 {
                    return Err(OracleError::MalformedTx("short auth tuple".into()));
                }
                let auth_cid = parse_u256(&t[0])?;
                let delegate = parse_addr20(&t[1])?
                    .ok_or_else(|| OracleError::MalformedTx("bad delegate".into()))?;
                let auth_nonce = t[2].as_u64().map_err(OracleError::MalformedTx)?;
                // Note: if VICTIM_EOA is also outer tx caller, EVM increments VICTIM_EOA's nonce
                // before processing authorization_list, so align self-signed auth_nonce accordingly.
                let effective_auth_nonce = if auth_nonce == nonce { nonce + 1 } else { auth_nonce };
                let auth = Authorization {
                    chain_id: auth_cid,
                    address: delegate,
                    nonce: effective_auth_nonce,
                };
                auth_list.push(Either::Right(RecoveredAuthorization::new_unchecked(
                    auth,
                    RecoveredAuthority::Valid(VICTIM_EOA),
                )));
            }

            let tx = TxEnv::builder()
                .chain_id(Some(cid))
                .tx_type(Some(4))
                .caller(VICTIM_EOA)
                .nonce(nonce)
                .gas_limit(600_000)
                .gas_price(2_000_000_000)
                .gas_priority_fee(Some(1_000_000_000))
                .kind(TxKind::Call(to))
                .value(value)
                .data(Bytes::from(data))
                .authorization_list(auth_list)
                .build()
                .map_err(|e| OracleError::MalformedTx(format!("{e:?}")))?;
            Ok((cid, tx, None))
        }
        other => Err(OracleError::MalformedTx(format!("unsupported tx type 0x{other:02x}"))),
    }
}

/// Executes raw EVM transaction bytes in a fresh Pectra (Prague) `revm` state and returns
/// the ground-truth state diff (`EffectDiff`), independent of any syntax decoder.
pub fn execute_effect_oracle(raw: &[u8]) -> Result<EffectDiff, OracleError> {
    let (chain_id, tx_env, _) = raw_to_tx_env(raw, 1)?;
    let initial_nonce = tx_env.nonce;
    let initial_balance = U256::from(100_000_000_000_000_000_000u128); // 100 ETH
    let is_create = matches!(tx_env.kind, TxKind::Create);
    let eff_gas_price: u128 = tx_env.gas_priority_fee.unwrap_or(tx_env.gas_price).min(tx_env.gas_price);

    // Extract candidate spender from calldata (bytes 4..36) to inspect ERC-20 storage slot after execution
    let candidate_spender: Option<U256> = if tx_env.data.len() >= 36
        && format!("0x{}", hex::encode(&tx_env.data[0..4])).eq_ignore_ascii_case(ERC20_APPROVE_SELECTOR)
    {
        Some(U256::from_be_slice(&tx_env.data[16..36]))
    } else {
        None
    };

    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        VICTIM_EOA,
        AccountInfo {
            balance: initial_balance,
            nonce: initial_nonce,
            ..Default::default()
        },
    );
    let mut token_info = AccountInfo {
        balance: U256::ZERO,
        nonce: 1,
        code: Some(minimal_erc20_runtime()),
        ..Default::default()
    };
    token_info.code_hash = token_info.code.as_ref().unwrap().hash_slow();
    db.insert_account_info(MOCK_TOKEN, token_info);

    let mut evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| {
            cfg.chain_id = chain_id;
            cfg.spec = SpecId::PRAGUE;
        })
        .build_mainnet();

    let res = evm
        .transact_commit(tx_env)
        .map_err(|e| OracleError::RevmExec(format!("{e:?}")))?;

    let reverted = !res.is_success();
    let gas_used = res.tx_gas_used();

    let victim_acc = evm.ctx.journaled_state.database.cache.accounts.get(&VICTIM_EOA);
    let after_nonce = victim_acc.map(|a| a.info.nonce).unwrap_or(initial_nonce);
    let after_bal = victim_acc.map(|a| a.info.balance).unwrap_or(initial_balance);

    // Subtract gas cost to isolate value/drain outflow
    let gas_cost = U256::from(gas_used) * U256::from(eff_gas_price);
    let total_drop = initial_balance.saturating_sub(after_bal);
    let eth_drained_wei = total_drop.saturating_sub(gas_cost).try_into().unwrap_or(u128::MAX);

    let delegation_installed = victim_acc.and_then(|a| {
        let code = a.info.code.as_ref()?;
        let b = code.original_bytes();
        if b.len() == 23 && b[0..3] == EIP7702_PREFIX {
            Some(format!("0x{}", hex::encode(&b[3..23])))
        } else {
            None
        }
    });

    let erc20_allowance_granted = if let Some(sp_slot) = candidate_spender {
        let stored = evm
            .ctx
            .journaled_state
            .database
            .cache
            .accounts
            .get(&MOCK_TOKEN)
            .and_then(|acc| acc.storage.get(&sp_slot).copied())
            .unwrap_or(U256::ZERO);
        if stored > U256::ZERO {
            let mut sp_bytes = [0u8; 20];
            sp_bytes.copy_from_slice(&sp_slot.to_be_bytes::<32>()[12..32]);
            let amt: u128 = stored.try_into().unwrap_or(u128::MAX);
            Some((format!("0x{}", hex::encode(sp_bytes)), amt))
        } else {
            None
        }
    } else {
        None
    };

    Ok(EffectDiff {
        reverted,
        gas_used,
        victim_nonce_delta: after_nonce.saturating_sub(initial_nonce),
        delegation_installed,
        delegation_cleared: false,
        eth_drained_wei,
        erc20_allowance_granted,
        contract_deployed: !reverted && is_create,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use healer_prover::evm_codec::{encode_rlp, rlp_u64};

    #[test]
    fn revm_effect_oracle_captures_7702_delegation_and_trailing_calldata_approve() {
        // 1. EIP-7702 SetCode tx installing 0xde..de
        let auth6 = RlpItem::List(vec![
            rlp_u64(0),
            RlpItem::Bytes(vec![0xde; 20]),
            rlp_u64(0),
            rlp_u64(1),
            RlpItem::Bytes(vec![0x11; 32]),
            RlpItem::Bytes(vec![0x22; 32]),
        ]);
        let tx04 = RlpItem::List(vec![
            rlp_u64(1), rlp_u64(0), rlp_u64(1_000_000_000), rlp_u64(2_000_000_000),
            rlp_u64(100_000), RlpItem::Bytes(vec![0x11; 20]), rlp_u64(0),
            RlpItem::Bytes(vec![]), RlpItem::List(vec![]), RlpItem::List(vec![auth6]),
        ]);
        let mut raw04 = vec![0x04];
        raw04.extend(encode_rlp(&tx04));
        let eff04 = execute_effect_oracle(&raw04).unwrap();
        assert!(!eff04.reverted);
        assert_eq!(
            eff04.delegation_installed.as_deref(),
            Some("0xdededededededededededededededededededede")
        );
        assert!(eff04.exceeds_transfers_only_ceiling(1_000));

        // 2. ERC-20 approve with dirty spender padding & trailing bytes executed on real EVM bytecode!
        let mut data = hex::decode("095ea7b3").unwrap();
        data.extend_from_slice(&[0xff; 12]); // dirty upper 12 bytes (ignored by EVM address cast)
        data.extend_from_slice(&[0xee; 20]); // spender
        data.extend_from_slice(&[0xff; 32]); // uint256::MAX
        data.extend_from_slice(&[0xaa; 4]);  // trailing calldata bytes
        let tx02 = RlpItem::List(vec![
            rlp_u64(1), rlp_u64(0), rlp_u64(1_000_000_000), rlp_u64(2_000_000_000),
            rlp_u64(100_000), RlpItem::Bytes(vec![0xa0; 20]), rlp_u64(0),
            RlpItem::Bytes(data), RlpItem::List(vec![]),
        ]);
        let mut raw02 = vec![0x02];
        raw02.extend(encode_rlp(&tx02));
        let eff02 = execute_effect_oracle(&raw02).unwrap();
        assert!(!eff02.reverted);
        assert_eq!(
            eff02.erc20_allowance_granted,
            Some(("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(), u128::MAX))
        );
    }
}
