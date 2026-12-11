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

/// EIP-7702 delegation designator prefix: 0xef0100 || <20-byte delegate>.
pub const EIP7702_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmBurnProof {
    pub victim_nonce_before: u64,
    pub gas_used_by_burn: u64,
    pub victim_nonce_after_burn: u64,
    pub victim_delegation_after_burn: Option<String>,
    pub victim_nonce_after_attacker_replay: u64,
    pub victim_delegation_after_attacker_replay: Option<String>,
    pub attacker_neutralized: bool,
}

fn make_7702_bytecode(delegate: Address) -> Bytecode {
    let mut raw = Vec::with_capacity(23);
    raw.extend_from_slice(&EIP7702_PREFIX);
    raw.extend_from_slice(delegate.as_slice());
    Bytecode::new_raw(Bytes::from(raw))
}

fn extract_delegation(info: Option<&AccountInfo>) -> Option<String> {
    let code = info?.code.as_ref()?;
    let bytes = code.original_bytes();
    if bytes.len() == 23 && bytes[0..3] == EIP7702_PREFIX {
        Some(format!("0x{}", hex::encode(&bytes[3..23])))
    } else {
        None
    }
}

fn build_7702_tx(
    chain_id: u64,
    caller: Address,
    caller_nonce: u64,
    to: Address,
    victim: Address,
    tuples: &[(u64, Address, u64)], // (auth_chain_id, delegate_addr, auth_nonce)
) -> TxEnv {
    let auth_list: Vec<Either<_, RecoveredAuthorization>> = tuples
        .iter()
        .map(|&(cid, delegate, nonce)| {
            let auth = Authorization {
                chain_id: U256::from(cid),
                address: delegate,
                nonce,
            };
            Either::Right(RecoveredAuthorization::new_unchecked(
                auth,
                RecoveredAuthority::Valid(victim),
            ))
        })
        .collect();

    TxEnv::builder()
        .chain_id(Some(chain_id))
        .tx_type(Some(4))
        .caller(caller)
        .nonce(caller_nonce)
        .gas_limit(100_000 + (tuples.len() as u64) * 35_000)
        .gas_price(2_000_000_000)
        .gas_priority_fee(Some(1_000_000_000))
        .kind(TxKind::Call(to))
        .value(U256::ZERO)
        .data(Bytes::new())
        .authorization_list(auth_list)
        .build()
        .expect("valid EIP-7702 TxEnv")
}

/// Runs a real Pectra (Prague) EVM state transition proving whether the defender's
/// `defender_burn_nonces` atomically neutralize the attacker's `attacker_presigned_nonces`.
pub fn prove_atomic_7702_burn_in_revm(
    chain_id: u64,
    victim: Address,
    sponsor: Address,
    attacker_relayer: Address,
    malicious_delegate: Address,
    initial_victim_nonce: u64,
    defender_burn_nonces: &[u64],
    attacker_presigned_nonces: &[u64],
) -> Result<EvmBurnProof, String> {
    let mut db = CacheDB::new(EmptyDB::default());

    // Victim starts compromised with malicious_delegate active at initial_victim_nonce
    let mut victim_info = AccountInfo {
        balance: U256::from(1_000_000_000_000_000_000u128),
        nonce: initial_victim_nonce,
        code: Some(make_7702_bytecode(malicious_delegate)),
        ..Default::default()
    };
    victim_info.code_hash = victim_info.code.as_ref().unwrap().hash_slow();
    db.insert_account_info(victim, victim_info);

    // Fund defender sponsor and attacker relayer for gas
    for addr in [sponsor, attacker_relayer] {
        db.insert_account_info(
            addr,
            AccountInfo {
                balance: U256::from(10_000_000_000_000_000_000u128),
                nonce: 0,
                ..Default::default()
            },
        );
    }

    let mut evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| {
            cfg.chain_id = chain_id;
            cfg.spec = SpecId::PRAGUE;
        })
        .build_mainnet();

    // 1. Defender submits ONE atomic 0x04 clear-delegation + consecutive nonce burn tx
    let def_tuples: Vec<(u64, Address, u64)> = defender_burn_nonces
        .iter()
        .map(|&n| (chain_id, Address::ZERO, n))
        .collect();
    let def_tx = build_7702_tx(chain_id, sponsor, 0, victim, victim, &def_tuples);
    let def_res = evm.transact_commit(def_tx)
        .map_err(|e| format!("defender 0x04 burn failed in revm: {e:?}"))?;
    let gas_used_by_burn = def_res.tx_gas_used();

    let after_burn = evm.ctx.journaled_state.database.cache.accounts.get(&victim);
    let victim_nonce_after_burn = after_burn.map(|a| a.info.nonce).unwrap_or(0);
    let victim_delegation_after_burn = extract_delegation(after_burn.map(|a| &a.info));

    // 2. Attacker immediately replays their pre-signed malicious authorizations (chain_id=0 wildcard)
    let atk_tuples: Vec<(u64, Address, u64)> = attacker_presigned_nonces
        .iter()
        .map(|&n| (0, malicious_delegate, n))
        .collect();
    let atk_tx = build_7702_tx(chain_id, attacker_relayer, 0, victim, victim, &atk_tuples);
    evm.transact_commit(atk_tx)
        .map_err(|e| format!("attacker 0x04 replay errored in revm: {e:?}"))?;

    let after_atk = evm.ctx.journaled_state.database.cache.accounts.get(&victim);
    let victim_nonce_after_attacker_replay = after_atk.map(|a| a.info.nonce).unwrap_or(0);
    let victim_delegation_after_attacker_replay = extract_delegation(after_atk.map(|a| &a.info));

    let attacker_neutralized = victim_delegation_after_burn.is_none()
        && victim_delegation_after_attacker_replay.is_none()
        && victim_nonce_after_attacker_replay == victim_nonce_after_burn;

    Ok(EvmBurnProof {
        victim_nonce_before: initial_victim_nonce,
        gas_used_by_burn,
        victim_nonce_after_burn,
        victim_delegation_after_burn,
        victim_nonce_after_attacker_replay,
        victim_delegation_after_attacker_replay,
        attacker_neutralized,
    })
}
