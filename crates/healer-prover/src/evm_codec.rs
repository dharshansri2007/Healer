use healer_ir::{
    artifact::{DecodedPayload, PersistenceClass, ReplayScope, RevocationMechanism, ZERO_ADDRESS},
    codec::ArtifactDecoder,
    lattice::{AuthLattice, AuthorityLattice, EvmCap, ERC20_APPROVE_SELECTOR},
};
use thiserror::Error;

const MAX_RLP_DEPTH: usize = 16;

const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RlpError {
    #[error("unexpected end of RLP input")]
    UnexpectedEof,
    #[error("non-canonical RLP encoding: {0}")]
    NonCanonical(&'static str),
    #[error("trailing bytes after top-level RLP item")]
    TrailingBytes,
    #[error("integer overflow decoding RLP scalar")]
    IntegerOverflow,
    #[error("RLP nesting depth exceeded limit")]
    MaxDepthExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RlpItem {
    Bytes(Vec<u8>),
    List(Vec<RlpItem>),
}

impl RlpItem {
    pub fn as_bytes(&self) -> Result<&[u8], String> {
        match self {
            RlpItem::Bytes(b) => Ok(b),
            RlpItem::List(_) => Err("expected RLP byte string, found list".into()),
        }
    }

    pub fn as_list(&self) -> Result<&[RlpItem], String> {
        match self {
            RlpItem::List(items) => Ok(items),
            RlpItem::Bytes(_) => Err("expected RLP list, found byte string".into()),
        }
    }

    /// Strictly canonical RLP integer: 0 MUST be [] (0x80), never [0x00].
    pub fn as_u64(&self) -> Result<u64, String> {
        let b = self.as_bytes()?;
        if !b.is_empty() && b[0] == 0 {
            return Err("non-canonical integer with leading zero byte".into());
        }
        if b.len() > 8 {
            return Err("u64 overflow".into());
        }
        let mut out = 0u64;
        for &byte in b {
            out = (out << 8) | (byte as u64);
        }
        Ok(out)
    }

    /// Canonical u128; returns Ok(None) if value fits in u256 but exceeds u128::MAX.
    pub fn as_u128_capped(&self) -> Result<Option<u128>, String> {
        let b = self.as_bytes()?;
        if !b.is_empty() && b[0] == 0 {
            return Err("non-canonical integer with leading zero byte".into());
        }
        if b.len() > 32 {
            return Err("u256 overflow".into());
        }
        if b.len() > 16 {
            return Ok(None);
        }
        let mut out = 0u128;
        for &byte in b {
            out = (out << 8) | (byte as u128);
        }
        Ok(Some(out))
    }

    /// Canonical full uint256 string (decimal up to u128::MAX, canonical 0x-hex above).
    pub fn as_u256_str(&self) -> Result<String, String> {
        let b = self.as_bytes()?;
        if b.is_empty() {
            return Ok("0".into());
        }
        if b[0] == 0 {
            return Err("non-canonical integer with leading zero byte".into());
        }
        if b.len() > 32 {
            return Err("u256 overflow".into());
        }
        if b.len() <= 16 {
            let mut out = 0u128;
            for &byte in b {
                out = (out << 8) | (byte as u128);
            }
            Ok(out.to_string())
        } else {
            Ok(format!("0x{}", hex::encode(b)))
        }
    }

    pub fn as_address(&self) -> Result<Option<String>, String> {
        let b = self.as_bytes()?;
        if b.is_empty() {
            Ok(None)
        } else if b.len() == 20 {
            Ok(Some(format!("0x{}", hex::encode(b))))
        } else {
            Err(format!("invalid EVM address length: {}", b.len()))
        }
    }
}

fn read_be_len(buf: &[u8]) -> Result<usize, RlpError> {
    if buf.is_empty() {
        return Err(RlpError::UnexpectedEof);
    }
    if buf[0] == 0 {
        return Err(RlpError::NonCanonical("leading zero in length prefix"));
    }
    let mut len = 0usize;
    for &b in buf {
        len = len
            .checked_shl(8)
            .ok_or(RlpError::IntegerOverflow)?
            .checked_add(b as usize)
            .ok_or(RlpError::IntegerOverflow)?;
    }
    Ok(len)
}

fn decode_rlp_prefix(input: &[u8], depth: usize) -> Result<(RlpItem, usize), RlpError> {
    if depth > MAX_RLP_DEPTH {
        return Err(RlpError::MaxDepthExceeded);
    }
    let &first = input.first().ok_or(RlpError::UnexpectedEof)?;
    match first {
        0x00..=0x7f => Ok((RlpItem::Bytes(vec![first]), 1)),
        0x80..=0xb7 => {
            let len = (first - 0x80) as usize;
            let end = 1 + len;
            if input.len() < end {
                return Err(RlpError::UnexpectedEof);
            }
            if len == 1 && input[1] < 0x80 {
                return Err(RlpError::NonCanonical(
                    "single byte < 0x80 encoded with 0x81 prefix",
                ));
            }
            Ok((RlpItem::Bytes(input[1..end].to_vec()), end))
        }
        0xb8..=0xbf => {
            let len_of_len = (first - 0xb7) as usize;
            let header_end = 1 + len_of_len;
            if input.len() < header_end {
                return Err(RlpError::UnexpectedEof);
            }
            let len = read_be_len(&input[1..header_end])?;
            if len < 56 {
                return Err(RlpError::NonCanonical("long string prefix used for length < 56"));
            }
            let end = header_end.checked_add(len).ok_or(RlpError::IntegerOverflow)?;
            if input.len() < end {
                return Err(RlpError::UnexpectedEof);
            }
            Ok((RlpItem::Bytes(input[header_end..end].to_vec()), end))
        }
        0xc0..=0xf7 => {
            let len = (first - 0xc0) as usize;
            let end = 1 + len;
            if input.len() < end {
                return Err(RlpError::UnexpectedEof);
            }
            Ok((RlpItem::List(decode_rlp_list(&input[1..end], depth + 1)?), end))
        }
        0xf8..=0xff => {
            let len_of_len = (first - 0xf7) as usize;
            let header_end = 1 + len_of_len;
            if input.len() < header_end {
                return Err(RlpError::UnexpectedEof);
            }
            let len = read_be_len(&input[1..header_end])?;
            if len < 56 {
                return Err(RlpError::NonCanonical("long list prefix used for length < 56"));
            }
            let end = header_end.checked_add(len).ok_or(RlpError::IntegerOverflow)?;
            if input.len() < end {
                return Err(RlpError::UnexpectedEof);
            }
            Ok((RlpItem::List(decode_rlp_list(&input[header_end..end], depth + 1)?), end))
        }
    }
}

fn decode_rlp_list(mut slice: &[u8], depth: usize) -> Result<Vec<RlpItem>, RlpError> {
    let mut items = Vec::new();
    while !slice.is_empty() {
        let (item, consumed) = decode_rlp_prefix(slice, depth)?;
        items.push(item);
        slice = &slice[consumed..];
    }
    Ok(items)
}

pub fn decode_rlp(input: &[u8]) -> Result<RlpItem, RlpError> {
    let (item, consumed) = decode_rlp_prefix(input, 0)?;
    if consumed != input.len() {
        return Err(RlpError::TrailingBytes);
    }
    Ok(item)
}

fn encode_be_len(len: usize) -> Vec<u8> {
    let bytes = len.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[first_nz..].to_vec()
}

pub fn rlp_u64(val: u64) -> RlpItem {
    if val == 0 {
        RlpItem::Bytes(Vec::new())
    } else {
        let bytes = val.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        RlpItem::Bytes(bytes[first_nz..].to_vec())
    }
}

pub fn encode_rlp(item: &RlpItem) -> Vec<u8> {
    match item {
        RlpItem::Bytes(b) => {
            if b.len() == 1 && b[0] < 0x80 {
                vec![b[0]]
            } else if b.len() < 56 {
                let mut out = Vec::with_capacity(1 + b.len());
                out.push(0x80 + b.len() as u8);
                out.extend_from_slice(b);
                out
            } else {
                let len_bytes = encode_be_len(b.len());
                let mut out = Vec::with_capacity(1 + len_bytes.len() + b.len());
                out.push(0xb7 + len_bytes.len() as u8);
                out.extend_from_slice(&len_bytes);
                out.extend_from_slice(b);
                out
            }
        }
        RlpItem::List(items) => {
            let mut body = Vec::new();
            for it in items {
                body.extend_from_slice(&encode_rlp(it));
            }
            if body.len() < 56 {
                let mut out = Vec::with_capacity(1 + body.len());
                out.push(0xc0 + body.len() as u8);
                out.extend_from_slice(&body);
                out
            } else {
                let len_bytes = encode_be_len(body.len());
                let mut out = Vec::with_capacity(1 + len_bytes.len() + body.len());
                out.push(0xf7 + len_bytes.len() as u8);
                out.extend_from_slice(&len_bytes);
                out.extend_from_slice(&body);
                out
            }
        }
    }
}

fn pad_be_32(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let start = 32 - b.len();
    out[start..].copy_from_slice(b);
    out
}

/// Validates canonical (y_parity, r, s) under EIP-2 low-s rules.
fn validate_sig_tuple(y_item: &RlpItem, r_item: &RlpItem, s_item: &RlpItem) -> Result<(), String> {
    let y = y_item.as_u64()?;
    if y > 1 {
        return Err(format!("invalid y_parity: {y} (must be 0 or 1)"));
    }
    let r = r_item.as_bytes()?;
    if r.is_empty() || r[0] == 0 || r.len() > 32 {
        return Err("invalid or non-canonical signature r".into());
    }
    if pad_be_32(r) >= SECP256K1_N {
        return Err("signature r >= secp256k1n".into());
    }
    let s = s_item.as_bytes()?;
    if s.is_empty() || s[0] == 0 || s.len() > 32 {
        return Err("invalid or non-canonical signature s".into());
    }
    if pad_be_32(s) > SECP256K1_HALF_N {
        return Err("signature s violates EIP-2 low-s bound".into());
    }
    Ok(())
}

/// Validates EIP-2930 access_list: list of [20-byte address, [32-byte storage_key, ...]].
fn validate_access_list(item: &RlpItem) -> Result<(), String> {
    for entry in item.as_list()? {
        let pair = entry.as_list()?;
        if pair.len() != 2 {
            return Err("access_list entry must have 2 elements [address, storage_keys]".into());
        }
        if pair[0].as_address()?.is_none() {
            return Err("access_list address must be 20 bytes".into());
        }
        for key in pair[1].as_list()? {
            if key.as_bytes()?.len() != 32 {
                return Err("access_list storage key must be 32 bytes".into());
            }
        }
    }
    Ok(())
}

fn decode_calldata_cap(to: Option<String>, data: &[u8]) -> Option<EvmCap> {
    if data.is_empty() {
        return None;
    }
    if to.is_none() {
        return Some(EvmCap::ContractDeploy);
    }
    if data.len() < 4 {
        return Some(EvmCap::ContractCall {
            target: to,
            selector: None,
        });
    }
    let selector = format!("0x{}", hex::encode(&data[0..4]));
    // Detect ERC-20 approve(address,uint256) even with trailing calldata bytes (data.len() >= 68).
    if selector.eq_ignore_ascii_case(ERC20_APPROVE_SELECTOR) && data.len() >= 68 {
        let dirty_padding = data[4..16].iter().any(|&b| b != 0);
        let spender = if dirty_padding {
            None
        } else {
            Some(format!("0x{}", hex::encode(&data[16..36])))
        };
        let amount_slice = &data[36..68];
        let max_amount = if !dirty_padding && amount_slice[0..16].iter().all(|&b| b == 0) {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&amount_slice[16..32]);
            Some(u128::from_be_bytes(arr))
        } else {
            None
        };
        return Some(EvmCap::TokenApprove {
            token: to,
            spender,
            max_amount,
        });
    }

    Some(EvmCap::ContractCall {
        target: to,
        selector: Some(selector),
    })
}

pub struct StrictEvmTxDecoder;

impl ArtifactDecoder for StrictEvmTxDecoder {
    fn name(&self) -> &'static str {
        "strict-evm-tx-decoder"
    }

    fn decode(&self, raw: &[u8]) -> Result<DecodedPayload, String> {
        let &first = raw.first().ok_or_else(|| "empty EVM transaction payload".to_string())?;
        if first >= 0xc0 {
            // Legacy (type 0) RLP transaction: [nonce, gas_price, gas, to, value, data, (v, r, s)?]
            let top = decode_rlp(raw).map_err(|e| e.to_string())?;
            let fields = top.as_list()?;
            if fields.len() != 6 && fields.len() != 9 {
                return Err(format!("invalid legacy tx field count: {}", fields.len()));
            }
            let nonce = fields[0].as_u64()?;
            let _gas_price = fields[1].as_u128_capped()?;
            let _gas = fields[2].as_u64()?;
            let to = fields[3].as_address()?;
            let value = fields[4].as_u128_capped()?;
            let data = fields[5].as_bytes()?;
            let scope = if fields.len() == 9 {
                let v = fields[6].as_u64()?;
                if v >= 35 {
                    ReplayScope::Scoped(((v - 35) / 2).to_string())
                } else {
                    ReplayScope::CrossDomainWildcard // pre-EIP-155 replayable across chains
                }
            } else {
                ReplayScope::CrossDomainWildcard
            };
            let mut caps = Vec::new();
            if value != Some(0) {
                caps.push(EvmCap::NativeTransfer { to: to.clone(), max_wei: value });
            }
            if let Some(c) = decode_calldata_cap(to, data) {
                caps.push(c);
            }
            return Ok(DecodedPayload {
                granted_authority: AuthLattice::evm_only(caps),
                persistence: PersistenceClass::SingleUseBearer { nonce: Some(nonce) },
                replay_scope: scope,
                revocation: RevocationMechanism::NonceSweep,
            });
        }
        let (tx_type, rest) = (first, &raw[1..]);
        let top = decode_rlp(rest).map_err(|e| e.to_string())?;
        let fields = top.as_list()?;

        match tx_type {
            0x01 => {
                // EIP-2930: [chain_id, nonce, gas_price, gas, to, value, data, access_list, (y, r, s)?]
                if fields.len() != 8 && fields.len() != 11 {
                    return Err(format!("invalid 0x01 field count: {}", fields.len()));
                }
                let chain_id = fields[0].as_u256_str()?;
                if chain_id == "0" { return Err("0x01 requires non-zero chain_id".into()); }
                let nonce = fields[1].as_u64()?;
                let _gp = fields[2].as_u128_capped()?;
                let _gas = fields[3].as_u64()?;
                let to = fields[4].as_address()?;
                let value = fields[5].as_u128_capped()?;
                let data = fields[6].as_bytes()?;
                validate_access_list(&fields[7])?;
                if fields.len() == 11 { validate_sig_tuple(&fields[8], &fields[9], &fields[10])?; }
                let mut caps = Vec::new();
                if value != Some(0) { caps.push(EvmCap::NativeTransfer { to: to.clone(), max_wei: value }); }
                if let Some(c) = decode_calldata_cap(to, data) { caps.push(c); }
                Ok(DecodedPayload {
                    granted_authority: AuthLattice::evm_only(caps),
                    persistence: PersistenceClass::SingleUseBearer { nonce: Some(nonce) },
                    replay_scope: ReplayScope::Scoped(chain_id),
                    revocation: RevocationMechanism::NonceSweep,
                })
            }
            0x03 => {
                // EIP-4844: [chain_id, nonce, max_prio, max_fee, gas, to, value, data, access_list, max_blob_fee, blob_hashes, (y, r, s)?]
                if fields.len() != 11 && fields.len() != 14 {
                    return Err(format!("invalid 0x03 field count: {}", fields.len()));
                }
                let chain_id = fields[0].as_u256_str()?;
                if chain_id == "0" { return Err("0x03 requires non-zero chain_id".into()); }
                let nonce = fields[1].as_u64()?;
                let _mp = fields[2].as_u128_capped()?;
                let _mf = fields[3].as_u128_capped()?;
                let _gas = fields[4].as_u64()?;
                let to = fields[5].as_address()?.ok_or_else(|| "0x03 forbids empty to".to_string())?;
                let value = fields[6].as_u128_capped()?;
                let data = fields[7].as_bytes()?;
                validate_access_list(&fields[8])?;
                let _mbf = fields[9].as_u128_capped()?;
                let _hashes = fields[10].as_list()?;
                if fields.len() == 14 { validate_sig_tuple(&fields[11], &fields[12], &fields[13])?; }
                let mut caps = Vec::new();
                if value != Some(0) { caps.push(EvmCap::NativeTransfer { to: Some(to.clone()), max_wei: value }); }
                if let Some(c) = decode_calldata_cap(Some(to), data) { caps.push(c); }
                Ok(DecodedPayload {
                    granted_authority: AuthLattice::evm_only(caps),
                    persistence: PersistenceClass::SingleUseBearer { nonce: Some(nonce) },
                    replay_scope: ReplayScope::Scoped(chain_id),
                    revocation: RevocationMechanism::NonceSweep,
                })
            }
            0x02 => {
                if fields.len() != 9 && fields.len() != 12 {
                    return Err(format!("invalid 0x02 field count: {}", fields.len()));
                }
                let chain_id = fields[0].as_u256_str()?;
                if chain_id == "0" {
                    return Err("0x02 transaction requires non-zero chain_id".into());
                }
                let nonce = fields[1].as_u64()?;
                let _max_prio = fields[2].as_u128_capped()?;
                let _max_fee = fields[3].as_u128_capped()?;
                let _gas_limit = fields[4].as_u64()?;
                let to = fields[5].as_address()?;
                let value = fields[6].as_u128_capped()?;
                let data = fields[7].as_bytes()?;
                validate_access_list(&fields[8])?;
                if fields.len() == 12 {
                    validate_sig_tuple(&fields[9], &fields[10], &fields[11])?;
                }

                let mut caps = Vec::new();
                if value != Some(0) {
                    caps.push(EvmCap::NativeTransfer {
                        to: to.clone(),
                        max_wei: value,
                    });
                }
                if let Some(call_cap) = decode_calldata_cap(to, data) {
                    caps.push(call_cap);
                }

                Ok(DecodedPayload {
                    granted_authority: AuthLattice::evm_only(caps),
                    persistence: PersistenceClass::SingleUseBearer { nonce: Some(nonce) },
                    replay_scope: ReplayScope::Scoped(chain_id),
                    revocation: RevocationMechanism::NonceSweep,
                })
            }

            0x04 => {
                if fields.len() != 10 && fields.len() != 13 {
                    return Err(format!("invalid 0x04 field count: {}", fields.len()));
                }
                let is_signed_wire = fields.len() == 13;
                let chain_id = fields[0].as_u256_str()?;
                if chain_id == "0" {
                    return Err("0x04 transaction requires non-zero outer chain_id".into());
                }
                let nonce = fields[1].as_u64()?;
                let _max_prio = fields[2].as_u128_capped()?;
                let _max_fee = fields[3].as_u128_capped()?;
                let _gas_limit = fields[4].as_u64()?;
                let to = fields[5]
                    .as_address()?
                    .ok_or_else(|| "0x04 transaction forbids empty destination (to)".to_string())?;
                let value = fields[6].as_u128_capped()?;
                let data = fields[7].as_bytes()?;
                validate_access_list(&fields[8])?;
                let auth_list = fields[9].as_list()?;
                if auth_list.is_empty() {
                    return Err("0x04 transaction requires non-empty authorization_list".into());
                }
                if is_signed_wire {
                    validate_sig_tuple(&fields[10], &fields[11], &fields[12])?;
                }

                let mut caps = Vec::new();
                if value != Some(0) {
                    caps.push(EvmCap::NativeTransfer {
                        to: Some(to.clone()),
                        max_wei: value,
                    });
                }
                if let Some(call_cap) = decode_calldata_cap(Some(to), data) {
                    caps.push(call_cap);
                }

                let mut sets_persistent_code = false;
                let mut cross_chain_wildcard = false;
                let mut tuple_chains = std::collections::BTreeSet::new();

                for tuple_item in auth_list {
                    let tuple = tuple_item.as_list()?;
                    // E1: EIP-7702 authorization_list entries MUST be 6-element signed tuples
                    if tuple.len() != 6 {
                        return Err(format!("EIP-7702 authorization_list requires 6-element tuple, got {}", tuple.len()));
                    }
                    let auth_chain_id = tuple[0].as_u256_str()?;
                    let delegate = tuple[1]
                        .as_address()?
                        .ok_or_else(|| "EIP-7702 authorization address must be 20 bytes".to_string())?;
                    let auth_nonce = tuple[2].as_u64()?;
                    validate_sig_tuple(&tuple[3], &tuple[4], &tuple[5])?;

                    // E3: Per EIP-7702 spec, nonce == u64::MAX is skipped (does not invalidate other tuples)
                    if auth_nonce == u64::MAX {
                        continue;
                    }

                    if auth_chain_id == "0" {
                        cross_chain_wildcard = true;
                    } else {
                        tuple_chains.insert(auth_chain_id.clone());
                    }
                    if !delegate.eq_ignore_ascii_case(ZERO_ADDRESS) {
                        sets_persistent_code = true;
                        caps.push(EvmCap::CodeDelegation {
                            delegate: Some(delegate),
                            chain_id: if auth_chain_id == "0" {
                                None
                            } else {
                                Some(auth_chain_id)
                            },
                        });
                    }
                }

                let persistence = if sets_persistent_code {
                    PersistenceClass::PersistentState
                } else {
                    PersistenceClass::SingleUseBearer { nonce: Some(nonce) }
                };
                // E7: Scope reflects tuple chain_id(s), not just outer tx chain_id
                let replay_scope = if cross_chain_wildcard || tuple_chains.len() > 1 {
                    ReplayScope::CrossDomainWildcard
                } else if let Some(tc) = tuple_chains.into_iter().next() {
                    ReplayScope::Scoped(tc)
                } else {
                    ReplayScope::Scoped(chain_id)
                };
                let revocation = if sets_persistent_code {
                    RevocationMechanism::ClearDelegation {
                        target_address: ZERO_ADDRESS.to_string(),
                    }
                } else {
                    RevocationMechanism::NonceSweep
                };

                Ok(DecodedPayload {
                    granted_authority: AuthLattice::evm_only(caps),
                    persistence,
                    replay_scope,
                    revocation,
                })
            }

            0x05 => {
                if fields.len() != 3 {
                    return Err(format!("invalid 0x05 authorization field count: {}", fields.len()));
                }
                let auth_chain_id = fields[0].as_u256_str()?;
                let delegate = fields[1]
                    .as_address()?
                    .ok_or_else(|| "0x05 authorization address must be 20 bytes".to_string())?;
                let auth_nonce = fields[2].as_u64()?;
                if auth_nonce == u64::MAX {
                    return Err("0x05 authorization nonce must be < 2^64 - 1".into());
                }

                let is_clear = delegate.eq_ignore_ascii_case(ZERO_ADDRESS);
                let replay_scope = if auth_chain_id == "0" {
                    ReplayScope::CrossDomainWildcard
                } else {
                    ReplayScope::Scoped(auth_chain_id.clone())
                };

                if is_clear {
                    Ok(DecodedPayload {
                        granted_authority: AuthLattice::bottom(),
                        persistence: PersistenceClass::SingleUseBearer { nonce: Some(auth_nonce) },
                        replay_scope,
                        revocation: RevocationMechanism::NonceSweep,
                    })
                } else {
                    Ok(DecodedPayload {
                        granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation {
                            delegate: Some(delegate),
                            chain_id: if auth_chain_id == "0" { None } else { Some(auth_chain_id) },
                        }]),
                        persistence: PersistenceClass::PersistentState,
                        replay_scope,
                        revocation: RevocationMechanism::ClearDelegation {
                            target_address: ZERO_ADDRESS.to_string(),
                        },
                    })
                }
            }

            other => Err(format!("unsupported EVM transaction type: 0x{other:02x}")),
        }
    }
}

pub struct NaiveLegacyPolicyDecoder;

impl ArtifactDecoder for NaiveLegacyPolicyDecoder {
    fn name(&self) -> &'static str {
        "naive-legacy-policy-decoder"
    }

    fn decode(&self, raw: &[u8]) -> Result<DecodedPayload, String> {
        let (&tx_type, rest) = raw
            .split_first()
            .ok_or_else(|| "empty EVM transaction payload".to_string())?;
        let top = decode_rlp(rest).map_err(|e| e.to_string())?;
        let fields = top.as_list()?;

        match tx_type {
            0x02 | 0x04 => {
                if fields.len() < 9 {
                    return Err("truncated transaction fields".into());
                }
                let chain_id = fields[0].as_u256_str()?;
                let nonce = fields[1].as_u64()?;
                let to = fields[5].as_address()?;
                let value = fields[6].as_u128_capped()?;
                let data = fields[7].as_bytes()?;

                let mut caps = Vec::new();
                if value != Some(0) {
                    caps.push(EvmCap::NativeTransfer {
                        to: to.clone(),
                        max_wei: value,
                    });
                }
                if data.len() >= 4 {
                    caps.push(EvmCap::ContractCall {
                        target: to,
                        selector: Some(format!("0x{}", hex::encode(&data[0..4]))),
                    });
                }

                Ok(DecodedPayload {
                    granted_authority: AuthLattice::evm_only(caps),
                    persistence: PersistenceClass::SingleUseBearer { nonce: Some(nonce) },
                    replay_scope: ReplayScope::Scoped(chain_id),
                    revocation: RevocationMechanism::NonceSweep,
                })
            }
            0x05 => {
                if fields.len() != 3 {
                    return Err("invalid 0x05 tuple".into());
                }
                let auth_chain_id = fields[0].as_u256_str()?;
                let delegate = fields[1]
                    .as_address()?
                    .ok_or_else(|| "missing delegate".to_string())?;
                Ok(DecodedPayload {
                    granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation {
                        delegate: Some(delegate),
                        chain_id: Some(auth_chain_id.clone()),
                    }]),
                    persistence: PersistenceClass::PersistentState,
                    replay_scope: ReplayScope::Scoped(auth_chain_id),
                    revocation: RevocationMechanism::ClearDelegation {
                        target_address: ZERO_ADDRESS.to_string(),
                    },
                })
            }
            other => Err(format!("unsupported type: 0x{other:02x}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use healer_ir::{
        codec::{verify_three_view_refinement, EquivalenceVerdict},
        lattice::CapSet,
    };

    fn addr(byte: u8) -> RlpItem {
        RlpItem::Bytes(vec![byte; 20])
    }

    fn build_eip7702_tx(auth_chain_id: u64, delegate_byte: u8) -> Vec<u8> {
        let auth_tuple = RlpItem::List(vec![rlp_u64(auth_chain_id), addr(delegate_byte), rlp_u64(7), rlp_u64(1), RlpItem::Bytes(vec![0x11; 32]), RlpItem::Bytes(vec![0x22; 32])]);
        let tx = RlpItem::List(vec![
            rlp_u64(1), rlp_u64(42), rlp_u64(1_000_000_000), rlp_u64(2_000_000_000),
            rlp_u64(100_000), addr(0x11), rlp_u64(0), RlpItem::Bytes(Vec::new()),
            RlpItem::List(Vec::new()), RlpItem::List(vec![auth_tuple]),
        ]);
        let mut raw = vec![0x04];
        raw.extend_from_slice(&encode_rlp(&tx));
        raw
    }

    #[test]
    fn catches_binary_eip7702_setcode_differential_against_naive_policy() {
        let raw = build_eip7702_tx(0, 0xde);
        let verdict = verify_three_view_refinement(
            &raw, &NaiveLegacyPolicyDecoder, &StrictEvmTxDecoder, &StrictEvmTxDecoder, false,
        );
        assert!(matches!(verdict, EquivalenceVerdict::PolicyUnderApproximation { .. }));
    }

    #[test]
    fn catches_chain_id_zero_wildcard_in_0x05_auth_magic() {
        let payload = RlpItem::List(vec![rlp_u64(0), addr(0xab), rlp_u64(3)]);
        let mut raw = vec![0x05];
        raw.extend_from_slice(&encode_rlp(&payload));
        let verdict = verify_three_view_refinement(
            &raw, &NaiveLegacyPolicyDecoder, &StrictEvmTxDecoder, &StrictEvmTxDecoder, false,
        );
        assert!(matches!(verdict, EquivalenceVerdict::PolicyUnderApproximation { .. }));
    }

    #[test]
    fn rejects_non_canonical_rlp_and_trailing_bytes() {
        let mut raw = build_eip7702_tx(1, 0xaa);
        raw.push(0x00);
        assert!(StrictEvmTxDecoder.decode(&raw).is_err());
        assert_eq!(
            decode_rlp(&[0x81, 0x05]),
            Err(RlpError::NonCanonical("single byte < 0x80 encoded with 0x81 prefix"))
        );
    }

    #[test]
    fn kills_v4_poc5_rlp_zero_approve_trailing_and_bad_6tuple() {
        // 1. Non-canonical [0x00] as integer 0 MUST be rejected
        let bad_0x05 = vec![
            0x05, 0xd8, 0x00, 0x94,
            0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
            0x00,
        ];
        assert!(StrictEvmTxDecoder.decode(&bad_0x05).is_err());

        // 2. ERC-20 approve + 1 trailing byte MUST still extract TokenApprove
        let mut data = hex::decode("095ea7b3").unwrap();
        data.extend_from_slice(&[0u8; 12]);
        data.extend_from_slice(&[0xee; 20]);
        data.extend_from_slice(&[0xff; 32]);
        data.push(0x00);
        let tx02 = RlpItem::List(vec![
            rlp_u64(1), rlp_u64(0), rlp_u64(1), rlp_u64(2), rlp_u64(60_000),
            addr(0xa0), rlp_u64(0), RlpItem::Bytes(data), RlpItem::List(vec![]),
        ]);
        let mut raw02 = vec![0x02];
        raw02.extend_from_slice(&encode_rlp(&tx02));
        let dec = StrictEvmTxDecoder.decode(&raw02).unwrap();
        assert!(matches!(
            dec.granted_authority.evm,
            CapSet::Finite(ref s) if s.iter().any(|c| matches!(c, EvmCap::TokenApprove { .. }))
        ));

        // 3. Garbage 6-tuple (y=255, 33-byte r, s=0) and bad access_list MUST be rejected
        let auth6 = RlpItem::List(vec![
            rlp_u64(1), addr(0xde), rlp_u64(1),
            RlpItem::Bytes(vec![0xff]), RlpItem::Bytes(vec![1u8; 33]), RlpItem::Bytes(vec![]),
        ]);
        let tx04 = RlpItem::List(vec![
            rlp_u64(1), rlp_u64(1), rlp_u64(1), rlp_u64(2), rlp_u64(100_000),
            addr(0x11), rlp_u64(0), RlpItem::Bytes(vec![]),
            RlpItem::Bytes(b"not-an-access-list".to_vec()), RlpItem::List(vec![auth6]),
        ]);
        let mut raw04 = vec![0x04];
        raw04.extend_from_slice(&encode_rlp(&tx04));
        assert!(StrictEvmTxDecoder.decode(&raw04).is_err());
    }

    #[test]
    fn kills_v4_claude_e1_e3_e5_e6_e7() {
        // E1: 3-tuple inside 0x04 MUST be rejected
        let bad3 = RlpItem::List(vec![rlp_u64(1), addr(0xde), rlp_u64(7)]);
        let tx3 = RlpItem::List(vec![
            rlp_u64(1), rlp_u64(1), rlp_u64(1), rlp_u64(2), rlp_u64(100_000),
            addr(0x11), rlp_u64(0), RlpItem::Bytes(vec![]), RlpItem::List(vec![]), RlpItem::List(vec![bad3]),
        ]);
        let mut r3 = vec![0x04]; r3.extend(encode_rlp(&tx3));
        assert!(StrictEvmTxDecoder.decode(&r3).is_err());

        // E3: nonce=u64::MAX tuple is skipped, live second tuple STILL decoded
        let skip_t = RlpItem::List(vec![rlp_u64(1), addr(0xbb), RlpItem::Bytes(vec![0xff; 8]), rlp_u64(1), RlpItem::Bytes(vec![0x11; 32]), RlpItem::Bytes(vec![0x22; 32])]);
        let live_t = RlpItem::List(vec![rlp_u64(10), addr(0xde), rlp_u64(8), rlp_u64(1), RlpItem::Bytes(vec![0x11; 32]), RlpItem::Bytes(vec![0x22; 32])]);
        let tx_mix = RlpItem::List(vec![
            rlp_u64(1), rlp_u64(1), rlp_u64(1), rlp_u64(2), rlp_u64(100_000),
            addr(0x11), rlp_u64(0), RlpItem::Bytes(vec![]), RlpItem::List(vec![]), RlpItem::List(vec![skip_t, live_t]),
        ]);
        let mut rmix = vec![0x04]; rmix.extend(encode_rlp(&tx_mix));
        let dec = StrictEvmTxDecoder.decode(&rmix).unwrap();
        assert_eq!(dec.persistence, PersistenceClass::PersistentState);
        // E7: tuple chain 10 overrides outer chain 1
        assert_eq!(dec.replay_scope, ReplayScope::Scoped("10".into()));

        // E5: Legacy, 0x01, and 0x03 decode cleanly instead of RejectedByAll
        let legacy = encode_rlp(&RlpItem::List(vec![
            rlp_u64(9), rlp_u64(20_000_000_000), rlp_u64(21_000), addr(0x35), rlp_u64(1000),
            RlpItem::Bytes(vec![]), rlp_u64(37), RlpItem::Bytes(vec![1; 32]), RlpItem::Bytes(vec![2; 32]),
        ]));
        assert!(StrictEvmTxDecoder.decode(&legacy).is_ok());

        // E6: Contract creation (to=empty) emits ContractDeploy
        let tx_create = RlpItem::List(vec![
            rlp_u64(1), rlp_u64(1), rlp_u64(1), rlp_u64(2), rlp_u64(500_000),
            RlpItem::Bytes(vec![]), rlp_u64(0), RlpItem::Bytes(vec![0x60, 0x80, 0x60, 0x40]), RlpItem::List(vec![]),
        ]);
        let mut rc = vec![0x02]; rc.extend(encode_rlp(&tx_create));
        let dc = StrictEvmTxDecoder.decode(&rc).unwrap();
        assert_eq!(dc.granted_authority, AuthLattice::evm_only([EvmCap::ContractDeploy]));
    }
}
