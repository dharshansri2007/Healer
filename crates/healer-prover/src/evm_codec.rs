use healer_ir::{
    artifact::{DecodedPayload, PersistenceClass, ReplayScope, RevocationMechanism, ZERO_ADDRESS},
    codec::ArtifactDecoder,
    lattice::{AuthLattice, AuthorityLattice, EvmCap, ERC20_APPROVE_SELECTOR},
};
use thiserror::Error;

const MAX_RLP_DEPTH: usize = 16;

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

    /// Decodes a canonical big-endian unsigned integer (no leading zero bytes).
    pub fn as_u64(&self) -> Result<u64, String> {
        let b = self.as_bytes()?;
        if b.len() > 1 && b[0] == 0 {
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

    /// Decodes a canonical big-endian u128; returns Ok(None) if the value fits in u256 but exceeds u128::MAX.
    pub fn as_u128_capped(&self) -> Result<Option<u128>, String> {
        let b = self.as_bytes()?;
        if b.len() > 1 && b[0] == 0 {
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
                return Err(RlpError::NonCanonical(
                    "long string prefix used for length < 56",
                ));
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
            let items = decode_rlp_list(&input[1..end], depth + 1)?;
            Ok((RlpItem::List(items), end))
        }
        0xf8..=0xff => {
            let len_of_len = (first - 0xf7) as usize;
            let header_end = 1 + len_of_len;
            if input.len() < header_end {
                return Err(RlpError::UnexpectedEof);
            }
            let len = read_be_len(&input[1..header_end])?;
            if len < 56 {
                return Err(RlpError::NonCanonical(
                    "long list prefix used for length < 56",
                ));
            }
            let end = header_end.checked_add(len).ok_or(RlpError::IntegerOverflow)?;
            if input.len() < end {
                return Err(RlpError::UnexpectedEof);
            }
            let items = decode_rlp_list(&input[header_end..end], depth + 1)?;
            Ok((RlpItem::List(items), end))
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

/// Strictly decodes a single canonical RLP item and rejects trailing bytes.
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

/// Canonical RLP encoder (for building and mutating test vectors).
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

fn decode_calldata_cap(to: Option<String>, data: &[u8]) -> Option<EvmCap> {
    if data.is_empty() {
        return None;
    }
    if data.len() < 4 {
        return Some(EvmCap::ContractCall {
            target: to,
            selector: None,
        });
    }
    let selector = format!("0x{}", hex::encode(&data[0..4]));
    // Detect ERC-20 approve(address,uint256): 4-byte selector + 32-byte spender + 32-byte amount
    if selector.eq_ignore_ascii_case(ERC20_APPROVE_SELECTOR) && data.len() == 68 {
        let spender = format!("0x{}", hex::encode(&data[16..36]));
        let amount_slice = &data[36..68];
        let max_amount = if amount_slice[0..16].iter().all(|&b| b == 0) {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&amount_slice[16..32]);
            Some(u128::from_be_bytes(arr))
        } else {
            None // > u128::MAX (e.g. uint256::MAX unlimited approval)
        };
        return Some(EvmCap::TokenApprove {
            token: to,
            spender: Some(spender),
            max_amount,
        });
    }

    Some(EvmCap::ContractCall {
        target: to,
        selector: Some(selector),
    })
}

/// Strict canonical EVM typed-transaction decoder (Types 0x02 EIP-1559, 0x04 EIP-7702, 0x05 Auth Magic).
pub struct StrictEvmTxDecoder;

impl ArtifactDecoder for StrictEvmTxDecoder {
    fn name(&self) -> &'static str {
        "strict-evm-tx-decoder"
    }

    fn decode(&self, raw: &[u8]) -> Result<DecodedPayload, String> {
        let (&tx_type, rest) = raw
            .split_first()
            .ok_or_else(|| "empty EVM transaction payload".to_string())?;
        let top = decode_rlp(rest).map_err(|e| e.to_string())?;
        let fields = top.as_list()?;

        match tx_type {
            // EIP-1559 (0x02): [chain_id, nonce, max_prio, max_fee, gas, to, value, data, access_list, (y, r, s)?]
            0x02 => {
                if fields.len() != 9 && fields.len() != 12 {
                    return Err(format!("invalid 0x02 field count: {}", fields.len()));
                }
                let chain_id = fields[0].as_u64()?;
                if chain_id == 0 {
                    return Err("0x02 transaction requires non-zero chain_id".into());
                }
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
                if let Some(call_cap) = decode_calldata_cap(to, data) {
                    caps.push(call_cap);
                }

                Ok(DecodedPayload {
                    granted_authority: AuthLattice::evm_only(caps),
                    persistence: PersistenceClass::SingleUseBearer { nonce: Some(nonce) },
                    replay_scope: ReplayScope::Scoped(chain_id.to_string()),
                    revocation: RevocationMechanism::NonceSweep,
                })
            }

            // EIP-7702 SetCode (0x04):
            // [chain_id, nonce, max_prio, max_fee, gas, to, value, data, access_list, authorization_list, (y, r, s)?]
            0x04 => {
                if fields.len() != 10 && fields.len() != 13 {
                    return Err(format!("invalid 0x04 field count: {}", fields.len()));
                }
                let chain_id = fields[0].as_u64()?;
                if chain_id == 0 {
                    return Err("0x04 transaction requires non-zero outer chain_id".into());
                }
                let nonce = fields[1].as_u64()?;
                let to = fields[5]
                    .as_address()?
                    .ok_or_else(|| "0x04 transaction forbids empty destination (to)".to_string())?;
                let value = fields[6].as_u128_capped()?;
                let data = fields[7].as_bytes()?;
                let auth_list = fields[9].as_list()?;
                if auth_list.is_empty() {
                    return Err("0x04 transaction requires non-empty authorization_list".into());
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

                for tuple_item in auth_list {
                    let tuple = tuple_item.as_list()?;
                    if tuple.len() != 3 && tuple.len() != 6 {
                        return Err(format!(
                            "invalid EIP-7702 authorization tuple length: {}",
                            tuple.len()
                        ));
                    }
                    let auth_chain_id = tuple[0].as_u64()?;
                    let delegate = tuple[1]
                        .as_address()?
                        .ok_or_else(|| "EIP-7702 authorization address must be 20 bytes".to_string())?;
                    let auth_nonce = tuple[2].as_u64()?;
                    if auth_nonce == u64::MAX {
                        return Err("EIP-7702 authorization nonce must be < 2^64 - 1".into());
                    }

                    if auth_chain_id == 0 {
                        cross_chain_wildcard = true;
                    }

                    if !delegate.eq_ignore_ascii_case(ZERO_ADDRESS) {
                        sets_persistent_code = true;
                        caps.push(EvmCap::CodeDelegation {
                            delegate: Some(delegate),
                            chain_id: if auth_chain_id == 0 {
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
                let replay_scope = if cross_chain_wildcard {
                    ReplayScope::CrossDomainWildcard
                } else {
                    ReplayScope::Scoped(chain_id.to_string())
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

            // EIP-7702 Offline Authorization Magic (0x05): rlp([chain_id, address, nonce])
            0x05 => {
                if fields.len() != 3 {
                    return Err(format!("invalid 0x05 authorization field count: {}", fields.len()));
                }
                let auth_chain_id = fields[0].as_u64()?;
                let delegate = fields[1]
                    .as_address()?
                    .ok_or_else(|| "0x05 authorization address must be 20 bytes".to_string())?;
                let auth_nonce = fields[2].as_u64()?;
                if auth_nonce == u64::MAX {
                    return Err("0x05 authorization nonce must be < 2^64 - 1".into());
                }

                let is_clear = delegate.eq_ignore_ascii_case(ZERO_ADDRESS);
                let replay_scope = if auth_chain_id == 0 {
                    ReplayScope::CrossDomainWildcard
                } else {
                    ReplayScope::Scoped(auth_chain_id.to_string())
                };

                if is_clear {
                    Ok(DecodedPayload {
                        granted_authority: AuthLattice::bottom(),
                        persistence: PersistenceClass::SingleUseBearer {
                            nonce: Some(auth_nonce),
                        },
                        replay_scope,
                        revocation: RevocationMechanism::NonceSweep,
                    })
                } else {
                    Ok(DecodedPayload {
                        granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation {
                            delegate: Some(delegate),
                            chain_id: if auth_chain_id == 0 {
                                None
                            } else {
                                Some(auth_chain_id)
                            },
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

/// Models a buggy legacy policy engine that:
/// 1) Ignores `authorization_list` in 0x04 SetCode transactions (treating them like 0x02 transfers),
/// 2) Treats `chain_id == 0` in 0x05 authorizations as `Scoped("0")` instead of CrossDomainWildcard.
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
                let chain_id = fields[0].as_u64()?;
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
                    replay_scope: ReplayScope::Scoped(chain_id.to_string()),
                    revocation: RevocationMechanism::NonceSweep,
                })
            }
            0x05 => {
                if fields.len() != 3 {
                    return Err("invalid 0x05 tuple".into());
                }
                let auth_chain_id = fields[0].as_u64()?;
                let delegate = fields[1]
                    .as_address()?
                    .ok_or_else(|| "missing delegate".to_string())?;
                Ok(DecodedPayload {
                    granted_authority: AuthLattice::evm_only([EvmCap::CodeDelegation {
                        delegate: Some(delegate),
                        chain_id: Some(auth_chain_id),
                    }]),
                    persistence: PersistenceClass::PersistentState,
                    replay_scope: ReplayScope::Scoped(auth_chain_id.to_string()),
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
    use healer_ir::codec::{verify_three_view_refinement, EquivalenceVerdict};

    fn addr(byte: u8) -> RlpItem {
        RlpItem::Bytes(vec![byte; 20])
    }

    fn build_eip7702_tx(auth_chain_id: u64, delegate_byte: u8) -> Vec<u8> {
        let auth_tuple = RlpItem::List(vec![
            rlp_u64(auth_chain_id),
            addr(delegate_byte),
            rlp_u64(7),
        ]);
        let tx = RlpItem::List(vec![
            rlp_u64(1),                   // outer chain_id = 1
            rlp_u64(42),                  // tx nonce
            rlp_u64(1_000_000_000),       // max_priority_fee
            rlp_u64(2_000_000_000),       // max_fee
            rlp_u64(100_000),             // gas_limit
            addr(0x11),                   // to
            rlp_u64(0),                   // value = 0 (looks harmless to naive policy)
            RlpItem::Bytes(Vec::new()),   // empty calldata
            RlpItem::List(Vec::new()),    // empty access_list
            RlpItem::List(vec![auth_tuple]),
        ]);
        let mut raw = vec![0x04];
        raw.extend_from_slice(&encode_rlp(&tx));
        raw
    }

    #[test]
    fn catches_binary_eip7702_setcode_differential_against_naive_policy() {
        let raw = build_eip7702_tx(0, 0xde); // chain_id=0 wildcard sweeper delegation
        let verdict = verify_three_view_refinement(
            &raw,
            &NaiveLegacyPolicyDecoder,
            &StrictEvmTxDecoder,
            &StrictEvmTxDecoder,
            false,
        );
        assert!(!verdict.is_safe());
        assert!(matches!(
            verdict,
            EquivalenceVerdict::PolicyUnderApproximation { .. }
        ));

        let strict = StrictEvmTxDecoder.decode(&raw).unwrap();
        assert_eq!(strict.persistence, PersistenceClass::PersistentState);
        assert_eq!(strict.replay_scope, ReplayScope::CrossDomainWildcard);
    }

    #[test]
    fn catches_chain_id_zero_wildcard_in_0x05_auth_magic() {
        let payload = RlpItem::List(vec![rlp_u64(0), addr(0xab), rlp_u64(3)]);
        let mut raw = vec![0x05];
        raw.extend_from_slice(&encode_rlp(&payload));

        let verdict = verify_three_view_refinement(
            &raw,
            &NaiveLegacyPolicyDecoder,
            &StrictEvmTxDecoder,
            &StrictEvmTxDecoder,
            false,
        );
        assert!(!verdict.is_safe());
        assert!(matches!(
            verdict,
            EquivalenceVerdict::PolicyUnderApproximation { .. }
        ));
    }

    #[test]
    fn rejects_non_canonical_rlp_and_trailing_bytes() {
        let mut raw = build_eip7702_tx(1, 0xaa);
        raw.push(0x00); // trailing garbage byte
        assert!(StrictEvmTxDecoder.decode(&raw).is_err());

        // Non-canonical single byte < 0x80 wrapped with 0x81
        let bad_rlp = [0x81, 0x05];
        assert_eq!(
            decode_rlp(&bad_rlp),
            Err(RlpError::NonCanonical(
                "single byte < 0x80 encoded with 0x81 prefix"
            ))
        );
    }

    #[test]
    fn decodes_erc20_approve_with_unlimited_uint256_max() {
        let mut calldata = hex::decode("095ea7b3").unwrap();
        calldata.extend_from_slice(&[0u8; 12]);
        calldata.extend_from_slice(&[0xee; 20]); // spender
        calldata.extend_from_slice(&[0xff; 32]); // uint256::MAX

        let tx = RlpItem::List(vec![
            rlp_u64(1),
            rlp_u64(9),
            rlp_u64(1),
            rlp_u64(2),
            rlp_u64(60_000),
            addr(0xa0), // token
            rlp_u64(0),
            RlpItem::Bytes(calldata),
            RlpItem::List(Vec::new()),
        ]);
        let mut raw = vec![0x02];
        raw.extend_from_slice(&encode_rlp(&tx));

        let decoded = StrictEvmTxDecoder.decode(&raw).unwrap();
        assert_eq!(
            decoded.granted_authority,
            AuthLattice::evm_only([EvmCap::TokenApprove {
                token: Some(format!("0x{}", hex::encode([0xa0; 20]))),
                spender: Some(format!("0x{}", hex::encode([0xee; 20]))),
                max_amount: None,
            }])
        );
    }
}