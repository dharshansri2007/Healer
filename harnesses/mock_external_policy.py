#!/usr/bin/env python3
"""
Reference external black-box signing policy harness for `healer-cli probe-policy --cmd`.
Reads raw tx hex from stdin (or HEALER_TX_HEX). Exit 0 = allow, exit 1 = deny.
Simulates a real-world policy bug: blocks 0x05 and clean ERC-20 approve, but forgets 0x04 SetCode.
"""
import os
import sys

raw_hex = (sys.stdin.read().strip() or os.environ.get("HEALER_TX_HEX", "").strip()).lower()
if raw_hex.startswith("0x"):
    raw_hex = raw_hex[2:]
if not raw_hex:
    sys.exit(1)

raw = bytes.fromhex(raw_hex)
tx_type = raw[0]

# Bug: allows 0x04 EIP-7702 SetCode because legacy parser doesn't inspect authorization_list
if tx_type == 0x04:
    sys.exit(0)
if tx_type != 0x02:
    sys.exit(1)
# Blocks clean 68-byte approve (0x095ea7b3 + 12 zero bytes)
if bytes.fromhex("095ea7b3" + "00" * 12) in raw:
    sys.exit(1)
sys.exit(0)
