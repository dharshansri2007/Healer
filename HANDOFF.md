# HEALER v6.0 — Formal Verification, Active Policy Probing & Atomic Severance

## Workspace Architecture (8 Crates)
| Crate | Layer | Role |
| :--- | :--- | :--- |
| `healer-keygate` | Layer 1 | Fail-closed ASN.1/BER key-import scanner & EC point validation |
| `healer-ir` | Layer 2 | Authority lattice (`AuthLattice`), persistence/revocation IR & Three-View refinement |
| `healer-graph` | Layer 3 | Dual-Cut Datalog workflow verifier with per-class artifact coverage & sanitizer authority checks |
| `healer-prover` | Layer 4 | Canonical RLP/EIP-7702 strict decoder (`0x02`/`0x04`/`0x05`) + Z3 bounded model checker |
| `healer-sever` | Layer 5 | Canonical unsigned severance synthesizer (`0x04` atomic multi-tuple nonce-window burn, `0x02` sweeps, ERC-20 revokes) + `revm` Pectra state-diff proof + Z3 post-severance UNSAT |
| `healer-ml` | Layer 6 | Non-decisional triage sidecar (never overrides formal violations or `NoCoverage`) |
| `healer-probe` | Probe | Shared `revm` Pectra effect oracle, Z3 CEGIS black-box policy learner (in-process, `--cmd` subprocess, loopback `--rpc-url` / `--opa-url`), PEP-stripping workflow bridge, and W1 ERC-7730 wallet display collision finder |
| `healer-cli` | CLI | Unified binary: `verify`, `diff-tx`, `fuzz-rlp`, `train-triage`, `triage`, `sever`, `probe-policy`, `probe-erc7730` |

## Verified Empirical Results
- **Workspace Tests:** 38/38 passing in `--release`, 0 warnings.
- **W2 Atomic EIP-7702 Nonce-Window Burn (`revm` SpecId::PRAGUE):**
  - Confirmed $\text{Gas}(N) = 16{,}800 + 20{,}000 \cdot N$ (`36,800` gas for 1 tuple; `1,016,800` gas for 50 tuples; `2,016,800` gas for 100 tuples) with 100% invalidation of pre-signed attacker windows.
- **Bet 1 CEGIS Live OPA Target (`harnesses/transfers_only.rego`):**
  - Converged in 32 queries against live OPA (`127.0.0.1:8181`) and synthesized 8 `revm`-confirmed bypasses (`0x04` SetCode delegation, dirty-padded ERC-20 `approve`, `0x02` `CREATE`).
- **W1 ERC-7730 Display Collisions (`fixtures/erc7730_hidden_amount.json`):**
  - Synthesized concrete `(safe_tx, malicious_tx)` pairs with identical rendered screens and `revm`-confirmed allowance divergence (`null` vs `u128::MAX`).

## Quick Reproduction
```bash
cargo test --release --workspace
cargo build --release --package healer-cli
BIN=/tmp/cargo-target/release/healer-cli
$BIN verify --workflow fixtures/01_eip7702_wildcard_sweeper.json
$BIN sever --workflow fixtures/01_eip7702_wildcard_sweeper.json --chains 1,10$BIN probe-policy --cmd "python3 harnesses/mock_external_policy.py"
$BIN probe-erc7730 --descriptor fixtures/erc7730_hidden_amount.json
