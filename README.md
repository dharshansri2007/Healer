# HEALER v6.1 — Formal Security Verification, Active Probing & Polyglot Console

**Author:** Sri Dharshan G D

HEALER is a multi-layer formal verification, active policy-probing, and atomic severance synthesis engine built in Rust (`revm` + `Z3` + Dual-Cut Datalog) with a `ratatui` terminal console and 9 polyglot verification plugins. It targets cross-domain authority escalation, EIP-7702 (`0x04`) persistent delegation abuse, and ERC-7730 clear-signing display collisions.

---

## Architecture (Layers L1–L6)

* **L1–L2 (`healer-ir`, `healer-graph`):** Capability-lattice IR and Dual-Cut Datalog reachability solver enforcing both control-plane PEP gating and payload/content-validating PEP cuts across `control_edges`, `write_edges`, and `read_edges`.
* **L3 (`healer-keygate`):** Strict canonical ASN.1/BER and elliptic-curve key-import gate rejecting non-minimal encodings, unpinned curve parameters, and unscanned key material.
* **L4 (`healer-prover`):** Strict canonical RLP EVM transaction decoder (`0x02`, `0x04`, `0x05` EIP-7702 authorization magic) paired with Z3 bounded model checking for multi-transaction smurfing, nonce reuse, and budget-ceiling violations.
* **L5 (`healer-sever`, `healer-probe`):**
  * **Atomic Severance (`healer-sever`):** Synthesizes canonical `0x04` clear-delegation + consecutive nonce-window burn transactions (`target = 0x00..00`), round-trip verifies wire RLP encodings, executes state transitions in `revm` (Prague/Pectra), and re-proves residual attacker actions UNSAT in Z3.
  * **Active Policy & Clear-Signing Probing (`healer-probe`):** Runs Z3 CEGIS active learning against external policy engines (OPA / HTTP JSON-RPC signers) grounded by `revm` state diffs, plus an official ERC-7730 v2 descriptor parser and batch registry auditor (`scan-erc7730`).
* **L6 (`healer-plugins`, `healer-ml`, `healer-cli`):**
  * **9 Polyglot Advisory Plugins:**
    * **Rust:** `sheaf-gluing` (Čech $H^1$ view-obstruction rank), `authority-r0` (out-degree normalized spectral radius $R_0$), `init-race` (unguarded EIP-7702 post-delegation `initialize()` detector), `shapley-blast` (exact Shapley PEP criticality).
    * **Python:** `cusum-drift` (Page-Hinkley / CUSUM anomaly drift monitor).
    * **Haskell:** `haskell-cutcheck` (pure recursive-descent JSON AST parser + independent BFS Dual-Cut solver).
    * **Elixir / BEAM:** `elixir-race-sim` (BEAM `GenServer` EIP-1559 priority-fee mempool auction across 50 simulated blocks).
    * **Ada / SPARK:** `spark-bounds` (JSON key-value + `pending_nonces` parser with `SPARK_Mode => On` Pre/Post overflow contracts).
    * **F\*:** `fstar-revocation` (standalone native binary extracted from verified `RevocationSpec.fst` via Custard `--codegen OCaml`).
  * **Interactive TUI (`healer-cli tui`):** 4-tab terminal dashboard (`Verify`, `Severance`, `Active Probe`, `Polyglot Plugins`).

---

## Quickstart & CLI Workflows

```bash
# 1. Run full workspace test suite (all 9 crates, 42+ tests)
cargo test --release --workspace

# 2. Launch interactive TUI
cargo run --release --package healer-cli -- tui

# 3. Verify an incident workflow (L1–L4 + L6 advisory plugins)
cargo run --release --package healer-cli -- verify --workflow fixtures/01_eip7702_wildcard_sweeper.json

# 4. Ingest a live EVM account over JSON-RPC (detects 23-byte 0xef0100 EIP-7702 delegations)
cargo run --release --package healer-cli -- ingest \
  --rpc https://ethereum-rpc.publicnode.com \
  --address 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 \
  --out /tmp/live_account_bundle.json

# 5. Synthesize atomic 0x04 severance & prove post-severance Z3 UNSAT
cargo run --release --package healer-cli -- sever --workflow /tmp/live_account_bundle.json --chains 1

# 6. Audit official ERC-7730 v2 clear-signing descriptors
cargo run --release --package healer-cli -- scan-erc7730 --path /path/to/erc7730-registry --limit 25
healer-probe currently learns black-box policy boundaries over an 8-boolean feature abstraction (validated against OPA and local HTTP JSON-RPC signer endpoints); expanding CEGIS to arbitrary calldata depth and non-linear DNF predicates is slated for v6.2.

Ada/SPARK Contracts: Burn_Contracts specifies SPARK_Mode => On Pre/Post overflow and gas bounds compiled with runtime assertion checking (gnatmake -gnata).
