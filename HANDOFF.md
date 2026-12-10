# HEALER Project Handoff State
- **Project:** HEALER (Formal Verification, Input Provenance & Severance of Authority-Minting Workflows)
- **Environment:** Google Cloud Shell (`healer-517307`), Rust toolchain, `CARGO_TARGET_DIR=/tmp/cargo-target`
- **Architecture:**
  1. `healer-ir`: Signable Authority IR, Sorted Product Lattice (`L_EVM x L_PKI x L_Cloud`), Three-View Parser Equivalence
  2. `healer-keygate`: PKCS#11 inventory bijection + Bernstein-Lange DLP ($N=2^{48}$) + 64-template CA audit
  3. `healer-graph`: Stratified Datalog (`ascent`) + Dual Cut Theorem (PEP-as-Hasher Control Cut + Write-Influence Input-Provenance Cut)
  4. `healer-prover`: Z3 BMC/CHC multi-step prover + `revm` bytecode summaries + sandbox witness replay
  5. `healer-sever`: Chance-constrained MaxSAT + single-tx EIP-7702 50-nonce sweep (`1,016,800` net gas)
- **Current Milestone:** Milestone 1 — Building `healer-keygate` (P-384 eMudhra scalar recovery + SoftHSMv2 PKCS#11 inventory bijection).
