# HEALER Project Handoff State
- **Project:** HEALER (Formal Verification, Input Provenance & Severance of Authority-Minting Workflows)
- **Environment:** Google Cloud Shell (`healer-517307`), Rust toolchain, `CARGO_TARGET_DIR=/tmp/cargo-target`
- **Completed:**
  - `healer-keygate`: General-purpose parallel P-384 BSGS interval DLP (positive + negated scalars, PEM/SEC1 CLI) + live PKCS#11 HSM inventory bijection (`hsm-dump` and `hsm-audit` verified against SoftHSMv2).
- **Current Milestone:** Milestone 2 — Building `healer-ir` (Signable Authority IR, Sorted Product Lattice `L_EVM x L_PKI x L_Cloud`, and Three-View Parser Equivalence).
