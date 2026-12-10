# HEALER Project Handoff State
- **Project:** HEALER (Formal Verification, Input Provenance & Severance of Authority-Minting Workflows)
- **Completed (16/16 workspace tests passing):**
  - Layer 1 (`healer-keygate`): Parallel P-384 BSGS bounded DLP (positive + negated scalars, PEM/SEC1 CLI) + live PKCS#11 HSM inventory bijection (`SoftHSMv2` verified).
  - Layer 2 (`healer-ir`): Sorted Product Lattice (`L_EVM x L_PKI x L_Cloud`), `SignableArtifact` persistence/scope IR, and Three-View Parser Equivalence.
  - Layer 3 (`healer-graph`): Stratified Datalog (`ascent`) Dual-Cut Prover (Control-Flow Cut + multi-hop Input-Provenance Cut + `healer-ir` policy-ceiling checks).
- **Next Planned Layers:**
  - Layer 4 (`healer-prover`): Z3 BMC/CHC multi-step prover + `revm` bytecode summaries + sandbox witness replay.
  - Layer 5 (`healer-sever`): Chance-constrained MaxSAT + single-tx EIP-7702 nonce sweeper.
  - Layer 6 (`healer-ml`, optional non-decisional sidecar): Pure-Rust `Burn` priority triage classifier + `Candle`/ONNX plain-English incident briefs.
