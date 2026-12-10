# HEALER Project Handoff State
- **Project:** HEALER (Formal Verification, Input Provenance & Severance of Authority-Minting Workflows)
- **Completed & Verified (24/24 workspace tests passing, 0 warnings):**
  - Layer 1 (`healer-keygate`): Capped BSGS P-384 interval DLP (reusable `BabyTable`, 144 B/entry memory budget) + fail-closed PKCS#11 HSM bijection + auto-DLP + zeroized env/stdin PIN.
  - Layer 2 (`healer-ir`): Parameterized capabilities (`EvmCap`, `PkiCap`, `CloudCap`), true GLB `meet`, fixpoint `KeyBinding` implication, `ClearDelegation` + defender-controlled revocation checks, and `DecodedPayload` refinement Three-View verification.
  - Layer 3 (`healer-graph`): Fail-closed topology validation, two-tier PEP (`unvalidated_payload_bypasses` vs `content_validating_peps`), mutually recursive store/RPC/oracle/sink taint, per-class coverage, and verdict-enforced persistence/revocation + key bindings.
  - Layer 4 (`healer-prover`): Canonical binary RLP & typed EVM (`0x02`, `0x04`, `0x05`) decoder (`StrictEvmTxDecoder` vs `NaiveLegacyPolicyDecoder`) + Z3 Bounded Model Checker (`synthesize_attack_witness`) with nonce uniqueness, cumulative spend budgets, and deterministic severance planning.
- **Next Milestone:** Unified `healer` CLI + differential mutation fuzzer + real-world incident corpus / Layer 5 (`healer-sever` unsigned remediation tx emitter).
