# HEALER Project Handoff State
- **Project:** HEALER (Formal Verification, Input Provenance & Severance of Authority-Minting Workflows)
- **Completed & Hardened (27/27 workspace tests passing, 0 warnings):**
  - Layer 1 (`healer-keygate`): Capped BSGS interval DLP (`MAX_SAFE_BOUND`, memory budget, reusable `BabyTable`) + fail-closed PKCS#11 HSM bijection (`CKA_LOCAL`, `CKA_SENSITIVE`, `CKA_NEVER_EXTRACTABLE`, DER-unwrapped `CKA_EC_POINT`, auto-DLP on HSM keys, env/stdin PIN).
  - Layer 2 (`healer-ir`): Parameterized capabilities (`EvmCap`, `PkiCap`, `CloudCap`), `KeyBinding` cross-domain implication, `Opaque` top element, `ClearDelegation` + revocation soundness checks, and refinement-based Three-View verification.
  - Layer 3 (`healer-graph`): Fail-closed topology validation, two-tier PEP + declassifier semantics, mutually recursive store/RPC/oracle/sink taint propagation, and 3-state `DualCutVerdict::{Holds, Violated, NoCoverage}`.
- **Current Milestone:** Layer 4 (`healer-prover`) — Real binary EIP-7702 (`0x04`) / RLP transaction decoding + multi-step witness synthesis (Z3 / state-transition prover) + deterministic severance planning.
- **Trimmed Scope:** Parked chance-constrained MaxSAT and `healer-ml` until Layer 4 produces real end-to-end witness traces.
