module RevocationSpec

type delegation_state =
  | Clean
  | ActiveDelegation
  | ClearedByZero

let is_severed (s: delegation_state) : Tot bool =
  match s with
  | Clean -> true
  | ClearedByZero -> true
  | ActiveDelegation -> false

let apply_clear_0x04 (s: delegation_state) : Tot (s': delegation_state{is_severed s' = true}) =
  match s with
  | Clean -> Clean
  | ActiveDelegation -> ClearedByZero
  | ClearedByZero -> ClearedByZero

let evaluate_workflow_state (has_persistent: bool) (has_clear_tx: bool) : Tot delegation_state =
  if not has_persistent then Clean
  else if has_clear_tx then apply_clear_0x04 ActiveDelegation
  else ActiveDelegation

let nonce_burn_invalidates_window
    (presigned_max: nat)
    (burn_target: nat{burn_target >= presigned_max})
  : Lemma (ensures (burn_target + 1 > presigned_max)) =
  ()
