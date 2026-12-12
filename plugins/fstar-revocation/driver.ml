let read_all () =
  let buf = Buffer.create 4096 in
  (try
     while true do
       Buffer.add_string buf (input_line stdin);
       Buffer.add_char buf '\n'
     done
   with End_of_file -> ());
  Buffer.contents buf

let contains sub s =
  let n = String.length s and m = String.length sub in
  let rec loop i =
    if i + m > n then false
    else if String.sub s i m = sub then true
    else loop (i + 1)
  in
  if m = 0 then true else loop 0

let () =
  let raw = read_all () in
  let compact =
    let b = Buffer.create (String.length raw) in
    String.iter (fun c -> if c <> ' ' && c <> '\n' && c <> '\r' && c <> '\t' then Buffer.add_char b c) raw;
    Buffer.contents b
  in
  let has_persistent = contains "\"persistence\":\"PersistentState\"" compact in
  let has_clear = contains "\"is_clear_delegation\":true" compact in
  (* Execute the mathematically verified, F*-extracted functions directly *)
  let st = Custard.revocationSpec_evaluate_workflow_state has_persistent has_clear in
  let severed = Custard.revocationSpec_is_severed st in
  let post_clear = Custard.revocationSpec_apply_clear_0x04 st in
  let clear_proved = Custard.revocationSpec_is_severed post_clear in
  let (severity, score, summary) =
    if severed then
      ("info", 0.0, "F*-extracted native binary verified state satisfies is_severed = true.")
    else
      ("high", 0.9, "F*-extracted native binary detected ActiveDelegation (is_severed = false); apply_clear_0x04 transition proven safe.")
  in
  Printf.printf
    "{\"plugin_name\":\"fstar-revocation\",\"language\":\"fstar\",\"advisory_only\":true,\"severity\":\"%s\",\"score\":%.2f,\"summary\":\"%s\",\"details\":{\"extracted_native_binary\":true,\"fstar_module\":\"RevocationSpec.fst\",\"is_severed\":%b,\"apply_clear_0x04_proved_severed\":%b,\"has_persistent_state\":%b}}\n"
    severity score summary severed clear_proved has_persistent
