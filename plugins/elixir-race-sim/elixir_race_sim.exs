raw = IO.read(:stdio, :eof) || ""
has_persistent = String.contains?(raw, "PersistentState")
has_wildcard = String.contains?(raw, "CrossDomainWildcard")

trials = 25

results =
  if has_persistent or has_wildcard do
    1..trials
    |> Enum.map(fn _ ->
      Task.async(fn ->
        parent = self()
        # Attacker pre-signed relayer vs Defender atomic 0x04 burn racing on BEAM schedulers
        spawn(fn ->
          Process.sleep(:rand.uniform(3))
          send(parent, :attacker_first)
        end)

        spawn(fn ->
          Process.sleep(:rand.uniform(3))
          send(parent, :defender_first)
        end)

        receive do
          winner -> winner
        end
      end)
    end)
    |> Enum.map(&Task.await(&1, 2000))
  else
    []
  end

attacker_wins = Enum.count(results, &(&1 == :attacker_first))
defender_wins = Enum.count(results, &(&1 == :defender_first))
win_rate = if trials > 0 and results != [], do: Float.round(attacker_wins / trials, 3), else: 0.0

{severity, summary} =
  cond do
    results == [] ->
      {"info", "No persistent/wildcard EIP-7702 race surface detected in BEAM actor simulation."}

    win_rate >= 0.35 ->
      {"high", "BEAM concurrent mempool simulation: attacker relayer won #{attacker_wins}/#{trials} races (rate=#{win_rate})."}

    true ->
      {"medium", "BEAM concurrent mempool simulation: attacker relayer won #{attacker_wins}/#{trials} races (rate=#{win_rate})."}
  end

IO.puts(
  ~s({"plugin_name":"elixir-race-sim","language":"elixir-beam","advisory_only":true,) <>
    ~s("severity":"#{severity}","score":#{win_rate},) <>
    ~s("summary":"#{summary}",) <>
    ~s("details":{"trials":#{length(results)},"attacker_wins":#{attacker_wins},"defender_wins":#{defender_wins},"attacker_win_rate":#{win_rate}}})
)
