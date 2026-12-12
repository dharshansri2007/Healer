defmodule MiniJson do
  def parse(str) when is_binary(str) do
    case parse_val(String.trim_leading(str)) do
      {:ok, val, _rest} -> {:ok, val}
      err -> err
    end
  end

  defp parse_val(<<"{", rest::binary>>), do: parse_obj(String.trim_leading(rest), %{})
  defp parse_val(<<"[", rest::binary>>), do: parse_arr(String.trim_leading(rest), [])
  defp parse_val(<<"\"", rest::binary>>), do: parse_str(rest, [])
  defp parse_val(<<"true", rest::binary>>), do: {:ok, true, rest}
  defp parse_val(<<"false", rest::binary>>), do: {:ok, false, rest}
  defp parse_val(<<"null", rest::binary>>), do: {:ok, nil, rest}
  defp parse_val(bin) do
    case Regex.run(~r/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/, bin) do
      [num_str] ->
        rest = binary_part(bin, byte_size(num_str), byte_size(bin) - byte_size(num_str))
        val = if String.contains?(num_str, [".", "e", "E"]), do: String.to_float(num_str), else: String.to_integer(num_str)
        {:ok, val, rest}
      _ -> {:error, :invalid_json}
    end
  end

  defp parse_str(<<"\"", rest::binary>>, acc), do: {:ok, acc |> Enum.reverse() |> IO.iodata_to_binary(), rest}
  defp parse_str(<<"\\", c, rest::binary>>, acc), do: parse_str(rest, [c | acc])
  defp parse_str(<<c, rest::binary>>, acc), do: parse_str(rest, [c | acc])
  defp parse_str(<<>>, _acc), do: {:error, :unterminated_string}

  defp parse_arr(<<"]", rest::binary>>, acc), do: {:ok, Enum.reverse(acc), rest}
  defp parse_arr(bin, acc) do
    with {:ok, v, r1} <- parse_val(bin) do
      case String.trim_leading(r1) do
        <<",", r2::binary>> -> parse_arr(String.trim_leading(r2), [v | acc])
        <<"]", r2::binary>> -> {:ok, Enum.reverse([v | acc]), r2}
        _ -> {:error, :expected_comma_or_bracket}
      end
    end
  end

  defp parse_obj(<<"}", rest::binary>>, acc), do: {:ok, acc, rest}
  defp parse_obj(<<"\"", rest::binary>>, acc) do
    with {:ok, k, r1} <- parse_str(rest, []),
         <<":", r2::binary>> <- String.trim_leading(r1),
         {:ok, v, r3} <- parse_val(String.trim_leading(r2)) do
      acc = Map.put(acc, k, v)
      case String.trim_leading(r3) do
        <<",", r4::binary>> -> parse_obj(String.trim_leading(r4), acc)
        <<"}", r4::binary>> -> {:ok, acc, r4}
        _ -> {:error, :expected_comma_or_brace}
      end
    else
      _ -> {:error, :invalid_object}
    end
  end
  defp parse_obj(_, _), do: {:error, :invalid_object}
end

defmodule MempoolAuction do
  use GenServer

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)
  def submit(pid, tx), do: GenServer.cast(pid, {:submit, tx})
  def seal_block(pid), do: GenServer.call(pid, :seal_block)

  @impl true
  def init(base_fee_gwei), do: {:ok, %{base_fee: base_fee_gwei, pool: []}}

  @impl true
  def handle_cast({:submit, tx}, state) do
    {:noreply, %{state | pool: [tx | state.pool]}}
  end

  @impl true
  def handle_call(:seal_block, _from, state) do
    # EIP-1559 block builder orders strictly by effective priority fee descending,
    # breaking ties by earliest network arrival timestamp (ms).
    ordered =
      state.pool
      |> Enum.filter(fn tx -> tx.max_fee >= state.base_fee end)
      |> Enum.sort_by(fn tx -> {-tx.priority_fee, tx.arrival_ms} end)

    winner = List.first(ordered)
    {:reply, winner, %{state | pool: []}}
  end
end

raw = IO.read(:stdio, :eof) || "{}"
:rand.seed(:exsss, {1337, 42, 7702})

case MiniJson.parse(raw) do
  {:ok, req} ->
    actions = Map.get(req, "candidate_actions", [])
    risky =
      Enum.filter(actions, fn a ->
        p = Map.get(a, "payload", %{})
        Map.get(p, "persistence") == "PersistentState" or
          Map.get(p, "replay_scope") == "CrossDomainWildcard"
      end)

    window_size =
      risky
      |> Enum.map(fn a -> length(Map.get(a, "pending_nonces", [])) end)
      |> Enum.sum()
      |> max(if(risky == [], do: 0, else: 1))

    if risky == [] do
      IO.puts(~s({"plugin_name":"elixir-race-sim","language":"elixir-beam","advisory_only":true,"severity":"info","score":0.0,"summary":"No persistent/wildcard EIP-7702 nonce-window race surface in parsed AST.","details":{"window_size":0,"trials":0}}))
    else
      trials = 50
      base_fee = 20.0

      outcomes =
        for _ <- 1..trials do
          {:ok, mp} = MempoolAuction.start_link(base_fee)
          # Attacker submits pre-signed txs with RBF escalation (1.125x per pending nonce pressure)
          attacker_tip = Float.round(2.0 + :rand.uniform() * 4.0 + 0.5 * window_size, 2)
          defender_tip = Float.round(3.5 + :rand.uniform() * 3.0, 2)
          attacker_latency = 40 + :rand.uniform(120)
          defender_latency = 80 + :rand.uniform(180)

          MempoolAuction.submit(mp, %{actor: :attacker, max_fee: base_fee + attacker_tip, priority_fee: attacker_tip, arrival_ms: attacker_latency})
          MempoolAuction.submit(mp, %{actor: :defender, max_fee: base_fee + defender_tip, priority_fee: defender_tip, arrival_ms: defender_latency})

          winner = MempoolAuction.seal_block(mp)
          GenServer.stop(mp)
          winner.actor
        end

      attacker_wins = Enum.count(outcomes, &(&1 == :attacker))
      defender_wins = Enum.count(outcomes, &(&1 == :defender))
      rate = Float.round(attacker_wins / trials, 3)
      rec_tip = Float.round(6.5 + 0.75 * window_size, 2)
      severity = if rate >= 0.4, do: "high", else: "medium"

      IO.puts(
        ~s({"plugin_name":"elixir-race-sim","language":"elixir-beam","advisory_only":true,) <>
          ~s("severity":"#{severity}","score":#{rate},) <>
          ~s|"summary":"BEAM GenServer EIP-1559 mempool auction (window=#{window_size}, #{trials} blocks): attacker landed first in #{attacker_wins}/#{trials} blocks (rate=#{rate}); recommend defender tip >= #{rec_tip} gwei.",| <>
          ~s("details":{"model":"eip1559_priority_fee_genserver","window_size":#{window_size},"trials":#{trials},"attacker_first":#{attacker_wins},"defender_atomic_burn_first":#{defender_wins},"attacker_win_rate":#{rate},"recommended_defender_tip_gwei":#{rec_tip}}})
      )
    end

  {:error, reason} ->
    IO.puts(~s({"plugin_name":"elixir-race-sim","language":"elixir-beam","advisory_only":true,"severity":"high","score":1.0,"summary":"Elixir JSON parser rejected malformed PluginRequest (#{reason}).","details":{"parse_error":true}}))
end
