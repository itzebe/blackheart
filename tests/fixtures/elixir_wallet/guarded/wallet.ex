defmodule Wallet do
  def deposit(state, who, amount) do
    balances = Map.put(state.balances, who, Map.get(state.balances, who, 0) + amount)
    %{state | balances: balances, total: state.total + amount}
  end

  def mint(state, who, amount) when amount > 0 do
    balances = Map.put(state.balances, who, Map.get(state.balances, who, 0) + amount)
    %{state | balances: balances, total: state.total + amount}
  end
end
