class Wallet
  def mint(to, amount)
    @balances[to] = @balances[to] + amount
    @total = @total + amount
  end
end
