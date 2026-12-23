class Wallet
  def mint(to, amount, is_owner)
    if (!is_owner) raise
    @balances[to] = @balances[to] + amount
    @total = @total + amount
  end
end
