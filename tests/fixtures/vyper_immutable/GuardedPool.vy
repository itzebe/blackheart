# The guarded twin: one method differs. `sweep` settles only the caller, and the
# balance it clears is the amount it debits, so the accounting still adds up.
# It carries the same immutable-gated entry point, so the pair differs in the
# defect and not in reachability.
N_COINS: public(immutable(uint256))
total: public(uint256)
balances: public(HashMap[address, uint256])


@deploy
def __init__(coins: uint256):
    N_COINS = coins


@external
def deposit(amount: uint256):
    self.balances[msg.sender] += amount
    self.total += amount


@external
def sweep():
    assert N_COINS > 0
    amount: uint256 = self.balances[msg.sender]
    self.balances[msg.sender] = 0
    self.total -= amount
