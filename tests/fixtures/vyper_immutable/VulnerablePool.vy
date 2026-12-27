# The deployment's coin count is an immutable: nothing in the source fixes its
# value, so the model must treat it as an input. Read as zero, `N_COINS > 0` is
# false for every actor and `sweep` is unreachable -- a clean verdict over a
# path that never ran.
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
    # Reachable only when the pool was deployed with at least one coin.
    assert N_COINS > 0
    # Zeroes the supply while every balance stands: the accounting no longer
    # adds up, and any holder's claim is now unbacked.
    self.total = 0
