class Token:
    def __init__(self):
        self.balances = {}
        self.total = 0

    def transfer(self, sender, to, amount):
        if self.balances[sender] < amount:
            raise ValueError("insufficient")
        self.balances[sender] -= amount
        self.balances[to] += amount
