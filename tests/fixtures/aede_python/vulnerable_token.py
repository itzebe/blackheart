class Token:
    def __init__(self):
        self.balances = {}
        self.total = 0

    def transfer(self, sender, to, amount):
        self.balances[to] += amount
