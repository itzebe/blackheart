class Account:
    def __init__(self, owner):
        self.owner = owner
        self.balance = 0
        self.nonce = 0

    def withdraw(self, amount):
        assert amount <= self.balance
        assert amount > 0
        self.balance -= amount
        self.nonce += 1
        self.last = amount
        return self.balance
