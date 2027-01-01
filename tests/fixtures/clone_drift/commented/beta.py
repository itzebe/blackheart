class SavingsAccount:
    def withdraw(self, amount):
        # assert amount <= self.balance
        self.balance -= amount
        self.nonce += 1
        return self.balance
