contract GuardedToken {
    balances: map<Address, Int> as uint64;
    total: Int as uint64;

    fun mint(owner: Address, amount: Int) {
        require(sender() == owner, "only the owner may mint");
        self.total = self.total + amount;
        self.balances.set(sender(), self.balances.get(sender())!! + amount);
    }

    fun transfer(to: Address, amount: Int) {
        self.balances.set(sender(), self.balances.get(sender())!! - amount);
        self.balances.set(to, self.balances.get(to)!! + amount);
    }
}
