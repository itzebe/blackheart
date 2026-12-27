#[starknet::contract]
mod Vault {
    use starknet::ContractAddress;

    #[storage]
    struct Storage {
        total: u256,
        balances: LegacyMap<ContractAddress, u256>,
    }

    /// Anyone can mint: there is no caller check at all.
    #[external(v0)]
    fn mint(ref self: ContractState, account: ContractAddress, amount: u256) {
        let bal = self.balances.read(account);
        self.balances.write(account, bal + amount);
        self.total.write(self.total.read() + amount);
    }

    /// A deposit raises the total and is legitimate.
    #[external(v0)]
    fn deposit(ref self: ContractState, amount: u256) {
        let caller = get_caller_address();
        let bal = self.balances.read(caller);
        self.balances.write(caller, bal + amount);
        self.total.write(self.total.read() + amount);
    }
}
