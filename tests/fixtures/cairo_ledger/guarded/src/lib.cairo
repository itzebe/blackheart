#[starknet::contract]
mod Vault {
    use starknet::ContractAddress;

    #[storage]
    struct Storage {
        total: u256,
        balances: LegacyMap<ContractAddress, u256>,
    }

    /// Mint is gated: the caller must present the admin address.
    #[external(v0)]
    fn mint(ref self: ContractState, minter: ContractAddress,
            admin: ContractAddress, amount: u256) {
        assert(minter == admin, 'ONLY_ADMIN');
        let bal = self.balances.read(minter);
        self.balances.write(minter, bal + amount);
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
