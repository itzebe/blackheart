module treasury::vault {
    use std::signer;

    struct Vault has key {
        total: u64,
        balances: Table<address, u64>,
    }

    /// A framework mint the model does not read: it must be named, not dropped.
    public entry fun mint(vault: &mut Vault, account: &signer, amount: u64) {
        coin::mint_to<CoinType>(account, amount);
    }

    public entry fun deposit(vault: &mut Vault, account: &signer, amount: u64) {
        let addr = signer::address_of(account);
        let bal = table::borrow_mut(&mut vault.balances, addr);
        *bal = *bal + amount;
        vault.total = vault.total + amount;
    }
}
