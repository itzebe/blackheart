module treasury::vault {
    use std::signer;

    struct Vault has key {
        total: u64,
        balances: Table<address, u64>,
    }

    /// Anyone can mint: there is no signer, capability or admin check.
    public entry fun mint(vault: &mut Vault, account: &signer, amount: u64) {
        let addr = signer::address_of(account);
        let bal = table::borrow_mut(&mut vault.balances, addr);
        *bal = *bal + amount;
        vault.total = vault.total + amount;
    }

    /// A deposit also raises the total, and is legitimate: it is a transfer in.
    public entry fun deposit(vault: &mut Vault, account: &signer, amount: u64) {
        let addr = signer::address_of(account);
        let bal = table::borrow_mut(&mut vault.balances, addr);
        *bal = *bal + amount;
        vault.total = vault.total + amount;
    }

    public entry fun withdraw(vault: &mut Vault, account: &signer, amount: u64) {
        let addr = signer::address_of(account);
        let bal = table::borrow_mut(&mut vault.balances, addr);
        *bal = *bal - amount;
        vault.total = vault.total - amount;
    }
}
