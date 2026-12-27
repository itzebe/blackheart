module treasury::token {
    struct Token has key, drop {
        alice: u64,
        bob: u64,
        total: u64,
    }

    public fun new(): Token {
        Token { alice: 100, bob: 0, total: 100 }
    }

    /// Anyone can mint, and the mint credits a balance without backing it: the
    /// supply is not raised, so the ledger no longer sums to the total.
    public fun mint(token: &mut Token, amount: u64) {
        token.bob = token.bob + amount;
    }

    public fun transfer(token: &mut Token, amount: u64) {
        token.alice = token.alice - amount;
        token.bob = token.bob + amount;
    }

    public fun alice(token: &Token): u64 { token.alice }
    public fun bob(token: &Token): u64 { token.bob }
    public fun total(token: &Token): u64 { token.total }
}
