package bank

// SafeBank guards the mint on an admin and burns both sides of the ledger.
type SafeBank struct {
balances map[string]int64
total    int64
admin    string
}

func (b *SafeBank) Deposit(owner string, amount int64) {
b.balances[owner] += amount
b.total += amount
}

func (b *SafeBank) Withdraw(owner string, amount int64) {
if b.balances[owner] < amount {
return
}
b.balances[owner] -= amount
b.total -= amount
}

func (b *SafeBank) Mint(owner string, amount int64) {
if owner != b.admin {
return
}
b.balances[owner] += amount
b.total += amount
}

func (b *SafeBank) Burn(owner string, amount int64) {
if b.balances[owner] < amount {
return
}
b.balances[owner] -= amount
b.total -= amount
}
