package bank

// Bank keeps a balance per account and a total. Mint raises the total with no
// guard, so any caller can inflate the supply; Burn lowers the total without
// lowering a balance, so the ledger stops summing to the total.
type Bank struct {
balances map[string]int64
total    int64
}

func (b *Bank) Deposit(owner string, amount int64) {
b.balances[owner] += amount
b.total += amount
}

func (b *Bank) Withdraw(owner string, amount int64) {
if b.balances[owner] < amount {
return
}
b.balances[owner] -= amount
b.total -= amount
}

func (b *Bank) Mint(owner string, amount int64) {
b.balances[owner] += amount
b.total += amount
}

func (b *Bank) Burn(owner string, amount int64) {
if b.balances[owner] < amount {
return
}
b.total -= amount
}
