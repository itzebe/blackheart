export class Token {
  constructor() {
    this.balances = {};
    this.total = 0;
  }
  transfer(sender, to, amount) {
    if (this.balances[sender] < amount) throw new Error("insufficient");
    this.balances[sender] -= amount;
    this.balances[to] += amount;
  }
}
