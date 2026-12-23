export class Token {
  constructor() {
    this.balances = {};
    this.total = 0;
  }
  transfer(sender, to, amount) {
    this.balances[to] += amount;
  }
}
