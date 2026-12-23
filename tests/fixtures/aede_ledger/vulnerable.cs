public class Wallet {
    Dictionary<address, uint> balances;
    uint total;
    public void mint(address to, uint amount) {
        balances[to] = balances[to] + amount;
        total = total + amount;
    }
}
