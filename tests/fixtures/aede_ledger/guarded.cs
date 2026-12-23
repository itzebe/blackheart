public class Wallet {
    Dictionary<address, uint> balances;
    uint total;
    public void mint(address to, uint amount, bool isOwner) {
        if (!isOwner) throw new RuntimeException();
        balances[to] = balances[to] + amount;
        total = total + amount;
    }
}
