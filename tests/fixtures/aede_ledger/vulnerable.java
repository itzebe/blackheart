public class Wallet {
    Map<address, uint256> balances;
    uint256 total;
    public void mint(address to, uint256 amount) {
        balances.put(to, balances.get(to) + amount);
        total += amount;
    }
}
