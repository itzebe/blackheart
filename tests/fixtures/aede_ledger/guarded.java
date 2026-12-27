public class Wallet {
    Map<address, uint256> balances;
    uint256 total;
    public void mint(address to, uint256 amount, boolean isOwner) {
        if (!isOwner) throw new RuntimeException();
        balances.put(to, balances.get(to) + amount);
        total += amount;
    }
}
