public class Alpha {
    private int balance;

    public int withdraw(int amount) {
        if (amount > balance) { throw new IllegalArgumentException("insufficient"); }
        if (amount <= 0) { throw new IllegalArgumentException("zero"); }
        balance = balance - amount;
        return balance;
    }
}
