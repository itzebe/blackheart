public class Beta {
    private int balance;

    public int withdraw(int amount) {
        if (amount <= 0) { throw new IllegalArgumentException("zero"); }
        balance = balance - amount;
        return balance;
    }
}
