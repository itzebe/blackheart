def withdraw(amount, total):
    require(amount >= 0)
    total = total - amount
    return total
