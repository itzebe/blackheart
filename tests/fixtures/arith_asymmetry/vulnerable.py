# The same class in Python: the clamp is the guard.


def handle_repay(amount, interest, debt):
    debt_amount = amount if debt >= amount else debt
    interest_to_keep = amount - debt_amount
    debt_to_burn = debt_amount - interest
    total_interest = interest_to_keep + interest
    if debt_to_burn == 0:
        return total_interest
    return debt - debt_to_burn


def handle_liquidation(amount, interest, debt):
    debt_amount = amount if debt >= amount else debt
    interest_to_keep = amount - debt_amount
    debt_to_burn = max(debt_amount - interest, 0)
    total_interest = interest_to_keep + interest
    if debt_to_burn == 0:
        return total_interest
    return debt - debt_to_burn
