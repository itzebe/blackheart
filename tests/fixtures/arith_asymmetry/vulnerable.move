module probe::reserve_repay;

// The Creek shape: the repay path subtracts the accrued interest bare, its
// liquidation twin establishes the ordering first.
public(package) fun handle_repay(repay_amount: u64, debt_interest: u64, reserve_debt: u64): u64 {
    let debt_amount = if (reserve_debt >= repay_amount) { repay_amount } else { reserve_debt };
    let interest_to_keep = repay_amount - debt_amount;
    let debt_to_burn = debt_amount - debt_interest;
    let total_interest = interest_to_keep + debt_interest;
    if (debt_to_burn == 0) { return total_interest };
    reserve_debt - debt_to_burn
}

public(package) fun handle_liquidation(repay_amount: u64, debt_interest: u64, reserve_debt: u64): u64 {
    let debt_amount = if (reserve_debt >= repay_amount) { repay_amount } else { reserve_debt };
    let interest_to_keep = repay_amount - debt_amount;
    let debt_to_burn = if (debt_amount > debt_interest) { debt_amount - debt_interest } else { 0 };
    let total_interest = interest_to_keep + debt_interest;
    if (debt_to_burn == 0) { return total_interest };
    reserve_debt - debt_to_burn
}
