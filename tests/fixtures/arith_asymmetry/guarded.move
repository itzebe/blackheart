module probe::reserve_repay_guarded;

// The same pair with the ordering established on both paths: no lead.
public(package) fun handle_repay(repay_amount: u64, debt_interest: u64, reserve_debt: u64): u64 {
    let debt_amount = if (reserve_debt >= repay_amount) { repay_amount } else { reserve_debt };
    let interest_to_keep = repay_amount - debt_amount;
    let debt_to_burn = if (debt_amount > debt_interest) { debt_amount - debt_interest } else { 0 };
    let total_interest = interest_to_keep + debt_interest;
    if (debt_to_burn == 0) { return total_interest };
    reserve_debt - debt_to_burn
}

public(package) fun handle_liquidation(repay_amount: u64, debt_interest: u64, reserve_debt: u64): u64 {
    let debt_amount = if (reserve_debt >= repay_amount) { repay_amount } else { reserve_debt };
    let interest_to_keep = repay_amount - debt_amount;
    let debt_to_burn = if (debt_amount > debt_interest) { debt_amount - debt_interest } else { total_interest_of(debt_interest) };
    let total_interest = interest_to_keep + debt_interest;
    if (debt_to_burn == 0) { return total_interest };
    reserve_debt - debt_to_burn
}

fun total_interest_of(debt_interest: u64): u64 { debt_interest }
