// The same class in Rust: the saturating spelling is the guard.
pub fn handle_repay(amount: u64, interest: u64, debt: u64) -> u64 {
    let debt_amount = if debt >= amount { amount } else { debt };
    let interest_to_keep = amount - debt_amount;
    let debt_to_burn = debt_amount - interest;
    let total_interest = interest_to_keep + interest;
    if debt_to_burn == 0 { return total_interest; }
    debt - debt_to_burn
}

pub fn handle_liquidation(amount: u64, interest: u64, debt: u64) -> u64 {
    let debt_amount = if debt >= amount { amount } else { debt };
    let interest_to_keep = amount - debt_amount;
    let debt_to_burn = debt_amount.saturating_sub(interest);
    let total_interest = interest_to_keep + interest;
    if debt_to_burn == 0 { return total_interest; }
    debt - debt_to_burn
}
