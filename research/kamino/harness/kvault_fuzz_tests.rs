#[cfg(test)]
mod fuzz_tests {
    use crate::operations::vault_operations::common::{
        compute_amount_to_deposit_from_shares_to_mint, compute_user_total_received_on_withdraw,
        get_shares_to_mint,
    };
    use kamino_lending::fraction::Fraction;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            self.0 = x; x
        }
    }

    #[test]
    fn vault_deposit_withdraw_never_profits() {
        let mut rng = Rng(0x5151_5151_dead_beef);
        let mut checked = 0u64;
        for _ in 0..300_000 {
            let aum_u64 = 1 + rng.next() % 1_000_000_000_000;
            let shares_issued = 1 + rng.next() % 1_000_000_000_000;
            let amount = 1 + rng.next() % 1_000_000_000;
            let aum = Fraction::from(aum_u64);
            let Ok(shares) = get_shares_to_mint(aum, amount, shares_issued) else { continue };
            if shares == 0 { continue; }
            let tokens = compute_amount_to_deposit_from_shares_to_mint(shares_issued, aum, shares);
            let aum2 = aum + Fraction::from(tokens);
            let shares2 = shares_issued + shares;
            let received = compute_user_total_received_on_withdraw(shares2, aum2, shares);
            assert!(received <= tokens,
                "vault round-trip profit: received={received} tokens={tokens} aum={aum_u64} shares_issued={shares_issued} amount={amount} shares={shares}");
            checked += 1;
        }
        assert!(checked > 0);
        eprintln!("vault round-trip cases checked: {checked}");
    }

    #[test]
    fn vault_first_depositor_one_to_one() {
        assert_eq!(get_shares_to_mint(Fraction::from(1u64), 1_000_000, 0).unwrap(), 1_000_000);
    }
}

#[cfg(test)]
mod fuzz_tests2 {
    use crate::operations::vault_operations::common::calculate_shares_to_burn;
    use kamino_lending::fraction::Fraction;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            self.0 = x; x
        }
    }

    #[test]
    fn withdraw_burn_covers_amount() {
        let mut rng = Rng(0xabcd_1234_5678_9ef0);
        let mut checked = 0u64;
        for _ in 0..300_000 {
            let aum_u64 = 1 + rng.next() % 1_000_000_000_000;
            let total_shares = 1 + rng.next() % 1_000_000_000_000;
            let amount = 1 + rng.next() % 1_000_000_000;
            let aum = Fraction::from(aum_u64);
            let shares = calculate_shares_to_burn(Fraction::from(amount), total_shares, aum, u64::MAX);
            if shares == 0 { continue; }
            assert!(shares as u128 * aum_u64 as u128 >= amount as u128 * total_shares as u128,
                "under-burn: shares={shares} aum={aum_u64} total_shares={total_shares} amount={amount}");
            checked += 1;
        }
        assert!(checked > 0);
        eprintln!("vault burn cases checked: {checked}");
    }
}
