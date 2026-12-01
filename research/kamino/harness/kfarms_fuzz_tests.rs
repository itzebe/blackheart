#[cfg(test)]
mod fuzz_tests {
    use super::{convert_amount_to_stake, convert_stake_to_amount};
    use decimal_wad::decimal::Decimal;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            self.0 = x; x
        }
    }

    #[test]
    fn deposit_withdraw_roundtrip_never_profits() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut checked = 0u64;
        for _ in 0..500_000 {
            let total_amount = rng.next() % 1_000_000_000_000;
            let total_stake = if total_amount == 0 { Decimal::zero() }
                else { Decimal::from(rng.next() % total_amount) };
            let amount = 1 + rng.next() % 1_000_000_000;
            let stake = convert_amount_to_stake(amount, total_stake, total_amount);
            let back = convert_stake_to_amount(stake, total_stake + stake, total_amount + amount, false);
            assert!(back <= amount,
                "round-trip profit: amount={amount} back={back} total_stake={:?} total_amount={total_amount} stake={:?}",
                total_stake, stake);
            checked += 1;
        }
        assert!(checked > 0);
    }

    #[test]
    fn first_deposit_is_one_to_one() {
        let stake = convert_amount_to_stake(1_234_567, Decimal::zero(), 0);
        assert_eq!(stake, Decimal::from(1_234_567u64));
        assert_eq!(convert_stake_to_amount(stake, stake, 1_234_567, false), 1_234_567);
    }
}
