#[cfg(test)]
mod withdraw_split_fuzz {
    use super::common::compute_user_total_received_on_withdraw;
    use super::withdraw;
    use crate::state::{VaultAllocation, VaultState};
    use crate::GlobalConfig;
    use bytemuck::Zeroable;
    use kamino_lending::fraction::Fraction;
    use kamino_lending::utils::AnyAccountLoader;
    use kamino_lending::Reserve;
    use solana_program::pubkey::Pubkey;
    use std::cell::{Ref, RefCell, RefMut};
    use std::rc::Rc;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    #[derive(Clone)]
    struct TestReserve {
        inner: Rc<RefCell<Reserve>>,
        key: Pubkey,
    }
    impl<'info> AnyAccountLoader<'info, Reserve> for TestReserve {
        fn get_mut(&self) -> anchor_lang::Result<RefMut<'_, Reserve>> {
            Ok(self.inner.borrow_mut())
        }
        fn get(&self) -> anchor_lang::Result<Ref<'_, Reserve>> {
            Ok(self.inner.borrow())
        }
        fn get_pubkey(&self) -> Pubkey {
            self.key
        }
    }

    #[test]
    fn withdraw_split_conserves_and_never_exceeds_fair_share() {
        let mut rng = Rng(0xfeed_face_1357_9bdf);
        let mut checked = 0u64;
        for _ in 0..200_000 {
            let a: u64 = 1 + rng.next() % 1_000_000_000_000;
            let x: u64 = 1 + rng.next() % 1_000_000_000_000;
            let c: u64 = 1 + rng.next() % 1_000_000_000_000;
            let s: u64 = 1 + rng.next() % 1_000_000_000_000;
            let shares: u64 = 1 + rng.next() % s;

            let key = Pubkey::new_unique();
            let mut reserve: Reserve = Zeroable::zeroed();
            reserve.collateral.mint_total_supply = c;
            reserve.liquidity.total_available_amount = x;
            let res = TestReserve { inner: Rc::new(RefCell::new(reserve)), key };

            let mut vault: VaultState = Default::default();
            vault.token_available = a;
            vault.shares_issued = s;
            vault.min_withdraw_amount = 0;
            let mut alloc: VaultAllocation = Zeroable::zeroed();
            alloc.reserve = key;
            alloc.ctoken_allocation = c;
            vault.vault_allocation_strategy[0] = alloc;

            let global_config: GlobalConfig = Zeroable::zeroed();
            let aum_before = Fraction::from(a) + Fraction::from(x);
            let fair = compute_user_total_received_on_withdraw(s, aum_before, shares);

            let reserve_ref = res.inner.borrow();
            let result = withdraw(
                &mut vault,
                &global_config,
                Some(&key),
                Some(&*reserve_ref),
                vec![res.clone()].into_iter(),
                1_700_000_000,
                shares,
                Some(c),
            );
            drop(reserve_ref);
            let effects = match result {
                Ok(e) => e,
                Err(_) => continue,
            };

            let received =
                effects.available_to_send_to_user + effects.invested_liquidity_to_send_to_user;
            assert!(
                received <= fair,
                "received {received} > fair {fair} (a={a} x={x} c={c} s={s} shares={shares})"
            );
            assert!(effects.shares_to_burn <= shares, "burned more shares than requested");

            let rate = res.inner.borrow().collateral_exchange_rate();
            let new_ctokens = c - effects.invested_to_disinvest_ctokens;
            let invested_after =
                rate.fraction_collateral_to_liquidity(Fraction::from(new_ctokens));
            let left = Fraction::from(vault.token_available) + invested_after;
            let expected = aum_before - Fraction::from(received);
            assert!(
                left <= expected,
                "vault lost value: left {left:?} > expected {expected:?} (a={a} x={x} c={c} s={s} shares={shares})"
            );
            assert!(
                expected - left < Fraction::from(2u64),
                "conservation gap too large: {expected:?} - {left:?} (a={a} x={x} c={c} s={s} shares={shares})"
            );
            checked += 1;
        }
        eprintln!("withdraw split cases checked: {checked}");
        assert!(checked > 10_000, "too few withdraw cases executed: {checked}");
    }
}
