#[cfg(test)]
mod emode_tracker_fuzz {
    use super::utils::{
        update_elevation_group_debt_trackers_on_borrow,
        update_elevation_group_debt_trackers_on_full_withdraw,
        update_elevation_group_debt_trackers_on_new_deposit,
        update_elevation_group_debt_trackers_on_repay,
    };
    use crate::state::{
        ElevationGroup, MaxReservesAsCollateralCheck, Obligation, ObligationCollateral, Reserve,
    };
    use crate::utils::AnyAccountLoader;
    use anchor_lang::prelude::*;
    use bytemuck::Zeroable;
    use std::cell::{Ref, RefCell, RefMut};
    use std::rc::Rc;

    const G: usize = 0;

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
        fn get_mut(&self) -> Result<RefMut<'_, Reserve>> {
            Ok(self.inner.borrow_mut())
        }
        fn get(&self) -> Result<Ref<'_, Reserve>> {
            Ok(self.inner.borrow())
        }
        fn get_pubkey(&self) -> Pubkey {
            self.key
        }
    }

    fn new_reserve(key: Pubkey) -> TestReserve {
        let mut r: Reserve = Zeroable::zeroed();
        r.config.borrow_limit_against_this_collateral_in_elevation_group[G] = u64::MAX;
        TestReserve { inner: Rc::new(RefCell::new(r)), key }
    }

    fn counter(r: &TestReserve) -> u64 {
        r.inner.borrow().borrowed_amounts_against_this_reserve_in_elevation_groups[G]
    }

    #[test]
    fn emode_tracker_invariant_across_sequences() {
        let debt_pk = Pubkey::new_unique();
        let mut rng = Rng(0x1234_5678_9abc_def0);
        let mut ops = 0u64;
        for _round in 0..10_000 {
            let eg = ElevationGroup {
                id: 1,
                debt_reserve: debt_pk,
                max_reserves_as_collateral: u8::MAX,
                ..Default::default()
            };
            let mut debt_reserve: Reserve = Zeroable::zeroed();
            let mut members: Vec<TestReserve> = Vec::new();
            let mut ob: Obligation = Zeroable::zeroed();
            ob.elevation_group = 1;
            let mut debt: u64 = 0;

            for slot in 0..2usize {
                let key = Pubkey::new_unique();
                members.push(new_reserve(key));
                ob.deposits[slot] = ObligationCollateral::new(key);
                ob.deposits[slot].deposited_amount = 1;
            }

            for _ in 0..8 {
                match rng.next() % 4 {
                    0 => {
                        let b = 1 + rng.next() % 1000;
                        let active: Vec<TestReserve> = (0..members.len())
                            .filter(|&i| ob.deposits[i].is_active())
                            .map(|i| members[i].clone())
                            .collect();
                        update_elevation_group_debt_trackers_on_borrow(
                            b, &mut ob, 0, Some(&eg), &debt_pk, &mut debt_reserve, active.into_iter(),
                        ).unwrap();
                        debt += b;
                    }
                    1 => {
                        if debt == 0 { continue; }
                        let r = 1 + rng.next() % debt;
                        let active: Vec<TestReserve> = (0..members.len())
                            .filter(|&i| ob.deposits[i].is_active())
                            .map(|i| members[i].clone())
                            .collect();
                        update_elevation_group_debt_trackers_on_repay(
                            r, &mut ob, 0, &mut debt_reserve, active.into_iter(),
                        ).unwrap();
                        debt -= r;
                    }
                    2 => {
                        if members.len() >= 6 { continue; }
                        let slot = members.len();
                        let key = Pubkey::new_unique();
                        members.push(new_reserve(key));
                        ob.deposits[slot] = ObligationCollateral::new(key);
                        ob.deposits[slot].deposited_amount = 1;
                        let mut guard = members[slot].inner.borrow_mut();
                        update_elevation_group_debt_trackers_on_new_deposit(
                            Some(debt), &mut ob.deposits[slot], slot, Some(&eg), &key,
                            &mut *guard, MaxReservesAsCollateralCheck::Perform,
                        ).unwrap();
                    }
                    _ => {
                        let active: Vec<usize> = (0..members.len())
                            .filter(|&i| ob.deposits[i].is_active())
                            .collect();
                        if active.len() <= 1 { continue; }
                        let slot = active[(rng.next() as usize) % active.len()];
                        let tracker = ob.deposits[slot]
                            .borrowed_amount_against_this_collateral_in_elevation_group;
                        let mut guard = members[slot].inner.borrow_mut();
                        update_elevation_group_debt_trackers_on_full_withdraw(
                            tracker, 1, &mut *guard,
                        ).unwrap();
                        drop(guard);
                        ob.deposits[slot].deposit_reserve = Pubkey::default();
                    }
                }

                for i in 0..members.len() {
                    if ob.deposits[i].is_active() {
                        assert_eq!(
                            ob.deposits[i].borrowed_amount_against_this_collateral_in_elevation_group,
                            debt,
                            "active tracker mismatch slot {i} debt {debt}"
                        );
                        assert_eq!(counter(&members[i]), debt, "active counter mismatch slot {i} debt {debt}");
                    } else {
                        assert_eq!(counter(&members[i]), 0, "withdrawn counter nonzero slot {i}");
                    }
                }
                ops += 1;
            }
        }
        eprintln!("emode tracker ops checked: {ops}");
        assert!(ops > 10_000);
    }
}
