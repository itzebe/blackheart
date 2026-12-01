#[cfg(test)]
mod farm_reward_fuzz {
    use super::{refresh_global_rewards, stake_with_cap_check, user_refresh_all_rewards};
    use crate::state::{FarmState, RewardPerTimeUnitPoint, RewardScheduleCurve, RewardType, UserState};

    fn new_farm(t0: u64, rps: u64, available: u64) -> FarmState {
        let mut farm = FarmState::default();
        farm.num_reward_tokens = 1;
        farm.reward_infos[0].reward_schedule_curve =
            RewardScheduleCurve::from_points(&[RewardPerTimeUnitPoint::new(t0, rps)]).unwrap();
        farm.reward_infos[0].rewards_available = available;
        farm.reward_infos[0].last_issuance_ts = t0;
        farm.reward_infos[0].reward_type = RewardType::Proportional as u8;
        farm.reward_infos[0].rewards_per_second_decimals = 0;
        farm.scope_oracle_price_id = u64::MAX;
        farm.deposit_warmup_period = 0;
        farm
    }

    #[test]
    fn second_stake_earns_no_retroactive_reward() {
        let (t0, t1) = (1_000u64, 1_100u64);
        let (a, b) = (1_000_000u64, 5_000_000u64);
        let (rps, available) = (1_000u64, 1_000_000_000u64);

        let mut farm1 = new_farm(t0, rps, available);
        let mut u1 = UserState::default();
        stake_with_cap_check(&mut farm1, &mut u1, None, a, t0, false).unwrap();
        refresh_global_rewards(&mut farm1, None, t1).unwrap();
        user_refresh_all_rewards(&mut farm1, &mut u1).unwrap();
        let pending1 = u1.rewards_issued_unclaimed[0];

        let mut farm2 = new_farm(t0, rps, available);
        let mut u2 = UserState::default();
        stake_with_cap_check(&mut farm2, &mut u2, None, a, t0, false).unwrap();
        stake_with_cap_check(&mut farm2, &mut u2, None, b, t1, false).unwrap();
        let pending2 = u2.rewards_issued_unclaimed[0];

        assert_eq!(pending1, pending2, "second stake changed past pending: {pending1} vs {pending2}");
        assert!(pending2 <= rps * (t1 - t0), "pending {pending2} exceeds emission {}", rps * (t1 - t0));
        assert!(pending2 > 0, "no reward accrued");
    }

    #[test]
    fn emission_capped_by_available() {
        let (t0, t1) = (1_000u64, 9_000u64);
        let (a, rps, available) = (1_000_000u64, 1_000_000u64, 5_000u64);
        let mut farm = new_farm(t0, rps, available);
        let mut u = UserState::default();
        stake_with_cap_check(&mut farm, &mut u, None, a, t0, false).unwrap();
        refresh_global_rewards(&mut farm, None, t1).unwrap();
        user_refresh_all_rewards(&mut farm, &mut u).unwrap();
        assert!(
            u.rewards_issued_unclaimed[0] <= available,
            "issued {} > available {available}",
            u.rewards_issued_unclaimed[0]
        );
    }

    #[test]
    fn no_reward_before_stake() {
        let t0 = 1_000u64;
        let mut farm = new_farm(t0, 1_000, 1_000_000_000);
        let mut u = UserState::default();
        refresh_global_rewards(&mut farm, None, t0).unwrap();
        assert_eq!(u.rewards_issued_unclaimed[0], 0);
        stake_with_cap_check(&mut farm, &mut u, None, 1_000_000, t0, false).unwrap();
        assert_eq!(u.rewards_issued_unclaimed[0], 0, "reward accrued at stake instant");
    }
}




#[cfg(test)]
mod farm_warmup_fuzz {
    use super::{stake_with_cap_check, user_refresh_stake};
    use crate::state::{FarmState, RewardPerTimeUnitPoint, RewardScheduleCurve, RewardType, UserState};

    fn new_farm(t0: u64) -> FarmState {
        let mut farm = FarmState::default();
        farm.num_reward_tokens = 1;
        farm.reward_infos[0].reward_schedule_curve =
            RewardScheduleCurve::from_points(&[RewardPerTimeUnitPoint::new(t0, 1_000)]).unwrap();
        farm.reward_infos[0].rewards_available = 1_000_000_000;
        farm.reward_infos[0].last_issuance_ts = t0;
        farm.reward_infos[0].reward_type = RewardType::Proportional as u8;
        farm.reward_infos[0].rewards_per_second_decimals = 0;
        farm.scope_oracle_price_id = u64::MAX;
        farm.deposit_warmup_period = 100;
        farm
    }

    #[test]
    fn pending_stake_activates_after_warmup() {
        let t0 = 1_000u64;
        let mut farm = new_farm(t0);
        let mut u = UserState::default();
        stake_with_cap_check(&mut farm, &mut u, None, 1_000_000, t0, false).unwrap();
        assert_eq!(u.active_stake_scaled, 0, "stake should be pending during warmup");
        assert!(u.pending_deposit_stake_scaled > 0, "pending stake should be set");
        user_refresh_stake(&mut farm, &mut u, t0 + 99).unwrap();
        assert_eq!(u.active_stake_scaled, 0, "activated too early");
        user_refresh_stake(&mut farm, &mut u, t0 + 100).unwrap();
        assert!(u.active_stake_scaled > 0, "did not activate at warmup end");
        assert_eq!(u.pending_deposit_stake_scaled, 0, "pending not cleared");
    }
}
