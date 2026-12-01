# Kamino arithmetic + state-machine fuzz harness

Property-based tests that execute the **real** kamino functions (not a model) with fuzzed inputs. Built and
run in scratch clones of the public repos and reproduced here so the work is not lost.

## Setup

```
curl -sSf -o rustup-init https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
chmod +x rustup-init && ./rustup-init -y --profile minimal --default-toolchain stable --no-modify-path
export PATH="$HOME/.cargo/bin:$PATH"
```

Pinned `Cargo.lock`s. Builds (rust 1.100.1): kfarms 1m23s, kvault 2m07s, klend 2m02s.

## Run

KFarms - share conversion + reward accrual + warmup:
```
cat kfarms_fuzz_tests.rs >> programs/kfarms/src/stake_operations.rs
cat kfarms_reward_fuzz_tests.rs >> programs/kfarms/src/farm_operations.rs
cd <kfarms> && cargo test --lib
```

KVault - share price + withdraw split:
```
cat kvault_fuzz_tests.rs kvault_withdraw_fuzz_tests.rs >> programs/kvault/src/operations/vault_operations.rs
cd <kvault> && cargo test --lib
```

KLend - e-mode debt-tracker state machine:
```
cat klend_emode_fuzz_tests.rs >> programs/klend/src/lending_market/lending_operations.rs
cd <klend> && cargo test --lib emode_tracker_fuzz
```

## What is asserted

- KFarms share conversion (500,000 round-trips): deposit->withdraw never returns more than deposited.
- KFarms rewards: a second stake at t1 adds no reward for [t0,t1] (a user who stakes again has exactly the
  same pending as one who only staked once) - no retroactive reward; emitted rewards never exceed
  `rewards_available`; no reward accrues at the stake instant.
- KFarms warmup: with `deposit_warmup_period > 0`, stake goes to pending (active == 0), stays pending at
  `t0+period-1`, and activates exactly at `t0+period`.
- KVault share price (300,000 round-trips): never returns more tokens than deposited; first depositor 1:1.
- KVault burn (300,000 cases): `calculate_shares_to_burn` burns at least the fair value.
- KVault withdraw split (200,000 cases): the full `withdraw` path with a real `VaultState`/`Reserve`.
  User never exceeds `floor(aum * shares / total_shares)`, burns no more shares than requested, and
  `token_available + invested_after == aum_before - received` within one unit of dust.
- KLend e-mode tracker (10,000 sequences x 8 ops): after every borrow/repay/new-deposit/full-withdraw,
  active deposit trackers == the true debt, active reserve counters == that debt, withdrawn counters == 0.

## Result

```
kfarms: 6 passed (500,000 round-trips + 4 reward/warmup state tests)
kvault: 4 passed (300,000 round-trips + 300,000 burn + 200,000 withdraw-split)
klend:  1 passed (80,000 e-mode tracker operations)
```

No rounding profit, no under-burn, no withdraw over-payment, no value creation in withdrawal, no retroactive
or over-cap reward, correct warmup activation, and no e-mode tracker desync.

## Not covered

KLend e-mode *group switching* (`reset_elevation_group_debts` on leaving a group). The `withdraw` test uses a
single-reserve vault with zero penalty/fees; multi-reserve splits and nonzero-fee/penalty paths are not
fuzzed. Farm tests use one reward token and a Proportional constant curve. `unstake` and early-withdrawal
penalties are not fuzzed.
