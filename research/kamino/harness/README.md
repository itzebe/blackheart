# Kamino arithmetic + state-machine fuzz harness

Property-based tests that execute the **real** kamino functions (not a model) with fuzzed inputs. Built and
run in scratch clones of the public repos and reproduced here so the work is not lost.

## Setup

```
curl -sSf -o rustup-init https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
chmod +x rustup-init && ./rustup-init -y --profile minimal --default-toolchain stable --no-modify-path
export PATH="$HOME/.cargo/bin:$PATH"
```

Pinned `Cargo locks`: kfarms builds 1m23s, kvault 2m07s, klend 2m02s (rust 1.100.1).

## Run

KFarms - share conversion (`convert_amount_to_stake` / `convert_stake_to_amount`):
```
cat kfarms_fuzz_tests.rs >> programs/kfarms/src/stake_operations.rs
cd <kfarms> && cargo test --lib fuzz_tests
```

KVault - share price (`get_shares_to_mint`, `compute_amount_to_deposit_from_shares_to_mint`,
`compute_user_total_received_on_withdraw`, `calculate_shares_to_burn`):
```
cat kvault_fuzz_tests.rs >> programs/kvault/src/operations/vault_operations.rs
cd <kvault> && cargo test --lib fuzz_tests
```

KLend - e-mode debt-tracker state machine (`update_elevation_group_debt_trackers_on_borrow/repay/
new_deposit/full_withdraw`):
```
cat klend_emode_fuzz_tests.rs >> programs/klend/src/lending_market/lending_operations.rs
cd <klend> && cargo test --lib emode_tracker_fuzz
```

## What is asserted

- KFarms: 500,000 fuzzed deposit->withdraw round-trips never return more than was deposited
  (`convert_stake_to_amount(convert_amount_to_stake(a)) <= a`).
- KVault: 300,000 fuzzed round-trips never return more tokens than deposited; 300,000 fuzzed
  `calculate_shares_to_burn` cases burn at least the fair value (`shares*aum >= amount*total_shares`);
  first depositor gets 1:1.
- KLend: 10,000 random sequences x 8 ops of borrow/repay/new-deposit/full-withdraw. After **every** step:
  each active deposit's tracker == the true e-mode debt, each active collateral reserve's counter == that
  debt, and a withdrawn collateral's reserve counter == 0. The reserves are driven through a test
  `AnyAccountLoader` over `Rc<RefCell<Reserve>>`, so the real tracker functions execute.

## Result

```
kfarms: 2 passed (500,000 round-trips)
kvault: 3 passed (300,000 round-trips + 300,000 burn cases)
klend:  1 passed (80,000 e-mode tracker operations)
```

No rounding profit, no under-burn, and no tracker desync. The share arithmetic and the e-mode tracker are
sound under this fuzzing.

## Not covered

KLend e-mode *group switching* (`reset_elevation_group_debts` on leaving a group); the KVault withdraw split
between available vs invested liquidity (needs a live VaultState/Holdings); KFarms pending/active stake
activation with reward accrual (needs the full UserState machinery). These require more account scaffolding
than was built here.
