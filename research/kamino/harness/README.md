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

KFarms - share conversion:
```
cat kfarms_fuzz_tests.rs >> programs/kfarms/src/stake_operations.rs
cd <kfarms> && cargo test --lib fuzz_tests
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

- KFarms (500,000 round-trips): deposit->withdraw never returns more than deposited.
- KVault share price (300,000 round-trips): never returns more tokens than deposited; first depositor 1:1.
- KVault burn (300,000 cases): `calculate_shares_to_burn` burns at least the fair value.
- KVault withdraw split (200,000 cases): drives the full `withdraw` path with a real `VaultState`, a
  `CollateralExchangeRate`-backed `Reserve` and the same-`AnyAccountLoader` test reserve. Asserts the user
  never receives more than `floor(aum * shares / total_shares)`, burns no more shares than requested, and the
  vault's after-state (`token_available + invested`) equals `aum_before - received` within one unit of dust
  (no value created or destroyed beyond flooring the disinvest).
- KLend e-mode tracker (10,000 sequences x 8 ops): after every borrow/repay/new-deposit/full-withdraw, each
  active deposit's tracker == the true e-mode debt, each active collateral reserve's counter == that debt,
  and a withdrawn collateral's reserve counter == 0.

## Result

```
kfarms: 2 passed (500,000 round-trips)
kvault: 4 passed (300,000 round-trips + 300,000 burn + 200,000 withdraw-split)
klend:  1 passed (80,000 e-mode tracker operations)
```

No rounding profit, no under-burn, no withdraw over-payment, no value creation in the withdraw accounting,
and no e-mode tracker desync.

## Not covered

KFarms pending/active stake activation with reward accrual (needs the full UserState machinery); KLend
e-mode *group switching* (`reset_elevation_group_debts` on leaving a group). The `withdraw` test uses a
single-reserve vault and zero penalty/fees; multi-reserve splits and nonzero-fee paths are not fuzzed.
