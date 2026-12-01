# Kamino arithmetic fuzz harness

Property-based tests that execute the **real** kamino share-conversion functions (not a model) with
fuzzed inputs. Built and run in a scratch clone of the public repos; reproduced here so the work is not lost.

## Setup

Install Rust (official binary, not pipe-to-shell):

```
curl -sSf -o rustup-init https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
chmod +x rustup-init && ./rustup-init -y --profile minimal --default-toolchain stable --no-modify-path
export PATH="$HOME/.cargo/bin:$PATH"
```

Both crates have `Cargo.lock`, so the dependency graph is pinned. `cargo build` succeeds with rust 1.100.1
(kfarms 1m23s; kvault 2m07s, which pulls `kamino_lending` and `farms` from their git pins).

## Run

**KFarms** (share conversion: `convert_amount_to_stake` / `convert_stake_to_amount`):

```
cat kfarms_fuzz_tests.rs >> programs/kfarms/src/stake_operations.rs
cd <kfarms> && cargo test --lib fuzz_tests
```

**KVault** (share price: `get_shares_to_mint`, `compute_amount_to_deposit_from_shares_to_mint`,
`compute_user_total_received_on_withdraw`, `calculate_shares_to_burn`):

```
cat kvault_fuzz_tests.rs >> programs/kvault/src/operations/vault_operations.rs
cd <kvault> && cargo test --lib fuzz_tests
```

## What is asserted

- KFarms: 500,000 fuzzed deposit->withdraw round-trips never return more than was deposited
  (`convert_stake_to_amount(convert_amount_to_stake(a)) <= a`), over totals up to 1e12 and amounts to 1e9.
- KVault: 300,000 fuzzed deposit->withdraw round-trips never return more tokens than were deposited
  (`compute_user_total_received_on_withdraw(...) <= tokens_to_deposit`), plus the first depositor gets 1:1.
- KVault: 300,000 fuzzed `calculate_shares_to_burn` cases burn at least the fair value of the amount
  (`shares * aum >= amount * total_shares`), so a withdrawer cannot under-burn.

## Result

```
kfarms: test result: ok. 2 passed; 0 failed   (500,000 round-trips)
kvault: test result: ok. 3 passed; 0 failed   (300,000 round-trips + 300,000 burn cases)
```

No rounding profit and no under-burn in either programme. The arithmetic is sound under this fuzzing.

## Not covered

The **state-machine** layers (KVault withdraw split between available/invested liquidity, KLend e-mode
debt-tracker sequences, KFarms pending/active stake activation with reward accrual) require constructing
`Reserve`/`Obligation` account loaders; that scaffolding was not built here. The e-mode tracker invariants
(`tracker == e-mode debt`, `counter == sum of debts`, liquidation's decrements net to the withdrawn
collateral's tracker) are documented and reasoned in `../RECON.md`, not yet fuzzed against the real code.
