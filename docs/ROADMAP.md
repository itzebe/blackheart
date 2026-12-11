# ROADMAP — Curve coverage, real-target validation, bounty workflow

The multi-day arc that follows the StableSwap-NG + Curve Stablecoin CDP models. Each
phase has a **verifiable acceptance bar**; a phase is not done until the bar is met
and the evidence is attached. No phase may weaken a test, a security control, or the
"a lead is never a finding" rule.

## Phase A — Complete the StableSwap-NG surface (days 1-3)

The plain pool is modelled (`exchange`, `add_liquidity`, `remove_liquidity`,
`remove_liquidity_one_coin`, `donate`, `solvent()`, `search`). Remaining paths:

- [ ] `remove_liquidity_imbalance` — withdraw a specific amount of each coin and pay
      the imbalance fee; the fee/admin-fee accounting is the bug surface.
- [ ] `exchange_underlying` — the lending-pool path (`base_pool`/`base_lp_token`),
      where the rate between base and meta coins can be manipulated.
- [ ] admin-fee claim (`withdraw_admin_fees`) — the admin's share must never exceed
      what the fee accrued.
- Acceptance: a guarded twin for each; a `search` that finds no free value on a
  balanced pool, and a witness if the fee accounting is broken.

## Phase B — Tricrypto-NG / Twocrypto-NG (days 4-6)

The 3-coin and 2-coin crypto pools: the `newton_y`/`newton_D` solvers and the
exponential-moving-average price oracle. The EMA oracle is a manipulation surface
(the same shape as the CDP `limit_p_o`).

- [ ] `newton_D` / `newton_y` exact transcription.
- [ ] `get_p` / EMA oracle.
- [ ] `exchange` with the dynamic fee.
- Acceptance: the invariant `D` is preserved by a swap (fee aside); a sandwich is
  priced net of fee and gas; the oracle resists a single-block manipulation.

## Phase C — Real-target validation (days 7-9)

- [ ] Run the engine on real Curve deployments read-only (`blackheart deployment
      check`, `verified-model`), on a pinned fork where the RPC allows it.
- [ ] Add real benchmark cases (pinned commit, the contract a witness must hit, a
      guarded/patched control) to `benchmarks/historical/manifest.json`.
- Acceptance: `blackheart benchmark run` reports the real cases; a `HIT` names the
  case's `expect_contracts`; a patched control stays clean.

## Phase D — Bounty workflow (days 10-14)

- [ ] `blackheart mission --policy <program.json>` from source/deployment to a
      bounty determination, stopping at the determination (never a submission
      package); a source-only witness is `POTENTIALLY PAYABLE`, never `PAYABLE`.
- [ ] Run it on the Curve program's policy, with the known-issue corpus.
- Acceptance: `tests/test_mission.py` plus an end-to-end run whose determination is
  `BLOCKED`/`POTENTIALLY PAYABLE`/`PAYABLE` **as the evidence supports**.

## Standing rules

- A model is a representative of an attack class, never proof the class is safe.
- A clean search is "not found within the modelled paths", never "secure".
- Every phase re-runs the full non-slow suite before it is called done.
- Record durable facts and exact blockers in `.openhands/memory/MEMORY.md`.
