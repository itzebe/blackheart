# Known non-issue: Plether TVL tick (2026-11-21)

- **Target:** Plether (`plether`)
- **Source:** https://immunefi.com/audit-competition/plether/information/
- **Observed:** 2026-11-21T10:24:52Z, cycle `20261121T102402Z`
- **Recorded as:** `POLICY BLOCKED`, score 33
- **Actual delta:** `Vault TVL $79,950.72` -> `Vault TVL $79,952`
- **Verdict:** not a policy change, not a vulnerability, not a lead. A live
  metric ticked between two fetches.

## Why it happened

`policy_diff` neutralised integer numbers but not decimals, so `$79,950.72` and
`$79,952` normalised differently and the diff looked material.

## Fix

`blackheart/watch/cycle.py::policy_diff` now neutralises decimals and currency
amounts (`\d[\d,]*(?:\.\d+)?`). Regression test:
`tests/test_watch.py::test_decimal_metric_change_is_not_a_policy_change`.
The next cycle reported `NO CHANGE` for Plether.

The historical lead file and cycle report are kept unchanged as the record of
what the engine actually produced; this note is the post-hoc classification.
