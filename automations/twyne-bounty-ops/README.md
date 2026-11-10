# Twyne daily bounty-operations monitor

A deterministic, LLM-free, read-only automation that keeps the Twyne engagement
scope verified between manual sessions.

Each daily run:

1. fetches the current official Twyne Immunefi program page (and program page);
2. extracts the facts that matter — program status, in-scope repositories and
   contract addresses, Safe Harbor, PoC requirement, KYC requirement, reward cap;
3. diffs them against the last verified snapshot and reports only real changes;
4. revalidates every known asset's authorization against the fresh scope and
   writes a fresh dated authorization record, so the authorization gate's
   evidence-freshness check never trips on stale evidence;
5. writes a concise daily result (`research/private/twyne-monitor/`).

## Fail-closed and read-only

- If the official scope cannot be fetched, the run stops with a non-zero exit,
  records the reason, and refreshes nothing.
- An asset is only `AUTHORIZED` while it still appears in the freshly fetched
  official scope **and** the program checks pass. Unknown assets default to
  `UNKNOWN`; `PASSIVE_ONLY` is never promoted.
- It never broadcasts a transaction, never runs active testing, never submits a
  report, and never contacts the program. Local-fork research is a separate,
  independently authorized step.

Regression tests: `tests/test_bounty_ops_automation.py` (fail-closed, promotion,
scope-presence, volatile-field handling). The authorization gate's freshness
check is covered in `tests/test_authz.py`.

## Local validation (no deployment)

```bash
python3 automations/twyne-bounty-ops/main.py --dry-run   # fetch + diff + report, no writes
python3 automations/twyne-bounty-ops/main.py             # full run (writes snapshot + authz)
```

## Deployment

Registered as a daily OpenHands automation (cron `0 6 * * *`, UTC). The script
uses the standard automation-service `fire_callback` contract and is a no-op when
run outside the service, so it is safe to run locally.
