# Twyne bounty-operations automation

A deterministic, LLM-free, zero-cost automation that keeps the Twyne engagement
alive between manual sessions:

1. re-verifies the official Twyne Immunefi program page is live and still
   advertises the expected reward cap;
2. re-fetches the in-scope wrapper source and runs the local-fork adversarial +
   invariant campaign (nothing is ever broadcast);
3. records the run and reports which hypotheses remain open.

If the scope page cannot be verified it **fails closed** — no active testing runs.
There are regression tests for that behaviour in `tests/test_bounty_ops_automation.py`.

## Local validation (no deployment)

```bash
python3 automations/twyne-bounty-ops/main.py --dry-run   # scope check only
python3 automations/twyne-bounty-ops/main.py             # scope check + campaign
```

## Deployment (requires the user's explicit approval)

This automation is **not deployed**. Mission rule 9 forbids external actions
without approval. To deploy it once approved, create an OpenHands automation
(prompt preset with a cron trigger, or a plugin-spec `script` runner) pointed at
this repository. Suggested trigger: weekly, `0 6 * * 1`, UTC.

The script uses the standard automation-service `fire_callback` contract and is a
no-op when run outside the service, so it is safe to run locally.
