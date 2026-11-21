# Bounty monitor workspace

This directory is the durable evidence store of the hourly watchtower. It is
written by `blackheart watch cycle`; do not hand-edit a generated report.

## Layout

```
latest.md                  most recent cycle report
reports/                   one .md + .json per cycle, plus INDEX.md
targets/                   one JSON record per target, grouped A–D
investigation-leads/       17-field records for actionable/investigate/blocked
known-issues/              post-hoc classifications of recorded non-issues
source-diffs/              unified verified-source diffs for a deployment change
evidence/                  archived real-source demonstrations and captures
state/state.json           hashes, heads, fingerprints, dedupe, failures
state/state.lock           process lock (not committed)
state/snapshots/policy/    latest + archived policy text per URL
```

## How to read a cycle

1. Open `latest.md` (or `reports/INDEX.md` for history).
2. Check the **exit code**: `0` no change, `1` change, `2` a source failed or the
   cycle was incomplete. `2` is a gap, not a clean result.
3. Check **Source failures**. A failed check is never reported as "no change".
4. Read the **leads**. `NEW ACTIONABLE CHANGE` requires a permitted target and a
   score of at least 80. `POLICY BLOCKED` means the change is real but the
   recorded gates forbid action.
5. Open the matching `investigation-leads/*.md` for the full 17-field record.

## Rules

- A change is a lead, not a confirmed vulnerability. Never label it otherwise.
- A repository commit is **not** deployment evidence. Only an on-chain
  implementation/bytecode/admin/owner change is.
- A `WATCH` item is not a notification. Do not promote it by hand without new
  evidence.
- A target marked `POLICY BLOCKED` must not be tested, submitted or contacted.
  Ticko is Testnet-only; Safe is closed; HackerOne and Immunefi are excluded by
  the operator's standing preference.
- Known issues in `blackheart/watch/targets.json` are exclusions, not leads.
- No secret, private key, API key or personal data belongs in this directory.

## Retention

Reports and snapshots are small text/JSON files and are kept for the research
record. The GitHub Actions workflow uploads each cycle as an artifact with
90-day retention and restores `state/` from the Actions cache on every run.
