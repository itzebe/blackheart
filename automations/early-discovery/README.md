# early-discovery automation (OpenHands scheduled execution)

The watchtower (`blackheart watch cycle`) tells you when a target **you already
know** changed. That is too late to avoid duplicates: by the time a program is
trending on social media, the easy findings are gone.

This automation runs the earlier half — **discovery** — on an hourly schedule:

1. Read the public signals that exist before a target is popular:
   - DeFiLlama's `/protocols` list (`listedAt` is first-seen; `tvl` is value),
   - new GitHub repositories in a language BLACKHEART can scan,
   - any contest/program JSON or RSS feed you point it at.
2. Deduplicate against the watchlist and a durable ledger, so a candidate is
   reported once.
3. Rank the genuinely new ones with explicit, explainable components (freshness,
   deadline, TVL, venue, whether we can scan the language).
4. Open **only** the repositories or addresses you listed in `authorized.json`
   with `blackheart engage run` (read-only clone, `scan`, `ingest`).
5. Write `NEW-CANDIDATES.md` and `LEADS.md`, store the ledger and report in the
   automation KV store, and fire the completion callback.

It never tests a live target, never contacts a program, never submits a report
and never sends a transaction. A candidate is a lead, never a finding, and never
an authorization.

## Why this is the duplicate fix

Duplicates come from arriving late. The earliest public signals are:

| signal | why it is early | source |
| --- | --- | --- |
| a protocol's first DeFiLlama listing | value is already at stake, the crowd is not there yet | `api.llama.fi/protocols` |
| a repository's `created_at` | the code is public before it has an audience | GitHub search API |
| a contest announcement | the code is fresh and the findings are unpublished | your contest feed (`--feed` / `--rss`) |

The watchtower then takes over once a candidate becomes a target you monitor.

## Activation (requires the operator's approval)

The plugin spec is committed but **not activated**. To enable it, register this
directory as an OpenHands automation with the plugin-spec endpoint and a cron
trigger `13 * * * *` UTC (offset from the watchtower's `7 * * * *`).

The plugin runs `python3 main.py` from its own directory. The runner fetches
only this directory, so `main.py` bootstraps the engine from `BLACKHEART_ROOT`,
a local checkout, or a shallow clone of the public repository. The clone uses
the `ref` config value, which must equal the plugin ref; the default is `main`.
A local run defaults to the repository that contains this directory.

## The authorization file

`authorized.json` (copy `authorized.example.json`) is the **only** thing that
lets the automation open a repository:

```json
{
  "programs": [
    {"name": "Example", "repo": "https://github.com/owner/repo",
     "policy_url": "https://program.example/security"}
  ]
}
```

A missing or empty file is a valid, honest default: discovery then notifies and
opens nothing. A name similarity is never a match; the repository or address
must be declared exactly.

## Local validation

```bash
# offline: one local feed, no engine runs, writes a digest
python3 automations/early-discovery/main.py \
  --source feed --feed test=/tmp/feed.json --no-network --out /tmp/ed

# dry run against the live sources (no state written)
python3 automations/early-discovery/main.py --dry-run --json

python3 -m pytest tests/test_watch_discover.py -q
```

## Where the deeper work happens

`engage run` produces static leads (`scan`) and a recovered surface (`ingest`).
A lead is not a finding. When you decide to work a program, promote it into
`automations/autonomous-bounty/brief.json`; that runner verifies the official
policy, gates the environment, runs `mission`/`hunt`, and still leaves
submission to you.
