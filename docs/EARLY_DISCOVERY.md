# Early discovery

`blackheart watch discover` answers a question the watchtower cannot: *what new
codebase, protocol or program just appeared?* The watchtower monitors a target
you already know; discovery finds the target before it trends.

Duplicates are a timing problem. By the time a program is popular on social
media, dozens of researchers are on it and the easy findings are gone. The
public record carries earlier signals — a protocol's first DeFiLlama listing, a
repository's creation date, a contest announcement — and this layer reads them
first.

## What it is, and what it is not

It is a **discovery** layer: it reads public signals, deduplicates them, and
ranks the genuinely new candidates. It is not a search engine and it adds no
engine — the scan and hunt engines stay where they are.

Three rules are enforced in code:

- **A candidate is a lead, never a finding.** Every record's verdict is
  `CANDIDATE`. Nothing is reproduced, tested or exploited.
- **A candidate is never an authorization.** Each carries an `authorization`
  hint — `contest_rules`, `policy_required` or `operator_only` — that says what
  must be checked next. It never sets a participation gate.
- **A failed source is a gap, never "nothing new".** An unread feed makes the
  run exit 2 and appear under **Gaps**; it is never a clean sweep.

Ranking is **prioritisation metadata only**. It orders the queue; the bounty
gate (`blackheart bounty gate`) remains the only authority on eligibility,
severity and payout.

## Signals and sources

| source | signal | verified endpoint |
| --- | --- | --- |
| `defillama` | a protocol's first listing (`listedAt`) and value at stake (`tvl`) | `https://api.llama.fi/protocols` |
| `github` | a repository's `created_at` in a language with a scan pack | `https://api.github.com/search/repositories` |
| `feed` | an operator-supplied JSON feed (contest or program list) | your URL |
| `rss` | an RSS 2.0 / Atom announcement feed | your URL |

The first two were verified live against the real endpoints. No contest
platform API is invented: if you want Code4rena, Sherlock or Cantina, point
`--feed` or `--rss` at the platform's own JSON or feed, or at a snapshot of it.
That is deliberate — a guessed endpoint is a lie about the toolchain.

`GITHUB_TOKEN` is used when present (the search API is rate-limited without it).
`defillama` is keyless.

**The `github` source filters for real projects, not fresh copies.** GitHub's
`fork` flag does not mark a repository that was *pushed* rather than forked, so
the search otherwise returns personal dumps of somebody else's code. A
repository whose owner is not an organisation and that has fewer than
`--min-stars` stars (default 3) and no forks is rejected with the reason and the
counts (`personal repository with no community signal (owner X, 0 stars, 0
forks)`), never silently kept. `--min-stars 0` disables the filter. Measured on
the live sources 2026-12-16: 144 candidates before the filter, 68 after, 76
dumps rejected.

## The candidate model

A `Candidate` records `source`, `source_id`, `name`, `kind` (`audit_contest`,
`bug_bounty`, `deployment`, `protocol`, `repository`), `url`, `venue`,
`created_at`, `deadline`, `tvl_usd`, `languages`, `policy_url`, `repo_url`,
`address`, `chain_id` and `authorization`. Its `dedupe_key` is
`source:source_id`; its `identity_keys` add cross-source identities
(`repo:owner/name`, `address:chain:id`, `protocol:slug`).

## Dedupe and status

Each run compares candidates against two things:

- the **watchlist** (`targets.json`): a repository, address or protocol already
  covered is `REGISTERED` — run `blackheart watch cycle` instead;
- a durable **ledger** (`ChainedLog`, hash-chained): a candidate seen before is
  `SEEN`; only a genuinely new one is `NEW`.

Cross-source duplicates collapse to the more specific kind (an audit contest
beats a bare repository), so the same target is not reported twice.

## Ranking (prioritisation, not eligibility)

| component | points |
| --- | --- |
| freshness | 30 (≤3d), 26 (≤7d), 20 (≤14d), 12 (≤30d), 5 (≤90d) |
| deadline | 25 (≤2d), 18 (≤7d), 10 (≤14d), 4 (≤30d) |
| value (TVL) | 20 (≥$100M), 15 (≥$10M), 10 (≥$1M), 5 (≥$100k) |
| venue | 15 (audit contest / bounty), 8 (deployment), 6 (protocol), 3 (repository) |
| scannable | 10 when the language has a scan pack |

Every component is printed as a reason. The score is capped at 100 and is
never read by the gate.

## CLI

```bash
# live: DeFiLlama + GitHub
python3 -m blackheart watch discover --json

# add a contest feed and an announcement feed
python3 -m blackheart watch discover \
  --feed code4rena=https://example.test/contests.json --feed-kind audit_contest \
  --rss cantina=https://example.test/feed.xml --rss-kind audit_contest

# offline: one local feed, no network
python3 -m blackheart watch discover --source feed --feed test=/tmp/feed.json --no-network

# limit a source / tune the window
python3 -m blackheart watch discover --source github --max-age-days 14
```

Exit code: `0` when every source read, `2` when at least one is a gap.

Reports land in `research/bounty-monitor/discovery/`:
`<cycle>.json`, `<cycle>.md` and the latest `NEW-CANDIDATES.md`.

## The six-hourly workflow

`.github/workflows/early-discovery.yml` runs every six hours (cron
`13 */6 * * *` UTC) with no OpenHands automation. It runs discovery, then:

- opens **only** repositories or addresses the operator listed in
  `authorized.json` or matched by the declared `auto_authorize` scope, through
  `blackheart engage run` (read-only clone, `scan`, `ingest`);
- treats every other candidate as notify-only and records it in the queue;
- writes `NEW-CANDIDATES.md`, `LEADS.md` and `LEADS.json`, and keeps the ledger
  and candidate queue in the Actions cache.

It never tests a live target, never contacts a program, never submits and never
sends a transaction. A missing `authorized.json` is a valid default: discovery
then opens nothing.

The deeper work is still `automations/autonomous-bounty/`: promote a program you
decide to work into its `brief.json`, where the official policy is verified and
the environments are gated. Submission is always human.

## Acceptance bar

`tests/test_watch_discover.py` and
`tests/test_early_discovery_automation.py`. They cover every parser,
the new/seen/registered dedupe, the registry match, the source-gap honesty, the
ranking components, the report, the CLI offline path, exact authorization
matching, and the no-submission boundary.

## Honest limits

- DeFiLlama and GitHub are the only verified live sources. Contest platforms are
  operator-supplied feeds, not built-in scrapers.
- A protocol's language is unknown from DeFiLlama, so it is not marked
  scannable; that is a missing signal, not a negative.
- A title-based feed cannot dedupe "New contest: Acme" against the protocol
  "Acme" by slug; the report shows both, which is honest.
- Ranking is a prioritisation heuristic, not a prediction of payout.
- Discovery finds *targets*, not bugs. The engines do that, and only inside an
  authorization.
