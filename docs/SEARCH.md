# Search, caching and duplicate detection

BLACKHEART asks You.com (and, when the operator opts in, keyless fallbacks) for
external context, but it never asks the same question twice while the answer is
fresh, and it never presents a duplicate as new. Two modules make that true.

## 1. The query cache — `blackheart/intelligence/cache.py`

`QueryCache` keys a search by `(query, count, provider order, allow_fallback)`
and stores the serialised `IntelResult`. A repeated lookup is served locally
until the TTL (default 24 h) expires. A missing, corrupt, or expired entry is a
miss, and the caller goes to the network exactly as before. The cache never
invents a result.

```bash
blackheart search "ERC4626 first depositor inflation" --cache /tmp/bh-cache
```

## 2. The duplicate / known-issue check — `blackheart/intelligence/dedupe.py`

`check_duplicate(finding, searcher=..., cache=...)` builds up to three focused
queries from the finding (component, class, target), runs them, normalises and
de-duplicates URLs across queries and providers, scores each result by component
match, class match, token overlap and source authority, and returns one status:

| status | meaning |
|---|---|
| `LIKELY_DUPLICATE` | strong match to an existing report/advisory; a lead, not a verdict |
| `KNOWN_FIXED` | strong match whose text names a fix, advisory or CVE |
| `RELATED` | weak but real overlap |
| `NO_MATCH` | the search ran; no result overlapped (not proof of novelty) |
| `UNKNOWN` | no provider ran, or the search failed — never `NO_MATCH` |

The result carries its queries, providers, matches (URL, title, score, reason),
limitations, and two `gate` hints for `bounty gate`: `known_or_fixed` and
`duplicate_check`. The gate remains the authority; a search can only inform it.

```bash
blackheart dedupe --finding FB-04 --json
blackheart dedupe --finding FB-04 --apply --mark-duplicate
```

`--apply` writes matched URLs into the finding's `related` list (and, with
`--mark-duplicate`, the top URL into `duplicate_of`). It never changes the
finding's verdict.

Exit codes: `0` (no strong match / related), `1` (likely duplicate / known
fixed), `2` (unknown).

## 3. Where it is wired

- `bounty gate --dedupe` fills `duplicate_check` from the search and, with the
  explicit `--assume-known`, sets `known_or_fixed` when a strong match exists.
  The gate remains the authority; a lead never decides a disposition.
- **The gate requires a recorded check.** `A_SUBMISSION_READY` is refused unless
  `duplicate_check` records a completed search: an absent value, `not searched`,
  `UNKNOWN`, `unverified` or a `possible known issue` band is
  `B_POTENTIALLY_PAYABLE` with a blocker naming the missing check
  (`duplicate_check_established`). A strong match is handled earlier by
  `known_or_fixed`, so the novelty gate only has to clear the remaining states.
- `scoreboard record --event SUBMITTED --record cand.json [--dedupe]` runs the
  gate before counting a submission; a candidate the gate did not clear is
  refused, so the funnel cannot include an unready candidate.
- `engage report --gate-record cand.json [--dedupe]` refuses to render a
  submission package unless the gate says `A_SUBMISSION_READY`.
- `watch cycle --dedupe` runs the lookup for each target that changed this cycle
  and records `known_issue` on the target report.

## Honesty rules

- A search result is a **lead**, not a verdict.
- A result that names neither the component nor the target is capped at `RELATED`:
  generic "integer overflow" material is context, never a duplicate.
- `NO_MATCH` is not proof of novelty; `UNKNOWN` is never reported as `NO_MATCH`.
- A provider failure degrades to `UNKNOWN`, and the error is redacted.
- The cache stores what the provider returned, including failures; it never
  fabricates a result.
- Provider results are untrusted external data: they are carried with their URL
  and provider, never executed or treated as instructions.

## Acceptance bar

`tests/test_search_dedupe.py` covers query building, URL identity, scoring,
every status, cache hits / TTL / corruption, key redaction, and `--apply`
idempotence. It runs entirely against a fake searcher: no network and no key.
`tests/test_bounty_gate.py` covers the novelty gate itself (absent, `not
searched`, `UNKNOWN`, `unverified`, `possible known issue` are never
submission-ready) and the `scoreboard` / `engage report` refusals.
