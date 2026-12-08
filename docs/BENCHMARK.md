# Historical recall

A measured answer to the only question that matters about a bug hunter: **on code
it did not write, how often does it find the bug?**

## What a case is

`manifest.json` declares one case per line of evidence:

```json
{
  "id": "compound-2021-distribution",
  "class": "accounting",
  "kind": "historical",
  "repo": "https://github.com/compound-finance/compound-protocol",
  "commit": "a3214f67b73310d547e00fc578e8355911c9d376",
  "paths": ["contracts/*"],
  "subdir": "contracts",
  "contract": "Comptroller",
  "expect_contracts": ["Comptroller"],
  "max_depth": 3,
  "budget": 200000
}
```

- `kind: historical` is a real incident. `kind: training` is deliberately
  vulnerable material (Damn Vulnerable DeFi, the historical-corpus harness) and is
  reported separately, because finding a bug in a teaching contract is not
  evidence of generalisation.
- `expect_contracts` is the honesty check: a witness counts as the case's own only
  when the violated invariant names the contract the incident was about. Anything
  else is `HIT_ELSEWHERE` and is not counted.
- `expect_safe: true` marks a patched twin. The correct outcome is a clean run;
  a violation there is recorded as `HIT_ELSEWHERE`, not as a pass.

## Running it

```bash
blackheart benchmark list                 # the declared cases
blackheart benchmark fetch                # pinned partial clones into vendor/
blackheart benchmark run                  # every case; writes scorecard.json/.md
blackheart benchmark run --kind historical --only euler-2023-donation
```

Sources are cloned at an exact commit with `--filter=blob:none` and a sparse
checkout into the git-ignored `vendor/` directory. Nothing third-party is
redistributed by this repository, and each case's licence stays with its owner.

## Outcomes

| outcome | meaning |
|---|---|
| `HIT` | a witness broke an invariant naming the case's contract |
| `HIT_ELSEWHERE` | a witness broke something else (not counted as recall) |
| `NO_VIOLATION` | the search completed and found nothing |
| `BUDGET_EXHAUSTED` | the search stopped at its budget or depth |
| `UNMODELLED` | part of the surface could not be modelled, so a clean result is not claimed |
| `ERROR` | the run failed (a crash, or no callable operation could be modelled) |

The order is deliberate: a search that stopped is reported as stopped before it is
reported as clean, because "we stopped looking" and "we looked and found nothing"
are different facts and only one of them is evidence.

## Baseline (2026-12-07)

**3 of 10 cases reproduced — 0 of 4 historical, 3 of 6 training.**

| case | kind | outcome | why |
|---|---|---|---|
| `dao-2016-reentrancy` | historical | ERROR | no externally callable operation could be modelled |
| `euler-2023-donation` | historical | UNMODELLED | belief UNTESTED: the scanner could not read 1 item |
| `cream-2021-reentrancy` | historical | UNMODELLED | belief UNTESTED: the scanner could not read 1 item |
| `compound-2021-distribution` | historical | UNMODELLED | belief UNTESTED: the scanner could not read 1 item |
| `dvdf-unstoppable` | training | UNMODELLED | 5 reachable items outside the model |
| `dvdf-erc4626-vulnerable` | training | UNMODELLED | 1 reachable item outside the model: `totalAssets -> token.balanceOf` |
| `dvdf-erc4626-safe` | training | UNMODELLED | the same gap, on the patched twin |
| `corpus-reentrancy-bank` | training | **HIT** | `VulnerableBank:ether:solvency:balanceOf`, 3 steps |
| `corpus-reentrancy-safe` | training | **HIT** | clean, as the patched twin should be |
| `corpus-access-control` | training | **HIT** | unprivileged caller changes protected state |

## What the baseline says to do next

The taxonomy is more useful than the number:

1. **A live-balance read is unmodelled.** `totalAssets()` calling
   `token.balanceOf(address(this))` is the *mechanism* of the ERC4626 inflation
   bug, and the analyser cannot read it. Modelling the ERC20 view calls
   (`balanceOf`, `totalSupply`, `allowance`) as returns of the ledger it already
   simulates for transfers would close this class rather than one fixture.
2. **The scanner cannot read one item in three large real files**, and the
   pipeline correctly refuses to conclude from a partial surface. The next
   question is which item, and whether it is one construct or three.
3. **The DAO's public functions produced no callable operation at all** — an
   ingestion limit on a 2016-era style (public functions with explicit
   `if (msg.sender ...)` guards and no modifiers).

## A crash this benchmark found (fixed)

`compound-2021-distribution` first failed with `TypeError: unhashable type:
'list'`. The cause was not Compound-specific: the alphabet deduplicated
assignments with a `set` of value tuples, and an **array parameter**
(`enterMarkets(address[])`) makes the tuple unhashable, so *any* contract with
an array parameter crashed the certifier. Values are now frozen to a hashable
form before deduplication, and `tests/test_benchmark_corpus.py` pins it.
