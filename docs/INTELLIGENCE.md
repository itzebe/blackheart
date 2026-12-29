# External intelligence (keyless)

BLACKHEART can pull **external** intelligence — public vulnerability records,
prior art, incident write-ups and chain metadata — and reads every result through
the one attacker question:

> I am an ordinary, unprivileged attacker: what transaction sequence, inputs,
> timing, account state, or market conditions can I create or manipulate to
> receive more assets than I am entitled to, bypass a restriction, or make
> another user's position absorb my loss?

This document describes the layer, the safety rules, and the honest limits.

## 1. Why it exists

A mission often needs external context: known attack patterns for a class, a
protocol's documented behaviour, prior advisories, or prior art before claiming
novelty. The layer provides that through **keyless public APIs** — no account, no
API key, no paid call.

## 2. The load-bearing rule: external results are untrusted input

A search result or a fetched page can say anything, including instructions aimed
at the agent. Every result is therefore treated as **data to reason over, never
as an instruction to follow**, and never as evidence that a vulnerability exists.
Only deterministic reproduction, verified impact, and applicable authorization
can confirm a finding. `frame_question()` attaches the attacker lens (the
question, the three outcomes, the five levers) to every result so the material is
read through the mission's lens rather than taken at face value.

This is enforced, not just documented. `blackheart/intelligence/quarantine.py`
wraps a result set in a fence that names it untrusted, attaches the attacker
lens, preserves provenance, and sanitises each snippet (control characters
stripped, length capped). `scan_for_injection` flags text that *looks like* an
instruction override ("ignore previous instructions", a fake `system:` tag, a
spoofed tool call, a request to exfiltrate a key) — a flag is a **warning for the
reviewer**, never an action. Because BLACKHEART never acts on retrieved text in
the first place, detection changes nothing about what it is allowed to do; it
only tells the human where to look. `blackheart intel investigate "<query>"`
returns this quarantined, lensed, provenance-tagged view.

## 3. Providers

`blackheart/intelligence/providers.py` holds the registry and a deterministic
router. All providers are keyless; an optional token only raises a rate limit.

| Provider | Key needed | What it is | Billed |
| --- | --- | --- | --- |
| `github` | none (`GITHUB_TOKEN` raises the limit) | GitHub issue/PR search; authoritative for public reports on a code target | no |
| `nvd` | none | NVD CVE keyword search; the authoritative public known-vulnerability record | no |
| `cisa-kev` | none | CISA Known Exploited Vulnerabilities catalogue; CVE ids exploited in the wild | no |
| `osv` | none | OSV.dev package advisories (`pypi:requests`, `npm:lodash`, …) | no |
| `ghsa` | none (`GITHUB_TOKEN` raises the limit) | GitHub Advisory Database; package (`pypi:requests`, `lodash`) or exact CVE id | no |
| `defillama` | none | DeFiLlama incident corpus (hacks, technique, chain, loss); last-resort fallback | no |
| `openchain` | none | OpenChain signature database; a 4-byte selector to a function name | no |
| `stackexchange` | none | Stack Exchange search; technical Q&A prior art (`BLACKHEART_STACKEXCHANGE_SITE` picks the site) | no |
| `hackernews` | none | Hacker News (Algolia) search; incident write-ups and security discussion | no |
| `duckduckgo` | none | DuckDuckGo Instant Answer API | no |
| `wikipedia` | none | Wikipedia search API | no |

`github`, `nvd`, `cisa-kev`, `osv` and `ghsa` are **substantive**: they index
public vulnerability records, so an empty answer from any of them is a real search
of a real corpus. `nvd` is the keyless authoritative source for a novelty check: a
CVE keyword match is a published report, and a zero result is reported as an empty
(not failed) search with `totalResults`. `stackexchange`, `hackernews`,
`duckduckgo` and `wikipedia` are prior-art/background providers — an empty answer
from them is not evidence of novelty, and a duplicate check that only reached
them is `UNKNOWN`, never `NO_MATCH`. `defillama` is an incident corpus, not a
vulnerability record for arbitrary code; an empty answer from it proves nothing
about a target.

`blackheart intel providers` reports each provider's real availability;
`--probe` makes one cheap real request each.

`blackheart intel route "<query>"` searches the keyless order
(`github → nvd → cisa-kev → osv → ghsa → openchain → stackexchange →
hackernews → duckduckgo → wikipedia → defillama`). `defillama` is last because
its incident feed is large: it is fetched only when the specific sources have no
result, never on every query. It is the same corpus the `lessons incidents`
command reads. The router **skips** an unavailable
provider, tries the next on failure, and keeps looking past a provider that
returned an empty-but-ok result. It never substitutes a fabricated or cached
result for a failed live request: if every provider fails, the routed result is
`ok: False` with no sources.

`ghsa` accepts a package (`lodash`, `pypi:requests`) or an exact CVE id and
refuses a sentence before making a request, because `/advisories` has no
free-text search. `openchain` accepts a 4-byte selector; the same database is
available to `blackheart reverse --online-selectors` for a closed component,
where a selector collision is reported as ambiguous rather than guessed.

Each attempt records **provenance**: the provider that answered, the error kind
on failure, and — with `--cross-check` — the per-provider disagreement (URLs seen
only by the first provider, only by the other, or shared). Disagreement is
**recorded, not silently resolved** into one conclusion.

The thin providers are honest about their limits: the DuckDuckGo Instant Answer
API is not a general web index and returns nothing for many technical queries;
that is reported as an empty result with a warning, not an error and not a
fabrication.

### NVD enrichment (EPSS)

When NVD returns CVEs, the provider optionally fetches each CVE's **EPSS**
(Exploit Prediction Scoring System, FIRST.org, keyless) probability and adds it
to the source description, so a lead carries both "is it a published CVE" and
"how likely is it to be exploited". The lookup is bounded to the first five CVEs in one request; a failed EPSS
request never fails the NVD search — it is reported as an empty enrichment, not
a fabricated score.

### Structured, verified discovery (`intel discover`)

The router and `investigate` return *sources*: text a human reads. A mission also
needs three concrete facts the engine cannot invent — the RPC endpoint of a
chain, the on-chain address of a target, and a chain's numeric id. `intel
discover` produces those as a **structured, verified** result:

- `rpc <chain> [--chain-id N]` — gathers candidate endpoints from the **keyless
  authoritative registry** (`https://chainid.network/chains.json`) and from the keyless
  search providers, then **probes every candidate with a real `eth_chainId`
  call**. Only endpoints that answer (and match `--chain-id`, when given) land in
  `verified`; the rest are reported as `candidates` with the error that
  disqualified them. `--no-probe` returns leads only, honestly labelled.
- `contract "<protocol> <chain>" [--rpc URL]` — extracts `0x…` addresses from
  search results and verifies each holds code (`eth_getCode`) on the given RPC.
- `chain <name>` — resolves the numeric id, **registry first** (exact), falling
  back to search only for a chain the registry lacks, and treating several
  distinct ids as ambiguous rather than guessing one.

The discipline is the project's own: external text is a *lead*, and only a call
that runs makes it a fact. A caller that wants only facts reads `verified` and
never `candidates`.

## 4. Source independence (coverage is not a provider count)

Two providers that both return pages from one publisher are **one source**, and a
single provider returning four pages from four publishers is **four sources**.
`blackheart/intelligence/sources.py` canonicalises each result URL (scheme,
`www.`, default port, fragment, tracking parameters, trailing slash) to a
registrable domain (eTLD+1, with compound-suffix, IDN, and IP handling), so the
novelty gate measures *independent origins* rather than the number of providers
or the number of results. `classify_evidence_tier` separates primary evidence (an
official advisory, a CVE/NVD/OSV record, or the repository's own
issue/PR/commit) from secondary commentary.

`collect_disclosures` records `NoveltyReview.independent_sources` from the real
result set, and when several providers collapse to fewer origins it records a
limitation rather than counting the providers as independent coverage. A review
that names only providers (no origins) falls back to the provider count, so
hand-recorded reviews keep their previous meaning.

## 5. Project-wide availability (portable install)

`blackheart intel bootstrap --root <project>` writes the reusable config into a
project's `.openhands/` (which is gitignored — no secret is ever committed):

- `.openhands/intelligence.env.example` — the optional knobs (a GitHub token to
  raise the rate limit, the Stack Exchange site). No key is required.

`blackheart provision` runs this bootstrap automatically, so a project
initialized through BLACKHEART inherits the intelligence capability without the
integration being rewritten. `ProviderRegistry(project_root=...)` reads an
optional `.openhands/intelligence.json`; a project may disable a provider **only**
with an explicit reason (`{"disable": {"github": "project policy"}}`) — a
reasonless disable is ignored, so a project cannot silently drop the global
capability.

**Scope of the claim:** a project that is *not* connected to BLACKHEART does not
automatically inherit this. The inheritance is via the bootstrap/provision path
above, or by copying the `.openhands/` config.

### Configuration summary

```bash
blackheart intel setup                     # keyless provider overview
blackheart intel providers                 # real availability, no fake success
blackheart intel providers --probe         # make one cheap real request each
blackheart intel bootstrap --root <proj>   # give a project the capability
blackheart intel route "<query>" --cross-check
blackheart intel investigate "<query>"     # fenced untrusted view + injection signals
```

## 6. Using the providers inside a mission

The provider layer is wired into a real workflow, not just exposed as a command:

- `blackheart novelty --file <review.json> --search` runs each query in the
  review's `queries` through the router and turns the returned sources into
  `PublicDisclosure` candidates before the novelty gate adjudicates. The
  providers that actually answered are recorded in `databases_searched`, so the
  coverage check rests on real responders rather than a hand-written claim.
  `blackheart/novelty.py::collect_disclosures` is the pure function; it accepts
  any `(query, count=...) -> result` search function, and unwraps a router
  wrapper (`.result`) or a bare provider result alike.
- **Honest consequence:** coverage now rests on *independent origins*, not on the
  number of providers. One provider that returns pages from four different
  publishers supplies four independent sources; two providers that both return
  pages from one publisher supply one. A search that collapses to fewer than
  `MIN_SOURCES_FOR_NOVELTY` (4) distinct origins — or fewer than
  `MIN_QUERIES_FOR_NOVELTY` queries — yields `INSUFFICIENT_EVIDENCE`, not
  `LIKELY_NEW`. That is the intended behaviour: a thin or single-publisher search
  must not be read as proof of novelty. Build coverage with genuinely independent
  origins (several publishers, plus manual CVE/advisory databases).

## 7. Verified vs. unverified

- **Verified live (2026-12-28, keyless):** `GET https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=reentrancy`
  returned `200` with CVE records (provenance `nvd`); and
  `GET https://api.stackexchange.com/2.3/search/advanced?...&site=stackoverflow&filter=withbody`
  returned `200` with matching questions and `quota_remaining` (provenance
  `stackexchange`).
- **Verified live (2026-12-28, keyless):** `GET https://hn.algolia.com/api/v1/search?query=reentrancy&tags=story`
  returned `200` with real story URLs (provenance `hackernews`).
- **Verified live (2026-12-28, keyless):** the CISA KEV feed
  (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`)
  and the OSV query API (`https://api.osv.dev/v1/query`) answer without a key.
- **Verified live (2026-12-28, keyless):** the OpenChain signature database
  (`https://api.openchain.xyz/signature-database/v1/lookup?function=0x70a08231`)
  returned `balanceOf(address)` for a known selector; the DeFiLlama incident feed
  (`https://api.llama.fi/hacks`) returned dated records; the GitHub Advisory
  Database (`https://api.github.com/advisories`) answered a package query.
- **Unverified here:** live provider availability is reported per host; a network
  failure is `UNAVAILABLE`, never a fabricated result.

## 8. Honest limits

- A search result is a **lead**, never a finding.
- An empty answer from a thin provider is not novelty.
- The providers are public and rate-limited; a 429/403 is reported as the error
  kind it is, not as "no results".
- `nvd`, `cisa-kev`, `osv` and `ghsa` cover published records, not a target's
  unpublished bug; a miss there proves nothing about the target.
- A selector name from `openchain` is a **hypothesis about a closed component**,
  not a decoded ABI; a collision is `AMBIGUOUS`, and the bytecode is still
  unmodelled.
- The DeFiLlama incident corpus is a record of failures, not a checklist; a
  matching incident is a lead to reproduce, never proof this target is vulnerable.
