# Completeness assurance: certifying absence and running every search

A hunter that misses a bug and reports the target clean is worse than useless. The
hard part of offensive research is not finding *a* bug -- it is being honest about
the bugs you did **not** find. BLACKHEART's other searches sample the space, and a
sample can only ever say "found" or "not found within budget". This layer adds the
two things that make the hunt as complete and as honest as it can be:

| tool | what it does | what its negative result means |
|------|--------------|-------------------------------|
| **bounded-exhaustive certifier** (`blackheart.assurance.certify`) | enumerates *every* sequence up to a depth over the declared alphabet and runs all of them | **no declared invariant is broken by any sequence of length <= D over the declared alphabet** (bounded) |
| **search portfolio** (`blackheart.assurance.portfolio`) | runs every strategy, unions the counterexamples, prices them once | **not found within budget by any strategy** -- never "secure" |

The certifier is the only search in the whole engine allowed to say "no
counterexample exists", and only up to its declared bound. Every stochastic search
-- the random fuzzer, the coverage-guided corpus fuzzer, the adaptive explorer, the
model-guided explorer -- reports "not found within budget" and nothing stronger.

## Why "can't miss" means "union", not "one magic search"

No single strategy dominates. Each is strong where the others are weak:

| strategy | strong at | weak at |
|----------|-----------|---------|
| **bounded-exhaustive** | shallow bugs; the only *complete* search, to a depth; length-optimal counterexamples | exponential in depth |
| **adaptive** | iterative deepening + parameter-boundary variation + profit-guided feedback | deep ordered gates |
| **model-guided** | hypothesis-shaped multi-step sequences | bugs outside the hypothesis shapes |
| **coverage-guided corpus** | deep, ordered, state-gated bugs | cheap shallow space (a random walk already covers it) |
| **random** | cheap, broad, shallow coverage | deep or specific sequences |

Running one and trusting it is exactly how a bug is missed. The portfolio runs
**all** of them and unions the counterexamples, so its detection set is a **strict
superset** of any single strategy: it can only ever find *more*. That is the honest
sense of "can't miss" -- it does not, and cannot, promise to find everything, and
it says so on every result.

## The certifier: exact, breadth-first, and honest about its bound

`certify(target, CertifyConfig(max_depth=D))`:

1. builds the **attack alphabet** -- every `(actor, operation, parameters)` symbol,
   where an operation is paired with the actors *allowed* to invoke it, and each
   parameter takes its declared boundary values (min, max) plus the canonical small
   values `0, 1, 2` that an off-by-one / rounding / fee bug lives on;
2. enumerates **every sequence** of length `1..D` over that alphabet,
   **breadth-first**;
3. runs each one from a fresh state and checks every declared invariant;
4. reports a :class:`CoverageCertificate` with the exact space size it covered.

Two properties follow directly from "exhaustive" and "breadth-first":

- **A counterexample is length-optimal.** The first sequence that breaks an
  invariant is the shortest one that breaks it -- stronger than a sampled
  counterexample of unknown minimality, and the one to hand to a verifier.
- **A clean result is a proof of absence -- within the bound.** If nothing breaks,
  then no declared invariant is broken by any sequence up to depth `D` over the
  declared alphabet. The certificate prints the bound and its three limits:

  > a clean certificate says nothing about sequences *longer* than `D`, operations
  > or parameter values *outside* the declared alphabet, or properties *not
  > expressed* as an invariant.

A budget that stops the enumeration early is reported as **INCONCLUSIVE**, never as
clean: `exhaustive` is `True` only when the whole space to the requested depth was
actually covered.

```bash
# Prove absence (or find the shortest counterexample) to depth 5.
python3 -m blackheart assure certify --target permit-replay --depth 5

# Wider alphabet, deeper bound, JSON out.
python3 -m blackheart assure certify --target lending-oracle --depth 4 --out cert.json
```

```python
from blackheart.invariants.registry import make_target
from blackheart.assurance import certify, CertifyConfig

cert = certify(make_target("permit-replay"), CertifyConfig(max_depth=5))
print(cert.verdict_line())
for v in cert.violations:               # already length-optimal
    print(v["length"], v["invariant_id"], v["economic"]["attacker_profit"])
```

## The portfolio: the union, with a coverage ledger

`run_portfolio(target, PortfolioConfig(...))` runs every strategy (bounded-
exhaustive, adaptive, model-guided, coverage-guided, random), **unions** the
counterexamples (deduplicated by invariant, actor, operation and parameters),
prices each once with the universal value engine, and returns a
:class:`PortfolioResult` whose `stages` list is the **coverage ledger**: how many
sequences each strategy ran and which invariants it broke.

```bash
# Run every strategy and show the ledger.
python3 -m blackheart assure portfolio --target lending-oracle --depth 3 --runs 4000

# Restrict to a subset (default: all five).
python3 -m blackheart assure portfolio --target wrapper --strategies exhaustive,corpus
```

Each stage is isolated: a strategy that raises is recorded as an error and does not
abort the others, so a search that crashes cannot hide the counterexamples the
others already found.

## The verdicts, verbatim

The one sentence each result is entitled to state:

- **BROKEN** -- a length-optimal counterexample was found within the enumerated
  space.
- **CERTIFIED CLEAN to depth D** -- no declared invariant is broken by any sequence
  of length `<= D` over the declared alphabet, *and* the certificate names its
  three limits.
- **INCONCLUSIVE** -- the space was not fully explored; this is "not found within
  budget", not a proof of absence.
- **FOUND / NOT FOUND (portfolio)** -- the union of every strategy; a negative is
  "not found within budget by any strategy", never "secure".

## The doctrine

The rules are in `blackheart.mindset.COVERAGE_DOCTRINE` and are carried by every
role prompt, every agent (`## The coverage bar`) and the mindset skill:

1. Run every search, not one; the portfolio's result is a superset of any single
   search.
2. Only a bounded-exhaustive search may say "no counterexample exists", and only up
   to its declared depth over the declared alphabet.
3. A clean result is bounded, not final -- state the bound with the result.
4. Prefer the certified, length-optimal counterexample; never present a sampled
   sequence as minimal.
5. Coverage is proven, not assumed; "every strategy found nothing" is an honest
   bounded negative, never proof the target is secure.

## What this does *not* claim

- It does **not** guarantee a target has no bug. No tool can. It guarantees that
  everything up to the stated bound was covered, and that the union of every
  strategy was run.
- The alphabet is the **declared** one. A bug that needs an operation or parameter
  the target does not declare is outside it -- which is why declaring a complete
  `OpSpec.param_domain` matters.
- A clean certificate is about **declared invariants**. A property nobody wrote
  down is a property nobody checked.
