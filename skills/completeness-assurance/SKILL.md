---
name: completeness-assurance
description: >
  The can't-miss discipline: run every search strategy, union the results, and be
  exact about what was covered. Use a bounded-exhaustive enumeration to prove a
  target clean up to a depth (and only a bounded-exhaustive search may say "no
  counterexample exists"); use the portfolio to make the detection set a superset
  of any single strategy. Use when a negative result must be trustworthy, when a
  hunt must not miss what any one search would find, when you need a
  length-optimal counterexample, or when reporting a clean target. Backed by the
  engine in `blackheart.assurance`.
triggers:
  - can't miss
  - cannot miss
  - exhaustive
  - completeness
  - coverage
  - prove absence
  - no bug found
  - clean target
  - certified
  - certificate
  - portfolio
  - union of strategies
  - length optimal
  - shortest sequence
  - bounded search
  - assurance
---

# Completeness assurance — never confuse "not found" with "not there"

A fuzzer that samples a space and reports "clean" is dangerous: it hides the bug
it did not reach behind a confident negative. BLACKHEART's answer is two engines,
both in `blackheart.assurance`:

- **bounded-exhaustive certification** — enumerate *every* sequence up to a depth
  over the declared alphabet and run all of them. It is the only search allowed
  to say "no counterexample exists", and only up to its declared bound.
- **the portfolio** — run every strategy (bounded-exhaustive, adaptive,
  model-guided, coverage-guided, random), union the counterexamples, price them
  once, and report which strategy covered what.

The detection set of the portfolio is the **union**, so it is a strict superset of
any single strategy: it can only ever find *more*. That is the honest sense of
"can't miss" — it does not, and cannot, promise to find everything, and it says so
on the certificate.

## The rule that governs every negative

| Search | What a negative result means |
| --- | --- |
| bounded-exhaustive (to depth D) | **No declared invariant is broken by any sequence of length <= D over the declared alphabet.** Bounded, stated with its limits. |
| adaptive / guided / corpus / random | **Not found within budget.** Never "clean", never "secure". |

A clean certificate is **not** a proof the target is secure. It says nothing about
sequences longer than D, operations or parameters outside the declared alphabet,
or properties not expressed as an invariant. Print the bound with the result.

## How to run it

```bash
# Exhaustively enumerate every sequence up to depth 5 and certify the result.
python3 -m blackheart assure certify --target permit-replay --depth 5

# Run every strategy, union the counterexamples, and show the coverage ledger.
python3 -m blackheart assure portfolio --target lending-oracle --depth 3 --runs 4000

# Restrict to a subset of strategies (default: all five).
python3 -m blackheart assure portfolio --target wrapper --strategies exhaustive,corpus
```

From Python:

```python
from blackheart.invariants.registry import make_target
from blackheart.assurance import certify, CertifyConfig, run_portfolio, PortfolioConfig

cert = certify(make_target("permit-replay"), CertifyConfig(max_depth=5))
print(cert.verdict_line())          # the one honest sentence

res = run_portfolio(make_target("lending-oracle"), PortfolioConfig(certify_depth=3))
print(res.verdict_line(), res.invariants_found)
```

## Why it is stronger than any single strategy

- **No missed union**: if *any* strategy finds a counterexample, the portfolio
  reports it. Running one strategy and trusting it is how a bug is missed.
- **Length-optimal counterexamples**: breadth-first enumeration yields the
  *shortest* sequence that breaks the invariant — stronger than a sampled
  counterexample of unknown minimality, and the one to hand to a verifier.
- **Honest coverage ledger**: every stage records how many sequences it ran and
  which invariants it broke, so a reader sees exactly what was and was not covered.
- **One accounting**: every unioned counterexample is priced once with
  `blackheart.value`, so a broken invariant and a demonstrated extraction are never
  confused.

## Do not

- Do not report a stochastic search's negative as "clean"; it is "not found within
  budget".
- Do not report a certificate without its bound and its three stated limits.
- Do not present a sampled sequence as length-minimal.
- Do not let one strategy's crash hide another's finding — the portfolio isolates
  each stage.
