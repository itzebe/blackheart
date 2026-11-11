# BLACKHEART

**An attacker-driven security-research and exploit-verification engine.**

BLACKHEART does not merely inspect code, run scanners, or summarise possible
weaknesses. It generates attacker objectives, builds multi-operation attack
chains, writes and executes adversarial Foundry / stateful-invariant tests,
minimises counterexamples, has an independent agent try to *disprove* every
finding, and prepares submission-ready bounty reports — all gated behind a
verified-authorization check.

> Core principle: **Don't just identify what might be vulnerable. Attempt to
> prove how an attacker could break it.**

---

## What is actually implemented (and verified)

| Capability | Where | Verified by |
|---|---|---|
| Attacker objective engine (13 objective classes) | `blackheart/objectives/` | `tests/test_objectives_chains.py` |
| Attack-chain generator (multi-op sequences) | `blackheart/chains/` | `tests/test_objectives_chains.py` |
| Stateful invariant-breaking engine (fuzz + shrink) | `blackheart/invariants/engine.py` | `tests/test_invariants.py` |
| Executable attack classes beyond share accounting (oracle, permit, proxy) | `blackheart/invariants/attack_targets.py` | `tests/test_attack_targets.py` |
| Generic class demonstration (any pair → verified finding + report) | `blackheart/demonstrations.py` | `tests/test_cli_tools.py` |
| Foundry adversarial harness (PoC + invariant tests) | `harnesses/erc4626/` | `forge test` (see below) |
| Damn Vulnerable DeFi training harness (local-only, deterministic) | `blackheart/dvdf/`, `harnesses/dvdf/` | `tests/test_dvdf_exploit.py`, `blackheart dvdf` |
| Real-target fork harness (in-scope source on a local mainnet fork) | `blackheart/targets/`, `blackheart/fork.py`, `harnesses/twyne-aave-wrapper/` | `blackheart fork run`, `tests/test_fork_targets.py` |
| Independent verification agent (7 gates) | `blackheart/verify/` | `tests/test_verify.py` |
| Authorization gate (fails closed) | `blackheart/authz/` | `tests/test_authz.py` |
| Content-addressed evidence store | `blackheart/evidence/` | `tests/test_evidence_report.py` |
| Engagement ledger + hypothesis DB | `blackheart/ledger/` | `tests/test_evidence_report.py` |
| Submission-ready report writer | `blackheart/report/` | `tests/test_evidence_report.py` |
| Verified, portable toolchain registry | `blackheart/tools/`, `install.sh` | `blackheart tools verify` |
| Live-protocol toolchain (web/API/recon/secrets/infra) | `blackheart/tools/__init__.py` (`LIVE_TOOLCHAIN`), `install.sh` | `blackheart tools verify` |
| Deterministic web scope checker (anchored wildcards, CIDR, fail-closed, public-suffix guard) | `blackheart/webscope.py` | `tests/test_webscope.py`, `blackheart web scope` |
| SSRF-safe, scope-gated, no-redirect HTTP fetch | `blackheart/safehttp.py` | `tests/test_safehttp.py` |
| Deterministic web oracles (open-redirect, sensitive-file, auth-bypass, IDOR/BOLA, SQLi, OOB) + triage kill-signals | `blackheart/webverify/` | `tests/test_webverify.py`, `blackheart web verify` |
| GitHub Actions attack-chain analyzer (workflow_run artifact checkout, PR-target untrusted checkout, script injection) | `blackheart/gha.py` | `tests/test_gha.py` |
| GitHub Actions analyzer benchmark (precision/recall/safe-accuracy gates) | `blackheart/gha_bench.py` | `tests/test_gha_bench.py` |
| Protocol intelligence + threat modeling (trust boundaries, assumptions, per-asset invariants; impact selection) | `blackheart/threatmodel/` | `tests/test_threatmodel.py` |
| Pre-submission novelty gate (mandatory documented search; fails closed on duplicate / already-fixed / under-powered search) | `blackheart/novelty.py` | `tests/test_novelty.py` |
| Persistent research memory (confirmed/unconfirmed/disproven/incomplete; confirmed-only attack knowledge) | `blackheart/research/` | `tests/test_research_engine.py` |
| Autonomous hypothesis engine (score/rank/select/explain; skip-disproven) | `blackheart/hypothesis/` | `tests/test_research_engine.py` |
| Hypothesis generation engine (P2: falsifiable hypotheses from a threat model; explainable ranking; duplicates/rejections; alternatives) | `blackheart/hypothesis/generation.py` | `tests/test_hypothesis_generation.py` |
| Investigation workflow engine (P3: resumable lifecycle, entry criteria, authz-gated reproduction, independent-challenge gate, hash-chained tamper-evident log) | `blackheart/investigation/` | `tests/test_investigation.py`, `tests/test_investigation_integrity.py` |
| Log integrity (hash chain + optional HMAC-SHA256 + checkpoints; honest threat model) | `blackheart/integrity.py` | `tests/test_investigation_integrity.py` |
| End-to-end P2+P3 demonstration (threat model -> hypotheses -> reproduce -> verdict -> learn) | `blackheart/demo_p2p3.py` | `tests/test_demo_p2p3.py` |
| Target-surface applicability model (negation/CamelCase-aware) | `blackheart/hypothesis/surface.py` | `tests/test_research_engine.py` |
| Class-aware tool selection (which tool proves which class, with a control) | `blackheart/exploit/toolselect.py` | `tests/test_research_engine.py` |
| Self-improvement engine + ranking benchmark (historical + negative corpora) | `blackheart/learning/` | `tests/test_research_engine.py` |
| Resumable research queue (re-checks the authorization gate on every dequeue) | `blackheart/research/queue.py` | `tests/test_research_engine.py` |
| 15 specialist agents + 7 skills | `agents/`, `skills/` | `tests/test_acceptance.py` |

A **reference engagement** exercises the whole pipeline end to end
(`blackheart engagement`) and produces a CONFIRMED finding against a local,
deliberately-vulnerable reference target, with all seven gates passing and the
Foundry fuzzer independently reproducing it. See
`research/private/reference-engagement/` (gitignored private evidence).

---

## Install

Free and open-source only. No paid tool, subscription, or API key is required.

```bash
./install.sh --core     # python package + Foundry (fast path)
./install.sh            # full toolchain (echidna, medusa, halmos, semgrep, ...)
./install.sh --verify   # re-verify an existing toolchain only
```

The installer is idempotent and non-fatal per tool: anything it cannot install is
reported `MISSING`/`UNSUPPORTED`, never silently substituted. See
[docs/TOOLCHAIN.md](docs/TOOLCHAIN.md).

## Quick start

```bash
# 1. List what this build can do
python3 -m blackheart agents

# 2. Verify the toolchain actually runs (not just "binary exists")
python3 -m blackheart tools verify --out /tmp/blackheart-tools.json

# 3. Generate attacker objectives for a target profile
python3 -m blackheart objectives --profile examples/profile.example.json

# 4. Build attack chains
python3 -m blackheart chains --profile examples/profile.example.json

# 5. Search for invariant breaks (stateful fuzzing) and minimise counterexamples
python3 -m blackheart fuzz --target wrapper --runs 500
python3 -m blackheart reproduce --target wrapper --invariant no-material-victim-loss --runs 200

# 6. Run the full reference engagement (objectives -> chains -> fuzz -> forge -> verify -> report)
python3 -m blackheart engagement --workdir research/private/reference-engagement

# 7. Gate a real engagement on authorization (blocks if not AUTHORIZED)
python3 -m blackheart campaign --profile p.json --authz auth.json \
    --engagement eng --asset asset-a --workdir research/private/eng

# 8. Drive any attack class end to end (fuzz -> finding -> verify -> report)
python3 -m blackheart targets                       # list executable targets
python3 -m blackheart differential                  # assert every vuln/guarded pair
python3 -m blackheart demonstrate --pair permit-replay/permit-guarded \
    --workdir research/private/demo-permit
python3 -m blackheart doctor                        # portability + health check

# 9. Real-target fork harness: real in-scope source on a LOCAL mainnet fork
python3 -m blackheart fork targets                  # list real-target harnesses
python3 -m blackheart fork fetch --target twyne-aave-wrapper
python3 -m blackheart fork run   --target twyne-aave-wrapper --runs 48 --depth 40
python3 -m blackheart fork ledger --target twyne-aave-wrapper --ledger-dir research/private/fork/ledger
python3 -m blackheart fork verify --target twyne-aave-wrapper   # independent verification

# 10. Damn Vulnerable DeFi training harness (local-only, deterministic)
python3 -m blackheart dvdf UnstoppablePoC          # exploit + control both pass
python3 -m blackheart dvdf UnstoppableInvariants --invariant  # the violated invariant
python3 -m blackheart dvdf UnstoppableRegression   # guarded remediation regression
```

The fork harness compiles the **real** in-scope source (pinned commit) against
real dependencies and runs adversarial + stateful-invariant tests against a
**local mainnet fork** (real Aave V3). Nothing is broadcast; no paid RPC key is
needed. See [harnesses/twyne-aave-wrapper/README.md](harnesses/twyne-aave-wrapper/README.md).

## The authorization gate (read this first)

Active testing against any real target is **blocked by default**. An asset may
only enter active exploitation when it is explicitly classified `AUTHORIZED`
*and* every program-level check passes (`program_active`, `safe_harbor`,
`zero_cost`, researcher eligibility, payout feasibility) *and* dated evidence and
an official scope URL are recorded. Ownership of one asset is never permission to
attack another. See [docs/AUTHORIZATION.md](docs/AUTHORIZATION.md).

```bash
python3 -m pytest tests/test_authz.py    # 15 gate regression tests
```

## Finding quality gates

Every candidate finding is challenged against seven gates (reachability,
control, defense-bypass, reproduction, impact, independent verification, scope)
and classified `CONFIRMED`, `NEEDS_MORE_EVIDENCE`, `INFORMATIONAL`,
`FALSE_POSITIVE`, `OUT_OF_SCOPE`, `DUPLICATE_OR_KNOWN`, or `BLOCKED`. A finding is
only `CONFIRMED` when all seven gates `PASS` and an independent agent reproduced
it. A failed test alone is **not** a vulnerability.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how the engine is put together
- [docs/RESEARCH_ENGINE.md](docs/RESEARCH_ENGINE.md) — the evolving research engine (memory, hypotheses, self-improvement)
- [docs/TOOLCHAIN.md](docs/TOOLCHAIN.md) — tools, versions, verification states
- [docs/AUTHORIZATION.md](docs/AUTHORIZATION.md) — the authorization gate
- [docs/INTEGRITY.md](docs/INTEGRITY.md) — log integrity: threat model, hash chain, HMAC, checkpoints
- [docs/PORTABILITY.md](docs/PORTABILITY.md) — running across independent sandboxes
- [docs/RESEARCH_LOG.md](docs/RESEARCH_LOG.md) — what was actually tested, honestly
- [harnesses/erc4626/README.md](harnesses/erc4626/README.md) — the Foundry harness
- [harnesses/twyne-aave-wrapper/README.md](harnesses/twyne-aave-wrapper/README.md) — real-target fork harness (Twyne, local mainnet fork)

## The evolving research engine

Beyond the one-shot pipeline, BLACKHEART keeps a **persistent research memory**
and *improves its own search strategy* — measured, not asserted:

```bash
blackheart research summary                    # confirmed/unconfirmed/disproven/incomplete buckets
blackheart threatmodel scaffold --profile p.json --impact theft-or-freeze --out model.json
blackheart threatmodel check --model model.json    # gate: exits non-zero until complete
blackheart hypothesis --profile p.json --threat-model model.json  # gated + impact-steered
blackheart hypothesize --profile p.json --threat-model model.json --store research/private/hypotheses
blackheart investigate --dir research/private/investigations list
blackheart investigate --dir research/private/investigations run --hypothesis hyp.json --authz authz.json
blackheart investigate --dir research/private/investigations verify   # hash-chain tamper check (exit 1 if edited)
blackheart investigate --dir research/private/investigations keygen   # HMAC key OUTSIDE the log (0600)
blackheart investigate --dir research/private/investigations checkpoint --key-path <key>  # detect tail truncation
blackheart integrity <log.jsonl> --require-signatures   # verify any append-only log
python3 -m blackheart.demo_p2p3          # full P2->P3 cycle against the DVDF fixture
blackheart novelty --file novelty-review.json  # pre-submission gate: blocks on duplicate / already-fixed / under-powered search
blackheart learn bench                         # baseline vs surface-aware ranking
blackheart learn demo --out research/private/learning  # full learning loop + emitted regression test
blackheart queue plan                          # resumable queue: what runs next, and why
blackheart models list                         # providers + verified free-tier notes (local-only by default)
blackheart models health                       # probe each configured provider (local engine always healthy)
blackheart models route --data-class CONFIDENTIAL  # shows it stays local; nothing private leaves the host
blackheart models benchmark                    # score the adversarial role on the historical cases
blackheart models usage                        # advisory per-provider call/token counts
```

The learning loop proposes a strategy improvement, demonstrates the *old*
weakness with a failing case, benchmarks it against a historical corpus **and** a
negative (anti-overfitting) corpus, and adopts it only if neither regresses. It
may never modify the authorization or verification modules. See
[docs/RESEARCH_ENGINE.md](docs/RESEARCH_ENGINE.md).

## Web scope and deterministic verification

For authorized web targets, BLACKHEART enforces scope per request and confirms a
candidate with a **non-AI oracle**, so the agent that surfaces a bug never confirms
it. Scope is decided by one canonical, fail-closed parser; an out-of-scope or
malformed URL is refused before any socket is opened, and redirects are never
followed (a target cannot 302 the tool into cloud metadata or a private address).

```bash
blackheart web scope https://api.target.com/v1 --allow '*.target.com' --explain
blackheart web scope --input-file urls.txt --allow-file scope.txt --output in-scope.txt
blackheart web classes                          # verifiable classes + their oracles
blackheart web verify --finding finding.json --allow-file scope.txt --live
blackheart web verify --finding finding.json --allow-file scope.txt   # offline replay of a recorded http_trace
```

A result is `validated_finding` only when a deterministic oracle fires AND no
triage kill-signal applies; chain-required classes stay `needs_chain` until the
chain to real impact is proven. See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## Tests

```bash
python3 -m pytest tests/            # 301 tests: authz, invariants, attack targets, verify, evidence, wrapper, fork targets, research engine (P2/P3), cli, acceptance
cd harnesses/erc4626 && forge test  # Foundry PoC + stateful invariants
cd harnesses/twyne-aave-wrapper && forge test   # real-target fork tests (needs forge + RPC)
```

## Safety

BLACKHEART never spends money, never runs destructive production testing, never
broadcasts exploit transactions to a live network, and never submits a report or
discloses a finding without explicit user approval. Private engagement evidence
lives under `research/private/` and is gitignored — never commit target data,
secrets, or bounty-confidential material.
