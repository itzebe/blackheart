"""An honest, machine-readable statement of what BLACKHEART can and cannot do.

This module exists because a research engine that overstates its reach is worse
than one that does less and says so. The capability matrix below was written
after three missions (UMA VotingV2, UMA dispute economics, Polymarket NegRisk)
that each ended in a negative, and it names the exact gaps those missions hit.

The rule it encodes: a capability is ``yes`` only when a command exists *and* a
test exercises it. Everything a human had to do by hand is ``partial`` or
``no``, with the reason recorded.
"""

from __future__ import annotations

from dataclasses import dataclass

STATUSES = ("yes", "partial", "no")


@dataclass(frozen=True)
class Capability:
    name: str
    status: str
    what_it_does: str
    evidence: str
    limitation: str


CAPABILITIES: tuple[Capability, ...] = (
    Capability(
        "research-doctrine",
        "yes",
        "Six-phase lifecycle, objectives, hypotheses, validation gates and verdicts.",
        "`python3 -m blackheart doctrine`; tests/test_doctrine.py",
        "The doctrine structures the work; it does not perform it.",
    ),
    Capability(
        "invariant-modelling",
        "yes",
        "25 objective categories modelled by 22 vulnerable/guarded executable pairs.",
        "`python3 -m blackheart coverage`; tests/test_logic_classes.py, tests/test_defi_classes.py",
        "A model is a representative of a class, never proof the class is absent.",
    ),
    Capability(
        "state-machine-search",
        "yes",
        "Enumerating explorer, bounded-exhaustive certifier, portfolio and corpus fuzzer.",
        "`blackheart statespace`, `assure certify`, `fuzz --strategy corpus`",
        "All of it runs on a hand-authored Target model, not on third-party Solidity.",
    ),
    Capability(
        "source-ingestion",
        "yes",
        "Scans a real .sol repository into contracts, functions, modifiers, state vars and call sites.",
        "`python3 -m blackheart ingest <path>`; tests/test_ingest.py",
        "Lexer-grade: it can miss constructs a compiler would resolve.",
    ),
    Capability(
        "candidate-weakness-flags",
        "yes",
        "Twelve rules map source shapes to objective categories with the exact line as evidence.",
        "`python3 -m blackheart ingest <path>`; tests/test_ingest.py",
        "Flags are leads. Precision over recall; a miss is not a proof of safety.",
    ),
    Capability(
        "value-accounting",
        "yes",
        "Prices a sequence as attacker profit, victim loss, protocol loss and repeatability.",
        "`python3 -m blackheart value`; tests/test_value.py",
        "Requires a sequence the engine can already execute.",
    ),
    Capability(
        "findings-evidence-gate",
        "yes",
        "A finding cannot become CONFIRMED without evidence, verification and a named reviewer.",
        "`python3 -m blackheart findings`; tests/test_findings.py",
        "Gates honesty; does not create findings.",
    ),
    Capability(
        "solidity-execution",
        "partial",
        "`ingest/runner.py` runs `forge test --json` behind the compatibility gate and "
        "maps the result to PASS / BLOCKED / INCOMPLETE / NO_FINDINGS.",
        "`blackheart.ingest.runner`; tests/test_runner.py",
        "Execution needs the tool installed on the host; the generated harness is a "
        "skeleton a human completes. Nothing in-engine compiles Solidity itself.",
    ),
    Capability(
        "model-synthesis-from-source",
        "partial",
        "`ingest --synthesize` builds a Target from a contract's own external functions, "
        "derives conservation invariants, and runs the certifier on it.",
        "`blackheart ingest <path> --synthesize`; tests/test_synthesize.py",
        "Only a fixed statement subset is interpreted (assignment, +=/-=, mapping "
        "writes, require/if-revert). Unmodelled operations do not move state.",
    ),
    Capability(
        "deployment-truth",
        "partial",
        "Read-only deployed facts: chain id, block, runtime code, standard proxy "
        "slots, EIP-7702 designators and selector presence.",
        "`python3 -m blackheart deployed <address>`; tests/test_deployed.py, "
        "tests/test_deployed_selectors.py",
        "It does not fetch and diff verified source, recompile it, or see a closed "
        "component's logic.",
    ),
    Capability(
        "rust-substrate-ingestion",
        "yes",
        "Scans a Rust crate or pallet into dispatchables, weights, storage items and "
        "bodies, and rule-matches them into category-linked leads.",
        "`python3 -m blackheart ingest <crate> --language rust`; tests/test_ingest_rust.py",
        "Lexer-grade: it does not expand macros, resolve trait bounds or type-check. A "
        "dispatchable it fails to recognise is a blind spot, reported in `errors`.",
    ),
    Capability(
        "assumption-interrogation",
        "yes",
        "Derives the claims the code makes and attempts to falsify each one, in both "
        "Solidity and Rust.",
        "`python3 -m blackheart interrogate <path>`; tests/test_interrogate.py",
        "A SURVIVED verdict is a static check that found no counterexample, never a "
        "proof; each verdict prints what it could not see, and UNTESTABLE is kept "
        "distinct from clean.",
    ),
    Capability(
        "closed-source-components",
        "no",
        "Cannot analyse a component whose source is unavailable (e.g. a closed CLOB).",
        "not implemented",
        "A bug living in a closed layer is invisible to every engine here.",
    ),
    Capability(
        "economic-simulation-of-external-venues",
        "no",
        "No order-book or venue simulator; only local invariant models.",
        "not implemented",
        "Trading-strategy profitability against a live venue cannot be tested.",
    ),
)


@dataclass(frozen=True)
class Diagnosis:
    gap: str
    impact: str
    status: str
    fix: str


DIAGNOSIS: tuple[Diagnosis, ...] = (
    Diagnosis(
        "No repo-to-surface path",
        "Every mission began with hand-transcription, which is slow and skips code.",
        "fixed",
        "`blackheart ingest` now extracts contracts, functions, guards and call sites.",
    ),
    Diagnosis(
        "No rule engine over real source",
        "Weakness shapes were noticed by eye, inconsistently.",
        "fixed",
        "Twelve category-linked rules with line-level evidence.",
    ),
    Diagnosis(
        "No capability statement",
        "The engine could imply coverage it did not have.",
        "fixed",
        "`blackheart capability` prints this matrix; the mission reads it first.",
    ),
    Diagnosis(
        "No Solidity execution in-engine",
        "Reproduction was manual Foundry work, so throughput was one hypothesis at a time.",
        "partial",
        "Gated `forge test` runner added; the tool and a completed harness are still required.",
    ),
    Diagnosis(
        "No model synthesis",
        "The executable model was authored by hand for every target.",
        "partial",
        "OpSpecs are derived from function surfaces and a statement subset is interpreted; "
        "arbitrary Solidity is still not modelled.",
    ),
    Diagnosis(
        "No verified-source diff",
        "Deployed code, proxies and selectors are verified read-only, but the source "
        "that claims to produce that bytecode is not fetched and compared.",
        "partial",
        "Fetch verified source (Sourcify/Etherscan), recompile with the recorded "
        "settings, and diff runtime bytecode and storage layout automatically.",
    ),
    Diagnosis(
        "Only two environments are scannable",
        "Solidity and Rust/Substrate are ingested. Go, Move, Cairo and JavaScript "
        "services are detected by `compat detect` but have no rule engine here.",
        "open",
        "Add a scanner and a rule set per environment, reusing the flag and "
        "interrogation contracts so a new language cannot invent a new verdict.",
    ),
)


def as_dict() -> dict:
    return {
        "can_find_payable_bug_unaided": False,
        "verdict": (
            "Partially capable. BLACKHEART drives the methodology, models 25 bug classes, "
            "searches state machines, ingests real source, synthesises an executable model "
            "for a common statement subset, and runs Foundry behind the compatibility gate "
            "when the tool is present. It still cannot compile or execute arbitrary Solidity "
            "itself, cannot model arbitrary statements, and cannot read closed components. A "
            "payable bug therefore still needs a human hypothesis and a real reproduction."
        ),
        "capabilities": [
            {
                "name": c.name,
                "status": c.status,
                "what_it_does": c.what_it_does,
                "evidence": c.evidence,
                "limitation": c.limitation,
            }
            for c in CAPABILITIES
        ],
        "diagnosis": [
            {"gap": d.gap, "impact": d.impact, "status": d.status, "fix": d.fix}
            for d in DIAGNOSIS
        ],
    }


def render_markdown() -> str:
    lines = ["# What BLACKHEART can and cannot do", ""]
    lines.append(
        "> Can it find a payable bug unaided? **No.** It can drive the method, model the "
        "classes, search state machines, read real source, synthesise a model for a common "
        "statement subset, and run Foundry behind the gate when present. It cannot compile or "
        "run arbitrary Solidity itself, model arbitrary statements, or see closed components."
    )
    lines.append("")
    lines.append("## Capabilities")
    lines.append("")
    lines.append("| status | capability | evidence | limitation |")
    lines.append("|---|---|---|---|")
    for c in CAPABILITIES:
        lines.append(f"| {c.status} | {c.name} | {c.evidence} | {c.limitation} |")
    lines.append("")
    lines.append("## Self-diagnosis")
    lines.append("")
    lines.append("| gap | impact | status | fix |")
    lines.append("|---|---|---|---|")
    for d in DIAGNOSIS:
        lines.append(f"| {d.gap} | {d.impact} | {d.status} | {d.fix} |")
    lines.append("")
    return "\n".join(lines)
