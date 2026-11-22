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
        "writes, require/if-revert). A literal-bound `for` loop is unrolled up to 8 "
        "iterations; a loop that reads its index or has a non-literal bound stays "
        "unmodelled, and unmodelled operations do not move state.",
    ),
    Capability(
        "deployment-truth",
        "partial",
        "Read-only deployed facts (chain id, block, runtime code, proxy slots, "
        "EIP-7702 designators, selectors) plus the verified source Sourcify publishes "
        "for the address, bound by its fingerprint.",
        "`python3 -m blackheart deployed <address>`; tests/test_deployed.py, "
        "tests/test_deployed_selectors.py, tests/test_verified_pipeline.py",
        "The fetched verified source is the explorer's claim, not a local "
        "recompilation; a closed component's logic is still opaque.",
    ),
    Capability(
        "verified-source-to-model",
        "partial",
        "Attests a deployment, scans its verified Solidity, synthesises the executable "
        "model, and certifies it -- status NOT_VERIFIED / UNMODELLED / BLOCKED / ERROR "
        "/ CERTIFIED / NO_VIOLATION, with the source fingerprint attached.",
        "`blackheart.ingest.verified.build_verified_model`; tests/test_verified_pipeline.py",
        "It models the source surface, not the compiled bytecode; the statement subset "
        "is the same one `ingest --synthesize` interprets, and a negative names its bound. "
        "A recompilation is compared to the deployed runtime only when the caller supplies "
        "one, and an EIP-1967/EIP-1167 proxy is resolved to its implementation address.",
    ),
    Capability(
        "bytecode-symbolic-execution",
        "partial",
        "Bounded symbolic execution over runtime bytecode: forks on a symbolic JUMPI, "
        "asks the solver for a witness, and reproduces it on the concrete EVM; constant "
        "arithmetic wraps at 256 bits, shifts/SIGNEXTEND/BYTE/ADDMOD/MULMOD/EXP fold, "
        "SHA3 of concrete memory is computed, and `evm_fuzz` diffs a vulnerable and a "
        "guarded revision with coverage-guided mutation.",
        "`blackheart.symbolic.evm`, `blackheart.evm_fuzz`; tests/test_symbolic_evm.py, "
        "tests/test_evm_fuzz.py",
        "Symbolic arithmetic is still unbounded (an overflow-dependent bug is out of "
        "scope); a path that hits a call, a symbolic memory offset, a symbolic SHA3 or "
        "a symbolic bitwise mask is reported as `unsupported`, never cleared.",
    ),
    Capability(
        "vyper-model-synthesis",
        "partial",
        "Translates a Vyper module into the same ContractSurface the Solidity "
        "interpreter consumes, so it reaches the same model and certifier.",
        "`blackheart.ingest.vyper_synth`; tests/test_vyper_synth.py",
        "Same fixed statement subset as Solidity synthesis; loops and raw calls are "
        "unmodelled, and the translation does not type-check Vyper.",
    ),
    Capability(
        "cross-target-transfer",
        "partial",
        "Records the assumptions a certificate relied on (required operations, actor "
        "count) and refuses a transfer the new target cannot satisfy; "
        "`transfer_decisions` explains each accept or refusal.",
        "`blackheart.learning.transfer`; tests/test_transfer_provenance.py",
        "Assumptions are structural, not semantic: a transfer is a seed a human still "
        "has to verify against the real contract.",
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
        "linear-arithmetic",
        "yes",
        "Proves a conjunction of linear inequalities UNSAT and tightens variable "
        "bounds; the symbolic solver uses it to prune infeasible branches.",
        "`blackheart.symbolic.linear`; tests/test_linear_solver.py",
        "Linear only: a product of two variables or a non-linear guard is not decided.",
    ),
    Capability(
        "runtime-binding",
        "partial",
        "Recompiles verified source and compares it to the deployed runtime, stripping "
        "the CBOR metadata tail; resolves EIP-1967 and EIP-1167 proxies.",
        "`blackheart.ingest.verified`; tests/test_verified_pipeline.py",
        "The recompiler is caller-supplied; a source that does not reproduce the "
        "runtime is reported, never silently treated as the deployed code.",
    ),
    Capability(
        "decompiled-surface",
        "partial",
        "Recovers a closed component's function names, selectors and parameters from "
        "decompiler text and records every body as unmodelled.",
        "`blackheart ingest.decompiled`, `blackheart verified-model --decompiled`; "
        "tests/test_decompiled_ingest.py",
        "A surface, not semantics: reachability can be asked, effects cannot.",
    ),
    Capability(
        "amm-venue-simulation",
        "partial",
        "Constant-product pricing with basis-point fees and an exact sandwich "
        "accounting of attacker profit and victim loss.",
        "`blackheart.venues.amm`; tests/test_venues_amm.py",
        "One pool, no order book, no multi-hop routing or gas.",
    ),
    Capability(
        "closed-source-components",
        "partial",
        "The decompiler recovers a closed component's function surface; its effects "
        "stay unmodelled.",
        "`blackheart.ingest.decompiled`; tests/test_decompiled_ingest.py",
        "A bug whose semantics live in the closed body is still invisible.",
    ),
    Capability(
        "economic-simulation-of-external-venues",
        "partial",
        "A constant-product AMM venue prices a trade and a sandwich; no order book.",
        "`blackheart.venues.amm`; tests/test_venues_amm.py",
        "Order-book and multi-venue profitability cannot be tested.",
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
        "No deployment-to-model path",
        "A verified deployment still had to be transcribed into a Target by hand.",
        "fixed",
        "`ingest/verified.py` attests, scans, synthesises and certifies one address, "
        "bound by the source fingerprint.",
    ),
    Diagnosis(
        "No verified-source diff",
        "Deployed code, proxies and selectors are verified read-only; verified source "
        "is fetched, but it was not recompiled and compared to the runtime bytecode.",
        "fixed",
        "`ingest/verified.py` rebuilds the source through a caller-supplied recompiler, "
        "strips the CBOR metadata tail, reports EXACT / METADATA_ONLY / MISMATCH, and "
        "resolves EIP-1967/EIP-1167 proxies.",
    ),
    Diagnosis(
        "No linear arithmetic in the solver",
        "A contradiction between two linear guards could survive as UNKNOWN, wasting "
        "the exploration budget on an infeasible branch.",
        "fixed",
        "`symbolic/linear.py` proves a linear conjunction UNSAT and tightens bounds; "
        "the solver consults it before enumerating.",
    ),
    Diagnosis(
        "Closed components are a blank wall",
        "A bug in a closed layer was invisible to every engine.",
        "partial",
        "A decompiler's function surface is now parsed into the same model, but its "
        "bodies stay unmodelled; only reachability can be asked.",
    ),
    Diagnosis(
        "No venue or ordering economics",
        "A transaction-ordering bug had no way to be priced.",
        "partial",
        "`venues/amm.py` prices a constant-product swap and a sandwich exactly; an "
        "order book and multi-venue routing are still absent.",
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
            "for a common statement subset (with bounded loop unrolling), certifies a model "
            "built from a verified deployment, binds a recompilation to the deployed runtime, "
            "recovers a closed component's surface, reasons symbolically over runtime "
            "bytecode within a bound (constant wrapping, SHA3 of concrete memory, linear "
            "pruning), prices a constant-product sandwich, and runs Foundry behind the "
            "compatibility gate when the tool is present. It still cannot compile or execute "
            "arbitrary Solidity itself, cannot model arbitrary statements or symbolic "
            "arithmetic, and cannot read the semantics of a closed body. A payable bug "
            "therefore still needs a human hypothesis and a real reproduction."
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
        "statement subset with bounded loop unrolling, bind a recompilation to deployed "
        "runtime, recover a closed component's surface, reason symbolically over bytecode "
        "within a bound, price an AMM sandwich, and run Foundry behind the gate when present. "
        "It cannot compile or run arbitrary Solidity itself, model arbitrary statements or "
        "symbolic arithmetic, or read the semantics of a closed body."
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
