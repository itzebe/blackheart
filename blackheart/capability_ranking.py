"""Where BLACKHEART stands, ranked by what actually blocks the goal.

The goal is one sentence: **from a program and a target, reach a PAYABLE,
independently reproduced finding with a runnable PoC, and never report a
non-finding.** :mod:`blackheart.capability` answers "what can it do" as a flat
matrix. This module answers the next question an operator asks -- *what do I fix
first* -- and it answers it with two numbers per capability, not an opinion:

``level``
    where the capability actually is on a six-rung ladder (:data:`LEVELS`), read
    from what a command did on real code, never from what the module claims;
``blocks``
    which other capabilities cannot reach their target until this one does.

Priority is ``len(blocks) * (target - level)``: the width of the blockage times
the distance still to climb. A capability nobody depends on ranks low even when
it is far from done, because closing it would not move the goal. The top row is
the binding constraint, and the module refuses to call the goal reachable while
any row is below its target.
"""

from __future__ import annotations

from dataclasses import dataclass

#: The six rungs. Each one is a claim about what a command *did*, not a plan.
LEVELS: dict[int, tuple[str, str]] = {
    0: ("ABSENT", "no command and no model"),
    1: ("LEAD", "a scanner or rule produces a lead; nothing is executed"),
    2: ("MODELLED", "an executable model covers a bounded subset; a witness can "
                    "be produced on a fixture, not on arbitrary third-party code"),
    3: ("EXECUTED", "the model is derived from real third-party source and runs "
                    "on it"),
    4: ("BOUND", "the execution is bound to a deployment or a control and "
                 "independently reproduced: a distinct engine re-runs it and a "
                 "guarded twin rejects the same sequence"),
    5: ("PAYABLE", "the whole chain reaches a policy-gated PAYABLE "
                   "determination with evidence and no human step"),
}


@dataclass(frozen=True)
class CapabilityRank:
    key: str
    name: str
    level: int
    target: int
    #: Keys of the capabilities this one blocks until it reaches its target.
    blocks: tuple[str, ...]
    evidence: str
    lacking: str
    next_action: str
    #: Paths that must exist for the claim to be checkable; the test asserts it.
    acceptance_paths: tuple[str, ...]
    acceptance: str

    @property
    def priority(self) -> int:
        return len(self.blocks) * (self.target - self.level)

    @property
    def open(self) -> bool:
        return self.level < self.target

    @property
    def level_name(self) -> str:
        return LEVELS[self.level][0]

    def to_dict(self) -> dict:
        return {
            "key": self.key, "name": self.name,
            "level": self.level, "level_name": self.level_name,
            "target": self.target, "priority": self.priority,
            "open": self.open, "blocks": list(self.blocks),
            "evidence": self.evidence, "lacking": self.lacking,
            "next_action": self.next_action,
            "acceptance": self.acceptance,
        }


#: Every row is a claim backed by a measurement quoted in ``evidence``. Where the
#: evidence is a live run, it names the target and the number.
RANKING: tuple[CapabilityRank, ...] = (
    CapabilityRank(
        "source-model",
        "Statement model over real third-party source",
        3, 5,
        ("cross-contract", "state-machine-search", "poc-generation",
         "control-synthesis", "autonomy", "language-breadth"),
        "whitechain-labs/bridge-contracts @ a9b7a82e (live program, read-only): "
        "`Bridge` modelled 6 of 20 operations, 18 of 20 after nine constructs "
        "(an enum member folds to its declaration index, `new bytes(n)` and an "
        "unresolvable library guard are declared inputs, a cast receiver is the "
        "variable it wraps), 58/75 reachable functions across the closure, "
        "`certify INCOMPLETE` honestly. Cream 2021 (`cream-2021-reentrancy`, a "
        "real Compound fork) now models `CToken` 26/26, `CErc20` 35/35, "
        "`CEther` 32/32 and `CCollateralCapErc20` 42/42 operations, the tree "
        "105 of 209 functions (from 76); Compound 2021 187 of 262 (from 161), "
        "`Comptroller` 41 of 44 operations (from 33), 36 unmodelled statements "
        "(from 98); "
        "`pipeline --source ... --contract CErc20` derives and runs the model "
        "and reports `INCOMPLETE` only on the external calls a single-contract "
        "step cannot move. `benchmark run --kind historical` reproduces 2 of 5 "
        "real incidents (Euler 2023, Rubixi 2016) on third-party source with 0 "
        "false positives. Seven constructs closed this round: a struct literal as "
        "a call argument (`mul_(Exp({mantissa: r}), d)`), a merged library "
        "body's own bare constant, the post-call return-data check in inline "
        "assembly (`doTransferIn`), a nested call argument typed by its "
        "callee's declared return, and two *silent wrong models* -- an "
        "inherited overload keyed by name (Cream's four `add_` beside "
        "`TokenErrorReporter.add_(...,string)`, so one body ran for all) and a "
        "tree that declares one name twice (`Exponential` in "
        "`PriceOracle/v1PriceOracle.sol` beside the real one, where the last "
        "file won) -- and two more, measured on Compound 2021: a struct value "
        "chosen at run time (`Double memory ratio = supplyTokens > 0 ? "
        "fraction(a, b) : Double({mantissa: 0})`, which sat inside "
        "`updateCompSupplyIndex` and took 9 operations down with it, now forked "
        "on the condition with the not-taken branch never executed) and a "
        "declaration scan that consumed the `;` ending each declaration, so in "
        "a run of them every second name lost its type and the overload stayed "
        "unselectable (`Exp memory numerator; Exp memory denominator; ratio = "
        "div_(numerator, denominator)`). Five shapes closed this round: a "
        "nested loop over two caller-sized arrays (each `.length` bound is "
        "unrolled to the `MAX_ARRAY` elements an array can hold, so the inner "
        "loop no longer costs `MAX_UNROLL ** 2` statements and `claimComp` "
        "models), tuple destructuring from a cast interface call "
        "(`(bool listed, uint cf) = Lens(address(x).comptroller()).markets(x)`, "
        "which the flat receiver pattern read as a *method* name), a postfix "
        "increment inside a condition (`require(nonce == nonces[s]++, ...)`, the "
        "nonce of every `delegateBySig`/`permit`, refused on a call-bearing path "
        "like `slots[nextSlot()]++` because a hoist would evaluate the index "
        "twice, which an independent reviewer caught), a *silent wrong model* -- a "
        "guarded internal call ran unconditionally because the executor applied "
        "a call's condition only to a revert-only callee, which invented state "
        "changes -- and a chained SafeMath receiver "
        "(`(x.mul(1e18)).div(y.mul(k))`), where the flat `[^()]+` pattern "
        "matched the *inner* `(1e18))` and rewrote the wrong sub-expression "
        "while losing a closing parenthesis. Measured after them: Compound 2021 "
        "`Comptroller` 44/46, `Comp` 8/9, tree 408/419 operations (97.4%) with "
        "11 unmodelled statements (from 36); Cream 2021 961/1110 operations "
        "(86.6%, 96.9% with the three delegators excluded) and `accrueInterest`, "
        "`transfer`, `transferFrom` model on every cToken. An "
        "**array-of-contracts local copied from a mapping** -- "
        "`CToken[] memory assets = accountAssets[who]`, the shape every Compound "
        "fork's `exitMarket`/`getAssetsIn` is written in -- now models: the array "
        "is bound at the model's `MAX_ARRAY` (a declared over-approximation, "
        "since the caller's list length is not in the source), the element type "
        "names the code `assets[i].f()` runs, the callgraph resolves the indexed "
        "receiver to that contract, and the ledger marks the edge `LINKED` "
        "instead of `EXTERNAL`. A value array (`uint[]`) or a struct array is "
        "still refused, because zeros would invent values. Measured after it: "
        "Compound 2021 3 unmodelled statements and 192/262 functions (from 36 and "
        "187), and the composition of a probe tree is `COMPLETE` with 0 gaps.",
        "a statement the model cannot read still blocks the function that holds "
        "it: a proxy delegator whose whole body is `delegateAndReturn()` "
        "(Cream's three delegators, 118 operations and all 55 of that tree's "
        "remaining statements, where the logic lives in the implementation the "
        "delegate address names -- a composition target that needs the storage "
        "binding, not a body to model), an `sstore`-carrying assembly block "
        "(Compound's last 3), `try/catch`, a data-dependent `while` (a binary "
        "search), and -- measured on the real Twyne Aave wrapper -- a vendored "
        "Foundry tree whose `remappings.txt` is not applied to the standard-JSON "
        "compile, so the AST is unavailable and 63 reachable items fall to the "
        "lexer. A modelled tree is a bounded over-approximation, never a proof, "
        "and `NO_VIOLATION` still names the constructs it did not read.",
        "apply the tree's own remappings to the standard-JSON compile (the "
        "largest measured blocker on real vendored Foundry trees), then resolve "
        "the proxy delegator's delegate address and compose it with the "
        "implementation's storage instead of refusing the body -- one construct "
        "per commit, each with a guarded twin and a coverage number that moves. "
        "Reaching the target needs a witness on real third-party source that a "
        "distinct engine re-runs and a guarded twin rejects (rung 4), then a "
        "policy-gated `PAYABLE` determination (rung 5): the fixture chain for "
        "both exists and is measured, and what is missing is a real target's "
        "certified witness, not another module.",
        ("tests/test_synthesize.py", "tests/test_ast_synthesis.py",
         "tests/test_model_coverage.py", "tests/test_struct_literal_argument.py",
         "tests/test_inherited_overloads.py", "tests/test_struct_ternary_local.py",
         "tests/test_nested_loops_and_tuple_calls.py", "docs/CLOSURE.md"),
        "a real tree's modelled share rises and no guarded twin fires; "
        "`blackheart closure coverage` reports the new construct MODELLED",
    ),
    CapabilityRank(
        "control-synthesis",
        "Manufacture the guarded control",
        3, 5,
        ("poc-generation", "independent-review", "autonomy"),
        "`blackheart patch` derives the missing control from a witness and "
        "proves it on the model: the target still violates, the patched copy "
        "rejects the same witness, and the patched operation still completes for "
        "the legitimate holder. Two families are derivable: an "
        "`authorization:<slot>` witness yields the missing caller guard (the "
        "guard evaluates false for the witness actor and true for the slot's "
        "holder, so an unreadable guard that reverts for everyone is not mistaken "
        "for a fix), and a `solvency:<mapping>` witness yields the missing debit "
        "of the claim before the payout. Measured: the solvency fixture's "
        "`VulnerableBank.withdraw` derives `balanceOf[msg.sender] -= amount;`, the "
        "target violates and the patched model rejects it with the claim actually "
        "debited for the caller (`PROVEN`), while the guarded twin `SafeBank` "
        "needs no patch and a token `conservation` witness stays `NOT_APPLICABLE` "
        "rather than masked. `blackheart/control.py` still supplies an upstream "
        "patched commit when one exists.",
        "the guard and debit families are derived, but the patch is a model "
        "patch: not a source diff, not bound to a deployment, so a payable claim "
        "still needs the patched twin rendered and a PoC run on both.",
        "render the derived guard/debit as a source diff the PoC can run against "
        "the target and the patched twin, and bind the controlled witness to a "
        "deployment.",
        ("blackheart/patch.py", "tests/test_patch.py", "docs/PATCH.md"),
        "a witness controlled by a derived patch on a deployed target, the patch "
        "recorded as evidence",
    ),
    CapabilityRank(
        "contract-selection",
        "Choose the contract that is actually deployed",
        2, 4,
        ("source-model", "autonomy"),
        "the recruiter's ranking scored OpenZeppelin bases at share 1.0 and the "
        "bridge at 0.3, so the pipeline's size heuristic chose the bridge; "
        "nothing in the tree said which contract the program deployed, and the "
        "ranking is recorded as information only.",
        "entry-point selection is a heuristic over source shape. The deployment "
        "manifest (Hardhat ignition, a Foundry script, a proxy admin) is not "
        "read, so the model can be spent on a base class or a library.",
        "derive the target contract from the protocol's own deployment "
        "configuration and its proxy, and record why it was chosen.",
        ("tests/test_protocol_semantics.py", "docs/INGEST.md"),
        "the whitechain ranking names the deployed bridge implementation, and "
        "a base class is never selected as the target",
    ),
    CapabilityRank(
        "toolchain-portability",
        "Install and verify every engine on a clean host",
        4, 5,
        ("state-machine-search", "poc-generation", "deployment-binding"),
        "`engines doctor` verifies every pin and exits 1 on a gap; `install.sh` "
        "installs the scanners and the Rust/Substrate and live-protocol layers; "
        "`resolve_tool` searches the install paths explicitly. Halmos builds but "
        "fails on forge-std 1.17 `deployCode`; aderyn was removed because its "
        "download URL 404s.",
        "the pins are verified on this host, not proven on a clean one: no CI "
        "job installs them and runs `engines doctor` + `tools verify` from "
        "scratch, and one engine (Halmos) is recorded UNSUPPORTED on a common "
        "harness shape.",
        "a CI job on a clean runner: install the pins, require `engines doctor` "
        "and `tools verify` at 0 missing, run one smoke scan and one smoke PoC.",
        ("tests/test_toolchain.py", "tests/test_language_scanners.py",
         "docs/SECURITY_TOOL_COMPATIBILITY.md"),
        "a green clean-host job with 0 missing engines and 0 missing tools",
    ),
    CapabilityRank(
        "independent-review",
        "An independent reviewer that is actually independent",
        3, 5,
        ("autonomy",),
        "gate 6 records `INDEPENDENT_MODEL` / `SAME_MODEL` / `UNRECORDED` and "
        "refuses a same-model `CONFIRMED`; `resolve_reviewer_model` reports "
        "`configured`, `verified` and `available` separately, so a key that is "
        "present but invalid is never read as a reviewer.",
        "no verified distinct reviewer is configured here, so the workflow falls "
        "back to a same-model review recorded honestly as SAME_MODEL, which "
        "cannot confirm. The credential is an external input.",
        "verify one distinct provider with a liveness probe, and make the "
        "mission name the missing input instead of silently degrading.",
        ("tests/test_reviewer_optional.py", "tests/test_verification_independence.py",
         "docs/MULTI_MODEL.md"),
        "a `CONFIRMED` determination whose gate-6 provenance is "
        "`INDEPENDENT_MODEL` and whose probe passed",
    ),
    CapabilityRank(
        "cross-contract",
        "Compose a protocol across contracts and proxies",
        3, 4,
        ("source-model",),
        "`ingest/protocol.py` composes several contracts with explicit links and "
        "rolls the caller back when a callee reverts; an interface-typed "
        "receiver resolves to the one concrete implementation and two "
        "candidates are ambiguous, never guessed.",
        "a receiver with two concrete implementations, `delegatecall` to a "
        "receiver the actor chooses, and proxy storage slots beyond EIP-1967 "
        "and ZeppelinOS stay unmodelled.",
        "resolve the proxy implementation in the model itself (read the slot, "
        "execute the implementation body) and record the resolution.",
        ("tests/test_protocol_semantics.py", "tests/test_token_interface.py"),
        "a proxy target is certified through its implementation with the slot "
        "read recorded as evidence",
    ),
    CapabilityRank(
        "poc-generation",
        "A Foundry PoC that runs without a human finishing it",
        4, 5,
        ("autonomy",),
        "eleven templates chosen from the recovered surface, plus the "
        "template-free `generic:token-conservation`; a real pair selects nine; "
        "DVDF `UnstoppableVault` is falsified against a patched control under "
        "the same harness and the control is clean.",
        "constructor arguments, helper deployments and proxies are inferred only "
        "for the shapes the templates know; the Aave wrapper's four-interface "
        "constructor remains a named limit and a surface that supports none is "
        "`UNMODELLED`.",
        "infer constructor arguments and helper deployments from the deployment "
        "manifest, and return INCOMPLETE (never invent) when a required "
        "argument cannot be derived.",
        ("tests/test_pocgen.py", "tests/test_foundry_backend.py",
         "tests/test_harnessgen.py", "docs/HARNESS.md"),
        "a source witness runs as a Foundry PoC on a tree the generator has "
        "never seen, and fails on the guarded twin",
    ),
    CapabilityRank(
        "deployment-binding",
        "Prove the source is the deployed runtime",
        4, 5,
        ("autonomy",),
        "`deployment bind` resolves an RPC, fetches the verified source and "
        "recompiles it. Measured on Permit2 (`Uniswap/permit2 @ a9f1e5c`, "
        "mainnet `0x000000000022D473030F116dDEE9F6B43aC78BA3`, solc 0.8.17 "
        "via-ir) from the Sourcify bundle ALONE -- no `--source`, no "
        "`--remapping` -- the recompile is byte-identical: `runtime_binding "
        "EXACT`, `equivalence EQUIVALENT`, 15/15 selectors dispatched. The "
        "engine reads `viaIR`/`metadata.bytecodeHash`/`optimizer`/`evmVersion`/"
        "`remappings` from the bundle's own compilation settings, materialises "
        "the bundle to a project so a nested import resolves, and honours "
        "`bytecode_hash = \"none\"` -- a byte-for-byte proof from the verified "
        "metadata, not a metadata-stripped approximation, with no local "
        "checkout. `FindingRecord` refuses `CONFIRMED` for an address target "
        "without a runtime-bound truth record.",
        "a byte-identical bind is not yet a PAYABLE finding -- the bound model "
        "has not reproduced a witness through the policy gate -- and a build "
        "whose compilation settings the verified bundle does not record still "
        "degrades to `METADATA_ONLY` or `STALE_SOURCE`.",
        "carry a bound runtime into a reproduced witness and the policy gate "
        "(the PAYABLE rung): the byte-identical bind is the BOUND rung, not a "
        "finding.",
        ("tests/test_deployment_binding.py", "tests/test_equivalence.py",
         "tests/test_verified_pipeline.py", "docs/CLOSURE.md"),
        "an address target reaches `CONFIRMED` only through a runtime-bound "
        "truth record, with `RECOMPILE_FAILED`/`STALE_SOURCE`/`UNKNOWN` refused",
    ),
    CapabilityRank(
        "program-intake",
        "Find a program and start work",
        4, 5,
        ("autonomy",),
        "`recruit plan --slug whitechain` -> READY with the policy sha256 "
        "recorded; `recruit run` cloned 143 files at `a9b7a82e`, excluded 9 "
        "known issues and reached a determination with no operator input beyond "
        "the slug.",
        "candidates come from a registry or an operator file; discovery of a "
        "*new* program is a separate, partial layer, and nothing here submits a "
        "report or records a payout.",
        "join `watch discover` to `recruit plan` so a newly listed program is "
        "assessed without an operator step, and keep submission manual.",
        ("tests/test_recruit.py", "tests/test_watch_discover.py",
         "docs/RECRUIT.md"),
        "a discovered program reaches a determination without an operator "
        "typing its slug",
    ),
    CapabilityRank(
        "language-breadth",
        "Depth outside Solidity",
        2, 3,
        (),
        "23 code languages scanned by a fail-closed rule pack, 11 derive a "
        "model, 2 are replay-only and 10 are leads-only; every tier is read "
        "from one registry.",
        "only Solidity is deep. Rust/Anchor, Go and Vyper are modelled at "
        "authorization/accounting level; the rest is a lead or a narrow "
        "two-account token shape.",
        "raise one language to `EXECUTED` on a real repository (Anchor account "
        "authorization is the closest), with the guarded twin clean.",
        ("tests/test_languages.py", "docs/LANGUAGES.md"),
        "a non-Solidity target reaches `REPRODUCED` on its own source",
    ),
    CapabilityRank(
        "state-machine-search",
        "Search the model for a witness",
        4, 5,
        (),
        "certifier 130/130 on the 130-pair differential corpus at depth 6; "
        "17/17 modelled historical classes at depth 4; a stochastic negative is "
        "reported as not-found-within-budget.",
        "it searches the model it is given. Its reach is the model's reach, so "
        "it is not the bottleneck and must not be optimised first.",
        "keep it bound to the model; do not raise the search budget to "
        "compensate for a model gap.",
        ("tests/test_assurance.py", "tests/test_differential_escalation.py",
         "docs/SELF_EVALUATION.md"),
        "no witness is ever claimed outside the model's reach",
    ),
    CapabilityRank(
        "autonomy",
        "One command to a determination",
        4, 5,
        (),
        "`mission`, `driver` and `autonomy` reach a determination under one "
        "authorization; a source-only witness is `POTENTIALLY PAYABLE`, never "
        "`PAYABLE`.",
        "the human still chooses the target and supplies the two external "
        "inputs (control, reviewer). The chain is honest about that; it is not "
        "free of it.",
        "nothing to build here until the rows above move: the remaining human "
        "inputs are the control and the reviewer credential.",
        ("tests/test_mission.py", "tests/test_driver.py", "tests/test_autonomy.py",
         "docs/AUTONOMY.md"),
        "a determination reached with no human step beyond authorization",
    ),
    CapabilityRank(
        "policy-gate",
        "Eligibility from the program's own policy",
        5, 5,
        (),
        "Gates A-D, six dispositions, the program's known-issue corpus "
        "mandatory before `POTENTIALLY PAYABLE`, and a duplicate check that "
        "must have searched; no score is read.",
        "",
        "nothing; keep it fail-closed.",
        ("tests/test_bounty_gate.py", "tests/test_policy_temporal.py",
         "docs/BOUNTY.md"),
        "a candidate without a verified policy snapshot stays `F_NOT_ASSESSED`",
    ),
    CapabilityRank(
        "evidence-triage",
        "Evidence, findings and the triage gate",
        5, 5,
        (),
        "findings repository, SARIF 2.1.0 round-trip with a re-applied "
        "confirmation gate, content-addressed baseline, and a triage gate that "
        "refuses `STRONGLY_SUPPORTED` as a finding.",
        "",
        "nothing; keep the gate in front of every report path.",
        ("tests/test_findings.py", "tests/test_sarif.py", "tests/test_acceptance.py",
         "docs/SARIF.md"),
        "no report renders a `STRONGLY_SUPPORTED` record as a finding",
    ),
)

_BY_KEY: dict[str, CapabilityRank] = {row.key: row for row in RANKING}


def ranked() -> list[CapabilityRank]:
    """The ranking: widest blockage times distance to climb, then distance."""
    return sorted(RANKING, key=lambda r: (-r.priority, -(r.target - r.level), r.key))


def binding_constraints() -> list[CapabilityRank]:
    """The open rows, in rank order. The first is what to fix next."""
    return [row for row in ranked() if row.open]


def can_find_payable_bug_unaided() -> bool:
    """True only when every row has reached its target.

    It is a conjunction, not a score: one capability below its target means the
    chain does not close, and no amount of strength elsewhere substitutes.
    """
    return not binding_constraints()


def as_dict() -> dict:
    constraints = binding_constraints()
    return {
        "goal": "from a program and a target to a PAYABLE, independently "
                "reproduced finding with a runnable PoC, never a non-finding",
        "can_find_payable_bug_unaided": can_find_payable_bug_unaided(),
        "ladder": [{"level": level, "name": name, "meaning": meaning}
                   for level, (name, meaning) in sorted(LEVELS.items())],
        "ranking": [row.to_dict() for row in ranked()],
        "binding_constraint": constraints[0].key if constraints else "",
    }


def render_markdown() -> str:
    rows = ranked()
    constraints = binding_constraints()
    lines = ["# The capability ranking: what to fix first", ""]
    if constraints:
        verdict = (
            f"> Can BLACKHEART find a payable bug unaided? **No.** The binding "
            f"constraint is `{constraints[0].key}` "
            f"({constraints[0].level_name} at level {constraints[0].level}, "
            f"target {constraints[0].target}), and {len(constraints)} of "
            f"{len(rows)} capabilities are below target.")
    else:
        verdict = ("> Can BLACKHEART find a payable bug unaided? **Yes.** Every "
                   "capability has reached its target.")
    lines.append(verdict)
    lines.append("")
    lines.append(
        "Priority is `blocked × distance`: the number of capabilities this one "
        "gates, times how far it still has to climb. A capability nothing "
        "depends on ranks low even when it is far from done, because closing it "
        "would not move the goal.")
    lines.append("")
    lines.append("## The ladder")
    lines.append("")
    lines.append("| level | name | what it claims |")
    lines.append("|---|---|---|")
    for level, (name, meaning) in sorted(LEVELS.items()):
        lines.append(f"| {level} | {name} | {meaning} |")
    lines.append("")
    lines.append("## Ranked")
    lines.append("")
    lines.append("| # | capability | level | target | blocks | priority |")
    lines.append("|---|---|---|---|---|---|")
    for index, row in enumerate(rows, 1):
        lines.append(
            f"| {index} | `{row.key}` — {row.name} | {row.level} "
            f"{row.level_name} | {row.target} | {len(row.blocks)} | "
            f"{row.priority} |")
    lines.append("")
    for index, row in enumerate(rows, 1):
        lines.append(f"### {index}. `{row.key}` — {row.name}")
        lines.append("")
        lines.append(f"- **Now**: level {row.level} ({row.level_name}), target "
                     f"{row.target} ({LEVELS[row.target][0]}).")
        lines.append(f"- **Evidence**: {row.evidence}")
        if row.lacking:
            lines.append(f"- **What is lacking**: {row.lacking}")
        lines.append(f"- **Next**: {row.next_action}")
        lines.append(f"- **Acceptance**: {row.acceptance} "
                     f"({', '.join(f'`{p}`' for p in row.acceptance_paths)})")
        if row.blocks:
            lines.append("- **Blocks**: " + ", ".join(f"`{b}`" for b in row.blocks))
        lines.append("")
    lines.append("## What it takes, in order")
    lines.append("")
    for index, row in enumerate(constraints, 1):
        lines.append(f"{index}. `{row.key}` to level {row.target}: {row.next_action}")
    lines.append("")
    return "\n".join(lines)
