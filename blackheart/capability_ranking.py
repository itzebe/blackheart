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
        4, 5,
        ("cross-contract", "state-machine-search", "poc-generation",
         "control-synthesis", "autonomy", "language-breadth"),
        "The bound + independently-reproduced rung (4) is measured: the "
        "pipeline on the solvency pair (`VulnerableBank` vs `SafeBank`, 0.8) "
        "returns `REPRODUCED` with `poc PASS`, `poc-control FAIL` and "
        "`INDEPENDENT_ENGINE` (producer `bounded-exhaustive`, verifier `foundry`); "
        "the model also certifies `authorization:creator` on Rubixi 2016 (real "
        "third-party source). whitechain-labs/bridge-contracts @ a9b7a82e (live "
        "program, read-only): "
        "The DAO 2016 was measured again and the earlier story was wrong: the "
        "`BUDGET_EXHAUSTED` was not the search bound. Two model defects made it "
        "unreachable -- the 0.4 fallback was called non-payable, so the contract "
        "could never be funded (`mutability` is now `payable` for a legacy "
        "fallback, measured on the fixture pair), and the beam's alphabet kept "
        "only amount-named operations, so `splitDAO` (a `_proposalID`, a "
        "`_newCurator` and an actor callback) was never tried (a `__value__` or "
        "`__reenter__` operation is now attack-shaped by construction). The beam "
        "also carries a wall clock now, so a strategy that runs under a budget "
        "respects it. The remaining blocker is named and measured: the DAO's "
        "funding mints shares through a contract creation, and the composer "
        "applies the created contract's *address*, never its constructor "
        "effects, so `totalSupply` stays 0 and `splitDAO` has nothing to debit. "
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
        "step cannot move. Three more constructs closed this round, each "
        "measured on a fixture pair: an `sstore` of a *named* state variable "
        "(`assembly { sstore(implementation.slot, next) }`, the proxy upgrade "
        "path; a literal slot and a block with a `call` still refuse), the "
        "project's own remappings when its config sits *above* the tree being "
        "compiled (a vendored `src/` under the wrapper's own "
        "`harnesses/twyne-aave-wrapper/vendor/remappings.txt`), and a "
        "*delegation slot* as a trust root -- a contract that delegates through "
        "a slot it also writes derives `authorization:<slot>`, so an unguarded "
        "proxy `upgrade()` is `CERTIFIED` critical with the guarded twin clean, "
        "while a plugin registry that never delegates through the slot it writes "
        "derives nothing. `benchmark run --kind historical` reproduces 2 of 5 "
        "real incidents (Euler 2023, Rubixi 2016) on third-party source with 0 "
        "false positives. Seven constructs closed this round: a struct literal as "
        "a call argument (`mul_(Exp({mantissa: r}), d)`), a merged library "
        "body's own bare constant, the post-call return-data check in inline "
        "assembly (`doTransferIn`), a nested call argument typed by its "
        "callee's declared return, and two *silent wrong models* -- an "
        "inherited overload keyed by name (Cream's four `add_` beside "
        "`TokenErrorReporter.add_(...,string)`, so one body ran for all) and a "
        "tree that declares one name twice (`Exponential` in "
        "`external:PriceOracle/v1PriceOracle.sol` beside the real one, where the last "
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
        "187), and the composition of a probe tree is `COMPLETE` with 0 gaps. "
        "The vendored-Foundry compile is fixed and measured: "
        "`harnesses/twyne-aave-wrapper/vendor/src` was `INCOMPLETE` with 0 "
        "artifacts (the installed 0.8.26 refused a 0.8.28 project, then the "
        "`lib/` imports could not be resolved) and is now `OK` with 66 "
        "artifacts, all carrying an AST, from 66 recovered surfaces "
        "(`AaveV3ATokenWrapper` 44 modelled of 52 operations, "
        "`CustomERC4626StataTokenUpgradeable` 25 of 30). Two root causes: "
        "`foundry.toml`'s `solc = '...'` pin was never read (it is not in the "
        "manifest table), and solc's standard JSON only saw the files under "
        "`--source`, so a vendored `src/` importing `lib/...` had no access to "
        "them. The compile now reads the whole project into the input map, keyed "
        "relative to its root with the target subtree as the entry files, and "
        "resolves the compiler from the tree's own pin first and the default "
        "binary when it satisfies the pragmas. Measured through the product "
        "surface after it -- `pipeline --source harnesses/twyne-aave-wrapper/"
        "vendor/src --contract AaveV3ATokenWrapper --compiler-ast` went from "
        "`28/46` reachable functions across 3 contracts with 63 gaps (lexer, "
        "20 modelled operations) to **165/176 across 28 contracts with 30 "
        "gaps** (AST, 132 modelled operations) -- after three more root causes: "
        "a remapping's trailing separator was dropped when its target was "
        "absolute (`.../src` + `external:utils/X.sol` became `.../srcutils/X.sol`, so "
        "every Foundry-style `prefix/=target/` import was 'unresolved'), the "
        "compile inlined a dependency under its import name *and* wrote it under "
        "its project-relative name (the same declaration twice: "
        "`DeclarationError`), and the AST/lexer choice was made on the raw "
        "modelled count, so a front with 5 more operations and 8 more reachable "
        "gaps won. The choice is now `modelled / (modelled + gaps)`, which "
        "picked the AST (43/46) over the lexer (48/59) on that tree. A proxy "
        "delegator is now composed: a body that is `delegateAndReturn()` "
        "(`implementation.delegatecall(msg.data)`) resolves its delegate by the "
        "`<X>Delegator`->`<X>Delegate` convention or the unique contract "
        "implementing its whole interface, and the forwarder runs the "
        "implementation's body against the delegator's storage -- measured on "
        "Cream 2021, the three delegators' 84 `msg.data` forwarders move from "
        "UNMODELLED to MODELLED (84 functions, 84 statements, 84 call edges; gaps "
        "1620->1368) and the guarded twin keeps its credit where the vulnerable "
        "one zeroes it. An ambiguous delegate (two implementations, no convention) "
        "stays a named gap. The DVDF Unstoppable vault -- the 0.8 vault this row "
        "used to name as `INCOMPLETE` -- now reproduces: `pipeline --source "
        "harnesses/dvdf/src --protocol` returns `REPRODUCED` on the real "
        "third-party source with the four-step witness `mint(attacker, 100) -> "
        "approve(vault, 100) -> deposit(100) -> withdraw(1 share, receiver=vault)`, "
        "after which a 1-asset deposit mints 0 shares (`erc4626:nonzero-shares`). "
        "Two fixes carried it: a call whose receiver is the *caller's own "
        "parameter* (`IFlasher(receiver).onFlashLoan`) is a bounded callback the "
        "actor chooses -- the executor already modelled it, and the ledger now "
        "agrees instead of reporting a permanent unresolved gap -- and the "
        "directed beam joined the pipeline's truncation fallback, because the "
        "250-symbol alphabet cannot enumerate depth 4 inside the 200,000-sequence "
        "budget while the beam finds the witness in 18,400 states. Measured: "
        "without the directed strategy every portfolio strategy misses it, with "
        "it the witness is found and reproduced. The DAO 2016 re-measurement "
        "named the last silent model in this row: `splitDAO` writes "
        "`p.splitData[0].newDAO = createNewDAO(_curator)`, and `createNewDAO` "
        "returns `new DAO(...)`. An internal call inside an *expression* is "
        "evaluated in the caller's frame, where only a view/pure helper "
        "resolves, so the operation read as modelled and then reverted at that "
        "step with `unknown function` -- a no-op with no gap anywhere. A call in "
        "expression position to a helper that changes state is now a gap "
        "(`_refuse_unresolvable_expression_calls`, applied after the guard fork "
        "so a guard already lowered to a bounded input is untouched), and every "
        "composed refusal keeps its reason. Measured: the DAO's single-contract "
        "model is 24 of 27 operations with three named gaps (`splitDAO` -> "
        "`createNewDAO`; `transfer`/`transferFrom` -> `isBlocked` and "
        "`transferPaidOut`, which write state), and the benchmark is unchanged "
        "at 8 of 11 vulnerable cases, 4 of 4 controls clean, 0 false positives. "
        "Re-measured on the same trees after the rule (`closure coverage`): "
        "Cream 2021 748 of 857 reachable functions (87.3%), Compound 2021 331 of "
        "341 (97.1%, `Comptroller` 54 of 59), Cream `CToken` 32/32, `CEther` "
        "9/9, `CErc20` 5/9 and `CCollateralCapErc20` 19/23. The four Cream gaps "
        "were `redeem`, `redeemUnderlying`, `borrow` and `_addReserves`, each "
        "`require(redeemInternal(...) == 0, ...)`: a state-changing helper inside "
        "a `require`, which the executor cannot evaluate. Two more rounds closed "
        "them: an internal call in expression position now executes when the "
        "helper's own statements are modelled and its return is computable "
        "(`newChild = createChild(...)` no longer refuses the caller), and a "
        "factory's product is a symbolic address of the declared return type "
        "(`createNewDAO` returns `__new__DAO`, and a call on it runs the child's "
        "own code in the composition), so the DAO's `splitDAO` models -- 27/27 "
        "operations, 0 gaps, where it used to be a named gap. Measured after "
        "them: Cream `CErc20` 9/9, `CCollateralCapErc20` 23/23, the tree 748 -> "
        "776 of 857 reachable functions (90.5%); Compound 331 -> 335 of 341 "
        "(98.2%, `Comptroller` 54 -> 56 of 59). The benchmark is unchanged at 8 "
        "of 11 with 0 false positives, because the three misses are now named "
        "edges rather than parse gaps: Cream's 16 begin at an external "
        "`initialize` on the `CErc20Delegate` path, a contract the composition "
        "does not carry, and Compound's 6 at `claimComp`'s two caller-sized "
        "arrays. The DAO's last edge is closed too: a low-level call to an "
        "address the actor *stored* (`proposals[_id].recipient`, written by "
        "`newProposal` from its parameter) is a bounded re-entry the executor "
        "resolves against the live state, so the composed model is complete "
        "(50 of 50 reachable functions, 0 gaps) and an exhaustive depth-4 "
        "certificate over 19.6e9 sequences is CLEAN -- while a literal "
        "recipient stays a payment, never a callback. Two model rules closed "
        "this round, both Solidity's and neither a guess: an element of an array "
        "that carries a length and was never written is a zeroed struct (so a "
        "field of it reads 0; an index at or past the length stays Solidity's "
        "out-of-bounds revert), and one `if` is one decision -- the parser stamps "
        "a block's condition on every statement of its body, and re-reading it "
        "per statement dropped the rest of a block whose own first write "
        "falsified its guard. The DAO exposed both: `splitDAO` writes "
        "`p.splitData[0].newDAO` and then skipped `splitBalance`/`rewardToken`/"
        "`totalSupply`, leaving the split's divisor at zero. Measured after them: "
        "`splitDAO` runs to completion in the model (the split's `newDAO`, `total` "
        "and `balance` all land) and the DAO case is now a pure search-budget "
        "negative, not a model gap -- 200,000 sequences truncate at depth 4, and "
        "2,000,000 sequences at depth 5 (600 s) still truncate without a witness. "
        "Three numeric and cross-contract classes closed this round, each with "
        "a vulnerable/guarded pair whose guarded twin stays clean. A *signed* "
        "integer model: the executor's arithmetic was unsigned-only, so a "
        "truncating `int256` division (`-7 / 2` rounding toward zero, not down) "
        "was invisible to the exact-rational differential; the model carries "
        "`signed` (set only when every integer in the contract is signed, "
        "because a mixed uint/int domain would invent a range), wraps at "
        "`INT_MIN`/`INT_MAX`, and sweeps both-sign edges, so the vulnerable twin "
        "reports a witness and the twin that rounds toward negative infinity "
        "stays clean (`tests/fixtures/math_signed`). A *solver-shaped* "
        "invariant: an iterative `k = k + 1` loop that converges on a fixed "
        "point now derives a claim the exact-rational reference can falsify, "
        "instead of reading as an unmodelled loop (`tests/fixtures/math_solver`). "
        "And a **delegation slot resolved by its calldata**: a proxy stores its "
        "implementation as an `address`, so the slot's *name* named nothing and "
        "every proxy's delegatecall stayed an unresolved external edge -- which "
        "made the guarded proxy permanently `INCOMPLETE`. The calldata does name "
        "the target (`abi.encodeCall(Logic.setValue, ...)`, or "
        "`encodeWithSignature` on the AST front), and exactly one in-tree "
        "contract exposing it resolves; two candidates stay a named gap. "
        "Measured on `tests/fixtures/proxy_trust`: the unguarded proxy is "
        "`REPRODUCED` on `authorization:implementation` with coverage `COMPLETE`, "
        "and the guarded twin -- one method different -- is `NO_VIOLATION` with "
        "`COMPLETE` coverage where it was `INCOMPLETE` on the delegatecall. The "
        "wide-alphabet search is bounded by *work* now, not by sequence count: a "
        "200-contract tree ran more than ten minutes with no output because "
        "200,000 sequences each apply a step per symbol; the budget is scaled by "
        "the alphabet (15,625 sequences at 256 symbols), the composition names "
        "the contracts its root cap left out, and a bounded run returns "
        "`INCOMPLETE` in 11 s naming both bounds. The Vyper front end was the "
        "weakest front, and a live Curve tree measured it: 144 unmodelled "
        "statements across 6 constructs -- 112 of them unclassified `other` -- "
        "became 77 across 12 named constructs with none unclassified, after "
        "three defects were fixed (`range(a, bound=N)` kept its keyword, so "
        "every bounded pool loop was a phantom gap; Vyper's built-in constants "
        "were unresolved identifiers, so `require(x != ZERO_ADDRESS)` was "
        "unreadable; module constants resolved in one pass and integer-only, so "
        "`MAX_ALL_COINS = MAX_COINS + 1` and `FEE_DENOMINATOR = 10 ** 10` were "
        "dropped). And a Vyper `immutable` was read as zero -- `N_COINS = 0` "
        "makes `assert N_COINS > 0` false for every actor, so the function "
        "behind it was unreachable: a clean verdict over a path that never ran. "
        "A quantity or a word immutable is now a declared input "
        "(`__deploy__N_COINS` in the alphabet), a pointer or an authority slot "
        "stays the unseeded third party, and an immutable array is a named gap "
        "instead of an empty array that skips its loop "
        "(`tests/fixtures/vyper_immutable`; the counterfactual without the "
        "input is not reached at all). Measured after: 205 of 261 functions "
        "modelled on the Curve tree, with `exchange_underlying` a named gap "
        "rather than a model over an empty immutable array.",
        "the bound + independently-reproduced rung (4) is measured on a "
        "self-contained real 0.8 pair (the solvency pair: `poc PASS`, "
        "`poc-control FAIL`, `INDEPENDENT_ENGINE`). The model no longer needs a "
        "hand-picked contract: `verified-model` asks the deployment's own "
        "dispatch table which component to model (`_choose_contract`, the same "
        "selection `select-contract` prints), scores each candidate on its "
        "inherited table, canonicalises a source signature before hashing it, "
        "and records the fallback with its reason when the table selects "
        "nothing -- so the chain from an address to a certified model has no "
        "human step in it. A famous deployed 0.4/0.5 "
        "protocol end-to-end needs legacy PoC pragma support. The model itself "
        "now reaches real third-party source: `benchmark run` reproduces 8 of 11 "
        "vulnerable cases (historical 2 of 5 -- Euler 2023 and Rubixi 2016 -- "
        "training 6 of 6), 4 of 4 controls clean, 0 false positives; DVDF "
        "Unstoppable moved `UNMODELLED` -> `HIT` and Compound moved "
        "`UNMODELLED` -> `BUDGET_EXHAUSTED` (its model is complete and the "
        "search budget is the wall; its pinned source is correct anyway, so the "
        "2021 incident is not a source bug). What the rung still lacks is not "
        "the model: **a historical exploit's vulnerable source cannot be bound "
        "to its patched runtime** -- `deployment bind` on today's address "
        "returns `STALE_SOURCE` -- so a `PAYABLE` determination needs a *live, "
        "currently vulnerable, authorized* deployment with verified source and "
        "a published policy, which is a research input rather than an engine. "
        "named next step. A statement "
        "the model cannot read still blocks the function that holds it: an "
        "`sstore`-carrying assembly block, `try/catch`, a data-dependent `while`. "
        "The DAO is the only remaining miss "
        "that is a genuine source bug, and it is no longer a model gap: the split "
        "executes end to end (27/27 operations, the struct-array element and the "
        "block condition both closed, its child, its clock, its constructor's "
        "deployment state and the stored recipient all modelled), and what is "
        "left is the search -- the bounded-exhaustive alphabet cannot enumerate "
        "the propose -> vote -> split chain inside 200,000 sequences at depth 4, "
        "and 2,000,000 at depth 5 truncates too, so the honest verdict stays "
        "\"not found within budget\", never \"clean\". Cream "
        "and Compound are not source bugs at the pinned "
        "commits (verified): Cream's `borrowFresh` records `accountBorrows` and "
        "`totalBorrows` before `doTransferOut` and `borrowInternal` is "
        "`nonReentrant`, so an ERC777 callback cannot re-enter before the debt is "
        "recorded; Compound's `grantCompInternal` checks "
        "`amount <= comp.balanceOf(this)` and `Comp.transfer` reverts on "
        "insufficient balance, and `distributeSupplierComp` advances "
        "`compSupplierIndex` before crediting, so the 2021 incident was a "
        "deployed-state (`compAccrued` migration) bug. Both are recorded in "
        "`benchmarks/historical/manifest.json`.",
        "two moves, in order. (a) Recall: the one historical miss that is a "
        "genuine source bug is the DAO. The creation, the clock, the "
        "actor-chosen recipient and the constructor's deployment state are all "
        "closed (`createNewDAO` returns a symbolic child of its declared type, "
        "`__block_timestamp__` is offered to the operations whose guard compares "
        "it, a stored recipient resolves as a bounded callback, and a constructor "
        "literal is seeded while a value parameter is an input the search "
        "chooses), so `createTokenProxy`, `newProposal`, `vote` and the sanity "
        "guard of `splitDAO` all pass. Both model defects the case exposed are "
        "closed -- a grown struct-array element reads as a zeroed struct, and a "
        "block's `if` is evaluated once instead of per statement -- so `splitDAO` "
        "runs to completion. What is left is not a rule but a planner: the "
        "alphabet enumerates propose -> vote -> split too slowly (200,000 "
        "sequences truncate at depth 4, 2,000,000 at depth 5), so the next move "
        "is a directed search that orders a proposal's lifecycle instead of "
        "enumerating it -- `blackheart/discovery/planner.py` now is one "
        "(`blackheart solve`, `pipeline --plan`), measured on a five-step gated "
        "fixture the forward search cannot reach at depth 4 over 20 000 states, "
        "and the DAO itself still does not plan: the two deployment-state gaps "
        "are closed, and the wall is one operation earlier -- the actor's "
        "balance in the target's own ledger (`onlyTokenholders`, so "
        "`newProposal: step 0 reverts`), which is a precondition the attacker "
        "buys, not a constructor value (named in `docs/MODEL_GAPS.md`), so the "
        "bound is not the wall. "
        "The **symbolic bridge is no longer conservation-only**: `assure bmc "
        "--source` expresses five families -- `conservation`, `authorization`, "
        "`cap`, `ether:solvency` and a composed "
        "`<c>:solvency:<mapping>-<token>` -- and namespaces a composed target's "
        "state per contract (`Bank.balanceOf[...]`) instead of merging two "
        "contracts' operands into one flat dict. Measured: "
        "`tests/fixtures/privileged_config` (an unguarded `setFeeUnsafe` beside a "
        "guarded `setFee`) is `SAT VulnerableConfig:authorization:feeBps` at "
        "**depth 1 in under 0.1 s**, where the old bridge could not express the "
        "family and a dead-guard subtree could spend a 200 000-path budget (a "
        "guard-failed branch is no longer re-explored when its negation is "
        "implied by the parent's constraints); the 13-step `DeepMint` "
        "conservation break still solves and replays, now in **0.8 s**; a "
        "relation no modelled operation writes is proved without any search; and "
        "a path the symbolic layer cannot apply is `TRUNCATED`, never the "
        "`UNSAT` it used to report. The bridge now **follows calls**: a composed "
        "*solvency* relation is expressible, because an inlined callee's guards "
        "and effects are placed at the call site with its parameters bound and "
        "its `msg.sender` the caller (`tests/fixtures/solvency` reaches "
        "`UNKNOWN` inside the minimal cone and `TRUNCATED` on the full ladder, "
        "naming the path budget), and `unique-binding` / `role-authorization` "
        "(two-level tables) are bridged as **goal sets**, one cell violation at "
        "a time. Finding them took a replay, not a verdict: the bridge answered "
        "`UNSAT` over a fixture's own bug because of four silent wrong models "
        "(a two-level key that was never concretised, `return` read as "
        "unmodelled, an inlined operation writing an unprefixed `balanceOf`, and "
        "an inlined `address(this)` credited to a phantom key), and `--smt` "
        "refused every `Index`, i.e. every read in contract code. That round "
        "priced the alphabet, which is what this round works on: the bridge now "
        "slices it to the behaviour that can move the goal (47 -> 15 symbols on "
        "the composed fixture's solvency cone, 58 -> 29 on its conservation "
        "cone), gives each shallow depth the relation's own share so a pass that "
        "fits is *exhaustive* instead of truncated one depth too late, and can "
        "be handed an **order** (`execute(script=...)`, `assure bmc --plan`) "
        "from the planner or the bounded certifier, which turns "
        "`branches ** depth` into `variants ** depth` over one operation per "
        "step. Its `UNSAT` is no longer taken on trust: the bounded certifier "
        "re-enumerates the relation to the same depth and a break it replays "
        "**withdraws** the claim (`bound[\"cross_check\"]` says `agreed`, "
        "`contradicted` or `budget`). What the round did not buy is the depth-4 "
        "window of `tests/fixtures/solvency`: sliced to ~18 branches it is still "
        "~2.2M sequences, past the 200 000-path budget, so that target's answer "
        "stays `TRUNCATED` -- now with the window named instead of the cone. The "
        "order was tried too: the certifier's own witness "
        "(`approve -> deposit -> withdraw`) is handed to the solver as a script "
        "and the bridge answers `UNKNOWN` over it, with z3 as well as with the "
        "builtin interval domain, so the remaining wall on that fixture is the "
        "*decider* on a three-step token flow and not the alphabet -- the next "
        "move is the model (the inlined transfer's debit is not visible to the "
        "relation), recorded on `bound[\"scripted\"]`, not a bigger budget. The "
        "bridge's job remains the deep gated path (`tests/test_bmc.py` solves 13 "
        "steps at depth 13 and is `UNSAT` at depth 6, which is a bounded claim); "
        "the short ordered lifecycle is the certifier's. "

        "Cream and "
        "Compound are "
        "not source bugs "
        "(verified, recorded in the manifest). "
        "(b) The rung itself: run `mission --source ... --deployment "
        "binding.json --poc --review --policy program.json --known-issues "
        "PROGRAM --dedupe` against a live in-scope program whose deployment is "
        "currently vulnerable and whose source is verified, because the "
        "historical corpus cannot supply that by construction (its addresses "
        "are patched). The command does the rest and stops at the gate's own "
        "determination.",
        ("tests/test_synthesize.py", "tests/test_ast_synthesis.py",
         "tests/test_model_coverage.py", "tests/test_model_failclosed.py",
         "tests/test_struct_literal_argument.py",
         "tests/test_inherited_overloads.py", "tests/test_struct_ternary_local.py",
         "tests/test_struct_array_state_element.py",
         "tests/test_nested_loops_and_tuple_calls.py",
         "tests/test_delegator_composition.py", "tests/test_poc_live.py",
         "tests/test_math_numeric_classes.py", "tests/test_proxy_trust_root.py",
         "tests/test_protocol_termination.py", "docs/CLOSURE.md",
         "docs/MATH.md"),
        "a real tree's modelled share rises and no guarded twin fires; "
        "`blackheart closure coverage` reports the new construct MODELLED",
    ),
    CapabilityRank(
        "control-synthesis",
        "Manufacture the guarded control",
        4, 5,
        ("poc-generation", "independent-review", "autonomy"),
        "`blackheart patch` derives the missing guard from an "
        "`authorization:<slot>` witness and proves it on the model: the target "
        "still violates, the patched copy rejects the same witness, the guard "
        "evaluates false for the witness actor and true for the slot's holder, "
        "and the patched operation still completes for that holder (an "
        "unreadable guard reverts for everyone and looks identical to a fix, so "
        "the grammar and satisfiability are checked, not assumed). Measured: "
        "`PROVEN` on a real tree through the CLI. The solvency family is "
        "derivable too: the payout that never reduces the claim it pays is "
        "patched with `<liability>[msg.sender] = 0`, inserted in front of the "
        "operation's first external call, and `PROVEN` on "
        "`tests/fixtures/solvency` (`VulnerableBank.withdraw`, the composed "
        "`VulnerableBank:solvency:balanceOf-SolvencyToken` witness) through the "
        "CLI. `blackheart/control.py` still supplies an upstream patched commit "
        "when one exists. The patch is now **rendered into the target's own "
        "source** (`patch --write-control DIR`): the model's own condition "
        "(`require(msg.sender == owner, ...)` or `<liability>[msg.sender] = 0`) "
        "is inserted at the top of the operation's body -- found by brace "
        "matching that skips strings and comments, with the surface's "
        "declaration line choosing the overload -- every declaration in the copy "
        "is suffixed `Control` so it can deploy beside the target (a name inside "
        "a string literal refuses the rename rather than guessing), and the "
        "whole tree is written with only that file changed. Measured end to "
        "end on `tests/fixtures/solvency`: `patch` is `PROVEN`, the control tree "
        "carries `balanceOf[msg.sender] = 0;` at "
        "`tests/fixtures/solvency/Solvency.sol:55` inside "
        "`VulnerableBankControl.withdraw`, and `pipeline --source "
        "tests/fixtures/solvency --control-source <tree> --control-contract "
        "VulnerableBankControl --poc` renders and runs both tests: `poc PASS` "
        "and `poc-control FAIL` (the guarded control rejected the witness). The "
        "control is derived, not supplied. The chain now closes in **one "
        "command**: `pipeline --source tests/fixtures/solvency --contract "
        "VulnerableBank --patch --derive-control --no-auto-control --poc` "
        "derives the patch, renders it into a control tree, discovers it as the "
        "control (`control DERIVED`), and runs both tests -- `poc PASS` and "
        "`poc-control FAIL` -- with no tree supplied by hand. A real twin in the "
        "tree still wins: `--derive-control` reports `SKIPPED` and names it, "
        "because a second implementation is stronger evidence than a patched "
        "copy. Measured on the real Rubixi 2016 source (`benchmarks/historical/"
        "vendor/rubixi-2016-constructor`): `pipeline --source ... --patch "
        "--derive-control --poc --in-scope --authorized` derives the patch "
        "(`PROVEN`), renders the control, runs both tests (`poc PASS`, "
        "`poc-control FAIL`), and the verifier records `INDEPENDENTLY_VERIFIED` "
        "with `INDEPENDENT_ENGINE` -- the Foundry PoC is a distinct family from "
        "the declarative model. The distinct engine is now required, not "
        "optional: a model-only run (`--no-poc`) stays `REPRODUCED` even when "
        "the asset is declared in scope.",
        "a conservation violation implies no missing write and stays "
        "`NOT_APPLICABLE`; the debit is a zeroing write, so a defect that needs "
        "a partial debit is not expressed; and the derived control has been "
        "executed on the fixture and on a real historical source, not on a "
        "deployed target whose twin a verifier could price. Level 5 (`PAYABLE`) "
        "needs that deployed target and a policy-gated determination.",
        "run the derived control against a deployed target on a fork and carry "
        "the independently verified witness (derived control, distinct Foundry "
        "engine, `INDEPENDENTLY_VERIFIED`) to `bounty gate`; the source chain is "
        "measured end to end, so the remaining step is the deployment binding "
        "and the policy-gated determination.",
        ("tests/test_patch.py", "tests/test_poc_control_run.py", "docs/PATCH.md"),
        "a derived patch controls a real source tree's witness and a distinct "
        "engine re-runs it (`INDEPENDENT_ENGINE`), recorded as evidence",
    ),
    CapabilityRank(
        "contract-selection",
        "Choose the contract that is actually deployed",
        4, 5,
        ("source-model", "autonomy"),
        "The bound rung (4) is measured on the deployment's own dispatch table: "
        "`select-contract --runtime FILE` (or `--chain/--address`, read-only) "
        "extracts the 4-byte selectors the runtime actually dispatches on, "
        "derives each candidate's selectors from its declared public/external "
        "signatures, and picks the contract whose declarations cover the table "
        "-- `MATCH` only when one candidate covers all of it, `AMBIGUOUS` when "
        "two cover it equally (two identical implementations are a real "
        "ambiguity, never a coin flip), `NO_MATCH` with the missing selectors "
        "named, `NO_DISPATCH` for a proxy (with its implementation named, then "
        "resolved through a second read), `BLOCKED` with no runtime and "
        "`NO_SOURCE` for a tree with no contract. Coverage is evidence, not a "
        "score: a base class covers the table only if the child adds nothing "
        "external, and precision breaks the tie when it does. Two rules make it "
        "answerable on real source: a candidate is scored on its *inherited* "
        "dispatch table (the synthesiser's own `_resolve_inheritance` merge), "
        "because a deployed child dispatches every inherited selector and "
        "scoring it on its own declarations alone would hand the answer to a "
        "base class that is not deployed; and a signature read from source is "
        "canonicalised before it is hashed (`deposit(uint)` hashes as "
        "`deposit(uint256)`), without which a contract written the common way "
        "could never match its own table; and a public state variable's "
        "generated getter (`total()`, `balanceOf(address)`, `holders(uint256)`) "
        "is credited to that variable, because it is dispatched exactly as a "
        "function is and a function-only count missed on nearly every real "
        "contract -- the reason names each getter it credited. Beneath it, "
        "`ingest/deployment_config.py` still reads the tree's own deployment "
        "configuration -- a Foundry `broadcast/**/run-latest.json` (what actually "
        "ran, CREATEs only), a Foundry script's `new X(...)`/`deployCode`/"
        "`deploy(type(X))`, a Hardhat ignition `m.contract('X')`, a deploy "
        "script's `getContractFactory('X')` and a `deployments/` directory -- "
        "with the file and line it read, and `recruit.choose_contract` ranks a "
        "configured deployment above model fit and sweep priority (measured on "
        "the fixture: deployed `Bridge` outranks undeclared, fully modelled "
        "`ERC20Base`).",
        "the dispatch table is a PUSH4 heuristic over runtime bytecode, so a "
        "contract whose selectors are computed (a fallback-only router, a "
        "diamond facet table) is `NO_DISPATCH` rather than matched, and the "
        "selection is still not a deployment binding: it names the component, "
        "and `deployment bind` must prove the tree is that runtime. The "
        "selection now feeds the model (`ingest/verified.py::_choose_contract`), "
        "so `verified-model CHAIN ADDRESS --runtime FILE` models the component "
        "the deployment dispatches instead of the widest surface, and records "
        "the fallback when the table selects nothing -- but it has not yet been "
        "run against a live program's own in-scope address with a policy.",
        "run `select-contract --chain/--address` on a real program's in-scope "
        "address, then feed the chosen component straight into `deployment bind` "
        "and `pipeline --source --contract`, so one command goes from an address "
        "to a certified model with no hand-picked contract.",
        ("tests/test_deployment_config.py", "tests/test_recruit.py",
         "tests/test_select_contract.py"),
        "the deployed dispatch table selects one contract, an ambiguity is "
        "reported as one, a proxy names its implementation, and a base class is "
        "never selected as the target",
    ),
    CapabilityRank(
        "toolchain-portability",
        "Install and verify every engine on a clean host",
        4, 5,
        ("state-machine-search", "poc-generation", "deployment-binding"),
        "`engines doctor` verifies every pin and exits 1 on a gap; `install.sh` "
        "installs the scanners and the Rust/Substrate and live-protocol layers; "
        "`resolve_tool` searches the install paths explicitly. The `toolchain-install` "
        "CI job proves it on a clean runner: `./install.sh`, then `engines doctor` "
        "and `tools verify` must both report 0 missing (green). A release download "
        "is retried three times and one failed tool no longer aborts the rest, "
        "because a lost TLS handshake used to cost every tool after it. Halmos "
        "builds but fails on forge-std 1.17 `deployCode`; aderyn was removed "
        "because its download URL 404s.",
        "the clean-host job proves install-and-verify, not that every engine runs "
        "on real target code: one engine (Halmos) is recorded UNSUPPORTED on a "
        "common harness shape, and a release host that stays down past the retry "
        "budget still fails the job (correctly -- it is a real gap, not a flake).",
        "one smoke scan and one smoke PoC in the same clean-host job, so a tool "
        "that installs but cannot run is caught there rather than on a target.",
        ("tests/test_toolchain.py", "tests/test_language_scanners.py",
         "docs/SECURITY_TOOL_COMPATIBILITY.md"),
        "a green clean-host job with 0 missing engines and 0 missing tools",
    ),
    CapabilityRank(
        "independent-review",
        "An independent reviewer that is actually independent",
        4, 5,
        ("autonomy",),
        "gate 6 records `INDEPENDENT_MODEL` / `SAME_MODEL` / `UNRECORDED` and "
        "refuses a same-model `CONFIRMED`; `resolve_reviewer_model` reports "
        "`configured`, `verified` and `available` separately, so a key that is "
        "present but invalid is never read as a reviewer.",
        "A distinct, verified reviewer is now measured: `models reviewer` "
        "resolves `groq`/`openai-gpt-oss-120b` as `configured`, `verified` (a "
        "live liveness probe) and `available`, with `INDEPENDENT_MODEL` and a "
        "primary of `gemini` -- so the reviewer is a different provider, not a "
        "different key for the same weights. On real material the model reviewed "
        "and answered: the first mission run was `REJECT`, and the reason named "
        "the missing input exactly (`no guarded twin was executed, so the "
        "sequence is not shown to be specific to the target`); after the control "
        "was derived from the proven patch, the same reviewer answered "
        "`VERDICT: CONFIRM` citing the `GUARDED CONTROL RUN: FAIL` line, and the "
        "record carries `status=INDEPENDENT`, `provider=groq`, "
        "`independence=INDEPENDENT_MODEL`, `evidence_id` of the stored review. "
        "The mission names the missing input rather than degrading silently, and "
        "a same-model review still cannot confirm. The primary provider was "
        "itself broken and is now fixed: the registry pinned two Gemini ids "
        "Google has retired (`gemini-3.6-flash`, `gemini-3.8-flash`), so a "
        "healthy key probed as `HTTP 404` and the reviewer read as absent. The "
        "pins are now live ids (`gemini-3.5-flash`, with "
        "`gemini-3.5-flash-lite` and the rolling `gemini-flash-lite-latest` as "
        "fallbacks), re-probed on 2026-12-15; the credential now answers, and the "
        "remaining refusal is the free tier's `HTTP 429` quota, which is an "
        "external limit and is reported as one. Level 5 is not reached: the "
        "review is bound to the finding but the finding is not payable, because "
        "no live deployment was bound (the fixture is local source).",
        "bind the confirmed review to a **payable** determination: a real "
        "target's witness, its deployment truth and the program's policy, with "
        "the same reviewer answering CONFIRM on the control run. The reviewer "
        "half is measured; the deployment half is an external input.",
        ("tests/test_reviewer_optional.py", "tests/test_verification_independence.py",
         "tests/test_mission.py", "docs/MULTI_MODEL.md"),
        "a `CONFIRMED` determination whose gate-6 provenance is "
        "`INDEPENDENT_MODEL` and whose probe passed, and a `PAYABLE` gate "
        "determination carrying the same review",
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
        "the same harness and the control is clean. The source renderer covers "
        "six invariant families, including `round-trip:share-issuance`, and the "
        "single-contract path renders an explicitly supplied twin as "
        "`test_control_rejects`, so the ERC4626 inflation class runs on forge "
        "with the twin rejecting the same witness.",
        "constructor arguments, helper deployments and proxies are inferred only "
        "for the shapes the templates know; the Aave wrapper's four-interface "
        "constructor remains a named limit and a surface that supports none is "
        "`UNMODELLED`.",
        "infer constructor arguments and helper deployments from the deployment "
        "manifest, and return INCOMPLETE (never invent) when a required "
        "argument cannot be derived.",
        ("tests/test_pocgen.py", "tests/test_poc_live.py",
         "tests/test_foundry_backend.py", "tests/test_harnessgen.py",
         "docs/HARNESS.md"),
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
        "checkout. When the bundle records no `compilerSettings`, the bind "
        "searches a bounded matrix over the settings that change bytecode "
        "(`via_ir` x `metadata.bytecodeHash` x optimizer/runs) for a "
        "byte-identical recompile -- measured: a settings-stripped Permit2 "
        "bundle still binds `EXACT` (inferred `via_ir=true`, `bytecodeHash=none`, "
        "runs=1000000) -- so a bundle that recorded none no longer degrades to "
        "`STALE_SOURCE`. `FindingRecord` refuses `CONFIRMED` for an address "
        "target without a runtime-bound truth record. The BOUND->PAYABLE chain is "
        "proven by test: a real source-model witness (status `REPRODUCED`, not a "
        "stubbed witness) plus a bound deployment record plus an independent-model "
        "review reaches `PAYABLE` / `A_SUBMISSION_READY` "
        "(`tests/test_mission.py::test_a_real_source_witness_bound_and_reviewed_"
        "reaches_payable`). The fix: `_reproduction_status` treats an "
        "evidence-gated `CONFIRMED` record as reproduced -- a source run is "
        "`REPRODUCED`, not `VERIFIED`, so `result.confirmed` was False even after "
        "the record was confirmed and the gate never reached PAYABLE.",
        "the chain to PAYABLE is proven on a fixture with a supplied bound record "
        "and an injected reviewer; a real payout still needs a real in-scope "
        "target -- a byte-identical bind to a live address, a certified witness "
        "from its source, and a distinct verified reviewer -- which is the "
        "research mission, not a wiring gap.",
        "run the proven chain on a real target: `deployment bind` a live address "
        "byte-identically, model its source, find a witness, `mission --review` "
        "with a distinct provider, gate.",
        ("tests/test_deployment_binding.py", "tests/test_equivalence.py",
         "tests/test_verified_pipeline.py", "tests/test_mission.py",
         "docs/CLOSURE.md"),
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
        3, 3,
        (),
        "EXECUTED (3) is measured on a real repository: the real Squads V4 Anchor "
        "program (`Squads-Protocol/v4`, `programs/squads_multisig_program`, "
        "fetched read-only) detects as Rust, `derive_model_target` builds an "
        "`anchor` model of 35 operations with `authorization`/`unbound-account`/"
        "`cpi-program-id` invariants in 0.3s, and `hunt --source <program> "
        "--stages search,certify "
        "--depth 2` runs the certifier on that model to 3 certified "
        "`authorization` counterexamples (`CERTIFIED LEAD`). Move, Cairo and Tact "
        "are first-class ledger languages on the same `derive_model_target` path "
        "(`hunt --source` reproduces `supply-authorization` on each guarded-twin "
        "pair) and `depth-scan` reports them `DEEP`. The registry reports 34 "
        "languages (13 EXECUTABLE, 13 leads-only, 8 infra); 24 code languages are "
        "scanned by a fail-closed rule pack and every tier is read from one "
        "registry. The 3 Anchor witnesses are model-level leads (e.g. the "
        "config-authority rent collector -- a centralization note), never "
        "findings: a witness is a claim about the model.",
        "",
        "carry a real non-Solidity target past EXECUTED to a REPRODUCED witness "
        "with a clean guarded twin (the level-4 bar), and add a committed "
        "real-source fixture so the measurement re-runs without a network clone.",
        ("tests/test_languages.py", "tests/test_anchor_target.py",
         "docs/LANGUAGES.md"),
        "a real third-party non-Solidity tree derives an executable model and "
        "the certifier runs on it to a bounded verdict (EXECUTED), never an "
        "empty clean",
    ),
    CapabilityRank(
        "state-machine-search",
        "Search the model for a witness",
        4, 5,
        (),
        "certifier 130/130 on the 130-pair differential corpus at depth 6; "
        "17/17 modelled historical classes at depth 4; a stochastic negative is "
        "reported as not-found-within-budget. Two financial-model pairs added: "
        "`valuation-inconsistency` (one asset valued two ways) and "
        "`mechanism-feedback` (a liquidation that trades in the pool pricing "
        "the collateral) both break under the certifier at depth 3 and under "
        "random search, with the guarded twins clean and no market move in "
        "either.",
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
        "`mission`, `driver`, `autonomy` and `recruit` reach a determination "
        "under one authorization. End to end on a supplied fixture plus a real "
        "local deployment the machinery reaches `PAYABLE` (2026-12-27): "
        "`RecipientBank` gets a profit-bearing witness (the value engine prices "
        "attacker profit 3 / victim loss 3), a local anvil deployment binds "
        "`METADATA_ONLY` (`source_bound`), the verified reviewer (groq "
        "`openai/gpt-oss-120b`, `INDEPENDENT_MODEL`) answers `CONFIRM`, and the "
        "gate returns `PAYABLE` / `A_SUBMISSION_READY` with no blockers -- PoC "
        "`PASS` + guarded control `FAIL`. On a REAL program, `recruit run --slug "
        "plyra` ran unattended (read the program's own official immunefi policy, "
        "sha256-recorded; cloned the 35-file in-scope repository read-only; built "
        "the corpus; screened 5 contracts) and reached a determination "
        "(`UNRESOLVED`, `INCOMPLETE MODEL COVERAGE`, 81 gaps) with no human step "
        "beyond naming the program / authorizing. A REJECT or an `UNRESOLVED` "
        "never upgrades the record.",
        "the machinery now reaches `PAYABLE` on a supplied fixture plus a local "
        "deployment (witness strength and deployment are closed) and a "
        "determination unattended on a real program (`recruit` -> `UNRESOLVED`). "
        "The remaining reason it is not the `PAYABLE` rung is that a REAL target's "
        "unattended determination is `UNRESOLVED` because model coverage on real "
        "code is incomplete (81 gaps on Plyra) -- that is the `source-model` gap, "
        "not the autonomy machinery.",
        "close `source-model` so a real target's coverage is complete enough to "
        "certify a witness; the autonomy machinery already reaches `PAYABLE` on a "
        "supplied fixture plus deployment and a determination unattended on a real "
        "program -- never upgrade a `REJECT` or an `UNRESOLVED`.",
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
    CapabilityRank(
        "web-depth",
        "Web application probing, scanning and finding records",
        4, 5,
        (),
        "The bound rung (4) is measured on a vulnerable/guarded pair: `web-probe "
        "--reproduce --control URL` re-issues the *same* request through a second "
        "HTTP implementation (`http.client`, or `curl` in its own process), "
        "re-derives the signal from the new raw exchange (never from the probe's "
        "own boolean), and requires the control origin not to show it -- "
        "`REPRODUCED` when it does and the control does not, "
        "`CONTROL_ALSO_VULNERABLE` when both fire, `NOT_REPRODUCED`, "
        "`UNCONTROLLED` without a control, `BLOCKED` before any request when the "
        "gate refuses. The record carries the reproduction in its web service "
        "truth record and sets `execution_result=REPRODUCED`; `confirm()` is "
        "still refused, so a reproduction is not a confirmation. Two HTTP clients "
        "are one semantics family (`http-client`), so their agreement is never "
        "called independent: `--engine chromium` observes the *rendered DOM* "
        "(`browser-dom`), which is the distinct family, and a page whose payload "
        "the browser parses into an element is `VERIFIED` while an escaped page "
        "is `NOT_REPRODUCED` -- measured on the fixture pair. The executed rung "
        "is unchanged beneath it: eight read-only families plus three opted-in "
        "active probes (stored XSS, BOLA, GraphQL introspection) through the "
        "central gate, `web-scan` driving ten real tools, and 60 web rules across "
        "eight languages, each with a guarded twin. Every probe request is paced "
        "through the noise governor (`BLACKHEART_NOISE_PROFILE`), so a live probe "
        "cannot become a load test, and a web finding carries the same objective "
        "category as a contract finding, so a bounty outcome on a web asset "
        "teaches `learn bounty` the same way a contract outcome does.",
        "no web finding has reached a policy-gated `PAYABLE` determination: that "
        "needs a program whose published policy covers a web asset, and the "
        "impact proof is still bounded by design -- the probes cover one "
        "parameter per URL, a multi-step authenticated flow and a state-changing "
        "verification are outside the model, so a reproduced XSS is a real "
        "reflection and a real DOM element, not yet a stolen session. Six "
        "registered live tools remain undriven, and the browser engine is "
        "optional: without a chromium binary the honest ceiling is `REPRODUCED`.",
        "carry one reproduced web lead to `bounty gate` under a real program "
        "whose policy covers the asset, and drive the six remaining tools so a "
        "`web-scan` lead enters the same reproduction path as a probe lead.",
        ("tests/test_web_probe.py", "tests/test_web_active.py",
         "tests/test_web_record.py", "tests/test_web_scan.py",
         "tests/test_web_repro.py", "docs/WEB.md"),
        "a web lead is reproduced through a second implementation against a "
        "control that stays clean, the record carries the reproduction, and a "
        "browser run is the only path recorded as a distinct family",
    ),
    CapabilityRank(
        "numeric-model",
        "Numerics-defined invariants: the contract's own fixed-point maths against "
        "an exact rational reference",
        4, 4,
        (),
        "`blackheart math` executes a function's arithmetic twice -- Solidity "
        "integers and `fractions.Fraction` -- and reports the smallest input where "
        "the integer run breaks a declared property the exact run holds. Measured "
        "on two fixture pairs: `math-iteration` (a Newton square root stopped "
        "after four steps) returns 67 at a=1000, whose square exceeds the input "
        "(`algorithm` attribution); `math-rounding` (a vault that rounds up on "
        "both sides) returns 2 for a 1-wei deposit (`integer-vs-exact`, exact 1). "
        "Both guarded twins are `NO_WITNESS` and both now *assert* their property "
        "on every checked input (`asserted == checked`): the guarded iteration "
        "twin used to name a variable its model never bound, so its invariants "
        "were never evaluated -- a vacuous `NO_WITNESS` -- and an unevaluable "
        "property is `UNMODELLED` now, not a negative. Derived from real "
        "third-party source, the whole Uniswap V3 maths library models: "
        "`TickMath.getSqrtRatioAtTick` (twenty single-statement `if`s over a "
        "Yul-adjacent body, `MAX_TICK = -MIN_TICK` resolved over another "
        "constant) holds `MIN_SQRT_RATIO <= result <= MAX_SQRT_RATIO` on 8 of 8 "
        "inputs including tick 887272, `FullMath.mulDivRoundingUp` is "
        "`integer-vs-exact` on 436 of 436 inputs (76 reverts, max error 1/2) so "
        "the ceiling is checked against the exact quotient, `LiquidityMath."
        "addDelta` is exact on 10 of 10, and `SqrtPriceMath.getAmount0Delta`/"
        "`getAmount1Delta` model (a `(a, b) = (b, a)` swap and the `roundUp` "
        "ternary). A Yul `for` is a bounded `Iterate` (cap printed), a Yul "
        "`if`/`switch` is a `Branch`, and `mstore`/`mload` on a constant offset is "
        "a memory slot; `sstore`/`sload`/`call` stay named gaps. A witness is "
        "BOUND to a deployment: `math source --deployment RECORD` claims the "
        "runtime only when the record proves the source is the deployed code -- "
        "measured on a local anvil deployment (chain 31337, block 1, code sha256 "
        "recorded, `source_origin=local-source`), where `divUp(1, 2)` returns 0 "
        "against an exact 1/2 and the guarded twin is clean; a record for another "
        "component is `UNBOUND` with its reason. Honest limits: the exact "
        "reference covers `+ - * / ** %` and comparisons, so bitwise and shift "
        "operations are `UNSUPPORTED` and such a function is asserted on the "
        "integer side against an independent formula (`integer-only`, never "
        "'matched exact'); a data-dependent loop has no exact counterpart beyond "
        "16 steps; a Yul `sstore`/`sload`/`call` is a named gap; and the model is "
        "unsigned, so a signed local (`TickMath.getTickAtSqrtRatio`'s `log_2`) "
        "makes the run revert where the value goes negative and a signed "
        "parameter is swept over the non-negative grid only -- both printed as "
        "`domain:`. In the pipeline: `pipeline --source --math` runs the "
        "differential as a stage, so the class reaches the verdict instead of "
        "living in a side command. The invariant is derived from the ERC-4626 "
        "rounding table (conversions down, charges up) and the reference is the "
        "plain ratio, because the code's own expression *is* the rounding: "
        "`(a*s + t - 1) / t` is exact on both sides, so a bias inside the formula "
        "is only visible against `a*s / t`. Measured on "
        "`tests/fixtures/math_rounding` (one method different): the rounding-up "
        "vault is `CERTIFIED_LEAD` (`math:converttoshares-rounds-down`, 8 "
        "witnesses, first at `assets=1, totalSupply=1, totalAssets=2` -> `1` "
        "against exact `1/2`, `algorithm` attribution) and the guarded twin is "
        "`NO_WITNESS` over 371 inputs and `NO_VIOLATION`. A state read is swept, "
        "not assumed: `totalSupply` and `totalAssets()` over a token balance join "
        "the grid (the provenance says `state swept as input`), which is what "
        "lets a real vault's conversion model at all -- "
        "`harnesses/erc4626/src/VulnerableVault.sol` sweeps 814 inputs across 2 "
        "conversion-shaped functions, where the same extraction used to crash on "
        "`totalAssets()` (a live `balanceOf` read, not an expression the model "
        "can evaluate). The result expression is audited now: an unbound name in "
        "the `return` used to pass extraction and raise inside `run_math`, a "
        "crash read as a gap.",
        "",
        "model signed arithmetic (two's-complement wrapping) so "
        "`getTickAtSqrtRatio` certifies instead of reverting, and read Yul "
        "`sstore`/`sload` as a storage slot map.",
        ("tests/test_mathref.py", "tests/test_mathref_binding.py",
         "tests/test_math_pipeline.py", "docs/MATH.md",
         "tests/fixtures/math/AssemblyRounding.sol",
         "tests/fixtures/math/MulDivBranch.sol",
         "tests/fixtures/math/DeployedRounding.sol",
         "tests/fixtures/math/DeployedRoundingGuarded.sol"),
        "a vulnerable fixture breaks and its guarded twin is clean under both the "
        "state machine and the exact-rational differential, a real third-party "
        "fixed-point library (including its inline assembly and its "
        "single-statement conditionals) is modelled and its documented bound is "
        "asserted, an unreadable construct is an `UNMODELLED` gap with "
        "`file:line`, and a witness is BOUND to a deployment only through a "
        "record that proves the source is the deployed runtime",
    ),
    CapabilityRank(
        "proof-engine",
        "Prove the property over the declared domain, or refuse to",
        3, 4,
        (),
        "`math --prove` proves a finite declared domain by exhaustive coverage "
        "(the guarded rounding twin: `PROVEN`, asserted on 12 of 12 inputs) and a "
        "declared range by a sound interval proof (`bound:z:1001` over "
        "[0,1000]x[1,1000] closes; `bound:z:1000` is `UNPROVEN` with the interval "
        "printed, never a negative); the floor twin is refuted at (1,2). "
        "`spec audit` calls `z <= z` `VACUOUS`, a constants-only statement "
        "`UNFRAMED`, and a statement no mutation breaks `MUTATION_BLIND`. "
        "`proof lean` emits a theorem with `sorry` and reports `UNAVAILABLE` when "
        "no Lean binary resolves, `OPEN_GOALS` when the emitted file still leans "
        "on `sorry`, and `PROVEN` only on a clean compile.",
        "the interval domain cannot close non-linear fixed-point invariants over "
        "a range, and no proof is bound to a deployment or re-checked by a "
        "distinct engine.",
        "bind a `PROVEN` result to a `deployment bind` record and re-check the "
        "obligation with a distinct engine (`lean` when installed), so the proof "
        "becomes BOUND instead of a model-level claim.",
        ("tests/test_abstract.py", "tests/test_mathref_prove.py",
         "tests/test_statement_audit.py", "tests/test_lean_emit.py",
         "docs/PROOF.md"),
        "a finite declared domain is PROVEN by exhaustive coverage, a range is "
        "PROVEN only when the interval closes and UNPROVEN with the open goal "
        "otherwise, the vulnerable twin is refuted at the differential's witness, "
        "a vacuous or mutation-blind statement is refused, and Lean is emitted "
        "and checked only when present",
    ),
    CapabilityRank(
        "state-induction",
        "Induction, liveness and upgrade refinement over the reachable state set",
        2, 4,
        (),
        "`assure induct` proves the guarded counter `INDUCTIVE` (4 states, closed, "
        "every one satisfies the cap) and reports the vulnerable counter "
        "`VIOLATED` at four increments; on the real `math-rounding` target it is "
        "`VIOLATED` at `round_trip(assets=1)`. `assure live` finds the lock with no "
        "unlock as a `DEAD END` and the unlockable twin `LIVE`. `assure refine` "
        "reports the guarded-to-vulnerable upgrade `BROKEN` with the sequence and "
        "the reverse `PRESERVED`.",
        "concrete-state induction does not close a state space with unbounded "
        "values, so every value-bearing protocol is `UNKNOWN`.",
        "abstract the target's state (interval/octagon over the same declarative "
        "model) so induction closes on value-bearing protocols, not only "
        "finite-state ones.",
        ("tests/test_state_proofs.py", "docs/PROOF.md"),
        "a finite-state guarded twin is INDUCTIVE and its vulnerable twin is "
        "VIOLATED with the shortest sequence, a lock with no unlock is a DEAD END, "
        "an unclosed state space is UNKNOWN with its bound, and an upgrade that "
        "breaks an old invariant is BROKEN with the witness",
    ),
    CapabilityRank(
        "invariant-inference",
        "Infer the invariants a target already obeys instead of requiring them",
        2, 3,
        (),
        "`assure infer` generates 17 candidates from the ERC4626 vault's state "
        "shape, keeps 12 (including `conservation:balances==total_shares`) and "
        "falsifies 5 with the sequence that did it (`deposit -> donate`); on the "
        "rounding target it keeps all 5 non-negativity candidates. A survivor is "
        "consistent with the explored states, not proved.",
        "the template set is the ceiling, and a survivor is not handed to the "
        "certifier automatically.",
        "feed every survivor to `assure induct` and report the proved subset, so "
        "an inferred invariant becomes evidence rather than a candidate.",
        ("tests/test_state_proofs.py", "docs/PROOF.md"),
        "a candidate a reachable state falsifies is dropped with the sequence "
        "that falsified it, a survivor is kept, and the result says the template "
        "set is the ceiling",
    ),
    CapabilityRank(
        "adversary-theorem",
        "State the negative as a bounded theorem, or refute it",
        3, 4,
        (),
        "`adversary prove` runs the profile's conditioned certifier and states "
        "the result with its model: on the ERC4626 vault, `NO ATTACK` at bound 2 "
        "(20 symbols, 420 sequences) and `ATTACK` at bound 3 with "
        "`deposit -> donate -> deposit`; the guarded twin is `NO ATTACK` at both. "
        "A truncated space, an unreproducible witness or an empty alphabet is "
        "`UNKNOWN` with the reason.",
        "the theorem is bound- and alphabet-scoped, and it is not bound to a "
        "deployment or re-checked by an independent engine.",
        "carry the theorem on the finding record and have an independent engine "
        "re-run the same bound.",
        ("tests/test_adversary_theorem.py", "docs/DELIVERY.md"),
        "the theorem names its bound, alphabet, actor capability and model; the "
        "next bound refutes it with a reproducible sequence; a truncated or empty "
        "search is UNKNOWN, never NO ATTACK",
    ),
    CapabilityRank(
        "reproduction-artifact",
        "Proof-carrying reproduction: commands, input digests and environment",
        4, 4,
        (),
        "`repro write` records the argv (no shell), the SHA-256 of every input and "
        "the environment; `repro verify` reports `REPRODUCED` when nothing "
        "changed, `MISMATCH` naming a changed input, environment, exit code or "
        "expected line, and `UNAVAILABLE` when a tool is absent. Measured in "
        "`tests/test_repro_artifact.py` and on a recorded artifact end to end.",
        "",
        "emit the artifact from `pipeline --poc` automatically so every "
        "reproduction ships one.",
        ("tests/test_repro_artifact.py", "docs/DELIVERY.md"),
        "a clean artifact reproduces, every kind of change is a MISMATCH that "
        "names it, a missing tool is UNAVAILABLE, and the artifact round-trips "
        "through JSON with its environment hash",
    ),
    CapabilityRank(
        "mechanism-design",
        "Is any deviation in the declared strategy space profitable?",
        3, 4,
        (),
        "`financial incentives` prices every declared deviation through the "
        "market sandbox: a sandwich space is `PROFITABLE DEVIATION` with the size "
        "and net named, a lone swap is `NO PROFITABLE DEVIATION` (the fee is a "
        "real cost), an unpriced asset is `INCOMPLETE`, and a space above the "
        "limit is refused rather than sampled.",
        "the strategy space is the operator's declaration; a mechanism that pays "
        "an undeclared strategy is invisible to it.",
        "derive the space from the venue model's own parameters instead of an "
        "operator list.",
        ("tests/test_incentives.py", "docs/DELIVERY.md"),
        "a profitable declared deviation is named with its net, an unprofitable "
        "space says the space is the assumption, an unpriced scenario is "
        "INCOMPLETE, and an oversized space is refused",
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
