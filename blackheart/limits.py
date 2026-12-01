"""Universal blind-spot ledger: every way BLACKHEART can miss a vulnerability.

A "clean", "no finding" or "negative" result is only as strong as the blind spots
it does *not* carry. This module makes those blind spots first-class, enumerable
and non-silent, so no engine can emit a bare negative without naming the miss-gate
that could have swallowed the bug.

The miss-gates, in pipeline order (a candidate is lost at the first that applies):

``intake``
    It never sees the code: no compiler (lexer fallback), a closed/decompiled
    body, an excluded directory, or a language opened only by extension.
``scanner``
    The rule is a regex over source text, not a type-aware dataflow analysis, and
    a guard regex suppresses a lead by proximity.
``synthesis``
    The statement interpreter models a subset; an unmodelled statement does not
    move state, so a path that depends on it is invisible.
``coverage``
    Path coverage is function-level (branch enumeration is the certifier's bounded
    job), and a hand-authored target is "complete by construction".
``class-model``
    No vulnerable/guarded pair exists for the class, so it is invisible to *every*
    search strategy -- not a weak search, but no target at all.
``search``
    The search is bounded; a stochastic negative is "not found within budget".
``symbolic``
    A path that hits a call, a symbolic memory offset or a symbolic SHA3 halts as
    ``unsupported``; symbolic EXP and division stay unbounded.
``execution``
    A model-level reproduction is not a chain run; a fork is one pinned block and
    no multi-transaction protocol exploit is proven.
``verdict``
    Evidence, independent-review and scope gates refuse to call a real bug
    confirmed, so it can sit in the ledger as an unconfirmed lead.
``economics``
    The order book is static: queue position, latency, competing-searcher
    strategy, cross-venue routing and live bundle inclusion are not modelled.

Design rules, matching the project doctrine:

* The taxonomy is **derived from** :data:`blackheart.capability.CAPABILITIES`:
  every capability that is not ``yes`` contributes its limitation, so the ledger
  cannot go stale when a capability changes. Hand-authored entries cover
  mechanisms that are not a capability (the scanner's silent guard suppression,
  the search budget, symbolic halts, ...).
* A :class:`Ledger` is ``complete`` only when it carries no blind spot.
  ``complete`` means "no blind spot recorded", never "safe".
* :func:`caveat` returns the mandatory ledger a bare negative of a given kind must
  carry, so ``SCANNED`` / ``NO_FINDING`` / ``CLEAN`` can never be read as a proof
  of safety.
* :func:`inconsistencies` is the CI gate: an unknown gate, a gate with no blind
  spot, a duplicate code, or an uncovered non-``yes`` capability is a hard
  failure.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .capability import CAPABILITIES

# --------------------------------------------------------------------------- #
# The gates.
# --------------------------------------------------------------------------- #

GATES: tuple[str, ...] = (
    "intake",
    "scanner",
    "synthesis",
    "coverage",
    "class-model",
    "search",
    "symbolic",
    "execution",
    "verdict",
    "economics",
)

#: Verdicts that read as "nothing found" and therefore require a caveat.
NEGATIVE_VERDICTS: tuple[str, ...] = (
    "SCANNED",
    "PARTIAL",
    "BLOCKED",
    "INCOMPLETE",
    "NOT_FOUND",
    "NO_FINDING",
    "NO_FINDINGS",
    "NO_VIOLATION",
    "CERTIFIED_CLEAN",
    "CLEAN",
    "SURVIVED",
    "UNTESTABLE",
    "NOT_VERIFIED",
    "UNMODELLED",
)


@dataclass(frozen=True)
class BlindSpot:
    """One reason a real vulnerability could be absent from a result."""

    code: str
    gate: str
    statement: str
    how_it_misses: str
    mitigation: str
    source: str = "mechanism"

    def as_dict(self) -> dict:
        return {
            "code": self.code,
            "gate": self.gate,
            "statement": self.statement,
            "how_it_misses": self.how_it_misses,
            "mitigation": self.mitigation,
            "source": self.source,
        }


# --------------------------------------------------------------------------- #
# Hand-authored mechanism blind spots (things that are not a capability).
# --------------------------------------------------------------------------- #

MECHANISM_BLIND_SPOTS: tuple[BlindSpot, ...] = (
    BlindSpot(
        "intake:no-compiler",
        "intake",
        "Source is recovered by a lexer unless a solc/forge AST is supplied.",
        "A construct the lexer misreads becomes an unmodelled function with no "
        "trace, so a bug inside it is invisible.",
        "Supply --ast/--compiler-ast; the fallback is always named, never silent.",
    ),
    BlindSpot(
        "intake:closed-body",
        "intake",
        "A decompiled/closed component exposes a surface, not semantics.",
        "A bug whose semantics live in the closed body is still invisible; only "
        "reachability can be asked.",
        "Recover source or a verified bundle; treat the closed body as a named "
        "gap, never as clean.",
    ),
    BlindSpot(
        "intake:excluded-dirs",
        "intake",
        "Test/snapshot/script trees are excluded from a tree scan by default.",
        "A bug that lives only in a deploy script or a fixture is never opened.",
        "Scan the script tree explicitly when it ships or configures the system.",
    ),
    BlindSpot(
        "intake:language-depth",
        "intake",
        "Language coverage answers only whether a language was opened at all.",
        "Opening a language does not prove it was modelled completely; an "
        "unsupported language blocks the scan, a partial one understates it.",
        "Record an explicit partial exception or add a scanner; never read an "
        "opened language as fully covered.",
    ),
    BlindSpot(
        "scanner:regex",
        "scanner",
        "A rule is a regex over source text, not a type-aware dataflow analysis.",
        "A tainted value passed through a variable, struct field or helper never "
        "matches; multiline and generated shapes may not match either.",
        "Use whole-program dataflow (partial) and the ingest rules; a clean scan "
        "is not a proof of safety.",
    ),
    BlindSpot(
        "scanner:guard-suppressed",
        "scanner",
        "A guard regex suppresses a lead by proximity (the same line plus N lines).",
        "A real vulnerable shape next to an unrelated safe-looking token is "
        "silently dropped unless the suppression is recorded for review.",
        "The scan now records every suppressed lead with its guard; review them.",
    ),
    BlindSpot(
        "synthesis:unmodelled-statement",
        "synthesis",
        "The interpreter models a fixed statement subset.",
        "An unmodelled statement does not move state at all, so a path that "
        "depends on it is invisible; half-simulating is never done.",
        "Read the model-coverage ledger for a reachable UNMODELLED item; an "
        "incomplete model is reported, never CLEAN.",
    ),
    BlindSpot(
        "synthesis:unmodelled-call",
        "synthesis",
        "An external call with no known outcome is UNMODELLED and aborts a path.",
        "Oracle/flash-loan-shaped bugs need a protocol composition that resolves "
        "the callee; unresolved calls are EXTERNAL gaps.",
        "Compose the protocol or supply a callgraph; an aborted path is named.",
    ),
    BlindSpot(
        "synthesis:virtual-dispatch",
        "synthesis",
        "Single-contract virtual dispatch is unmodelled.",
        "A bug reachable only through an overridden implementation is missed.",
        "Resolve the concrete implementation or test it directly.",
    ),
    BlindSpot(
        "synthesis:assembly",
        "synthesis",
        "Inline assembly is unmodelled.",
        "Assembly-level arithmetic, memory and storage effects are not simulated.",
        "Treat an assembly block as a named gap; test at the bytecode layer.",
    ),
    BlindSpot(
        "synthesis:unbounded-loop",
        "synthesis",
        "Only a literal-bounded, index-free loop is unrolled, up to MAX_UNROLL=8.",
        "A loop bounded above 8, or one that reads its index, is left unmodelled.",
        "Bound the loop or model the iteration explicitly.",
    ),
    BlindSpot(
        "synthesis:callback-reentrancy",
        "synthesis",
        "Arbitrary callback reentrancy is not explored; only a nonReentrant guard "
        "and a bounded call stack are modelled.",
        "A reentrancy reachable only through an arbitrary callback ordering is "
        "missed.",
        "Explore the callback ordering at the fork layer or by hand.",
    ),
    BlindSpot(
        "coverage:function-level-path",
        "coverage",
        "Path coverage is function-level; branch enumeration is the certifier's job.",
        "A bug behind a specific branch combination sits inside a MODELLED function.",
        "Raise the certifier depth; read the coverage ledger's path rows.",
    ),
    BlindSpot(
        "coverage:guard-unexercised",
        "coverage",
        "A guard's refusal path is a branch; the search may never exercise it.",
        "A guard that never fails has an untested refusal side, and an operation "
        "that never passes its guard is unreachable -- either is a blind spot.",
        "Raise the certifier depth or widen the parameter/actor domain; read the "
        "guard ledger.",
    ),
    BlindSpot(
        "coverage:cross-contract-edge",
        "coverage",
        "A per-contract search cannot see a cross-contract call edge.",
        "A bug that needs contract A to call contract B is invisible even when "
        "each contract is individually closed; the edge is not part of either "
        "model.",
        "Compose the protocol (build_protocol) and certify it; read the callgraph.",
    ),
    BlindSpot(
        "coverage:declared-complete-target",
        "coverage",
        "A hand-authored target has no source statement ledger.",
        "Its coverage is declared complete by construction, so its blind spots are "
        "not measured -- the differential corpus works this way.",
        "Treat a hand-target recall figure as a smoke test, never calibrated.",
    ),
    BlindSpot(
        "class-model:no-pair",
        "class-model",
        "The engine can only break a class it has an executable vulnerable/guarded "
        "pair for.",
        "A class with no pair is invisible to every strategy including the "
        "certifier -- not a weak search, but no target at all.",
        "Run `blackheart coverage`; an unmodelled category is a named gap, and a "
        "pair is a representative of the class, not exhaustive coverage.",
    ),
    BlindSpot(
        "search:budget",
        "search",
        "Every search is bounded (runs, steps, depth, branches).",
        "A stochastic negative is 'not found within budget'; measured recall on "
        "the 27-pair corpus was 9/27 at 1x2 and 27/27 only at the default budget.",
        "Re-run at a larger budget; never call a budget-limited negative clean.",
    ),
    BlindSpot(
        "symbolic:unsupported-halt",
        "symbolic",
        "A path that hits a call, symbolic memory offset or symbolic SHA3 halts.",
        "A bug beyond the halt point is never reached; the halted path is never "
        "cleared (honest), but it is also never searched.",
        "Model the halted opcode or test that path concretely.",
    ),
    BlindSpot(
        "symbolic:exp-division",
        "symbolic",
        "Symbolic EXP and division stay unbounded; only ADD/SUB/MUL can be wrapped.",
        "A 256-bit overflow/underflow reachable only through EXP or division is "
        "not decided.",
        "Fork that operation concretely or wrap it at the bytecode layer.",
    ),
    BlindSpot(
        "execution:one-block",
        "execution",
        "A fork validation runs one candidate at one pinned block.",
        "Price, liquidity and state drift between blocks is not modelled.",
        "Re-validate at several blocks; a one-block PASS is a reproduction.",
    ),
    BlindSpot(
        "execution:no-multi-tx",
        "execution",
        "No multi-transaction protocol exploit is proven automatically.",
        "A bug that needs setup across several transactions or actors is not proven.",
        "Script the multi-tx sequence by hand or with a stateful harness.",
    ),
    BlindSpot(
        "verdict:evidence-gate",
        "verdict",
        "A finding needs evidence, an independent verification and a named reviewer.",
        "A real bug without them stays an unconfirmed lead, not a finding.",
        "Complete the evidence and an independent review; never upgrade a lead.",
    ),
    BlindSpot(
        "verdict:scope-authorization",
        "verdict",
        "Scope and authorization are operator declarations, not engine proofs.",
        "A source-only result cannot establish on-chain scope, so its strongest "
        "status is REPRODUCED.",
        "Declare scope/authorization explicitly before a CONFIRMED status.",
    ),
    BlindSpot(
        "economics:static-orderbook",
        "economics",
        "Order-book depth is static; queue position and latency are not modelled.",
        "A real MEV/ordering edge that depends on queue position is not priced.",
        "Treat a static model as an upper bound; validate on a fork at scale.",
    ),
    BlindSpot(
        "economics:no-mempool",
        "economics",
        "Competition is a static bid/outbid; no mempool, searcher game or bundle.",
        "A live profitable opportunity may not be profitable once searchers "
        "compete or builders reorder.",
        "A profitable model is not a live opportunity; measure, do not assume.",
    ),
)


def _gate_for(name: str, limitation: str) -> str:
    """Classify a capability into one of the miss-gates."""
    text = (name + " " + limitation).lower()
    if any(k in text for k in ("symbolic", "smt", "solver", "linear")):
        return "symbolic"
    if any(k in text for k in ("market", "venue", "amm", "orderflow", "economics", "sandwich")):
        return "economics"
    if any(k in text for k in ("execution", "poc", "fork", "foundry", "anvil", "devnet", "bytecode")):
        return "execution"
    if any(k in text for k in ("review", "finding", "bounty", "evidence", "policy", "sarif", "baseline")):
        return "verdict"
    if any(k in text for k in ("coverage",)):
        return "coverage"
    if any(k in text for k in ("search", "portfolio", "differential", "fuzz", "discovery", "statespace", "certif", "corpus")):
        return "search"
    if any(k in text for k in ("scan", "rule")):
        return "scanner"
    if any(k in text for k in ("ingest", "source", "deployment", "verified", "rust", "go-", "solana", "anchor", "vyper", "decompil", "intake", "compile")):
        return "intake"
    return "synthesis"


def capability_blind_spots() -> tuple[BlindSpot, ...]:
    """Derive one blind spot per capability that is not a flat ``yes``.

    This is the single source of truth: if a capability's limitation changes, the
    ledger changes with it, so it cannot go stale.
    """
    derived: list[BlindSpot] = []
    for cap in CAPABILITIES:
        if cap.status == "yes":
            continue
        derived.append(
            BlindSpot(
                code=f"capability:{cap.name}",
                gate=_gate_for(cap.name, cap.limitation),
                statement=cap.what_it_does,
                how_it_misses=cap.limitation,
                mitigation=(
                    f"Status is {cap.status!r}, not 'yes': treat the result as a "
                    f"lead and read the limitation. Evidence: {cap.evidence}"
                ),
                source="capability",
            )
        )
    return tuple(derived)


def all_blind_spots() -> tuple[BlindSpot, ...]:
    """Every blind spot: the hand-authored mechanisms plus every capability limit."""
    return MECHANISM_BLIND_SPOTS + capability_blind_spots()


def by_code(code: str) -> BlindSpot | None:
    for spot in all_blind_spots():
        if spot.code == code:
            return spot
    return None


def inconsistencies() -> list[str]:
    """Return the ways the taxonomy is internally inconsistent (empty == good).

    This is the CI gate. It fails when a blind spot names an unknown gate, a gate
    has no blind spot, a code is duplicated, or a non-``yes`` capability is not
    represented in the ledger.
    """
    spots = all_blind_spots()
    problems: list[str] = []

    codes = [s.code for s in spots]
    duplicates = sorted({c for c in codes if codes.count(c) > 1})
    for code in duplicates:
        problems.append(f"duplicate blind-spot code: {code}")

    for spot in spots:
        if spot.gate not in GATES:
            problems.append(f"{spot.code}: unknown gate {spot.gate!r}")

    used = {s.gate for s in spots}
    for gate in GATES:
        if gate not in used:
            problems.append(f"gate has no blind spot: {gate}")

    represented = {s.code.split(":", 1)[1] for s in spots if s.source == "capability"}
    for cap in CAPABILITIES:
        if cap.status != "yes" and cap.name not in represented:
            problems.append(f"non-yes capability not in ledger: {cap.name}")

    return problems


def assert_taxonomy_complete() -> None:
    """Raise ``AssertionError`` if the taxonomy is inconsistent."""
    problems = inconsistencies()
    if problems:
        raise AssertionError("blind-spot taxonomy inconsistent: " + "; ".join(problems))


# --------------------------------------------------------------------------- #
# A ledger carried by one result.
# --------------------------------------------------------------------------- #


@dataclass
class Ledger:
    """The blind spots that apply to one result.

    ``complete`` is ``True`` only when no blind spot is carried. It means "no
    blind spot was recorded", never "the target is safe".
    """

    blind_spots: list[BlindSpot] = field(default_factory=list)
    subject: str = ""

    def add(self, spot: BlindSpot | None) -> "Ledger":
        if spot is not None and spot not in self.blind_spots:
            self.blind_spots.append(spot)
        return self

    def add_code(self, code: str) -> "Ledger":
        return self.add(by_code(code))

    @property
    def complete(self) -> bool:
        return not self.blind_spots

    @property
    def gates(self) -> list[str]:
        seen: list[str] = []
        for spot in self.blind_spots:
            if spot.gate not in seen:
                seen.append(spot.gate)
        return seen

    def to_dict(self) -> dict:
        return {
            "subject": self.subject,
            "complete": self.complete,
            "count": len(self.blind_spots),
            "gates": self.gates,
            "blind_spots": [s.as_dict() for s in self.blind_spots],
            "meaning": (
                "complete means no blind spot was recorded, never that the "
                "target is safe"
            ),
        }

    def render_markdown(self) -> str:
        title = "# Blind spots" + (f" — {self.subject}" if self.subject else "")
        lines = [title, ""]
        if self.complete:
            lines.append("No blind spot recorded (this is **not** a proof of safety).")
            return "\n".join(lines)
        lines.append(f"{len(self.blind_spots)} blind spot(s) across gates: "
                     + ", ".join(self.gates))
        lines.append("")
        by_gate: dict[str, list[BlindSpot]] = {}
        for spot in self.blind_spots:
            by_gate.setdefault(spot.gate, []).append(spot)
        for gate in GATES:
            if gate not in by_gate:
                continue
            lines.append(f"## {gate}")
            for spot in by_gate[gate]:
                lines.append(f"- **{spot.code}** — {spot.how_it_misses}")
                lines.append(f"  - mitigation: {spot.mitigation}")
            lines.append("")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Mandatory caveats for a negative verdict, and composition from a scan.
# --------------------------------------------------------------------------- #

_UNIVERSAL_NEGATIVE: tuple[str, ...] = (
    "scanner:regex",
    "scanner:guard-suppressed",
    "synthesis:unmodelled-statement",
    "coverage:function-level-path",
    "class-model:no-pair",
    "search:budget",
)


def caveat(verdict: str) -> Ledger:
    """The mandatory blind spots a bare negative of ``verdict`` must carry."""
    v = (verdict or "").upper()
    ledger = Ledger(subject=f"verdict={v}")
    if v not in NEGATIVE_VERDICTS:
        return ledger
    for code in _UNIVERSAL_NEGATIVE:
        ledger.add_code(code)
    if v in ("BLOCKED", "PARTIAL", "INCOMPLETE", "UNTESTABLE"):
        ledger.add_code("intake:language-depth")
    if "SYMBOL" in v or "WITNESS" in v:
        ledger.add_code("symbolic:unsupported-halt")
    return ledger


def for_scan(report: object) -> Ledger:
    """Build a ledger from a scan report (duck-typed to avoid an import cycle)."""
    ledger = Ledger(subject=f"scan:{getattr(report, 'root', '')}")
    ledger.add_code("scanner:regex")
    if getattr(report, "suppressed", ()):
        ledger.add_code("scanner:guard-suppressed")
    if getattr(report, "blocked", False):
        ledger.add_code("intake:language-depth")
    if getattr(report, "partial", False):
        ledger.add_code("intake:language-depth")
    return ledger


# --------------------------------------------------------------------------- #
# Whole-taxonomy views.
# --------------------------------------------------------------------------- #


def as_dict() -> dict:
    spots = all_blind_spots()
    return {
        "gates": list(GATES),
        "count": len(spots),
        "by_gate": {
            gate: [s.as_dict() for s in spots if s.gate == gate]
            for gate in GATES
        },
        "inconsistencies": inconsistencies(),
        "meaning": (
            "Every reason BLACKHEART can miss a vulnerability, so a negative is "
            "never read as a proof of safety."
        ),
    }


def render_markdown() -> str:
    spots = all_blind_spots()
    lines = [
        "# Blind spots — every way BLACKHEART can miss a bug",
        "",
        f"{len(spots)} blind spot(s) across {len(GATES)} miss-gates. "
        "A clean/negative result is only as strong as the blind spots it omits.",
        "",
        "Gates (pipeline order): " + ", ".join(GATES),
        "",
    ]
    for gate in GATES:
        gate_spots = [s for s in spots if s.gate == gate]
        if not gate_spots:
            continue
        lines.append(f"## {gate} ({len(gate_spots)})")
        for spot in gate_spots:
            lines.append(f"- **{spot.code}** — {spot.how_it_misses}")
            lines.append(f"  - mitigation: {spot.mitigation}")
        lines.append("")
    problems = inconsistencies()
    lines.append("## Consistency")
    if problems:
        lines.append("INCONSISTENT:")
        lines += [f"- {p}" for p in problems]
    else:
        lines.append("OK — every gate is populated and every capability limit is "
                     "represented.")
    return "\n".join(lines)
