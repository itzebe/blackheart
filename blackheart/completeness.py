"""Universal per-target completeness gate.

Every engine already refuses a bare negative when *its own* model coverage is
incomplete. But "hard to miss" is not one engine's property: a target can be
clean to the certifier while a production language was never opened, a guard
silently suppressed a lead, or a symbolic path halted unsupported. Each of those
is a way the bug is *invisible*, and today each is checked in a different place
(or not at all) with its own wording.

This module is the one place that answers, for a real target:

    "Which dimensions are CLOSED, which are OPEN, and which were never attempted?"

and the one place that decides whether a negative verdict is admissible. It adds
no search engine: every dimension is derived from an artifact an engine already
produces (``ingest.coverage.LanguageCoverage``, ``ingest.ModelCoverage``, a scan
report, a search certificate, a symbolic report, an execution record). A
dimension that was never attempted is reported, never silently dropped.

Design rules, matching the doctrine:

* ``COMPLETE`` means "every dimension this run attempted is closed", never "the
  target is safe". The word ``safe`` does not appear in a verdict.
* A negative verdict (``NO_VIOLATION``, ``NO_FINDINGS``, ``CLEAN``, ...) is
  downgraded to ``INCOMPLETE`` whenever any attempted dimension is open. The
  downgrade lives here and nowhere else.
* ``NOT_ATTEMPTED`` dimensions still contribute a blind spot to
  :meth:`CompletenessReport.blind_spots`, so a scoped run names what it did not
  look at instead of implying it looked everywhere.
"""

from __future__ import annotations

from typing import Any

from dataclasses import dataclass, field

from .limits import GATES, NEGATIVE_VERDICTS, Ledger, by_code

CLOSED = "CLOSED"
OPEN = "OPEN"
NOT_ATTEMPTED = "NOT_ATTEMPTED"

#: Dimension key -> the blind-spot gate it belongs to.
_DIMENSION_GATE: dict[str, str] = {
    "language": "intake",
    "intake": "intake",
    "model": "synthesis",
    "class": "class-model",
    "exercise": "coverage",
    "branch": "coverage",
    "guard": "coverage",
    "composition": "coverage",
    "leads": "scanner",
    "search": "search",
    "state": "search",
    "symbolic": "symbolic",
    "execution": "execution",
}

#: Dimension key -> the representative blind-spot code it adds when not closed.
_DIMENSION_CODE: dict[str, str] = {
    "language": "intake:language-depth",
    "intake": "intake:language-depth",
    "model": "synthesis:unmodelled-statement",
    "class": "class-model:no-pair",
    "exercise": "coverage:function-level-path",
    "branch": "coverage:function-level-path",
    "guard": "coverage:guard-unexercised",
    "composition": "coverage:cross-contract-edge",
    "leads": "scanner:guard-suppressed",
    "search": "search:budget",
    "state": "search:budget",
    "symbolic": "symbolic:unsupported-halt",
    "execution": "execution:one-block",
}

_DIMENSION_TITLE: dict[str, str] = {
    "language": "every production language in the tree was opened",
    "intake": "every file was read (no binary, oversized or unreadable gap)",
    "model": "every reachable function, statement and call edge is modelled",
    "class": "every objective class applicable to this target has an executable model",
    "exercise": "every applicable class was exercised by a modelled operation",
    "branch": "every branch of an exercised operation was reached on both sides",
    "guard": "every guard of an exercised operation was seen on both sides",
    "composition": "every cross-contract call edge is composed and searched",
    "leads": "every lead is proven or dismissed, and none was suppressed",
    "search": "the bounded-exhaustive search ran to its bound",
    "state": "the search closed the reachable state space, not merely the depth",
    "symbolic": "no symbolic path halted unsupported",
    "execution": "the witness was reproduced on a real execution",
}

#: The two dimensions every real target needs before a negative can be read.
#: Language says "we opened the code"; model says "we can see what it does".
CORE_DIMENSIONS: tuple[str, ...] = ("language", "model")

#: Deterministic order, so a report renders the same way every time.
DIMENSION_ORDER: tuple[str, ...] = (
    "language", "intake", "model", "class", "exercise", "branch", "guard",
    "composition", "leads", "search", "state", "symbolic", "execution",
)

assert set(_DIMENSION_GATE) == set(DIMENSION_ORDER) == set(_DIMENSION_CODE) == set(
    _DIMENSION_TITLE
)
assert all(gate in GATES for gate in _DIMENSION_GATE.values())


@dataclass(frozen=True)
class Dimension:
    """One way a target can be incompletely seen, with its evidence."""

    key: str
    gate: str
    title: str
    status: str
    evidence: str = ""

    @property
    def closed(self) -> bool:
        return self.status == CLOSED

    @property
    def open(self) -> bool:
        return self.status == OPEN

    @property
    def attempted(self) -> bool:
        return self.status != NOT_ATTEMPTED

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "gate": self.gate,
            "title": self.title,
            "status": self.status,
            "evidence": self.evidence,
        }


def _dimension(key: str, status: str, evidence: str = "") -> Dimension:
    return Dimension(key, _DIMENSION_GATE[key], _DIMENSION_TITLE[key], status, evidence)


# --------------------------------------------------------------------------- #
# Duck-typed field access: an artifact may be an object or its ``to_dict``.
# --------------------------------------------------------------------------- #

def _get(obj: object, name: str, default: object = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


# --------------------------------------------------------------------------- #
# Dimension builders -- one per artifact an engine already produces.
# --------------------------------------------------------------------------- #

def language_dimension(coverage: object) -> Dimension:
    """From ``ingest.coverage.LanguageCoverage`` (or its ``to_dict``).

    A single opened file reports ``UNKNOWN`` because the tree detector counts
    directories, not one path; if a scanner ran and nothing is unscanned, the
    language is closed. ``PARTIAL`` (an unscanned or explicitly allowed language)
    is always open.
    """
    status = str(_get(coverage, "status", "UNKNOWN"))
    unscanned = tuple(_get(coverage, "unscanned", ()) or ())
    detected = _get(coverage, "detected", {}) or {}
    scanned = str(_get(coverage, "scanned_language", "") or "")
    if status == "FULL":
        return _dimension("language", CLOSED,
                          f"all {len(detected)} production language(s) opened")
    if status == "UNKNOWN" and scanned and not unscanned:
        return _dimension("language", CLOSED,
                          f"single path opened by the {scanned} scanner")
    if status == "SOLC_INPUT":
        # The run's surface is the contract's own build input: every source that
        # build compiled was read. The tree's other files are outside this build,
        # and the dimension says which surface it judged.
        return _dimension(
            "language", CLOSED,
            f"surface is the contract's own build input "
            f"({_get(coverage, 'sources', 0)} source(s)); the tree's other files "
            "are outside this build")
    evidence = f"language coverage status={status}"
    if unscanned:
        evidence += f"; not scanned: {', '.join(unscanned)}"
    return _dimension("language", OPEN, evidence)


def intake_dimension(report: object) -> Dimension:
    """From an intake report: only ``COMPLETE`` closes the dimension."""
    status = str(_get(report, "status", "") or "").upper()
    if status == "COMPLETE":
        return _dimension("intake", CLOSED, "intake status=COMPLETE")
    gaps = _get(report, "gaps", ()) or ()
    evidence = f"intake status={status or 'UNKNOWN'}"
    if gaps:
        evidence += f"; {len(gaps)} gap(s)"
    return _dimension("intake", OPEN, evidence)


def model_dimension(model_coverage: object) -> Dimension:
    """From ``ingest.ModelCoverage`` (or its ``to_dict``)."""
    available = bool(_get(model_coverage, "available", True))
    gaps = list(_get(model_coverage, "gaps", ()) or ())
    summary = _get(model_coverage, "summary", {}) or {}
    reachable = summary.get("reachable_functions") if isinstance(summary, dict) else None
    # No reachable item is not "everything modelled": a missing or empty target
    # (a mistyped path) used to close this dimension on nothing at all.
    if available and reachable == 0:
        return _dimension(
            "model", OPEN, "no reachable model item was read (nothing to model)")
    if available and not gaps:
        return _dimension("model", CLOSED, "every reachable model item is modelled")
    if not available:
        return _dimension("model", OPEN, "model coverage was not recorded")
    first = gaps[0] if gaps else {}
    where = f"{first.get('path', '')}:{first.get('line', '')}"
    what = (first.get("statement") or first.get("callee_op")
            or first.get("name") or "unknown")
    return _dimension(
        "model", OPEN,
        f"{len(gaps)} reachable gap(s); first at {where} ({first.get('kind')}: {what})",
    )


#: Signal -> objective class. A signal is a name (function, state variable or
#: contract); a hit says the class is *worth checking for this target*, never
#: that it applies. Every target category must exist in the objective catalog.
SIGNAL_CATEGORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("liquidat", ("liquidation-bypass",)),
    ("oracle", ("oracle-manipulation",)),
    ("price", ("oracle-manipulation",)),
    ("latestrounddata", ("oracle-manipulation",)),
    ("flash", ("oracle-manipulation",)),
    ("vote", ("governance-manipulation",)),
    ("proposal", ("governance-manipulation",)),
    ("govern", ("governance-manipulation",)),
    ("stake", ("reward-manipulation",)),
    ("reward", ("reward-manipulation",)),
    ("claim", ("reward-manipulation",)),
    ("mint", ("accounting-manipulation",)),
    ("burn", ("accounting-manipulation",)),
    ("deposit", ("accounting-manipulation",)),
    ("withdraw", ("accounting-manipulation",)),
    ("redeem", ("accounting-manipulation",)),
    ("swap", ("slippage-manipulation",)),
    ("slippage", ("slippage-manipulation",)),
    ("permit", ("signature-bypass",)),
    ("signature", ("signature-bypass",)),
    ("nonce", ("replay-forgery",)),
    ("replay", ("replay-forgery",)),
    ("upgrade", ("storage-collision",)),
    ("delegate", ("storage-collision",)),
    ("bridge", ("cross-chain-replay",)),
    ("crosschain", ("cross-chain-replay",)),
    ("fee", ("rounding-precision",)),
    ("round", ("rounding-precision",)),
    ("transfer", ("silent-transfer-failure",)),
    ("allowance", ("silent-transfer-failure",)),
    ("pause", ("denial-of-service",)),
    ("loop", ("denial-of-service",)),
)

from .objectives import _OBJECTIVE_CATALOG  # noqa: E402  (validated immediately)

assert all(
    category in _OBJECTIVE_CATALOG
    for _, categories in SIGNAL_CATEGORIES
    for category in categories
), "a signal maps to an objective category that does not exist"


def applicable_categories(signals: Any) -> tuple[str, ...] | None:
    """Map names (functions, state variables) to candidate objective classes.

    Returns ``None`` when no signal is recognised: applicability is *unknown*,
    never "inapplicable".
    """
    found: set[str] = set()
    for signal in signals or ():
        low = str(signal).casefold()
        for needle, categories in SIGNAL_CATEGORIES:
            if needle in low:
                found.update(categories)
    return tuple(sorted(found)) if found else None


UNMODELLED = "UNMODELLED"
MODELLED = "MODELLED"
EXERCISED = "EXERCISED"


def _no_model_classes(summary: object) -> set[str]:
    return set(_get(summary, "unmodelled_categories", ()) or ()) | set(
        _get(summary, "prose_only_categories", ()) or ())


def class_confidence(applicable: Any, summary: object = None,
                     exercised: Any = None) -> dict[str, str]:
    """Per applicable class: ``UNMODELLED``, ``MODELLED`` or ``EXERCISED``.

    ``MODELLED`` means an executable pair exists but no modelled operation on
    this target carries the class; ``EXERCISED`` means one does. Passing
    ``exercised=None`` means "exercise not measured", reported as ``MODELLED``
    for any class that has a model.
    """
    if summary is None:
        from .invariants.coverage import coverage_summary

        summary = coverage_summary()
    no_model = _no_model_classes(summary)
    measured = None if exercised is None else set(exercised)
    out: dict[str, str] = {}
    for category in applicable or ():
        if category in no_model:
            out[category] = UNMODELLED
        elif measured is not None and category in measured:
            out[category] = EXERCISED
        else:
            out[category] = MODELLED
    return out


def class_dimension(applicable: Any, summary: object = None,
                    exercised: Any = None) -> Dimension:
    """From the target's applicable classes and the global class ledger."""
    if applicable is None:
        return _dimension("class", NOT_ATTEMPTED,
                          "no applicability signal: unknown, never inapplicable")
    applicable = tuple(applicable)
    if not applicable:
        return _dimension("class", NOT_ATTEMPTED, "empty applicability: unknown")
    confidence = class_confidence(applicable, summary, exercised)
    missing = sorted(c for c, v in confidence.items() if v == UNMODELLED)
    if missing:
        return _dimension(
            "class", OPEN,
            f"{len(missing)} applicable class(es) have no executable model: "
            f"{', '.join(missing)}",
        )
    exercised_n = sum(1 for v in confidence.values() if v == EXERCISED)
    modelled_n = sum(1 for v in confidence.values() if v == MODELLED)
    if modelled_n:
        return _dimension(
            "class", CLOSED,
            f"{len(applicable)} applicable class(es): {exercised_n} exercised, "
            f"{modelled_n} modelled but not exercised",
        )
    return _dimension("class", CLOSED,
                      f"{len(applicable)} applicable class(es) all modelled and exercised")


def exercise_dimension(applicable: Any, summary: object = None,
                       exercised: Any = None,
                       search_attempted: bool = False) -> Dimension:
    """Whether the search actually exercised each applicable class.

    A model that exists but was never used on this target is a blind spot, not
    coverage. Only measured when the search ran; otherwise ``NOT_ATTEMPTED``.
    """
    if applicable is None or not tuple(applicable) or not search_attempted:
        return _dimension("exercise", NOT_ATTEMPTED,
                          "not measured: no applicability signal or no search")
    confidence = class_confidence(applicable, summary, exercised)
    modelled = sorted(c for c, v in confidence.items() if v == MODELLED)
    if modelled:
        return _dimension(
            "exercise", OPEN,
            f"{len(modelled)} applicable class(es) modelled but not exercised: "
            f"{', '.join(modelled)}",
        )
    return _dimension("exercise", CLOSED,
                      "every applicable class was exercised by a modelled operation")


PROVEN = "PROVEN"
DISMISSED = "DISMISSED"
_DECISIONS = (PROVEN, DISMISSED)


def lead_id(flag: object) -> str:
    """A stable lead identity: rule + location."""
    return f"{_get(flag, 'rule', '')}:{_get(flag, 'path', '')}:{_get(flag, 'line', '')}"


@dataclass
class LeadLedger:
    """The explicit adjudication of every lead: proven or dismissed.

    A static triage narrows a lead; it is not a decision. This ledger is the
    decision, and a lead with no decision keeps the ``leads`` dimension open.
    """

    decisions: dict[str, str] = field(default_factory=dict)

    def decide(self, lead: str, decision: str) -> "LeadLedger":
        value = decision.upper()
        if value not in _DECISIONS:
            raise ValueError(f"decision must be one of {_DECISIONS}, got {decision!r}")
        self.decisions[lead] = value
        return self

    def untriaged(self, lead_ids: Any) -> tuple[str, ...]:
        return tuple(i for i in lead_ids
                     if self.decisions.get(i) not in _DECISIONS)

    def to_dict(self) -> dict:
        return {
            "decisions": dict(self.decisions),
            "proven": sum(1 for v in self.decisions.values() if v == PROVEN),
            "dismissed": sum(1 for v in self.decisions.values() if v == DISMISSED),
        }

    @classmethod
    def from_dict(cls, payload: Any) -> "LeadLedger":
        data = payload or {}
        if isinstance(data, dict) and "decisions" in data:
            data = data["decisions"]
        return cls(decisions={str(k): str(v).upper() for k, v in dict(data).items()})


def _combine_certs(certs: list) -> dict:
    """Combine per-contract certificates into one honest summary.

    ``exhaustive`` only if every contract is; the depth is the shallowest bound
    any contract reached; ``complete_for_all_depths`` only if every contract
    closed. Counts are summed.
    """
    def g(c: object, key: str, default: object = None) -> Any:
        return c.get(key, default) if isinstance(c, dict) else default

    return {
        "exhaustive": all(bool(g(c, "exhaustive", False)) for c in certs),
        "complete_to_depth": min(int(g(c, "complete_to_depth", 0) or 0) for c in certs),
        "complete_for_all_depths": all(
            bool(g(c, "complete_for_all_depths", False)) for c in certs),
        "method": ("state-dedup" if all(g(c, "method") == "state-dedup" for c in certs)
                   else "sequences"),
        "sequences_tested": sum(int(g(c, "sequences_tested", 0) or 0) for c in certs),
        "states_reached": sum(int(g(c, "states_reached", 0) or 0) for c in certs),
        "truncated_reason": next(
            (g(c, "truncated_reason") for c in certs
             if not g(c, "exhaustive", False)), ""),
    }


def _unwrap_cert(payload: object) -> tuple[object, object | None]:
    if isinstance(payload, dict):
        if isinstance(payload.get("contracts"), list):
            return _combine_certs(payload["contracts"]), payload
        if "certificate" in payload:
            return payload.get("certificate"), payload
    return payload, None


def _contract_coverage(payload: object) -> tuple[int, int]:
    if payload is None:
        return 0, 0
    return (int(_get(payload, "contracts_total", 0) or 0),
            int(_get(payload, "contracts_searched", 0) or 0))


def branch_dimension(payload: object) -> Dimension:
    """Whether each branch of an exercised operation was reached on both sides.

    The single-contract verdict is kept; a payload that names more contracts with
    branches than were searched is OPEN, because the rest were never searched.
    """
    contracts = _get(payload, "contracts", None) if payload is not None else None
    if isinstance(contracts, list):
        results = [(c.get("contract", "?"), _branch_single(c)) for c in contracts]
        open_results = [(n, d) for n, d in results if d.status == OPEN]
        if open_results:
            detail = "; ".join(f"{n}: {d.evidence}" for n, d in open_results)
            return _dimension(
                "branch", OPEN,
                f"{len(open_results)} of {len(results)} contract(s) not closed: "
                f"{detail}")
        if all(d.status == NOT_ATTEMPTED for _, d in results):
            return _dimension("branch", NOT_ATTEMPTED,
                              "no contract has an exercised conditional branch")
        return _dimension(
            "branch", CLOSED,
            f"every branch of {len(results)} contract(s) was both-sided")
    dim = _branch_single(payload)
    total, searched = _contract_coverage(payload)
    if total > searched:
        note = f"searched {searched} of {total} contract(s) with branches"
        if dim.status == OPEN:
            return _dimension("branch", OPEN, f"{dim.evidence}; {note}")
        return _dimension("branch", OPEN, note)
    return dim


def _branch_single(payload: object) -> Dimension:
    """Whether each branch of an exercised operation was reached on both sides.

    ``payload`` carries ``branches`` (op -> conditional-effect count), ``hits``
    (op -> {effect index -> sides seen}) and ``exercised_ops``. A branch seen on
    one side only is not exercised: the search never established what happens on
    the other side.
    """
    if payload is None:
        return _dimension("branch", NOT_ATTEMPTED, "no branch ledger")
    branches = dict(_get(payload, "branches", {}) or {})
    hits = dict(_get(payload, "hits", {}) or {})
    exercised = set(_get(payload, "exercised_ops", ()) or ())
    tracked = {op: n for op, n in branches.items() if op in exercised and n > 0}
    if not tracked:
        return _dimension("branch", NOT_ATTEMPTED,
                          "no exercised operation has a conditional branch")
    incomplete: list[tuple[str, int, int]] = []
    for op, count in sorted(tracked.items()):
        sides = hits.get(op, {}) or {}
        both = sum(1 for seen in sides.values() if set(seen) >= {False, True})
        if both < count:
            incomplete.append((op, both, count))
    if not incomplete:
        return _dimension(
            "branch", CLOSED,
            f"every branch of {len(tracked)} exercised operation(s) was both-sided",
        )

    bound = _get(payload, "bound", None)
    escalated = _get(payload, "escalated", None)
    if escalated is not None:
        esc_hits = dict(_get(escalated, "hits", {}) or {})
        esc_bound = _get(escalated, "bound", None)
        depth_limited: list[str] = []
        unreached: list[str] = []
        for op, _both, count in incomplete:
            sides = esc_hits.get(op, {}) or {}
            both = sum(1 for seen in sides.values() if set(seen) >= {False, True})
            if both >= count:
                depth_limited.append(f"{op} (reachable at depth {esc_bound} > {bound})")
            else:
                unreached.append(f"{op} ({both}/{count} even at depth {esc_bound})")
        parts: list[str] = []
        if depth_limited:
            parts.append("depth-limited beyond the base bound: "
                         + ", ".join(depth_limited))
        if unreached:
            parts.append("not reached even at the deeper bound: "
                         + ", ".join(unreached))
        return _dimension("branch", OPEN, "; ".join(parts))

    detail = ", ".join(f"{op} ({both}/{count} both-sided)"
                       for op, both, count in incomplete)
    suffix = f" within bound {bound}" if bound is not None else ""
    return _dimension(
        "branch", OPEN,
        f"{len(incomplete)} operation(s) with unexercised branches{suffix}: {detail}; "
        "pass --deepen to test whether they are depth-limited",
    )


def leads_dimension(report: object, ledger: "LeadLedger | None" = None) -> Dimension:
    """From a scan/ingest report.

    An *unconfirmed lead* is already visible, so it does not close or open this
    dimension by itself. A lead a guard **suppressed** is silent, so it opens the
    dimension -- that is the case where a bug can be swallowed unseen.
    """
    suppressed = tuple(_get(report, "suppressed", ()) or ())
    leads = tuple(_get(report, "leads", ()) or _get(report, "flags", ()) or ())
    if suppressed:
        return _dimension(
            "leads", OPEN,
            f"{len(suppressed)} lead(s) suppressed by a guard; a guard is not proof",
        )
    if ledger is not None:
        untriaged = ledger.untriaged([lead_id(f) for f in leads])
        if untriaged:
            return _dimension(
                "leads", OPEN,
                f"{len(untriaged)} of {len(leads)} lead(s) are not proven or dismissed",
            )
        return _dimension("leads", CLOSED,
                          f"all {len(leads)} lead(s) proven or dismissed")
    return _dimension(
        "leads", CLOSED,
        f"no lead suppressed ({len(leads)} lead(s) remain visible, unconfirmed)",
    )


def guard_dimension(payload: object) -> Dimension:
    """Whether each guard of an exercised operation was seen on both sides.

    The single-contract verdict is kept; a payload that names more contracts with
    guards than were searched is OPEN, because the rest were never searched.
    """
    contracts = _get(payload, "contracts", None) if payload is not None else None
    if isinstance(contracts, list):
        results = [(c.get("contract", "?"), _guard_single(c)) for c in contracts]
        open_results = [(n, d) for n, d in results if d.status == OPEN]
        if open_results:
            detail = "; ".join(f"{n}: {d.evidence}" for n, d in open_results)
            return _dimension(
                "guard", OPEN,
                f"{len(open_results)} of {len(results)} contract(s) not closed: "
                f"{detail}")
        if all(d.status == NOT_ATTEMPTED for _, d in results):
            return _dimension("guard", NOT_ATTEMPTED,
                              "no contract has an exercised guard")
        return _dimension(
            "guard", CLOSED,
            f"every guard of {len(results)} contract(s) was both-sided")
    dim = _guard_single(payload)
    total, searched = _contract_coverage(payload)
    if total > searched:
        note = f"searched {searched} of {total} contract(s) with guards"
        if dim.status == OPEN:
            return _dimension("guard", OPEN, f"{dim.evidence}; {note}")
        return _dimension("guard", OPEN, note)
    return dim


def _guard_single(payload: object) -> Dimension:
    """Whether each guard of an exercised operation was seen on both sides.

    A guard's refusal path is a branch. A guard that never fails has an untested
    refusal side; an operation that never passes its guard is unreachable. Either
    is a blind spot, not coverage.
    """
    if payload is None:
        return _dimension("guard", NOT_ATTEMPTED, "no guard ledger")
    guards = dict(_get(payload, "guards", {}) or {})
    hits = dict(_get(payload, "hits", {}) or {})
    exercised = set(_get(payload, "exercised_ops", ()) or ())
    tracked = {op: int(n) for op, n in guards.items() if op in exercised and int(n) > 0}
    if not tracked:
        return _dimension("guard", NOT_ATTEMPTED,
                          "no exercised operation has a guard")
    one_sided: list[str] = []
    for op, count in sorted(tracked.items()):
        sides = hits.get(op, {}) or {}
        both = sum(1 for seen in sides.values() if set(seen) >= {False, True})
        if both < count:
            one_sided.append(f"{op} ({both}/{count} guards both-sided)")
    if one_sided:
        return _dimension(
            "guard", OPEN,
            f"{len(one_sided)} operation(s) with a guard exercised on one side "
            "only: " + ", ".join(one_sided),
        )
    return _dimension(
        "guard", CLOSED,
        f"every guard of {len(tracked)} exercised operation(s) was both-sided",
    )


def composition_dimension(payload: object) -> Dimension:
    """Whether every cross-contract call edge was composed and searched.

    A per-contract search cannot see the edge: a bug that needs A to call B is
    invisible even when each contract is individually closed. The composition is
    the protocol target built from the call graph, and its certificate is the
    evidence.
    """
    if payload is None:
        return _dimension("composition", NOT_ATTEMPTED, "no cross-contract edge")
    error = _get(payload, "error", "")
    if error:
        return _dimension("composition", OPEN,
                          f"composition not possible: {error}")
    unresolved_bases = list(_get(payload, "unresolved_bases", ()) or ())
    if unresolved_bases:
        named = ", ".join(
            f"{b.get('contract', '?')} is {b.get('base', '?')}"
            for b in unresolved_bases[:4])
        return _dimension(
            "composition", OPEN,
            f"{len(unresolved_bases)} base(s) outside the model: {named}")
    edges = list(_get(payload, "edges", ()) or ())
    unresolved = list(_get(payload, "unresolved", ()) or ())
    inheritance = list(_get(payload, "inheritance", ()) or ())
    if not edges and not unresolved and not inheritance:
        return _dimension("composition", NOT_ATTEMPTED, "no cross-contract edge")
    if unresolved:
        names = ", ".join(
            f"{u.get('caller', '?')}.{u.get('caller_op', '?')} -> "
            f"{u.get('receiver', '?')}.{u.get('callee_op', '?')}"
            for u in unresolved[:4])
        return _dimension(
            "composition", OPEN,
            f"{len(unresolved)} cross-contract edge(s) unresolved: {names}")
    coverage = dict(_get(payload, "coverage", {}) or {})
    gaps = list(coverage.get("gaps") or ())
    if gaps:
        first = gaps[0] if isinstance(gaps[0], dict) else {}
        return _dimension(
            "composition", OPEN,
            f"protocol model has {len(gaps)} gap(s); first: "
            f"{first.get('kind', 'gap')} at "
            f"{first.get('path', '')}:{first.get('line', '')}")
    cert = _get(payload, "certificate", None)
    if cert is None:
        return _dimension("composition", OPEN, "no protocol certificate")
    if not bool(_get(cert, "exhaustive", False)):
        reason = _get(cert, "truncated_reason", "") or "not exhaustive"
        return _dimension("composition", OPEN,
                          f"protocol search truncated: {reason}")
    depth = _get(cert, "complete_to_depth", 0)
    parts = [f"{len(edges)} cross-contract edge(s) composed"]
    if inheritance:
        named = ", ".join(
            f"{i.get('contract', '?')} is {i.get('base', '?')}"
            for i in inheritance[:3])
        parts.append(f"{len(inheritance)} inheritance edge(s): {named}")
    parts.append(f"the protocol searched to depth {depth}")
    return _dimension("composition", CLOSED, "; ".join(parts))


def search_dimension(certificate: object) -> Dimension:
    """From a bounded-exhaustive search certificate, for one or more contracts."""
    cert, wrapper = _unwrap_cert(certificate)
    dim = _search_single(cert)
    if wrapper is not None:
        total, searched = _contract_coverage(wrapper)
        if total > searched:
            note = f"searched {searched} of {total} modelled contract(s)"
            if dim.status == OPEN:
                return _dimension("search", OPEN, f"{dim.evidence}; {note}")
            return _dimension("search", OPEN, note)
    return dim


def _search_single(certificate: object) -> Dimension:
    """From a bounded-exhaustive search certificate."""
    if certificate is None or not _get(certificate, "exhaustive", False):
        depth = _get(certificate, "complete_to_depth", None) if certificate else None
        evidence = "search was bounded, not exhaustive"
        if depth is not None:
            evidence += f" (complete only to depth {depth})"
        return _dimension("search", OPEN, evidence)
    depth = _get(certificate, "complete_to_depth", None)
    if bool(_get(certificate, "complete_for_all_depths", False)):
        method = _get(certificate, "method", "sequences")
        return _dimension(
            "search", CLOSED,
            f"state space closed ({method}); exhaustive for every sequence length")
    return _dimension("search", CLOSED,
                      f"exhaustive to depth {depth} only (state space not closed)"
                      if depth is not None else "exhaustive")


def state_dimension(certificate: object) -> Dimension:
    """Whether the search closed the state space, for one or more contracts."""
    cert, wrapper = _unwrap_cert(certificate)
    dim = _state_single(cert)
    if wrapper is not None:
        total, searched = _contract_coverage(wrapper)
        if total > searched:
            note = f"searched {searched} of {total} modelled contract(s)"
            if dim.status == OPEN:
                return _dimension("state", OPEN, f"{dim.evidence}; {note}")
            return _dimension("state", OPEN, note)
    return dim


def _state_single(certificate: object) -> Dimension:
    """Whether the search closed the reachable state space, not just the depth.

    ``complete_for_all_depths`` means the frontier emptied, so every reachable
    state was explored and a longer sequence cannot reveal a new one. A merely
    ``exhaustive`` run is exact only to its depth: raising it could change the
    answer, and the gate says so.
    """
    if certificate is None:
        return _dimension("state", NOT_ATTEMPTED, "no search")
    method = _get(certificate, "method", "sequences")
    if bool(_get(certificate, "complete_for_all_depths", False)):
        states = _get(certificate, "states_reached", 0)
        return _dimension(
            "state", CLOSED,
            f"reachable state space closed ({method}); complete for every sequence "
            f"length ({states} states)",
        )
    if bool(_get(certificate, "exhaustive", False)):
        depth = _get(certificate, "complete_to_depth", 0)
        return _dimension(
            "state", CLOSED,
            f"depth-bounded: exhaustive to depth {depth}, state space not closed, "
            "so a deeper sequence may reach a new state",
        )
    reason = _get(certificate, "truncated_reason", "") or "not exhaustive"
    return _dimension("state", OPEN, f"truncated: {reason}")


def symbolic_dimension(report: object) -> Dimension:
    """From a symbolic execution report: any unsupported halt is open."""
    unsupported = tuple(_get(report, "unsupported", ()) or ())
    if unsupported:
        sample = ", ".join(str(u) for u in unsupported[:5])
        return _dimension("symbolic", OPEN,
                          f"{len(unsupported)} unsupported halt(s): {sample}")
    return _dimension("symbolic", CLOSED, "no unsupported halt")


def execution_dimension(record: object) -> Dimension:
    """From an execution record: a model run is not a chain run."""
    on_chain = bool(_get(record, "executed_on_chain", False))
    engine = str(_get(record, "engine", "") or "")
    if on_chain or engine in ("anvil", "foundry", "revm"):
        return _dimension("execution", CLOSED, f"executed on {engine or 'chain'}")
    return _dimension("execution", OPEN,
                      f"executed on {engine or 'a local model'}, not a chain")


# --------------------------------------------------------------------------- #
# The report.
# --------------------------------------------------------------------------- #

@dataclass
class CompletenessReport:
    """Every dimension's status for one target, and the admissibility rule."""

    subject: str = ""
    dimensions: tuple[Dimension, ...] = ()
    note: str = ""
    #: The dimensions that must be attempted and closed before a negative is
    #: admissible. A source run needs language + model; a model-only run needs
    #: model alone.
    core: tuple[str, ...] = CORE_DIMENSIONS

    def _by_key(self, key: str) -> Dimension | None:
        for dim in self.dimensions:
            if dim.key == key:
                return dim
        return None

    @property
    def open_dimensions(self) -> tuple[Dimension, ...]:
        return tuple(d for d in self.dimensions if d.open)

    @property
    def closed_dimensions(self) -> tuple[Dimension, ...]:
        return tuple(d for d in self.dimensions if d.closed)

    @property
    def not_attempted(self) -> tuple[Dimension, ...]:
        return tuple(d for d in self.dimensions if not d.attempted)

    @property
    def verdict(self) -> str:
        if self.open_dimensions:
            return "INCOMPLETE"
        if all((d := self._by_key(k)) is not None and d.closed
               for k in self.core):
            return "COMPLETE"
        if self.closed_dimensions:
            return "PARTIAL"
        return "UNASSESSED"

    @property
    def reason(self) -> str:
        if self.verdict != "INCOMPLETE":
            return ""
        return "; ".join(f"{d.key}: {d.evidence}" for d in self.open_dimensions)

    def admissible(self, status: str) -> bool:
        """A negative verdict needs no open dimension *and* a closed core.

        The core is language + model: a run that never opened the code, or never
        built a model of it, cannot admit "nothing found" however clean the
        dimensions it did attempt.
        """
        if status.upper() not in NEGATIVE_VERDICTS:
            return True
        if self.open_dimensions:
            return False
        return all((d := self._by_key(k)) is not None and d.closed
                   for k in self.core)

    def downgrade(self, status: str) -> str:
        """The single rule: a negative with an open dimension becomes INCOMPLETE."""
        return status if self.admissible(status) else "INCOMPLETE"

    def blind_spots(self) -> Ledger:
        """The blind spots this target carries, including dimensions not run."""
        ledger = Ledger(subject=self.subject)
        for dim in self.dimensions:
            if dim.closed:
                continue
            ledger.add(by_code(_DIMENSION_CODE[dim.key]))
        return ledger

    def to_dict(self) -> dict:
        return {
            "subject": self.subject,
            "verdict": self.verdict,
            "reason": self.reason,
            "open": [d.key for d in self.open_dimensions],
            "closed": [d.key for d in self.closed_dimensions],
            "not_attempted": [d.key for d in self.not_attempted],
            "dimensions": [d.to_dict() for d in self.dimensions],
            "core": list(self.core),
            "blind_spots": self.blind_spots().to_dict(),
            "meaning": (
                "COMPLETE means every attempted dimension is closed; it is never "
                "a proof that the target is safe"
            ),
            "note": self.note,
        }

    def render_markdown(self) -> str:
        title = "# Completeness" + (f" — {self.subject}" if self.subject else "")
        lines = [title, "", f"**Verdict: {self.verdict}**", ""]
        if self.reason:
            lines.append(f"Open: {self.reason}")
            lines.append("")
        lines.append("| dimension | gate | status | evidence |")
        lines.append("|---|---|---|---|")
        for dim in self.dimensions:
            lines.append(
                f"| {dim.key} | {dim.gate} | {dim.status} | {dim.evidence} |")
        if self.not_attempted:
            lines.append("")
            lines.append(
                "Not attempted (a blind spot, never an implicit pass): "
                + ", ".join(d.key for d in self.not_attempted)
            )
        lines.append("")
        lines.append(
            "COMPLETE means every attempted dimension is closed. It is **not** a "
            "proof that the target is safe."
        )
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# The aggregator.
# --------------------------------------------------------------------------- #

def assess(
    subject: str = "",
    *,
    language: object = None,
    intake: object = None,
    model: object = None,
    leads: object = None,
    triage: "LeadLedger | None" = None,
    applicable: object = None,
    exercised: Any = None,
    branch: object = None,
    guard: object = None,
    composition: object = None,
    search: object = None,
    symbolic: object = None,
    execution: object = None,
    note: str = "",
    core: tuple[str, ...] = CORE_DIMENSIONS,
) -> CompletenessReport:
    """Build the report from whichever artifacts the caller has.

    An artifact supplied as ``None`` is a dimension that was **not attempted**;
    it is recorded, not dropped, and it contributes a blind spot.
    """
    builders = {
        "language": language_dimension,
        "intake": intake_dimension,
        "model": model_dimension,
        "class": class_dimension,
        "exercise": exercise_dimension,
        "branch": branch_dimension,
        "guard": guard_dimension,
        "composition": composition_dimension,
        "leads": leads_dimension,
        "search": search_dimension,
        "state": state_dimension,
        "symbolic": symbolic_dimension,
        "execution": execution_dimension,
    }
    artifacts = {
        "language": language,
        "intake": intake,
        "model": model,
        "class": applicable,
        "exercise": applicable,
        "branch": branch,
        "guard": guard,
        "composition": composition,
        "leads": leads,
        "search": search,
        "state": search,
        "symbolic": symbolic,
        "execution": execution,
    }
    dims: list[Dimension] = []
    for key in DIMENSION_ORDER:
        artifact = artifacts[key]
        if key == "exercise":
            dims.append(exercise_dimension(applicable, exercised=exercised,
                                           search_attempted=search is not None))
        elif artifact is None:
            dims.append(_dimension(key, NOT_ATTEMPTED, "not run in this pass"))
        elif key == "class":
            dims.append(class_dimension(artifact, exercised=exercised))
        elif key == "leads":
            dims.append(leads_dimension(artifact, ledger=triage))
        else:
            dims.append(builders[key](artifact))
    return CompletenessReport(subject=subject, dimensions=tuple(dims),
                              note=note, core=tuple(core))
