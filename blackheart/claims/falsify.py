"""Run the instruments and report what happened to each claim.

The verdicts are deliberately not interchangeable, because they mean different
things to the person deciding whether to trust the protocol:

``BROKEN``         an executable check produced a witness that contradicts the
                   claim. This is the only verdict that is a finding.
``SUSPECT``        a static lead points at the claim; no witness yet.
``HOLDS_IN_BOUND`` an **executable** instrument ran and found nothing, within the
                   bound printed beside it -- a bounded negative, not a proof.
``NO_LEAD``        only static rules could look at the claim, and they found
                   nothing: that is not a test of the claim.
``UNTESTABLE``     nothing here could reach the claim, and the reason is given.
``NO_MODEL``       the tree yielded no model, so nothing was tested at all.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .adapt import adapt
from .extract import Claim, extract_claims

#: Instruments that *execute* the target, and so can produce a witness. A static
#: rule finding nothing is a fact about the rule, never about the claim.
EXECUTABLE = ("custody",)

#: The state keys that are a contract's own value.
_VALUE_KEYS = ("__balance__",)

#: A payout that consults nothing about its caller pays anyone. These are the two
#: ways a body asks "who are you / what do you hold": a per-caller claim it reads,
#: or a condition on the caller. Anything else is a payout with no caller check.
_CALLER_INDEX = re.compile(r"\[\s*(msg\.sender|_msgSender\(\)|tx\.origin)\s*\]")
_CALLER_COND = re.compile(
    r"(require|assert|if|revert)\s*\(?[^;]{0,200}?"
    r"(msg\.sender|_msgSender\(\)|tx\.origin)")


@dataclass
class ClaimVerdict:
    claim: Claim
    verdict: str
    instrument: str
    evidence: tuple[str, ...] = ()
    bound: str = ""
    reason: str = ""

    @property
    def broken(self) -> bool:
        return self.verdict == "BROKEN"

    def to_dict(self) -> dict:
        return {"claim": self.claim.text, "kind": self.claim.kind,
                "file": self.claim.file, "line": self.claim.line,
                "verdict": self.verdict, "instrument": self.instrument,
                "evidence": list(self.evidence), "bound": self.bound,
                "reason": self.reason}


@dataclass
class ClaimAudit:
    root: str
    claims: tuple[Claim, ...]
    verdicts: tuple[ClaimVerdict, ...]
    stack: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def broken(self) -> tuple[ClaimVerdict, ...]:
        return tuple(v for v in self.verdicts if v.verdict == "BROKEN")

    @property
    def clean(self) -> tuple[bool, str]:
        """``(is_clean, why)`` -- always false; a bounded negative proves nothing."""
        return False, "a bounded negative is not a clean protocol"

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for verdict in self.verdicts:
            counts[verdict.verdict] = counts.get(verdict.verdict, 0) + 1
        unclassified = [v for v in self.verdicts
                        if v.claim.kind == "UNCLASSIFIED"]
        return {"claims": len(self.claims), "verdicts": counts,
                "broken": len(self.broken),
                # The mining gap, counted rather than footnoted: a claim-shaped
                # sentence the vocabulary does not recognise is work on the miner,
                # and a number nobody prints is a limit nobody fixes.
                "unclassified": len(unclassified),
                "unclassified_examples": [v.claim.text[:100]
                                          for v in unclassified[:3]]}

    def to_dict(self) -> dict:
        return {"root": self.root, "stack": list(self.stack),
                "summary": self.summary(), "notes": list(self.notes),
                "verdicts": [v.to_dict() for v in self.verdicts]}


# --------------------------------------------------------------------------- #
# The model this tree yields
# --------------------------------------------------------------------------- #

def _composition(root: Path, *, roots: tuple[str, ...] = (),
                 max_contracts: int = 12,
                 budget_s: float = 180.0) -> tuple[Any | None, str]:
    """Compose the tree into one target, or say why it did not.

    A claim about a *relation between contracts* ("the bank holds enough of its
    token to cover every balance") cannot be tested on any single contract: the
    solvency only exists once the bank and its token are one model. Composing is
    expensive, so it is bounded in contracts and in wall clock, and a bound that
    bites is reported rather than read as "no violation".
    """
    import time

    from ..control import load_source_tree
    from ..ingest.import_resolve import resolve_tree
    from ..ingest.protocol import build_protocol
    from ..ingest.solidity import scan_source
    from ..toolchain.enforce import self_test_authority

    started = time.monotonic()
    surfaces: dict[str, Any] = {}
    files = list(load_source_tree(root)) if root.is_dir() else [root.name]
    for relative in files:
        if not str(relative).endswith(".sol"):
            continue
        path = root / relative if root.is_dir() else root
        try:
            for surface in scan_source(path.read_text(errors="ignore"),
                                       Path(relative).name):
                if getattr(surface, "kind", "contract") == "contract":
                    surfaces[surface.name] = surface
        except Exception:  # noqa: BLE001 -- an unreadable file is a note
            continue
    if len(surfaces) < 2:
        return None, ("the tree declares fewer than two contracts, so there is no "
                      "relation to compose")
    if len(surfaces) > max_contracts:
        return None, (f"the tree declares {len(surfaces)} contracts and the "
                      f"composition is bounded at {max_contracts}; compose a "
                      "narrower tree or name a contract")
    try:
        declarations, _gaps = resolve_tree(str(root))
    except Exception:  # noqa: BLE001 -- declarations are an optimisation
        declarations = {}
    try:
        with self_test_authority("claims-composition"):
            target, report = build_protocol(surfaces, infer_links=True,
                                            name=root.stem or "protocol",
                                            roots=roots,
                                            declarations=declarations)
    except Exception as exc:  # noqa: BLE001 -- a refused build is a reason
        return None, f"the composition failed: {str(exc).splitlines()[0][:120]}"
    spent = time.monotonic() - started
    if spent > budget_s:
        return None, (f"the composition took {spent:.0f}s, over its "
                      f"{budget_s:.0f}s bound")
    modelled = len(list(target.ops())) if hasattr(target, "ops") else 0
    return target, (f"composed {len(surfaces)} contract(s) into one model in "
                    f"{spent:.1f}s ({modelled} operation(s))")


def _models(root: Path) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
    """Synthesise every production contract the way the rest of the toolkit does."""
    from ..control import load_source_tree
    from ..ingest.solidity import scan_source
    from ..ingest.synthesize import synthesize
    from ..ingest import detect_language

    notes: list[str] = []
    try:
        stack = tuple(filter(None, [detect_language(str(root))]))
    except Exception:  # noqa: BLE001 -- an unknown stack is a note, not a crash
        stack = ()
    models: dict[str, Any] = {}
    files = list(load_source_tree(root)) if root.is_dir() else [root.name]
    surfaces: list[Any] = []
    for relative in files:
        if not str(relative).endswith(".sol"):
            continue
        path = root / relative if root.is_dir() else root
        try:
            scanned = scan_source(path.read_text(errors="ignore"), Path(relative).name)
        except Exception as exc:  # noqa: BLE001 -- reported, never silently dropped
            notes.append(f"{relative}: not read ({exc})")
            continue
        surfaces.extend(scanned)
    # Every contract is synthesised against the tree, the way `pipeline`, `hunt`
    # and `drive` do it. A bare `synthesize(surface)` resolves neither an inherited
    # guard nor a base body, so on a real tree it derived **no invariant at all**
    # (36 contracts, 22-29 operations each, zero properties) and no certifier
    # instrument could ever act on a claim there. The registry supplies the code
    # that resolves a call; `constants` supplies the declarations (enum tables,
    # signatures) a narrowed closure would otherwise lose.
    registry = {surface.name: surface for surface in surfaces}
    for surface in surfaces:
        try:
            target, _report = synthesize(surface, registry=registry,
                                         constants=registry)
        except Exception as exc:  # noqa: BLE001
            notes.append(f"{surface.name}: no model ({exc})")
            continue
        models[surface.name] = (target, _report)
    return models, stack, notes


def _origins(target: Any) -> list[Any]:
    """The states a value-moving operation is measured from.

    Measuring from the rest state alone is the mistake this repository already
    learned once: a vault holds nothing before it is funded, so every payout
    moves zero and an unguarded drain reads as clean. The funded state is the
    one-hop neighbourhood, and both are tried.
    """
    states = [target.reset()]
    funded = target.reset()
    for op in target.ops():
        if "__value__" not in (getattr(op, "param_domain", {}) or {}):
            continue
        params = _param_set(target, op)
        for actor in op.actors:
            try:
                target.step(funded, op.name, actor, dict(params))
            except Exception:  # noqa: BLE001 -- a refused step changes nothing
                continue
    states.append(funded)
    return states


def _value_delta(target: Any, op: str, actor: str, params: dict) -> int:
    """How far the contract's own value moves when ``op`` is applied, at worst."""
    worst = 0
    for origin in _origins(target):
        state = copy.deepcopy(origin)
        before = _balance(target.snapshot(state))
        try:
            target.step(state, op, actor, dict(params))
        except Exception:  # noqa: BLE001 -- a refused step moves nothing
            continue
        worst = min(worst, _balance(target.snapshot(state)) - before)
    return worst


def _balance(snapshot: Any) -> int:
    from ..relations.discover import _flatten

    flat = _flatten(snapshot)
    total = 0
    for key, value in flat.items():
        if isinstance(value, int) and any(marker in key for marker in _VALUE_KEYS):
            total += value
    return total


def _param_set(target: Any, op: Any) -> dict:
    """One argument set from the operation's own declared domain."""
    params: dict = {}
    for name, values in (getattr(op, "param_domain", {}) or {}).items():
        if not values:
            continue
        params[name] = max(values, key=lambda value: (isinstance(value, int), value))
    return params


def _no_slot_reason(instrument: str, subject: Iterable[str], state: Any) -> str:
    """Why a value the claim names could not be located, precisely.

    "the model does not hold `totalVolume`" was the wrong answer when the value is
    a struct member inside a mapping the model holds with no entries: the model
    knows the shape and has nothing to put in it, and testing the claim would mean
    inventing a market. The difference matters, because the first is a model gap and
    the second is an assumption an operator has to grant.
    """
    tokens = "/".join(subject)
    empties = [str(key) for key, value in (state or {}).items()
               if isinstance(value, dict) and not value] if isinstance(state, dict) else []
    if len(empties) == 1:
        # Naming one of several empty mappings would be a guess about where the
        # value lives; with exactly one the fact is worth stating.
        return (f"{instrument}: the model holds no entries for `{empties[0]}`, so a "
                f"claim about `{tokens}` inside it cannot be tested without "
                f"inventing an entry, and the claim was not executed")
    return (f"{instrument}: the model does not hold `{tokens}`, so the claim was "
            f"not executed")


def _slot_path(state: Any, tokens: Iterable[str], depth: int = 3) -> tuple:
    """The path to the state leaf one of these tokens names.

    A value the model holds is not always a top-level state variable: a struct
    member (`m.totalVolume`) and a per-key mapping entry sit inside a nested dict,
    and a lookup that only checked the top level reported "the model does not hold
    `totalVolume`" for a value the model holds perfectly well.
    """
    if not isinstance(state, dict):
        return ()
    for token in tokens:
        if token in state:
            return (token,)
    if depth <= 0:
        return ()
    for key, value in state.items():
        if isinstance(value, dict):
            found = _slot_path(value, tokens, depth - 1)
            if found:
                return (key,) + found
    return ()


def _get_path(state: Any, path: tuple) -> Any:
    node = state
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def _set_path(state: dict, path: tuple, value: Any) -> None:
    node: Any = state
    for key in path[:-1]:
        node = node.get(key)
        if not isinstance(node, dict):
            return
    if path:
        node[path[-1]] = value


def _domain_combos(op: Any, *, zero_first: bool = True) -> list[dict]:
    """The operation's declared alphabet, enumerated from the declared domain.

    A value outside the declared domain is never invented: an argument the model
    says cannot be zero is not handed a zero, or the witness would be for an input
    the code cannot receive.

    Which end to start at is the instrument's question. A *bound* is tested at the
    boundary, so zero comes first. A *direction* needs the value to move, and a
    sweep that only tried zero read `totalMinted -= 0` as "no change" and reported
    the claim as holding over an argument that cannot move anything.
    """
    domain = getattr(op, "param_domain", {}) or {}
    combos: list[dict] = [{}]
    for param in sorted(domain):
        declared = list(domain.get(param) or ())
        if zero_first:
            values = [value for value in declared if value == 0] or declared
        else:
            values = sorted(declared, reverse=True)
        combos = [dict(base, **{param: value}) for base in combos
                  for value in values[:4]]
    return combos[:64]


def _empty_witnesses(claim: Claim, models: dict[str, Any]
                     ) -> tuple[list[str], bool, str]:
    """Can an operation leave a value set that the claim says stays empty?

    "`subject` must be empty" is the inverse boundary, and the author's claim is the
    oracle again: the value is seeded empty, every operation is applied, and a
    completed step that leaves it set is the witness. A mapping's "empty" is no
    entries, so a step that adds one is the same witness.
    """
    subject = tuple(getattr(claim, "subject", ()) or ())
    if not subject:
        return [], False, ("empty: the claim names no value the model could set, "
                           "so it was not executed")
    key = _model_for(claim, models)
    if key not in models:
        return [], False, f"empty: {key}"
    target, _report = models[key]
    state = target.reset()
    path = _slot_path(state, subject)
    if not path:
        return [], False, _no_slot_reason("empty", subject, state)
    name = path[-1]

    def is_empty(value: Any) -> bool:
        if isinstance(value, dict):
            return not value
        return value in (0, "", None)

    seed = copy.deepcopy(state)
    _set_path(seed, path, {} if isinstance(_get_path(seed, path), dict) else 0)
    witnesses: list[str] = []
    tried = 0
    for op in target.ops():
        for params in _domain_combos(op, zero_first=False):
            for actor in getattr(op, "actors", ()) or ():
                work = copy.deepcopy(seed)
                tried += 1
                try:
                    target.step(work, op.name, actor, dict(params))
                except Exception:  # noqa: BLE001 -- a refused step is the hold
                    continue
                after = _get_path(work, path)
                if not is_empty(after):
                    witnesses.append(
                        f"{actor}:{op.name}("
                        + ", ".join(f"{k}={v}" for k, v in sorted(params.items()))
                        + f") leaves {name} set to {after!r}")
                    break
            if witnesses:
                break
        if witnesses:
            break
    if witnesses:
        return witnesses[:3], True, (f"empty: {name} swept over {tried} "
                                     f"operation/argument combinations")
    return [], True, (f"empty: {name} swept over {tried} operation/argument "
                      f"combinations, and it stayed empty on every path that ran")


def _monotone_witnesses(claim: Claim, models: dict[str, Any]
                        ) -> tuple[list[str], bool, str]:
    """Does a completed step move the value the wrong way?

    "`totalMinted` only ever increases", "never decremented on sells" -- the
    author's claim is the oracle again, so no twin is needed: the value is seeded
    above zero and every operation is applied, and a completed step that leaves the
    value lower is the witness.

    The scope is the claim's own. A claim that names an operation ("on sells") is
    about that operation, so only the operations its text names are applied -- a
    `burn` that lowers the value does not break a claim about a `sell`. A claim that
    names none is universal and is swept against every operation, and the bound says
    which scope was used.
    """
    subject = tuple(getattr(claim, "subject", ()) or ())
    if not subject:
        return [], False, ("monotone: the claim names no value the model could "
                           "move, so it was not executed")
    key = _model_for(claim, models)
    if key not in models:
        return [], False, f"monotone: {key}"
    target, _report = models[key]
    state = target.reset()
    path = _slot_path(state, subject)
    name = path[-1] if path else ""
    if not path:
        return [], False, _no_slot_reason("monotone", subject, state)
    # Whole words only. A substring test read `mint` out of the value's own name
    # (`totalMinted`) and scoped the claim to `mint`, so a `burn` that decremented
    # the value was never applied and the claim came back holding -- a false hold
    # on the exact claim the instrument exists for.
    words = [word.casefold() for word in
             re.findall(r"[A-Za-z_][A-Za-z0-9_]*", getattr(claim, "text", "") or "")]
    named = [op.name for op in target.ops()
             if len(str(getattr(op, "name", ""))) > 2
             and any(word.startswith(str(getattr(op, "name", "")).casefold())
                     for word in words)]
    scope = named or [op.name for op in target.ops()]
    seed = copy.deepcopy(state)
    _set_path(seed, path, 1_000)
    baseline = _get_path(seed, path)
    witnesses: list[str] = []
    tried = 0
    for op in target.ops():
        if op.name not in scope:
            continue
        for params in _domain_combos(op, zero_first=False):
            for actor in getattr(op, "actors", ()) or ():
                work = copy.deepcopy(seed)
                tried += 1
                try:
                    target.step(work, op.name, actor, dict(params))
                except Exception:  # noqa: BLE001 -- a refused step is the hold
                    continue
                after = _get_path(work, path)
                if isinstance(after, int) and isinstance(baseline, int) \
                        and after < baseline:
                    witnesses.append(
                        f"{actor}:{op.name}("
                        + ", ".join(f"{k}={v}" for k, v in sorted(params.items()))
                        + f") lowers {name} from {baseline} to {after}")
                    break
            if witnesses:
                break
        if witnesses:
            break
    where = ("scoped to the operation(s) the claim names: " + ", ".join(named)
             if named else "no operation named, so every operation was applied")
    if witnesses:
        return witnesses[:3], True, (f"monotone: {name} swept over {tried} "
                                     f"operation/argument combinations ({where})")
    return [], True, (f"monotone: {name} swept over {tried} operation/argument "
                      f"combinations ({where}) and no completed step lowered it")


def _bounds_witnesses(claim: Claim, models: dict[str, Any]
                      ) -> tuple[list[str], bool, str]:
    """Can a caller write a value the claim says is forbidden?

    A bound claim -- "`minimumAmount` must be non-zero", "the fee must be at least
    the denominator" -- names a value and a boundary. The author's claim *is* the
    oracle, so no twin is needed: the model is asked whether any operation can
    write the value at the boundary the claim names. A write that completes is the
    witness; a write the operation's own guard refuses is the hold.

    Two honesty rules. The value must be one the model actually holds: a claim
    whose subject the model cannot name is *not executed*, never held, because the
    only thing worse than a gap is a clean verdict over a value nobody looked at.
    And the state is seeded positive first, so "the reset state is already zero"
    is not mistaken for a defect -- the claim is about the write path.
    """
    subject = tuple(getattr(claim, "subject", ()) or ())
    if not subject:
        return [], False, ("bounds: the claim names no value the model could "
                           "write, so it was not executed")
    key = _model_for(claim, models)
    if key not in models:
        return [], False, f"bounds: {key}"
    target, _report = models[key]
    state = target.reset()
    path = _slot_path(state, subject)
    name = path[-1] if path else ""
    if not path:
        return [], False, _no_slot_reason("bounds", subject, state)
    witnesses: list[str] = []
    seed = copy.deepcopy(state)
    _set_path(seed, path, 1_000)
    tried = 0
    for op in target.ops():
        for params in _domain_combos(op):
            for actor in getattr(op, "actors", ()) or ():
                work = copy.deepcopy(seed)
                tried += 1
                try:
                    target.step(work, op.name, actor, dict(params))
                except Exception:  # noqa: BLE001 -- a refused step is the hold
                    continue
                if _get_path(work, path) == 0 and _get_path(seed, path) != 0:
                    witnesses.append(
                        f"{actor}:{op.name}("
                        + ", ".join(f"{k}={v}" for k, v in sorted(params.items()))
                        + f") writes {name} = 0")
                    break
            if witnesses:
                break
        if witnesses:
            break
    if witnesses:
        return witnesses[:3], True, (f"bounds: {name} swept over {tried} "
                                     f"operation/argument combinations")
    return [], True, (f"bounds: {name} swept over {tried} operation/argument "
                      f"combinations, and no operation wrote it outside the "
                      f"claimed bound")


def _consults_caller(target: Any, op_name: str) -> bool:
    """Does this operation ask who is calling, or what they hold?"""
    for function in getattr(getattr(target, "contract", None), "functions", ()) or ():
        if getattr(function, "name", "") != op_name:
            continue
        body = getattr(function, "body", "") or ""
        return bool(_CALLER_INDEX.search(body) or _CALLER_COND.search(body))
    return False


#: An authority model this instrument does not read: a signature, a merkle proof,
#: a permit. A caller check is not the only way to authorise a payout, so its
#: absence is not a violation when one of these is present.
_UNREAD_AUTHORITY = re.compile(
    r"ecrecover|ECDSA\.recover|ECDSA\.tryRecover|_verifySignature|isValidSignature|"
    r"SignatureChecker|\bmerkle|MerkleProof|verifyProof|recoverSigner|permit\(", re.I)


def _unread_authority(target: Any) -> str:
    """The authorisation model this contract uses that `custody` cannot read."""
    for function in getattr(getattr(target, "contract", None), "functions", ()) or ():
        match = _UNREAD_AUTHORITY.search(getattr(function, "body", "") or "")
        if match:
            return match.group(0)
    return ""


def _unguarded_value_movers(models: dict[str, Any]
                            ) -> tuple[list[str], list[str]]:
    """(payouts with no guard, contracts whose authority model is not read)."""
    """Operations that move the contract's value with no guard the model can read.

    This is the executable form of "only the owner can move funds". A payout that
    reads a per-caller claim, or compares the caller to an authority, is guarded
    and is not a violation -- even when the model could not lower that check into
    a guard. A payout that consults nothing about its caller pays anyone.
    """
    findings: list[str] = []
    declined: list[str] = []
    for contract, (target, _report) in models.items():
        unread = _unread_authority(target)
        if unread:
            # A payout guarded by a signature, a merkle proof or a permit is not
            # unguarded: it is guarded by an authority model this instrument does
            # not read. Reporting it as a violation would be a false accusation,
            # so the contract is named and the instrument declines.
            declined.append(
                f"{contract} authorises through `{unread}`, an authority model "
                f"`custody` does not read, so its payouts were not judged")
            continue
        guarded: dict[str, bool] = {}
        try:
            for model in target.op_models():
                guarded[model.name] = bool(model.guards)
        except Exception:  # noqa: BLE001 -- no guard information, no claim tested
            guarded = {}
        if not guarded:
            continue
        for op in target.ops():
            if guarded.get(op.name, True) or _consults_caller(target, op.name):
                continue
            for actor in op.actors:
                delta = _value_delta(target, op.name, actor, _param_set(target, op))
                if delta < 0:
                    findings.append(
                        f"{contract}.{op.name} moves {-delta} of the contract's value "
                        f"with no guard, as {actor}")
                    break
    return findings, declined


def _field(record: Any, *names: str) -> str:
    """One field of a witness, whether it is a mapping or a record.

    The certificate's ``violations`` are plain dicts keyed ``invariant_id`` and
    ``minimal_sequence``. Reading ``.invariant`` off them returned ``""`` for
    every witness, so the certifier could find a counterexample and the claim
    layer would report none -- a silent false clean.
    """
    for name in names:
        value = (record.get(name) if isinstance(record, dict)
                 else getattr(record, name, None))
        if value:
            return str(value)
    return ""


def _sequence_text(record: Any, limit: int = 4) -> str:
    steps = (record.get("minimal_sequence") if isinstance(record, dict)
             else getattr(record, "sequence", None)) or ()
    parts = []
    for step in list(steps)[:limit]:
        actor = step.get("actor", "?") if isinstance(step, dict) else "?"
        action = step.get("action", "?") if isinstance(step, dict) else str(step)
        params = step.get("params", {}) if isinstance(step, dict) else {}
        args = ", ".join(f"{k}={v}" for k, v in params.items())
        parts.append(f"{actor}:{action}({args})")
    return " -> ".join(parts)


def _certify_family(models: dict[str, Any], families: Iterable[str],
                    *, depth: int = 2, budget: int = 40000
                    ) -> tuple[list[str], bool, str]:
    """Run the bounded-exhaustive certifier and keep witnesses of these families.

    Returns ``(witnesses, exhaustive, note)``. ``exhaustive`` is true only when
    **every** run over the models of this tree completed its bound: a search that
    stopped at its sequence budget is not a negative, and reading it as one is the
    false clean this repository refuses. Measured: the solvency fixture's
    composition is exhaustive at depth 2 (6,384 of 12,656 sequences) and truncates
    at depth 3 ("sequence budget 40000 reached at depth 3"), so depth 3 cannot be
    reported as "ran and found nothing".
    """
    from ..assurance.certify import CertifyConfig, certify

    wanted = tuple(families)
    witnesses: list[str] = []
    exhaustive = True
    ran = False
    truncations: list[str] = []
    for contract, (target, _report) in models.items():
        # A surface with no operation cannot break an invariant. The certifier
        # calls that an "empty alphabet" and reports it non-exhaustive, which on a
        # real tree is true of every interface beside every implementation -- and
        # treating it as a truncation made every claim on such a tree unsettled.
        # It is a model with nothing to search, not a search that stopped.
        try:
            if not list(target.ops()):
                continue
        except Exception:  # noqa: BLE001 -- an unreadable target is a note, not a pass
            exhaustive = False
            truncations.append(f"{contract}: the model could not list its operations")
            continue
        try:
            certificate = certify(target, CertifyConfig(max_depth=depth,
                                                        max_sequences=budget))
        except Exception:  # noqa: BLE001 -- a certifier that cannot run proves nothing
            exhaustive = False
            truncations.append(f"{contract}: the certifier could not run")
            continue
        ran = True
        if not getattr(certificate, "exhaustive", False):
            exhaustive = False
            reason = str(getattr(certificate, "truncated_reason", "") or
                         "the search did not complete its bound")
            truncations.append(f"{contract}: {reason}")
        for witness in getattr(certificate, "violations", ()) or ():
            invariant = _field(witness, "invariant_id", "invariant")
            if any(family in invariant for family in wanted):
                witnesses.append(f"{contract}: {invariant} broken by "
                                 f"{_sequence_text(witness)}")
    if witnesses:
        note = f"certified to depth {depth} (<= {budget} sequences)"
    elif exhaustive and ran:
        note = f"certified exhaustively to depth {depth} (<= {budget} sequences)"
    else:
        note = ("TRUNCATED: " + "; ".join(truncations[:2]) +
                f" -- a bounded search that stopped, never a negative "
                f"(depth {depth}, budget {budget})")
    return witnesses, (exhaustive and ran), note


def _scan_leads(root: Path, categories: Iterable[str],
                claim_file: str = "") -> tuple[list[str], list[str]]:
    """Static leads of these categories, split by whether they name this claim.

    A rule hit points at a *claim* only when it is in the claim's own file. The
    tree-level split matters: one unguarded `mint` in a tree of 36 contracts made
    **every** authorization claim `SUSPECT` -- 86 of them citing a file none of the
    claims were about -- which buried the claims the lead actually concerned. The
    tree-level leads are still returned, so the report can print them once instead
    of losing them.
    """
    from ..scan.engine import scan_tree

    wanted = tuple(categories)
    try:
        report = scan_tree(root)
    except Exception:  # noqa: BLE001 -- a scanner that cannot run yields no lead
        return [], []
    wanted_name = Path(claim_file).name if claim_file else ""
    mine: list[str] = []
    tree: list[str] = []
    for flag in getattr(report, "flags", ()) or ():
        category = str(getattr(flag, "category", "") or "")
        if not any(want in category for want in wanted):
            continue
        where = f"{getattr(flag, 'rule', '?')} at " \
                f"{getattr(flag, 'path', '?')}:{getattr(flag, 'line', '?')}"
        if wanted_name and Path(str(getattr(flag, "path", ""))).name == wanted_name:
            mine.append(where)
        else:
            tree.append(where)
    return mine[:5], tree[:5]


def _claimed_direction(text: str) -> str:
    """The rounding direction the claim itself states, when it states one."""
    low = text.casefold()
    if any(phrase in low for phrase in ("rounds down", "round down", "rounds to free",
                                        "never to a credit", "never credits more",
                                        "rounds against the user", "favours the protocol",
                                        "favors the protocol", "in favour of the protocol",
                                        "in favor of the protocol")):
        return "down"
    if any(phrase in low for phrase in ("rounds up", "round up", "rounds in the "
                                        "protocol's favour by charging")):
        return "up"
    return ""


#: The functions a "rounding favours the protocol" claim actually constrains.
_CREDIT_ROLES = ("convert", "deposit", "withdraw", "preview", "redeem",
                 "shares", "payout", "credit", "claim", "mint")


def _metamorphic(claim: Claim, models: dict[str, Any]) -> tuple[
        tuple[list[str], list[str]], bool, str]:
    """Compare two runs of the same model and look for a relative advantage.

    A claim about order is a universal statement ("the outcome does not depend on
    which of two equal calls goes first"). The metamorphic relations falsify it
    without an invariant: they run both orders from a fresh state and report the
    actor who ends strictly better in a field another position lost in.
    """
    from ..metamorphic.engine import MetamorphicConfig, run_metamorphic

    chosen = _model_for(claim, models)
    if chosen not in models:
        return ([], []), False, f"metamorphic: {chosen}"
    target = models[chosen][0]
    from ..ingest.source_model import source_authority

    try:
        # The same authorisation a `metamorphic --source` run uses: the operator's
        # own tree, under the source-review authority.
        with source_authority():
            report = run_metamorphic(target, MetamorphicConfig())
    except Exception as exc:  # noqa: BLE001 -- a refused run is a reason
        return ([], []), False, f"metamorphic: {str(exc).splitlines()[0][:120]}"
    leads = report.leads
    if leads:
        first = leads[0]
        loss = first.victim_loss or first.protocol_loss
        return ([f"{first.relation}: the {first.favored} actor ends "
                 f"{first.favored_gain} better in {first.primary_field or 'its value'} "
                 f"while another position loses {loss} -- a measured counterexample "
                 "to the claim, on the model"], []), True, (
            f"metamorphic: {len(leads)} divergence(s) over {report.plans_run} plan(s)")
    # A miss is only evidence when the engine actually ran the relations, and an
    # incomplete model can never be read as a held claim.
    ran = bool(report.plans_run) and report.verdict not in ("INCOMPLETE", "UNEVALUABLE")
    return ([], []), ran, (
        f"metamorphic: {report.verdict.lower().replace('_', ' ')} over "
        f"{report.plans_run} plan(s)")


def _flash(claim: Claim, models: dict[str, Any]) -> tuple[
        tuple[list[str], list[str]], bool, str]:
    """Fund the actor with borrowed value and ask whether the bundle repays.

    A claim that an attack needs capital is a claim about *funding*: the flash
    primitive credits the actor for one atomic bundle and measures the end state
    against the debt, so "you would need millions" is a number to test.
    """
    from ..ingest.source_model import source_authority
    from ..value.flash import PROFITABLE, UNMODELLED, flash_bundles

    chosen = _model_for(claim, models)
    if chosen not in models:      # `_model_for` returns the reason when it cannot
        return ([], []), False, f"flash: {chosen}"
    target = models[chosen][0]
    try:
        with source_authority():
            report = flash_bundles(target)
    except Exception as exc:  # noqa: BLE001 -- a refused run is a reason
        return ([], []), False, f"flash: {str(exc).splitlines()[0][:120]}"
    best = report.best
    if report.status == PROFITABLE and best is not None and best.net > 0:
        broken = ", ".join(best.broken) if best.broken else "no invariant named"
        return ([f"flash bundle: {report.own_capital} own unit(s) borrow "
                 f"{best.borrowed} and end {best.net} ahead of the debt "
                 f"({report.extractable_fraction:.2%} of the modelled backing); "
                 f"broke {broken}"], []), True, (
            f"flash: PROFITABLE over {report.scenarios} bundle(s), depth {report.depth}")
    if report.status == UNMODELLED:
        return ([], []), False, f"flash: {report.note or 'the model carries no value'}"
    return ([], []), report.status != UNMODELLED, (
        f"flash: {report.status.lower()} over {report.scenarios} bundle(s) at depth "
        f"{report.depth} -- a bounded miss, never a proof")


def _model_for(claim: Claim, models: dict[str, Any]) -> str:
    """Which model speaks for this claim, or the reason none does."""
    stem = Path(claim.file).stem
    if stem in models:
        return stem
    if "protocol" in models:
        # The operator asked for the composition, so the composition is the model
        # that speaks for a claim stated outside the source.
        return "protocol"
    if len(models) == 1:
        return next(iter(models))
    if not models:
        return "this tree produced no model, so no engine could run"
    return (f"the claim is stated in {claim.file} and the tree carries "
            f"{len(models)} models; name the contract the claim is about")


def _math_witnesses(claim: Claim, root: Path) -> tuple[list[str], int]:
    """Run the exact-rational differential against the claim's own direction.

    A rounding claim is a statement about *which way* a division moves. The
    instrument executes the contract's own integer arithmetic beside an exact
    ``Fraction`` reference over the same model, so the witness is the input where
    the integer result took the other direction -- not a style opinion about the
    formula.
    """
    import dataclasses

    from ..mathref import derive, engine, source

    path = root / claim.file if root.is_dir() else root
    if not path.is_file():
        return [], 0
    direction = _claimed_direction(claim.text)
    try:
        surfaces = __import__("blackheart.ingest.solidity", fromlist=["scan_source"]) \
            .scan_source(path.read_text(errors="ignore"), path.name)
    except Exception:  # noqa: BLE001 -- an unreadable file is no witness
        return [], 0
    named = {word for word in __import__("re").findall(r"[A-Za-z_][A-Za-z0-9_]{2,}",
                                                      claim.text)}
    candidates: list[tuple[str, str]] = []
    for surface in surfaces:
        # Only the contract that publishes the claim speaks for it. A library's
        # own ceiling helper is not the protocol's conversion, and judging it
        # against the claim's direction accuses an honest contract.
        if getattr(surface, "kind", "contract") != "contract":
            continue
        for function in surface.functions:
            if getattr(function, "visibility", "public") not in ("external", "public"):
                continue
            if getattr(function, "declaration_only", False):
                continue
            body = getattr(function, "body", "") or ""
            # A rounding site is a division, or the library call that performs
            # one -- ``Math.mulDiv`` is how most DeFi states its rounding.
            divides = ("/" in body or "mulDiv" in body or "divRounding" in body
                       or "ceilDiv" in body or "mulDivRoundingUp" in body)
            # "Rounding favours the protocol" constrains the conversions a user
            # is credited through, not every helper in the file: a legitimate
            # ceiling inside a fee path rounds up *in* the protocol's favour and
            # judging it against the claim's direction would accuse it.
            role = any(function.name.lower().startswith(prefix)
                       for prefix in _CREDIT_ROLES)
            if function.name in named or (role and divides and len(candidates) < 6):
                candidates.append((surface.name, function.name))
    found: list[str] = []
    checked = 0
    seen: set[str] = set()
    for contract, function in candidates[:6]:
        if function in seen:
            continue
        seen.add(function)
        try:
            model = source.extract_function(str(path), function, contract=contract)
        except Exception:  # noqa: BLE001
            continue
        inner = model.model
        if inner is None:
            continue
        invariant = derive.derived_invariant(function, inner)
        if invariant is None and direction:
            reference = derive.reference_ratio(inner.result)
            if reference:
                from ..mathref.model import MathInvariant

                invariant = MathInvariant(
                    inv_id=f"{function.lower()}-rounds-{direction}",
                    title=f"{function} rounds {direction} (the claim's own direction)",
                    kind="rounding", expr=inner.result, other=reference,
                    direction=direction)
        if invariant is None:
            continue
        if direction and invariant.direction != direction:
            invariant = dataclasses.replace(invariant, direction=direction)
        try:
            result = engine.run_math(engine.with_invariants(inner, (invariant,)))
        except Exception:  # noqa: BLE001
            continue
        checked += 1
        for witness in getattr(result, "witnesses", ()) or ():
            args = ", ".join(f"{k}={v}" for k, v in sorted(witness.params.items()))
            found.append(
                f"{contract}.{function}({args}) returned {witness.int_value} where the "
                f"exact ratio is {witness.exact_value} ({witness.attribution}); the "
                f"claim says it rounds {direction or 'as stated'}")
    return found, checked


def _manipulation(claim: Claim, root: Path,
                  control: str | Path | None) -> tuple[tuple[list[str], list[str]], bool, str]:
    """Price the venue's canonical manipulation against the claim.

    "The share price cannot be moved within a single transaction" is a claim
    about a *sequence*, so it needs an engine that composes one. The priced venue
    model derives its parameters from the target's own source and runs the
    canonical attack; a control that survives it is what turns the price into a
    contradiction of the claim. Without a control the result is a lead, never a
    broken claim.
    """
    from ..manipulation.model import run_model

    target = root if root.is_file() else _file_for_claim(claim, root)
    if target is None or not Path(target).is_file():
        return ([], []), False, "manipulation: no file to model"
    control_path = None
    if control is not None:
        candidate = Path(control)
        control_path = str(candidate if candidate.is_file()
                           else candidate / Path(target).name)
        if not Path(control_path).is_file():
            control_path = None
    try:
        result = run_model(str(target), control_source=control_path)
    except Exception as exc:  # noqa: BLE001 -- an unreadable venue is a reason
        return ([], []), False, f"manipulation: the venue model could not run ({exc})"
    verdict = getattr(result, "verdict", "")
    priced = getattr(getattr(result.target, "result", None), "net", None)
    net = f"{priced} wei" if priced is not None else "an unpriced amount"
    primitive = getattr(result.target, "primitive", "venue")
    if verdict == "LEAD":
        return ([f"the priced {primitive} model extracts {net} on this source "
                 f"while the control survives it"], []), True, "manipulation: priced"
    if verdict in ("LEAD_UNCONTROLLED", "CONTROL_ALSO_VULNERABLE"):
        return ([], [f"the priced {primitive} model extracts {net} but "
                     f"{'no control was supplied' if verdict == 'LEAD_UNCONTROLLED' else 'the control is also vulnerable'}"]), True, "manipulation: priced"
    if verdict == "NO_LEAD":
        return ([], []), True, f"manipulation: priced, {primitive} unprofitable"
    detail = (getattr(result.target, "detail", "") or "").strip()
    return ([], []), False, (
        f"manipulation: {detail or verdict.lower() or 'no venue matched'}")


def _file_for_claim(claim: Claim, root: Path) -> Path | None:
    candidate = root / claim.file
    if candidate.is_file():
        return candidate
    for found in root.rglob(Path(claim.file).name):
        return found
    return None


def _asymmetries(root: Path) -> list[str]:
    from ..ingest.guard_asymmetry import scan_tree as scan_asymmetries

    try:
        found = scan_asymmetries(root)
    except Exception:  # noqa: BLE001
        return []
    # Only a LEAD is a lead: an UNKNOWN writer applies a guard this tree cannot
    # read, and calling it unguarded is the guess the tool refuses to make.
    return [f"{item.contract}.{function} writes {item.slot} with no guard "
            f"({item.path}:{item.line})"
            for item in found if item.status == "LEAD"
            for function in item.unguarded][:5]


# --------------------------------------------------------------------------- #
# The audit
# --------------------------------------------------------------------------- #

def audit(root: str | Path, *, docs: Iterable[str | Path] = (), depth: int = 2,
          contract: str = "", protocol: bool = False,
          budget: int = 40000,
          control: str | Path | None = None) -> ClaimAudit:
    """Mine every claim, choose an instrument for each, and report the outcome."""
    path = Path(root)
    claims = extract_claims(path, docs=docs)
    models, stack, notes = _models(path)
    if contract:
        if contract in models:
            models = {contract: models[contract]}
        else:
            notes.append(f"{contract}: the tree does not declare this contract, so "
                         "no engine could act on it")
    composition = ""
    if protocol:
        # `--contract` roots the composition at that contract's link closure: two
        # implementations of one interface (a vulnerable bank beside its guarded
        # twin) make every link through that interface ambiguous, and an ambiguous
        # link is never guessed -- so the whole-tree composition is weaker than
        # the rooted one, not stronger. The composition is added *after* the
        # filter, or the filter would discard the model the flag exists to build.
        composed, composition = _composition(path, roots=(contract,) if contract else ())
        if composed is not None:
            models["protocol"] = (composed, None)
        else:
            notes.append(f"protocol: {composition}")
    if not models:
        return ClaimAudit(root=str(path), claims=tuple(claims), verdicts=tuple(
            ClaimVerdict(claim=c, verdict="NO_MODEL", instrument="none",
                         reason="the tree yielded no model, so nothing was tested")
            for c in claims), stack=stack, notes=tuple(notes))

    truncated = False
    tree_leads: list[str] = []
    custody: list[str] | None = None
    asymmetries: list[str] | None = None
    verdicts: list[ClaimVerdict] = []
    for claim in claims:
        instruments = adapt(claim, models=models, stack=stack)
        usable = [i for i in instruments if i.available]
        if not usable:
            verdicts.append(ClaimVerdict(
                claim=claim, verdict="UNTESTABLE", instrument="none",
                reason="; ".join(i.reason for i in instruments if i.reason)
                or "no instrument could reach this claim"))
            continue
        evidence: list[str] = []
        leads: list[str] = []
        used: list[str] = []
        bound_parts: list[str] = []
        executed = False
        # An executable instrument outranks a static rule: a rule hit is a
        # suspicion, and running the engine that can actually test the claim is
        # what turns it into a verdict. The static pack is consulted last.
        ordered = sorted(usable, key=lambda i: i.name.startswith("scan:"))
        for instrument in ordered:
            used.append(instrument.name)
            if instrument.name == "custody":
                if custody is None:
                    custody, declined = _unguarded_value_movers(models)
                    # A payout the instrument *declines* to judge is a bound on the
                    # instrument, never evidence of a break and never a lead: it
                    # decided nothing, and its own words say so.
                    bound_parts.extend(declined)
                # An instrument that declined did not run. A hold over a contract
                # whose authority model nobody read is the false clean this whole
                # layer exists to refuse, so the decline is scoped to the claim's
                # own contract and the claim is left without a verdict.
                owner = _model_for(claim, models)
                executed = executed or not any(owner in item for item in declined)
                evidence.extend(custody)
            elif instrument.name.startswith("model:"):
                families = instrument.name.split(":", 1)[1].split(",")
                found, ran, note = _certify_family(models, families,
                                                   depth=depth, budget=budget)
                executed = executed or ran
                truncated = truncated or (not ran)
                evidence.extend(found)
                bound_parts.append(note)
            elif instrument.name == "manipulation":
                priced, ran, note = _manipulation(claim, path, control)
                executed = executed or ran
                bound_parts.append(note)
                evidence.extend(priced[0])
                leads.extend(priced[1])
            elif instrument.name == "flash":
                priced, ran, note = _flash(claim, models)
                executed = executed or ran
                bound_parts.append(note)
                evidence.extend(priced[0])
                leads.extend(priced[1])
            elif instrument.name == "metamorphic":
                priced, ran, note = _metamorphic(claim, models)
                executed = executed or ran
                bound_parts.append(note)
                evidence.extend(priced[0])
                leads.extend(priced[1])
            elif instrument.name == "math":
                witnesses, checked = _math_witnesses(
                    claim, path if path.is_dir() else path.parent)
                if checked:
                    executed = True
                    bound_parts.append(f"math: {checked} function(s) swept")
                    evidence.extend(witnesses)
                else:
                    bound_parts.append(
                        "math: no function in this file could be read into an "
                        "arithmetic model, so the claim was not executed")
            elif instrument.name == "empty":
                found, ran, note = _empty_witnesses(claim, models)
                executed = executed or ran
                bound_parts.append(note)
                evidence.extend(found)
            elif instrument.name == "monotone":
                found, ran, note = _monotone_witnesses(claim, models)
                executed = executed or ran
                bound_parts.append(note)
                evidence.extend(found)
            elif instrument.name == "bounds":
                found, ran, note = _bounds_witnesses(claim, models)
                executed = executed or ran
                bound_parts.append(note)
                evidence.extend(found)
            elif instrument.name == "asymmetry":
                if asymmetries is None:
                    asymmetries = _asymmetries(path if path.is_dir() else path.parent)
                evidence.extend(asymmetries)
            elif instrument.name.startswith("scan:"):
                categories = instrument.name.split(":", 1)[1].split(",")
                static, tree_level = _scan_leads(path if path.is_dir() else path,
                                                 categories, claim.file)
                tree_leads.extend(tree_level)
                # A rule hit is a lead, never a witness: it is recorded separately
                # so a static match can never read as a broken claim. The priced
                # lead an earlier instrument collected travels with it.
                if static:
                    verdicts.append(ClaimVerdict(
                        claim=claim, verdict="SUSPECT",
                        instrument=",".join(used),
                        evidence=tuple(static + leads + evidence),
                        bound="; ".join(bound_parts) or "bounded by the instruments listed",
                        reason="a static rule points at this claim; no witness yet"))
                    break
        else:
            if evidence:
                verdict, reason = "BROKEN", ""
            elif leads:
                verdict, reason = "SUSPECT", (
                    "an executable instrument produced a priced lead that the "
                    "claim does not survive, but no control discriminates it")
            elif truncated:
                # A search that stopped at its budget cannot support the claim: an
                # incomplete instrument outranks one that merely found nothing.
                verdict, reason = "NO_LEAD", (
                    "an executable instrument stopped at its bound, so the claim "
                    "was not settled -- a truncated search is neither a witness "
                    "nor a negative")
            elif executed:
                verdict, reason = "HOLDS_IN_BOUND", (
                    "every executable instrument ran and found nothing")
            elif bound_parts:
                # An executable instrument was offered and could not run: say what
                # it was missing, not that only static rules looked. A claim whose
                # subject the model cannot name is a gap, and the gap is the point.
                verdict, reason = "NO_LEAD", "; ".join(bound_parts)
            else:
                verdict, reason = "NO_LEAD", (
                    "only static rules could look at this claim, and they found "
                    "nothing -- a fact about the rules, not a test of the claim")
            verdicts.append(ClaimVerdict(
                claim=claim, verdict=verdict, instrument=",".join(used),
                evidence=tuple(evidence[:5]),
                bound="; ".join(bound_parts) or "bounded by the instruments listed",
                reason=reason))
            continue
    if composition:
        notes.append(f"protocol: {composition}")
    if tree_leads:
        # A lead in another file is a lead on the *tree*, not on the claim it
        # happened to be compared with. It is printed once, so it is not lost and
        # it does not turn every claim into a suspect.
        notes.append("tree-level leads (not attached to a claim): "
                     + "; ".join(sorted(set(tree_leads))[:5]))
    return ClaimAudit(root=str(path), claims=tuple(claims),
                      verdicts=tuple(verdicts), stack=stack, notes=tuple(notes))


def render(audit_result: ClaimAudit) -> str:
    """A report that never lets a bounded negative read as a clean protocol."""
    summary = audit_result.summary()
    lines = [
        f"claims audited: {summary['claims']} | stack: "
        f"{', '.join(audit_result.stack) or 'unknown'}",
        "  " + ", ".join(f"{k}: {v}" for k, v in sorted(summary["verdicts"].items()))
        or "  no claims found",
    ]
    if summary.get("unclassified"):
        lines.append(
            f"  mining gap: {summary['unclassified']} claim-shaped sentence(s) the "
            f"vocabulary does not classify, so no instrument could look at them "
            f"(e.g. {summary['unclassified_examples'][0]!r}) -- a miner backlog, "
            f"not a result")
    if not audit_result.claims:
        lines.append("")
        lines.append("no claim found: the tree states nothing about its own safety, "
                     "so there is nothing here to break -- this is not a clean tree")
    for verdict in audit_result.verdicts:
        lines.append("")
        lines.append(f"{verdict.verdict:14s} {verdict.claim.kind:14s} "
                     f"{verdict.claim.file}:{verdict.claim.line}")
        lines.append(f"  claim: {verdict.claim.text}")
        lines.append(f"  via:   {verdict.instrument}")
        for item in verdict.evidence:
            lines.append(f"    -> {item}")
        if verdict.reason:
            lines.append(f"  why:   {verdict.reason}")
        if verdict.bound:
            lines.append(f"  bound: {verdict.bound}")
    if audit_result.notes:
        lines.append("")
        for note in audit_result.notes[:5]:
            lines.append(f"note: {note}")
    return "\n".join(lines)
