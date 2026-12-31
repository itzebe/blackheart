"""Failure-directed planning: ask the model *why* it refused, and work backwards.

A breadth-first search over every operation, actor and parameter value is what
makes a bounded certificate complete -- and it is also why a four-step lifecycle
(``deposit -> open -> vote -> claim``) is unreachable inside a benchmark budget:
the alphabet is ~600 branches per step, and the chain is four specific ones.

This module is the other direction. It runs the operation it wants, reads the
model's own record of *which guard refused* (``SynthesizedTarget.last_failure``),
turns that guard into the state paths it reads, and tries the operations that
*write* those paths. A flipper whose own precondition fails is chained the same
way, recursively, so the plan is built backwards from the goal instead of
enumerated forwards from the start.

Two properties keep it honest:

  * **Nothing is invented.** Every step is a real ``(operation, actor, params)``
    the model accepted, executed against the real state. The planner never
    fabricates a value to satisfy a guard; it only chooses an operation and a
    declared parameter value, and if the model refuses it, the step is dropped.
  * **A plan is not a proof.** A returned plan is a candidate path; the caller
    certifies it with :func:`blackheart.discovery.certify.certify_path`, which
    re-runs it and reports whether the violation reproduces. A planner that finds
    nothing says so and claims nothing about safety.
"""

from __future__ import annotations

import copy
import itertools
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from ..models import AttackStep
from ..statespace.model import violated

#: ``"<func>: guard <i> refused"`` -- a top-level ``require``/modifier guard.
#: The same guard *raising* (a mapping key that does not exist yet) is the same
#: refusal: the model could not evaluate the condition, which is what the planner
#: has to satisfy.
_GUARD_RE = re.compile(r"^.*: guard (\d+) (?:refused|raised)")
#: ``"<func>: step <i> reverts"`` or ``"<func>: step <i> ... raised ..."``.
_STEP_RE = re.compile(r"^.*: step (\d+) (?:reverts|.*raised)")
#: The state-path marker for "any key": a path is compared at the field level,
#: never at the key level, because the key a writer chose is a parameter the
#: planner is about to choose.
ANY = "*"


@dataclass
class PlanResult:
    """The outcome of one planning run. ``steps`` is a candidate, not a proof."""

    target: str = ""
    goal: str = ""
    steps: list[AttackStep] = field(default_factory=list)
    invariant: str = ""
    attempts: int = 0
    reason: str = ""
    #: Per-goal diagnosis of *why* a plan was missed: the guard the goal refused
    #: on from the initial state, and the flippers that write what it reads. A
    #: bare "ran out" hides whether the goal is unreachable through the model
    #: (every flipper itself refuses) or merely beyond the budget.
    diagnostics: list[dict] = field(default_factory=list)
    #: What the plan assumes beyond the code: an address other than the
    #: adversary's, for example. Named, never hidden in a step list.
    assumptions: list[str] = field(default_factory=list)

    @property
    def found(self) -> bool:
        return bool(self.steps) and bool(self.invariant)

    def to_dict(self) -> dict:
        return {
            "target": self.target, "goal": self.goal,
            "found": self.found, "invariant": self.invariant,
            "attempts": self.attempts, "reason": self.reason,
            "diagnostics": list(self.diagnostics),
            "steps": [{"index": s.index, "actor": s.actor, "action": s.action,
                       "params": dict(s.params),
                       "target_contract": s.target_contract}
                      for s in self.steps],
        }


# --------------------------------------------------------------------------- #
# Reading the model's own failure record
# --------------------------------------------------------------------------- #

def _sub_target(target: Any, op_name: str) -> Any:
    """The target that owns ``op_name``'s model (a composition namespaces them)."""
    targets = getattr(target, "targets", None)
    if isinstance(targets, dict) and "." in op_name:
        return targets.get(op_name.split(".", 1)[0])
    return target


def _model_of(target: Any, op_name: str) -> Any:
    sub = _sub_target(target, op_name)
    getter = getattr(sub, "op_model", None)
    if callable(getter):
        return getter(op_name.split(".", 1)[-1])
    return None


def _failure_text(target: Any, op_name: str) -> Optional[str]:
    """The model's own record of why the last attempt at ``op_name`` failed."""
    return getattr(_sub_target(target, op_name), "last_failure", None)


def _calldata_gap(target: Any, op_name: str) -> str:
    """A gate that reads an opaque ``bytes`` parameter byte by byte, named.

    ``if (data.length >= 4 && data[0] == 104 && data[1] == 55 && ...)`` is the
    code spelling a selector out of a ``bytes`` argument: the value it accepts is
    **calldata for another function**, and a model whose bytes parameter carries
    no calldata cannot supply it. That is a gap in the model, not a refusal by the
    target, so it is reported with the bytes compared -- never left as the bare
    "reverts" an operator cannot act on.
    """
    model = _model_of(target, op_name)
    if model is None:
        return ""
    params = set(getattr(model, "params", ()) or ())
    by_param: dict[str, dict[int, int]] = {}
    # Every gate is read, not only the one the model happened to refuse on: the
    # DAO refuses on a hash comparison first, and the byte comparison that makes
    # the value unobtainable sits further down the same operation.
    for cond, _truth, _hard in _gate_conditions(model):
        for name, bytes_ in _byte_comparisons(cond, params).items():
            by_param.setdefault(name, {}).update(bytes_)
    notes = []
    for name, bytes_ in by_param.items():
        ordered = [bytes_[i] for i in sorted(bytes_)]
        spelled = "0x" + "".join(f"{b:02x}" for b in ordered if b is not None)
        notes.append(
            f"{name} is compared byte by byte ({', '.join(str(b) for b in ordered)}"
            f" = {spelled}); that value is calldata for another function and the "
            "model's opaque bytes parameter carries none -- a calldata gap, not a "
            "refusal by the target")
    return "; ".join(notes)


def _failure_condition(target: Any, op_name: str) -> Optional[tuple]:
    """The condition node the model refused on, or ``None`` when it cannot name one.

    The model records *why* it failed: a guard index for a top-level ``require``,
    a statement index for an ``if (...) throw``/``revert``, or a raise inside a
    conditional statement. A failure it cannot attribute (an unmodelled helper, a
    call it could not resolve) names no condition, and the caller then has
    nothing to work backwards from -- which is reported, never guessed.
    """
    failure = _failure_text(target, op_name)
    model = _model_of(target, op_name)
    if not failure or model is None:
        return None
    match = _GUARD_RE.match(failure)
    if match:
        index = int(match.group(1))
        guards = tuple(getattr(model, "guards", ()) or ())
        return guards[index] if 0 <= index < len(guards) else None
    match = _STEP_RE.match(failure)
    if match:
        index = int(match.group(1))
        items = tuple(getattr(model, "ordered", ()) or ())
        if 0 <= index < len(items):
            return getattr(items[index], "condition", None)
    return None


# --------------------------------------------------------------------------- #
# State paths: what a condition reads, what an effect writes
# --------------------------------------------------------------------------- #

def _state_names(target: Any, op_name: str) -> set[str]:
    """The contract's persistent state names, from its deployed snapshot."""
    try:
        snapshot = _sub_target(target, op_name).reset()
    except Exception:  # noqa: BLE001 -- a target that cannot reset has no names
        return set()
    if not isinstance(snapshot, dict):
        return set()
    contract = op_name.split(".", 1)[0] if "." in op_name else ""
    if contract and isinstance(snapshot.get(contract), dict):
        return set(snapshot[contract])
    return set(snapshot)


def _paths_in(node: Any, state: set[str], resolve: Any = None) -> set[str]:
    """Every state path a condition node reads, normalised at the key level.

    A guard that reads through a view (``balanceOf(msg.sender) == 0``, the shape
    every token-holder modifier takes) names no state by itself, so ``resolve``
    is asked what the view reads. Without it the planner would have nothing to
    work backwards from and would fall back to guessing at operations.
    """
    if not isinstance(node, tuple) or not node:
        return set()
    kind = node[0]
    if kind == "id":
        return {node[1]} if node[1] in state else set()
    if kind == "member":
        return {f"{path}.{node[2]}" for path in _paths_in(node[1], state, resolve)}
    if kind == "index":
        return {f"{path}[{ANY}]" for path in _paths_in(node[1], state, resolve)}
    out: set[str] = set()
    if kind == "call":
        if resolve is not None:
            out |= resolve(node[1])
        for part in node[2:]:
            if isinstance(part, tuple):
                out |= _paths_in(part, state, resolve)
        return out
    for part in node[1:]:
        if isinstance(part, tuple):
            out |= _paths_in(part, state, resolve)
    return out


def _prefixes(path: str) -> set[str]:
    """The path and every prefix of it (``a[*].b`` -> ``{a[*].b, a[*], a}``)."""
    out: set[str] = set()
    current = path
    while current:
        out.add(current)
        cut = max(current.rfind("["), current.rfind("."))
        if cut <= 0:
            break
        current = current[:cut]
    return out


def _effect_paths(model: Any) -> set[str]:
    """Every state path an operation writes, normalised at the key level."""
    out: set[str] = set()
    for effect in tuple(getattr(model, "effects", ()) or ()):
        if getattr(effect, "local", False):
            continue
        target = getattr(effect, "target", "")
        if not target:
            continue
        path = f"{target}[{ANY}]" if getattr(effect, "index", None) is not None else target
        member = getattr(effect, "member", "") or ""
        if member:
            path = f"{path}.{member}"
        for step in tuple(getattr(effect, "path", ()) or ()):
            if not isinstance(step, tuple) or not step:
                continue
            if step[0] == "member":
                path = f"{path}.{step[1]}"
            elif step[0] == "index":
                path = f"{path}[{ANY}]"
        out |= _prefixes(path)
    return out


# --------------------------------------------------------------------------- #
# Candidate steps
# --------------------------------------------------------------------------- #

def _param_sets(op: Any, cap: int) -> list[dict[str, Any]]:
    """The operation's declared parameter combinations, attack corners first."""
    from .certify import _op_param_sets

    sets = _op_param_sets(op)
    return sets[:cap] if cap else sets


def _param_ids(node: Any) -> set[str]:
    """Every identifier a condition node names."""
    out: set[str] = set()
    stack = [node]
    while stack:
        item = stack.pop()
        if not isinstance(item, tuple) or not item:
            continue
        if item[0] == "id" and len(item) > 1 and isinstance(item[1], str):
            out.add(item[1])
        stack.extend(part for part in item[1:] if isinstance(part, tuple))
    return out


def _state_frame(state: Any, op_name: str) -> dict:
    """The operation's own contract state, for evaluating a guard.

    A composed target keeps one dict per contract; a single target's state *is*
    the frame. An empty frame made every guard unreadable, which reads as
    "unknown" and silently skipped the gate.
    """
    if not isinstance(state, dict):
        return {}
    contract = op_name.split(".", 1)[0] if "." in op_name else ""
    if contract and isinstance(state.get(contract), dict):
        return state[contract]
    return state


def _guard_passes(guard: Any, frame: dict, actor: str,
                  params: dict) -> Optional[bool]:
    """Whether a gate condition holds, or ``None`` when the model cannot say.

    ``balanceOf(msg.sender) != 0`` names a call, so it cannot be evaluated over
    arguments alone. ``None`` is "unknown", never "false": an unknown gate must
    not veto the arguments that satisfy the gates the model *can* read, and the
    execution that follows is what decides it.
    """
    from blackheart.ingest.synthesize import _eval

    try:
        return bool(_eval(guard, frame, actor, params, {}))
    except Exception:  # noqa: BLE001 -- an unreadable gate is not a failure
        return None


def _gate_conditions(model: Any) -> list[tuple[Any, bool, bool]]:
    """The conditions an operation's arguments must satisfy.

    ``if (cond) { ... } else { throw; }`` is not recorded as a guard -- every
    effect of the body carries the condition and the ``else`` is a bare revert --
    so a planner that reads only ``guards`` cannot see what the operation
    requires. Each entry is ``(condition, truth, hard)``:

    * a guard proceeds when the condition is **true** (hard);
    * a ``revert`` step with condition ``C`` proceeds when ``C`` is **false**
      (hard);
    * a conditional effect applies when ``C`` is **true** (soft: it shapes the
      state the plan needs, but an effect that does not apply is not a refusal).
    """
    out: list[tuple[Any, bool, bool]] = []
    seen: set[tuple[str, bool]] = set()

    def add(cond: Any, truth: bool, hard: bool) -> None:
        if not isinstance(cond, tuple):
            return
        key = (repr(cond), truth)
        if key in seen:
            return
        seen.add(key)
        out.append((cond, truth, hard))

    for cond in tuple(getattr(model, "guards", ()) or ()):
        add(cond, True, True)
    for step in tuple(getattr(model, "ordered", ()) or ()):
        cond = getattr(step, "condition", None)
        if getattr(step, "kind", "") == "revert":
            add(cond, False, True)
        else:
            add(cond, True, False)
    return out


def _knobs(condition: Any, params: dict, frame: dict | None = None) -> list[str]:
    """The parameters a condition reads, deploy inputs included.

    A guard reads the *state* slot (``closingTime``) while the actor chooses the
    declared deployment input (``__deploy__closingTime``); both are the same
    knob, and the executor applies the input before the body runs -- **once**,
    because a deployment value is a fact about the deployment: the first
    operation that carries one fixes it, and every later operation sees the
    fixed value. A slot already fixed is not a knob any more, or the plan would
    choose two closing times for one deployment. The clock is the same shape: a
    condition names ``block.timestamp`` as a member node, and the actor waiting
    is the declared ``__block_timestamp__`` input.
    """
    fixed = set()
    if isinstance(frame, dict):
        chosen = frame.get("__deploy_chosen__")
        if isinstance(chosen, tuple):
            fixed = set(chosen)
    out: list[str] = []
    for name in sorted(_param_ids(condition)):
        if name in params:
            out.append(name)
        elif "__deploy__" + name in params and name not in fixed:
            out.append("__deploy__" + name)
    if "__block_timestamp__" in params and any(
            item == ("member", ("id", "block"), "timestamp")
            for item in _nodes(condition)):
        out.append("__block_timestamp__")
    return out


def _nodes(node: Any) -> list[Any]:
    out: list[Any] = []
    stack = [node]
    while stack:
        item = stack.pop()
        if not isinstance(item, tuple) or not item:
            continue
        out.append(item)
        stack.extend(part for part in item[1:] if isinstance(part, tuple))
    return out


def _is_knob_node(node: Any, name: str) -> bool:
    """Whether a node names the knob ``name`` (the clock is a member node)."""
    if node == ("id", name):
        return True
    return (name == "__block_timestamp__"
            and node == ("member", ("id", "block"), "timestamp"))


def _mentions_sender(node: Any) -> bool:
    """Whether a condition names the caller, so *who* sends is what it gates."""
    return any(item == ("sender",) for item in _nodes(node))


def _new_container_keys(before: Any, after: Any) -> dict[str, set]:
    """Keys a step added to a container the state holds -- an id it created.

    ``open`` writes ``rounds[nextRound]`` and the next step must name that id:
    the key the state *gained*, never the all-minimum index the alphabet starts
    at (the DAO's slot 0 is empty, and its first proposal is id 1).
    """
    out: dict[str, set] = {}
    if not isinstance(before, dict) or not isinstance(after, dict):
        return out
    for slot, value in after.items():
        prior = before.get(slot)
        if not isinstance(value, dict) or not isinstance(prior, dict):
            continue
        added = {key for key in value if key not in prior}
        grown, was = value.get("length"), prior.get("length")
        if isinstance(grown, int) and isinstance(was, int) and grown > was:
            added |= set(range(was, grown))
        added.discard("length")
        if added:
            out[slot] = added
    return out


def _byte_comparisons(node: Any, params: set[str],
                      negated: bool = False) -> dict[str, dict[int, int]]:
    """`bytes` positions an operation pins to a constant, with its polarity.

    ``if (data[0] != 104 || data[1] != 55) revert`` and
    ``if (data[0] == 104 && data[1] == 55) ...`` are the same constraint; a
    negation flips ``!=`` into an equality and passes through ``&&``/``||``
    (De Morgan), which is what makes both spellings readable.
    """
    out: dict[str, dict[int, int]] = {}
    if not isinstance(node, tuple) or not node:
        return out
    if node[0] == "not" and len(node) > 1:
        return _byte_comparisons(node[1], params, not negated)
    if node[0] == "bin" and len(node) == 4 and node[1] in ("==", "!="):
        equal = (node[1] == "==") != negated
        if equal:
            sides = (node[2], node[3])
            index = next((s for s in sides if s[0] == "index" and len(s) == 3),
                         None)
            literal = next((s for s in sides if s[0] == "num"), None)
            if index is not None and literal is not None:
                base, position = index[1], index[2]
                if (base[0] == "id" and base[1] in params
                        and position[0] == "num" and isinstance(position[1], int)
                        and isinstance(literal[1], int)
                        and 0 <= literal[1] <= 255):
                    out.setdefault(str(base[1]), {})[position[1]] = literal[1]
    for part in node[1:]:
        if isinstance(part, tuple):
            for name, bytes_ in _byte_comparisons(part, params, negated).items():
                out.setdefault(name, {}).update(bytes_)
    return out


def _root_name(node: Any) -> Optional[str]:
    """The state name a path starts from (``proposals[_id].yea`` -> proposals)."""
    while isinstance(node, tuple) and node:
        if node[0] == "id" and len(node) > 1:
            return str(node[1])
        if node[0] in ("member", "index") and len(node) > 1:
            node = node[1]
            continue
        return None
    return None


def _created_bindings(target: Any, op_name: str, created: dict[str, set],
                      params: dict) -> dict[str, Any]:
    """Bind each new id to the parameter that indexes the container it is in.

    The rule is structural, not name-based: wherever the operation indexes a
    container the earlier step grew (``rounds[_id]``, ``orders[_orderId]``,
    ``requests[_request]``), the index parameter takes the created key.
    """
    if not created or not params:
        return {}
    model = _model_of(target, op_name)
    if model is None:
        return {}
    nodes: list[Any] = [cond for cond, _t, _h in _gate_conditions(model)]
    for step in getattr(model, "ordered", ()):
        nodes.extend(getattr(step, attr, None)
                     for attr in ("condition", "index", "value", "target"))
    out: dict[str, Any] = {}
    for root in nodes:
        for item in _nodes(root):
            if item[0] != "index" or len(item) != 3:
                continue
            slot = _root_name(item[1])
            index = item[2]
            if slot in created and index and index[0] == "id" \
                    and index[1] in params:
                out.setdefault(index[1], min(created[slot]))
    return out


def _threshold_values(gates: list[tuple[Any, bool, bool]], frame: dict,
                      actor: str, params: dict, name: str) -> list[int]:
    """The constants a gate compares ``name`` against, and their neighbours.

    The DAO's ``newProposal`` refuses a debating period below
    ``minProposalDebatePeriod`` (1209600, a *seeded state value*), and the
    declared alphabet stops at 100: the argument that satisfies the gate was
    outside the space, so the operation read as unreachable when it was only
    unasked. A value the code itself compares against is derived from the
    code, never guessed.
    """
    from blackheart.ingest.synthesize import _eval

    out: set[int] = set()
    for cond, _truth, _hard in gates:
        for node in _nodes(cond):
            if node[0] != "bin" or node[1] not in ("<", "<=", ">", ">=", "==", "!="):
                continue
            lhs, rhs = node[2], node[3]
            if not (isinstance(lhs, tuple) and isinstance(rhs, tuple)):
                continue
            if _is_knob_node(lhs, name):
                other = rhs
            elif _is_knob_node(rhs, name):
                other = lhs
            else:
                continue
            try:
                value = _eval(other, frame, actor, params, {})
            except Exception:  # noqa: BLE001 -- an unreadable constant is skipped
                continue
            if isinstance(value, int) and not isinstance(value, bool):
                out.update({value - 1, value, value + 1})
    return sorted(v for v in out if v >= 0)


def _satisfy_all(gates: list[tuple[Any, bool, bool]], frame: dict,
                 actor: str,
                 params: dict, domain: dict,
                 want: int = 2) -> list[dict[str, Any]]:
    """Arguments that satisfy **every** readable gate, by coordinate ascent.

    A cross product over six knobs reaches 4**6 combinations before it reaches
    the two that matter (``_debatingPeriod`` small *and* ``block.timestamp``
    past ``closingTime``), so the assignment is searched coordinate-wise: each
    knob takes the value that satisfies the most gates, repeated to a fixpoint.
    A gate whose condition names a call is *unknown* rather than false, because
    ``balanceOf(msg.sender) != 0`` cannot be decided over arguments -- the
    execution that follows decides it.

    This is evaluation, not execution: every candidate handed back is already
    gate-consistent, and each one the caller executes costs one attempt.
    """
    from .certify import _boundary_values, _priority_values

    # Only a knob the actor sets here can be steered. A gate on a *state*
    # variable (``if (paused) revert()``) is not an argument this operation
    # carries, and counting it as one made ``len(values) != len(knobs)`` hold
    # always, so steering returned nothing and the goal ran only at its
    # all-minimum corner -- ``stake`` refused on ``amount == 0`` for 20 000
    # attempts. The state gate is still checked by ``complete``.
    knobs = sorted({knob for cond, _truth, _hard in gates
                    for knob in _knobs(cond, params, frame)
                    if knob in domain})
    if not knobs:
        return []
    values: dict[str, list[Any]] = {}
    for name in knobs:
        options = _priority_values(name, _boundary_values(domain.get(name, ())))
        if not options:
            continue
        # The declared values keep their order (a small ``msg.value`` and the
        # model's own clock first), and a constant the code compares against is
        # appended: it is the fallback when nothing declared satisfies the gate,
        # not the default. Preferring the threshold made a deposit choose a
        # timestamp large enough to underflow the accrual it never needed.
        options = list(options)
        if isinstance(options[0], int) and not isinstance(options[0], bool):
            for value in _threshold_values(gates, frame, actor, params, name):
                if value not in options:
                    options.append(value)
        values[name] = options
    if len(values) != len(knobs):
        return []

    def satisfied(assign: dict[str, Any]) -> int:
        return sum(1 for cond, truth, _hard in gates
                   if _guard_passes(cond, frame, actor, assign) in (truth, None))

    def complete(assign: dict[str, Any]) -> bool:
        # Every condition, soft included: ``if (cond) { ... } else { throw; }``
        # records the gate on the body's *effects* and leaves the ``else`` a bare
        # revert, so a candidate that satisfies only the guards reaches an
        # operation that reverts at its own first statement.
        return all(_guard_passes(cond, frame, actor, assign) in (truth, None)
                   for cond, truth, _hard in gates)

    # A gate chain is selected by its few small-domain knobs (a boolean, an
    # opaque flag) and shaped by the numeric ones. Enumerating the switches and
    # climbing the numbers is what finds "propose without a curator, wait out
    # the creation window" inside a bounded number of evaluations; a bare climb
    # stalls, because flipping `_newCurator` fixes one gate and breaks the next.
    switches = [name for name, options in values.items() if len(options) <= 3]
    rangey = [name for name in knobs if name not in switches]
    starts: list[dict[str, Any]] = [dict(params)]
    top = dict(params)
    for name, options in values.items():
        numerics = [v for v in options if isinstance(v, int)
                    and not isinstance(v, bool)]
        top[name] = max(numerics) if numerics else options[-1]
    starts.append(top)
    combos = 1
    for name in switches:
        combos *= len(values[name])
    if switches and combos <= 24:
        for combination in itertools.product(*(values[name] for name in switches)):
            seed = dict(params)
            seed.update(zip(switches, combination))
            starts.append(seed)

    def cross(assign: dict[str, Any]) -> dict[str, Any]:
        """Move every knob of one unsatisfied gate together.

        A conjunction cannot be crossed one coordinate at a time: ``value >=
        minDeposit && now >= unlockTime`` is false with either alone, so a
        coordinate ascent never moves. The gate's own knobs are crossed -- a
        bounded product over values the code already declares -- and the first
        combination that satisfies that gate is the seed for the next climb.
        """
        for cond, truth, _hard in gates:
            if _guard_passes(cond, frame, actor, assign) in (truth, None):
                continue
            own = [name for name in _knobs(cond, assign, frame)
                   if name in values]
            if not own or len(own) > 4:
                continue
            product = 1
            for name in own:
                product *= len(values[name])
            if product > 96:
                continue
            for combo in itertools.product(*(values[name] for name in own)):
                trial = dict(assign)
                trial.update(zip(own, combo))
                if _guard_passes(cond, frame, actor, trial) in (truth, None):
                    return trial
        return assign

    out: list[dict[str, Any]] = []
    for base in starts:
        current = base
        for _ in range(4):
            if complete(current):
                break
            moved = False
            for name in rangey or knobs:
                if complete(current):
                    break
                here = satisfied(current)
                for value in values[name]:
                    trial = dict(current)
                    trial[name] = value
                    score = satisfied(trial)
                    if score > here:
                        current, here, moved = trial, score, True
            if complete(current):
                break
            crossed = cross(current)
            if crossed != current:
                current, moved = crossed, True
            if not moved:
                break
        if complete(current):
            current = _unchanged_where_unneeded(current, params, complete)
        if complete(current) and current != params and current not in out:
            out.append(current)
            if len(out) >= want:
                break
    return out


def _unchanged_where_unneeded(assign: dict[str, Any], base: dict[str, Any],
                              complete: Any) -> dict[str, Any]:
    """Undo every knob the gates do not need changed.

    A deployment input chosen above what the operation itself needs closes a
    later gate: ``minTokensToCreate`` set past the deposit's supply leaves the
    DAO unfueled, so the proposal that the plan exists to reach can never be
    made. Keeping the smallest change is the rule; the base value is the
    deployment the state already carries.
    """
    for name in list(assign):
        if assign.get(name) == base.get(name):
            continue
        trial = dict(assign)
        trial[name] = base.get(name)
        if complete(trial):
            assign = trial
    return assign


def _write_key_params(model: Any, reads: frozenset[str],
                      params: dict) -> list[str]:
    """Parameters that key a write to a path the refused guard reads.

    ``balances[_tokenHolder] += x`` is the deposit that satisfies
    ``balanceOf(msg.sender) != 0`` only when ``_tokenHolder`` is the actor: any
    other key credits someone else's balance. The actor chooses that argument.
    """
    out: list[str] = []
    for effect in tuple(getattr(model, "effects", ()) or ()):
        if getattr(effect, "local", False):
            continue
        target = getattr(effect, "target", "")
        if target not in reads:
            continue
        index = getattr(effect, "index", None)
        if (isinstance(index, tuple) and len(index) == 2 and index[0] == "id"
                and index[1] in params):
            out.append(index[1])
    return out


def _guard_steered(target: Any, op: Any, params: dict, actor: str,
                   state: Any, reads: frozenset[str] = frozenset(),
                   cap: int = 4) -> list[dict[str, Any]]:
    """The set, then the set the operation's own gates accept.

    Two adjustments the declared sweeps never produce, both sound because the
    actor chooses its own arguments:

    * a gate can need *two* parameters changed at once (``msg.value > 0`` and
      ``block.timestamp < closingTime``, where ``closingTime`` is a declared
      deployment input), and one-axis sweeps from the all-minimum corner never
      cross them;
    * a write that satisfies a refused guard must be keyed by the actor
      (``balances[msg.sender]``, not ``balances[someContract]``).

    Each adjustment costs an evaluation, not an execution.
    """
    model = _model_of(target, op.name)
    if model is None:
        return [params]
    frame = _state_frame(state, op.name)
    domain = getattr(op, "param_domain", {}) or {}
    gates = _gate_conditions(model)
    keys = _write_key_params(model, reads, params)
    out: list[dict[str, Any]] = [params]

    def add(candidate: dict[str, Any]) -> None:
        if candidate not in out:
            out.append(candidate)

    for solved in _satisfy_all(gates, frame, actor, params, domain):
        add(solved)
        # A write that satisfies a refused guard must be keyed by the actor
        # (``balances[msg.sender]``, not ``balances[someContract]``), so the
        # keyed twin is offered right beside the gate-consistent set.
        if keys:
            variant = dict(solved)
            for name in keys:
                variant[name] = actor
            add(variant)
    return out[:cap]


def _goal_param_sets(op: Any, cap: int = 64) -> list[dict[str, Any]]:
    """Parameter combinations for the operation the plan ends on, sweeps first.

    The exhaustive certifier's list crosses the top four values of every
    parameter before it sweeps one axis, which is right when the search visits
    every set. A planner visits a bounded prefix, and that prefix for a
    five-parameter call was all ``proposalID = 1``: the identifier the earlier
    steps actually created, and the timestamp the deadline actually allows,
    were never reached. One-axis sweeps from the **all-minimum** corner reach
    every declared value of every parameter inside ``cap`` sets, and they start
    where a plan usually needs to: index ``0`` is the element the first step
    created, not ``1``. The attack corner (an amount, an actor) is tried last.
    """
    from .certify import _boundary_values, _priority_values

    domain = getattr(op, "param_domain", {}) or {}
    if not domain:
        return [{}]
    keys = list(domain)
    # ``_boundary_values`` is sorted, so its first entry is the declared minimum
    # (0 for a value-like parameter); the attack-corner order is appended after
    # the sweeps so it is reached but does not consume the prefix.
    sweeps = [_boundary_values(domain[key]) for key in keys]
    lists = [_priority_values(key, values) for key, values in zip(keys, sweeps)]
    first = {key: values[0] for key, values in zip(keys, sweeps)}
    out: list[dict[str, Any]] = []

    def add(params: dict[str, Any]) -> None:
        if params not in out:
            out.append(params)

    add(dict(first))
    # A gate is a relation among the model's own inputs -- ``now < closingTime &&
    # msg.value > 0`` beside a threshold, or a fork condition -- and a sweep from
    # the all-minimum corner holds one of them at a time, so the combination that
    # opens the gate is never reached inside a cap a five-parameter operation
    # exhausts. Cross the two most plausible values of the input dimensions first
    # (2**n sets, bounded by ``cap``); the user's own parameters stay swept.
    inputs = [key for key in keys if key.startswith("__")]
    if 1 < len(inputs) <= 4:
        for combo in itertools.product(*(lists[keys.index(key)][:2] for key in inputs)):
            params = dict(first)
            params.update(dict(zip(inputs, combo)))
            add(params)
    for index, key in enumerate(keys):
        for value in sweeps[index]:
            params = dict(first)
            params[key] = value
            add(params)
    # Every parameter at its other extreme, then the two-axis corners: a pair of
    # values the plan needs together (an id *and* the deadline it allows) is not
    # reachable by a sweep from a corner the pair excludes.
    for combo in itertools.product(*(values[-1:] for values in sweeps)):
        add(dict(zip(keys, combo)))
    for combo in itertools.product(*(values[:1] for values in lists)):
        add(dict(zip(keys, combo)))
    for left in range(len(keys)):
        for right in range(left + 1, len(keys)):
            for a in lists[left][:2]:
                for b in lists[right][:2]:
                    params = dict(first)
                    params[keys[left]] = a
                    params[keys[right]] = b
                    add(params)
                    if len(out) >= cap:
                        return out
    return out[:cap]


def _actor_for(op: Any, actor: str) -> str:
    actors = list(getattr(op, "actors", []) or [])
    if actor and actor in actors:
        return actor
    return "attacker" if "attacker" in actors else (actors[0] if actors else "attacker")


def _run(target: Any, state: dict, op: Any, actor: str, params: dict) -> bool:
    """Execute one step on ``state``; True when the model accepted it.

    A single-contract target answers with a bool; a composition reports the same
    thing through ``last_outcome``. Reading only one of the two made every step
    of a synthesized target look accepted, which is a planner that plans nothing
    and says nothing.
    """
    try:
        result = target.step(state, op.name, actor, dict(params))
    except Exception:  # noqa: BLE001 -- a raising step is a refused step
        return False
    if isinstance(result, bool):
        return result
    return getattr(target, "last_outcome", "COMPLETED") == "COMPLETED"


def _contract(op: Any) -> str:
    return op.name.split(".", 1)[0] if "." in op.name else ""


# --------------------------------------------------------------------------- #
# The planner
# --------------------------------------------------------------------------- #

class _Planner:
    def __init__(self, target: Any, *, per_level: int, param_cap: int,
                 attempts_cap: int, actor: str, time_budget: float = 0.0) -> None:
        self.target = target
        self.per_level = per_level
        self.param_cap = param_cap
        self.attempts_cap = attempts_cap
        self.actor = actor
        self.time_budget = time_budget
        self.deadline = (time.monotonic() + time_budget) if time_budget else 0.0
        self.attempts = 0
        self.exhausted = False
        self.timed_out = False
        #: A per-goal ceiling on ``attempts`` (0 = none). Every goal gets the same
        #: share of the budget, so a goal that cannot break an invariant cannot
        #: starve the one that can.
        self.goal_cap = 0
        self.share_exhausted = False
        #: A ceiling on the attempts one *flipper* may spend (0 = none). A
        #: flipper that cannot open the goal must not starve the next one: on
        #: the DAO, ``splitDAO`` writes ``balances`` too, so it ranked first,
        #: spent the whole budget on its own unmet proposal gate, and the
        #: deposit that opens the goal was never tried.
        self.flipper_cap = 0
        self.flipper_share_exhausted = False
        #: ``op name -> whether its gate reads ``msg.sender```` (cached: it is a
        #: static property of the model, not of the state).
        self._sender_gated: dict[str, bool] = {}
        self._ops = {op.name: op for op in target.ops()}
        self._writes: dict[str, set[str]] = {}
        self._views: dict[tuple[str, str], set[str]] = {}
        #: Per-goal diagnosis recorded as the planner visits each goal.
        self.diagnostics: list[dict] = []
        for name in self._ops:
            model = _model_of(target, name)
            self._writes[name] = _effect_paths(model) if model is not None else set()

    def is_payout(self, op_name: str) -> bool:
        """True when the operation makes a call: where value leaves or code runs.

        The question the operation asks is "can I be paid more than I am owed",
        and a call is the only way value moves or another contract's logic runs.
        An operation that merely accrues (a deposit, a flag write) is not where a
        payout bug lives, so it does not get the whole planning budget.
        """
        model = _model_of(self.target, op_name)
        return bool(tuple(getattr(model, "calls", ()) or ())) if model is not None else False

    def ordered_goals(self) -> tuple[str, ...]:
        """Goals in the order worth planning: a payout before an accrual."""
        names = list(self._ops)
        return tuple(sorted(names, key=lambda name: 0 if self.is_payout(name) else 1))

    def out_of_budget(self) -> bool:
        if self.attempts >= self.attempts_cap:
            self.exhausted = True
        elif self.goal_cap and self.attempts >= self.goal_cap:
            self.share_exhausted = True
        elif self.flipper_cap and self.attempts >= self.flipper_cap:
            self.flipper_share_exhausted = True
        elif self.deadline and time.monotonic() > self.deadline:
            self.timed_out = True
        return (self.exhausted or self.timed_out or self.share_exhausted
                or self.flipper_share_exhausted)

    def refused_paths(self, failure: Optional[tuple],
                      op_name: str) -> frozenset[str]:
        """The bare state names a refused condition reads (``balances``).

        The same resolution ``flippers`` uses, kept as its own question because
        the steering needs the *target* name (``balances``) to match a write
        against, where the flipper ranking wants the normalised path.
        """
        state = _state_names(self.target, op_name)
        out = set()
        for path in _paths_in(failure, state,
                              lambda call: self.view_reads(op_name, call)):
            out.add(re.split(r"[.\[]", path, maxsplit=1)[0])
        return frozenset(out)

    def view_reads(self, op_name: str, call: str) -> set[str]:
        """The state a view call in ``op_name``'s guard reads.

        ``balanceOf(msg.sender)`` is the guard shape every token-holder modifier
        takes; the state it reads is the view's own return expression.
        """
        contract = op_name.split(".", 1)[0] if "." in op_name else ""
        key = (contract, call)
        if key in self._views:
            return self._views[key]
        state = _state_names(self.target, op_name)
        paths: set[str] = set()
        model = _model_of(self.target, f"{contract}.{call}" if contract else call)
        if model is not None:
            exprs = tuple(getattr(model, "return_exprs", ()) or ())
            if getattr(model, "return_expr", None) is not None:
                exprs += (model.return_expr,)
            for expr in exprs:
                paths |= _paths_in(expr, state, None)
        self._views[key] = paths
        return paths

    def flippers(self, failure: Optional[tuple], op_name: str) -> list[Any]:
        """Operations that could satisfy ``failure``, most relevant first.

        An operation that writes a path the refused condition reads is the
        answer when the model can name one. When it cannot (an unmodelled
        helper, a condition over locals only), the fallback is every operation
        that writes persistent state -- still only operations, never an invented
        value.
        """
        state = _state_names(self.target, op_name)

        def resolve(call: str) -> set[str]:
            return self.view_reads(op_name, call)

        reads: set[str] = set()
        for path in (_paths_in(failure, state, resolve) if failure is not None else ()):
            reads |= _prefixes(path)
        ranked: list[Any] = []
        if reads:
            for name, paths in self._writes.items():
                if name != op_name and paths & reads:
                    ranked.append(self._ops[name])
        if len(ranked) < self.per_level:
            for name, paths in self._writes.items():
                if name == op_name or not paths or self._ops[name] in ranked:
                    continue
                ranked.append(self._ops[name])
        return ranked[:self.per_level]

    def chain(self, state: dict, goal: Any, params: dict, depth: int,
              seen: frozenset, used: frozenset = frozenset(),
              actor: str = "",
              accept: Any = None) -> Optional[tuple[list[AttackStep], dict]]:
        """Steps that make ``goal(params)`` complete, and the state they leave.

        Returning the state with the steps keeps the search linear in the number
        of attempts: re-running the prefix from the start at every retry turned a
        four-step plan into a hundred executions of the first three.

        ``used`` is the operations already in this prefix. A plan is the shortest
        chain that satisfies the guards, so an operation that already ran is not
        re-applied: without that rule ``openRound`` succeeds at every level, so
        every level can add another round and the search fans out without ever
        moving the goal. A chain that genuinely needs one operation twice is a
        miss here and the exhaustive certifier's job -- reported, never guessed.
        """
        if self.out_of_budget():
            return None
        actor = actor or _actor_for(goal, self.actor)
        # An operation that already ran in this prefix is not re-applied: without
        # that rule an operation whose gate is satisfied by its own first run
        # (``openRound`` after ``openRound``) fans the search out at every level
        # without moving the goal. It is enforced on the *goal* as well as on the
        # flippers, because a plan that ran ``open`` twice slipped through while
        # only the flipper side was checked.
        if (goal.name, actor) in used:
            return None
        self.attempts += 1
        trial = copy.deepcopy(state)
        if _run(self.target, trial, goal, actor, params) \
                and (accept is None or accept(trial)):
            return ([AttackStep(index=0, actor=actor, action=goal.name,
                                params=dict(params), target_contract=_contract(goal))],
                    trial)
        if depth <= 0:
            return None
        failure = _failure_condition(self.target, goal.name)
        refused_on = _failure_text(self.target, goal.name)
        reads = self.refused_paths(failure, goal.name)
        candidates = self.flippers(failure, goal.name)
        # A flipper is a sub-goal, so it gets a share of what is left: the one
        # that cannot open *this* goal must not spend the budget the next one
        # needed (the DAO's ``splitDAO`` versus its ``createTokenProxy``).
        share = 0
        if len(candidates) > 1:
            share = max(60, (self.attempts_cap - self.attempts) // len(candidates))
        for flipper in candidates:
            restore = (self.flipper_cap, self.flipper_share_exhausted)
            if share and not self.flipper_cap:
                self.flipper_cap = self.attempts + share
            try:
                found = self._flip(state, goal, actor, params, depth, seen, used,
                                   flipper, refused_on, reads, accept)
            finally:
                self.flipper_cap, self.flipper_share_exhausted = restore
            if found:
                return found
        return None

    def _flip(self, state: dict, goal: Any, actor: str, params: dict, depth: int,
              seen: frozenset, used: frozenset, flipper: Any,
              refused_on: Optional[str], reads: frozenset,
              accept: Any = None) -> Optional[tuple[list[AttackStep], dict]]:
        """Try one flipper in front of the goal.

        Three things a plan needs that a single-actor, single-parameter sweep
        cannot express, each derived from the model rather than from a name:

        * **The actor.** A gate that reads ``msg.sender`` is about *who* sends,
          and the adversary can hold more than one address, so a flipper whose
          own gate is about the sender is tried as each actor in turn. The goal
          keeps the adversary: the gain has to end up with it.
        * **The id the plan created.** ``open`` writes ``rounds[nextRound]`` and
          ``execute`` takes ``rounds[_id]``; the id to name is the key the
          earlier step *added*, not the all-minimum corner the alphabet starts
          at.
        * **The goal's arguments against the state the flipper leaves**, because
          a deposit opens a holder gate and a proposal moves the deadline.
        """
        # Preparation is normally the same address's business: the actor that
        # needs the state a step produces is the actor that produces it. A gate
        # about *who* sends may still be satisfied by another address the
        # attacker holds (the second address that votes on its own proposal).
        actors = [actor]
        if self.sender_gated(flipper.name):
            actors += [a for a in self._actor_pool() if a != actor]
        for fparams in _goal_param_sets(flipper, cap=max(self.param_cap, 16)):
            for candidate in _guard_steered(self.target, flipper, fparams,
                                            actors[0], state, reads):
                for who in actors:
                    if (flipper.name, who) in used:
                        continue
                    key = (flipper.name, repr(sorted(candidate.items())),
                           refused_on, who)
                    if key in seen:
                        continue
                    # The goal is not in this ``used``: the prefix runs *before*
                    # it, and ``rest`` below runs it after. So the flipper's own
                    # chain is told the goal is spoken for, while ``rest`` is not.
                    pre = self.chain(state, flipper, candidate, depth - 1,
                                     seen | {key},
                                     used | {(goal.name, actor)}, actor=who)
                    if not pre:
                        continue
                    pre_steps, mid = pre
                    for goal_params in self._goal_runs(goal, params, actor,
                                                       state, mid, reads):
                        trial = copy.deepcopy(mid)
                        if _run(self.target, trial, goal, actor, goal_params) \
                                and (accept is None or accept(trial)):
                            return (pre_steps + [AttackStep(
                                        index=0, actor=actor, action=goal.name,
                                        params=dict(goal_params),
                                        target_contract=_contract(goal))],
                                    trial)
                    # A flipper that leaves the goal refused on the *same*
                    # condition has not moved the plan forward: spend the
                    # remaining depth on the next candidate instead of on more
                    # of the same.
                    if _failure_text(self.target, goal.name) == refused_on:
                        continue
                    # The prefix's own steps count: a plan that re-applied one of
                    # them (a second ``deposit`` by the same address) slipped
                    # through while only the flipper itself was recorded.
                    prefix_used = used | {(step.action, step.actor)
                                          for step in pre_steps}
                    rest = self.chain(mid, goal, params, depth - 1,
                                      seen | {key}, prefix_used,
                                      actor=actor, accept=accept)
                    if rest:
                        return (pre_steps + rest[0], rest[1])
        return None

    def _goal_runs(self, goal: Any, params: dict, actor: str, before: dict,
                   after: dict, reads: frozenset):
        """The goal's parameter assignments, including the ids just created."""
        created = _new_container_keys(_state_frame(before, goal.name),
                                      _state_frame(after, goal.name))
        bindings = _created_bindings(self.target, goal.name, created, params)
        bases = [params]
        if bindings and any(bindings.get(k) != params.get(k) for k in bindings):
            bases.append({**params, **bindings})
        for base in bases:
            for goal_params in _guard_steered(self.target, goal, base, actor,
                                              after, reads):
                yield goal_params

    def _actor_pool(self) -> list[str]:
        """The adversary first, then every other address the model lets act."""
        seen: set[str] = set()
        for op in self._ops.values():
            seen |= set(getattr(op, "actors", ()) or ())
        return [self.actor] + sorted(a for a in seen if a and a != self.actor)

    def sender_gated(self, op_name: str) -> bool:
        """Whether an operation's own gate is about who is calling it."""
        cached = self._sender_gated.get(op_name)
        if cached is None:
            model = _model_of(self.target, op_name)
            cached = bool(model) and any(
                _mentions_sender(cond) for cond, _t, _h in _gate_conditions(model))
            self._sender_gated[op_name] = cached
        return cached


def _resolve_goals(ops: tuple[str, ...], goals: tuple[str, ...]) -> tuple[str, ...]:
    """Map a goal name onto the operation a composed target namespaced.

    A composition names every operation ``Contract.function``, so a caller that
    names ``claim`` on a single contract must still find ``Vault.claim``. A name
    that matches several contracts resolves to all of them -- each is a real
    goal, and planning from the wrong one is not an error, only a miss.
    """
    out: list[str] = []
    for name in goals:
        if name in ops:
            out.append(name)
            continue
        matches = [op for op in ops if op.split(".")[-1] == name]
        out.extend(matches)
    return tuple(dict.fromkeys(out))


def plan_to_violation(target: Any, *, goals: tuple[str, ...] = (),
                      invariants: Any = (), max_depth: int = 6,
                      per_level: int = 3, param_cap: int = 6,
                      attempts_cap: int = 20_000, time_budget: float = 0.0,
                      actor: str = "") -> PlanResult:
    """Plan a path to an invariant violation, backwards from each goal operation.

    Every modelled operation is a goal unless ``goals`` names some. For each goal
    the planner tries its declared parameter corners against the initial state;
    when the model refuses, it reads the refused guard, finds the operations that
    write what that guard reads, and asks the same question of *them*, to
    ``max_depth``. The first chain whose final state violates an invariant is
    returned as a candidate; ``certify_path`` is what turns it into a proof.
    """
    name = getattr(target, "name", "target")
    planner = _Planner(target, per_level=per_level, param_cap=param_cap,
                       attempts_cap=attempts_cap, actor=actor,
                       time_budget=time_budget)
    invs = tuple(invariants or getattr(target, "invariants", lambda: ())())
    start = target.reset()
    ordered = (_resolve_goals(tuple(planner._ops), goals)
               if goals else planner.ordered_goals())
    share = max(200, attempts_cap // max(1, len(ordered)))
    for goal_name in ordered:
        goal = planner._ops[goal_name]
        planner.share_exhausted = False
        # A payout goal -- one that makes a call, so value can leave -- is where
        # the question is answered, so it gets the whole remaining budget. An
        # accrual goal keeps the fair share, because a goal that cannot break an
        # invariant must not starve the one that can.
        planner.goal_cap = (0 if planner.is_payout(goal_name)
                            else planner.attempts + share)
        # A cheap, honest diagnosis: run the goal once from the initial state,
        # read the guard the model refused on, and name the operations that write
        # what it reads. This is what tells "unreachable through the model" (a
        # flipper itself refuses) apart from "beyond the budget" -- a bare "ran
        # out" hides both.
        goal_actor = _actor_for(goal, planner.actor)
        # The probe runs the goal over its gate-consistent candidates, not only
        # the all-minimum corner. A guard on the operation's own argument
        # (``if (amount == 0) revert()``) made that corner refuse, so the whole
        # goal read "refused" and its diagnosis named a guard the search could
        # satisfy -- Bankr's ``stake`` reported ``amount == 0`` for 20 000
        # attempts while ``amount = 1`` was declared.
        accepted = False
        first_params = (_goal_param_sets(goal) or [{}])[0]
        for candidate in (_guard_steered(target, goal, first_params, goal_actor,
                                         start) or [first_params]):
            probe = copy.deepcopy(start)
            if _run(target, probe, goal, goal_actor, candidate):
                accepted = True
                break
        cond = None if accepted else _failure_condition(target, goal_name)
        flippers = planner.flippers(cond, goal_name)

        def opens(op: Any) -> bool:
            # The search visits the flipper's declared sets in order, and each
            # set's guard-adjusted twin, so the diagnosis must ask the same
            # question: a flipper one of whose combinations applies is a
            # flipper, not a refusal.
            op_actor = _actor_for(op, planner.actor)
            op_reads = planner.refused_paths(cond, op.name)
            for base in (_goal_param_sets(op, cap=max(planner.param_cap, 16))
                         or [{}]):
                for params in _guard_steered(target, op, base, op_actor,
                                             start, op_reads):
                    if _run(target, copy.deepcopy(start), op, op_actor, params):
                        return True
            return False

        planner.diagnostics.append({
            "goal": goal_name,
            "accepted_first": accepted,
            "refused": "" if accepted else (_failure_text(target, goal_name) or ""),
            "calldata_gap": "" if accepted else _calldata_gap(target, goal_name),
            "flippers": [f.name for f in flippers],
            "flippers_refuse": [
                {"op": f.name,
                 "refused": _failure_text(target, f.name) or ""}
                for f in flippers if not opens(f)
            ],
        })
        goal_actor = _actor_for(goal, planner.actor)
        goal_reads = planner.refused_paths(cond, goal_name)
        goal_sets: list[dict[str, Any]] = []
        for base in _goal_param_sets(goal):
            goal_sets.extend(_guard_steered(target, goal, base, goal_actor,
                                            start, goal_reads))
        def violates(end: dict) -> bool:
            return bool(violated(end, list(invs)))

        for params in goal_sets:
            planned = planner.chain(start, goal, params, max_depth, frozenset(),
                                    accept=violates)
            if not planned:
                continue
            steps, end = planned
            bad = violated(end, list(invs))
            if bad:
                numbered = [AttackStep(index=i, actor=s.actor, action=s.action,
                                       params=dict(s.params),
                                       target_contract=s.target_contract)
                            for i, s in enumerate(steps)]
                actors = sorted({step.actor for step in numbered if step.actor})
                assumptions = []
                if len(actors) > 1:
                    assumptions.append(
                        "the plan acts from more than one address ("
                        + ", ".join(actors) + "): an attacker can hold several, "
                        "so a second address is a sybil assumption, not a "
                        "privilege")
                return PlanResult(
                    target=name, goal=goal_name, steps=numbered,
                    invariant=bad[0], attempts=planner.attempts,
                    reason=(f"planned {len(numbered)} step(s) backwards from "
                            f"{goal_name}; each earlier step satisfies a guard the "
                            "model had refused"),
                    diagnostics=planner.diagnostics, assumptions=assumptions,
                )
        if planner.exhausted or planner.timed_out:
            break
    planner.goal_cap = 0
    if planner.timed_out:
        reason = (f"the time budget ({time_budget:g}s) ran out after "
                  f"{planner.attempts} attempt(s); this is not a proof that no "
                  "plan exists")
    elif planner.exhausted:
        reason = (f"the attempt budget ({attempts_cap}) ran out before a plan was "
                  "found; this is not a proof that no plan exists")
    elif planner.share_exhausted:
        reason = (f"every goal was given {share} attempt(s) of the {attempts_cap} "
                  "budget and none produced a plan; this is not a proof that no "
                  "plan exists")
    else:
        reason = (f"no plan reached a violation within depth {max_depth}, "
                  f"{per_level} flipper(s) per level and {attempts_cap} attempts; "
                  "this is not a proof that no plan exists")
    return PlanResult(target=name, attempts=planner.attempts, reason=reason,
                      diagnostics=planner.diagnostics)
