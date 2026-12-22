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
        elif self.deadline and time.monotonic() > self.deadline:
            self.timed_out = True
        return self.exhausted or self.timed_out or self.share_exhausted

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
              seen: frozenset,
              used: frozenset = frozenset()) -> Optional[tuple[list[AttackStep], dict]]:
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
        self.attempts += 1
        actor = _actor_for(goal, self.actor)
        trial = copy.deepcopy(state)
        if _run(self.target, trial, goal, actor, params):
            return ([AttackStep(index=0, actor=actor, action=goal.name,
                                params=dict(params), target_contract=_contract(goal))],
                    trial)
        if depth <= 0:
            return None
        failure = _failure_condition(self.target, goal.name)
        refused_on = _failure_text(self.target, goal.name)
        for flipper in self.flippers(failure, goal.name):
            if flipper.name in used:
                continue
            # A flipper needs the same coverage the goal does: the capped
            # cross-product prefix of a two-parameter operation never reached
            # ``id = 0``, which is the only id an earlier step had created.
            for fparams in _goal_param_sets(flipper, cap=max(self.param_cap, 16)):
                key = (flipper.name, repr(sorted(fparams.items())), refused_on)
                if key in seen:
                    continue
                pre = self.chain(state, flipper, fparams, depth - 1,
                                 seen | {key}, used | {flipper.name})
                if not pre:
                    continue
                pre_steps, mid = pre
                trial = copy.deepcopy(mid)
                if _run(self.target, trial, goal, actor, params):
                    return (pre_steps + [AttackStep(index=0, actor=actor,
                                                    action=goal.name,
                                                    params=dict(params),
                                                    target_contract=_contract(goal))],
                            trial)
                # A flipper that leaves the goal refused on the *same* condition
                # has not moved the plan forward: spend the remaining depth on the
                # next candidate instead of on more of the same.
                if _failure_text(self.target, goal.name) == refused_on:
                    continue
                rest = self.chain(mid, goal, params, depth - 1, seen | {key},
                                  used | {flipper.name})
                if rest:
                    return (pre_steps + rest[0], rest[1])
        return None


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
        probe = copy.deepcopy(start)
        first_params = (_goal_param_sets(goal) or [{}])[0]
        accepted = _run(target, probe, goal, _actor_for(goal, planner.actor),
                        first_params)
        cond = None if accepted else _failure_condition(target, goal_name)
        flippers = planner.flippers(cond, goal_name)

        def opens(op: Any) -> bool:
            # The search visits the flipper's declared sets in order, so the
            # diagnosis must ask the same question: a flipper one of whose
            # declared combinations applies is a flipper, not a refusal.
            return any(_run(target, copy.deepcopy(start), op,
                            _actor_for(op, planner.actor), params)
                       for params in (_goal_param_sets(op, cap=max(planner.param_cap, 16))
                                      or [{}]))

        planner.diagnostics.append({
            "goal": goal_name,
            "accepted_first": accepted,
            "refused": "" if accepted else (_failure_text(target, goal_name) or ""),
            "flippers": [f.name for f in flippers],
            "flippers_refuse": [
                {"op": f.name,
                 "refused": _failure_text(target, f.name) or ""}
                for f in flippers if not opens(f)
            ],
        })
        for params in _goal_param_sets(goal):
            planned = planner.chain(start, goal, params, max_depth, frozenset())
            if not planned:
                continue
            steps, end = planned
            bad = violated(end, list(invs))
            if bad:
                numbered = [AttackStep(index=i, actor=s.actor, action=s.action,
                                       params=dict(s.params),
                                       target_contract=s.target_contract)
                            for i, s in enumerate(steps)]
                return PlanResult(
                    target=name, goal=goal_name, steps=numbered,
                    invariant=bad[0], attempts=planner.attempts,
                    reason=(f"planned {len(numbered)} step(s) backwards from "
                            f"{goal_name}; each earlier step satisfies a guard the "
                            "model had refused"),
                    diagnostics=planner.diagnostics,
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
