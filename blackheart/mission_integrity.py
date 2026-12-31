"""Mission Integrity Controller.

The user's assignment is the one thing every other activity is subordinate to.
This module keeps a persistent, verifiable record of that assignment and guards
the actions that could quietly displace it: research that drifts off-target,
maintenance that never returns, self-improvement that replaces the mission, and
a "done" claim made while acceptance criteria are still unmet.

What it does
------------
* :class:`MissionRecord` -- the immutable objective, target, authorised scope,
  non-goals, deliverables and acceptance criteria, plus the mutable working
  state (phase, completed work, outstanding work, evidence, blockers,
  checkpoint, action history).
* :class:`MissionController` -- creates, persists (atomically), checkpoints and
  recovers the record; guards research/maintenance/reporting actions; detects
  repeated or circular work; and refuses completion while a criterion is unmet.

What it does not do
-------------------
It does not run a mission. It does not decide whether a finding is real, and it
never upgrades evidence. It is the bookkeeping and the brake, not the engine.

Honesty rules baked in
----------------------
* An empty model response, a timeout or a tool failure is never completion:
  only :meth:`MissionController.complete` marks a criterion ``MET``, and
  :meth:`MissionController.finish` refuses while any criterion is not ``MET``.
* The objective, scope, non-goals, deliverables and criteria are immutable after
  :meth:`MissionController.start`. :meth:`MissionController.amend` requires an
  explicit ``by_user`` change and records the old and new value.
* The record carries a digest checked on load; a hand-edited file is reported,
  not trusted.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

from .models import sha256_of, utcnow

# Mission lifecycle.
ACTIVE = "ACTIVE"
PAUSED = "PAUSED"
COMPLETED = "COMPLETED"
CANCELLED = "CANCELLED"
LIFECYCLES = (ACTIVE, PAUSED, COMPLETED, CANCELLED)

# Acceptance-criterion state.
PENDING = "PENDING"
MET = "MET"
FAILED = "FAILED"
BLOCKED = "BLOCKED"
CRITERION_STATES = (PENDING, MET, FAILED, BLOCKED)

# Action kinds. Research and reporting are always subordinate to the objective;
# maintenance is a supporting operation and must declare a reason and a return.
RESEARCH = "research"
MODELING = "modeling"
VERIFICATION = "verification"
REPORTING = "reporting"
MAINTENANCE = "maintenance"
KINDS = (RESEARCH, MODELING, VERIFICATION, REPORTING, MAINTENANCE)

# Guard outcomes.
ALLOW = "ALLOW"
REJECT = "REJECT"

# Stall outcomes.
OK = "OK"
REPEATED = "REPEATED"
CIRCULAR = "CIRCULAR"
STALLED = "STALLED"

#: A maintenance action may not recurse into another maintenance action.
MAX_MAINTENANCE_DEPTH = 1

_STOPWORDS = frozenset(
    "the a an and or of to in on for with by from at as is are be it its this that "
    "these those run test tests build check verify report task mission work do does "
    "then than into onto via per each any all not no yes".split()
)


class MissionIntegrityError(RuntimeError):
    """The mission record is missing, corrupt, or failed its digest check."""


class MissionGuardError(RuntimeError):
    """An action was refused by the mission guard."""


class MissionIncompleteError(RuntimeError):
    """Completion was requested while acceptance criteria remain unmet."""


def _tokens(text: str) -> set[str]:
    return {
        tok for tok in re.findall(r"[a-z0-9][a-z0-9_./-]{2,}", (text or "").lower())
        if tok not in _STOPWORDS
    }


def _new_id(prefix: str = "mission") -> str:
    return f"{prefix}-{utcnow().replace(':', '').replace('-', '').replace('+', '')}-{os.urandom(3).hex()}"


# ---------------------------------------------------------------------- #
# Which mission is in force
#
# A guard a caller has to pass is advisory: every path that does not pass it is
# unguarded, and the paths that could displace the assignment are exactly the
# ones nobody remembers to wire. ``start`` registers the record, and
# ``find_active_mission`` resolves it, so the guard is in force for any caller
# that asks -- and ``loop.policy.decide`` / ``selfimprove.apply`` ask when they
# were not handed a controller. ``BLACKHEART_MISSION`` names a record explicitly
# (or ``off``, which disables discovery), and the pointer file is the durable
# registration ``start`` writes.
# ---------------------------------------------------------------------- #
MISSION_ENV = "BLACKHEART_MISSION"
MISSION_HOME_ENV = "BLACKHEART_MISSION_HOME"
_OFF = frozenset({"off", "none", "0", "no", "false"})


def mission_home() -> Path:
    """Where the active-mission pointer lives (``BLACKHEART_MISSION_HOME``)."""
    configured = os.environ.get(MISSION_HOME_ENV, "").strip()
    base = Path(configured).expanduser() if configured else Path.home() / ".blackheart" / "mission"
    return base


def active_pointer_path() -> Path:
    return mission_home() / "active.json"


def register_active(record_path: str | Path) -> Path:
    """Record ``record_path`` as the mission in force."""
    pointer = active_pointer_path()
    pointer.parent.mkdir(parents=True, exist_ok=True)
    payload = {"path": str(Path(record_path).expanduser().resolve()), "at": utcnow()}
    pointer.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return pointer


def clear_active(record_path: str | Path | None = None) -> bool:
    """Drop the registration. With ``record_path``, only if it names that record."""
    pointer = active_pointer_path()
    if not pointer.exists():
        return False
    if record_path is not None:
        try:
            registered = str(json.loads(pointer.read_text(encoding="utf-8")).get("path", ""))
        except (OSError, ValueError):
            registered = ""
        if registered != str(Path(record_path).expanduser().resolve()):
            return False
    pointer.unlink()
    return True


def find_active_mission() -> Optional["MissionController"]:
    """The mission in force, or ``None`` when no mission is registered.

    Resolution order: ``$BLACKHEART_MISSION`` (a record path, or ``off``), then
    ``./.blackheart/mission.json``, then the registered pointer. A record that
    exists but cannot be read, or a pointer that names a missing file, raises
    instead of answering ``None``: a broken record is not "no mission", and
    reading it as one would silently drop the guard.
    """
    configured = os.environ.get(MISSION_ENV, "").strip()
    if configured.lower() in _OFF:
        return None
    if configured:
        return MissionController.load(configured)
    conventional = Path.cwd() / ".blackheart" / "mission.json"
    if conventional.exists():
        return MissionController.load(conventional)
    pointer = active_pointer_path()
    if not pointer.exists():
        return None
    try:
        data = json.loads(pointer.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MissionIntegrityError(f"unreadable active-mission pointer {pointer}: {exc}") from exc
    target = str(data.get("path", "")).strip()
    if not target:
        raise MissionIntegrityError(f"active-mission pointer {pointer} names no record")
    if not Path(target).exists():
        raise MissionIntegrityError(
            f"the registered mission record {target} is missing; start a mission or clear "
            f"the registration with `blackheart mission-integrity active --clear`")
    return MissionController.load(target)


@dataclass
class Criterion:
    """One acceptance criterion: observable and checkable, never a vibe."""

    id: str
    text: str
    status: str = PENDING
    evidence: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.status not in CRITERION_STATES:
            raise ValueError(f"unknown criterion status {self.status!r}")

    @property
    def met(self) -> bool:
        return self.status == MET

    def to_dict(self) -> dict:
        return {"id": self.id, "text": self.text, "status": self.status,
                "evidence": list(self.evidence)}

    @classmethod
    def from_dict(cls, data: dict) -> "Criterion":
        return cls(id=str(data["id"]), text=str(data.get("text", "")),
                   status=str(data.get("status", PENDING)),
                   evidence=list(data.get("evidence", [])))


@dataclass
class MissionRecord:
    """The immutable assignment and its mutable working state."""

    mission_id: str
    objective: str
    target: str = ""
    scope: list[str] = field(default_factory=list)
    non_goals: list[str] = field(default_factory=list)
    deliverables: list[str] = field(default_factory=list)
    criteria: list[Criterion] = field(default_factory=list)
    phase: str = "discovery"
    completed: list[dict] = field(default_factory=list)
    outstanding: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    status: str = ACTIVE
    created_at: str = ""
    updated_at: str = ""
    checkpoint: Optional[dict] = None
    history: list[dict] = field(default_factory=list)
    digest: str = ""

    def __post_init__(self) -> None:
        if self.status not in LIFECYCLES:
            raise ValueError(f"unknown mission status {self.status!r}")
        if not self.created_at:
            self.created_at = utcnow()
        if not self.updated_at:
            self.updated_at = self.created_at

    @property
    def active(self) -> bool:
        return self.status == ACTIVE

    def to_dict(self) -> dict:
        return {
            "mission_id": self.mission_id,
            "objective": self.objective,
            "target": self.target,
            "scope": list(self.scope),
            "non_goals": list(self.non_goals),
            "deliverables": list(self.deliverables),
            "criteria": [c.to_dict() for c in self.criteria],
            "phase": self.phase,
            "completed": list(self.completed),
            "outstanding": list(self.outstanding),
            "evidence": list(self.evidence),
            "blockers": list(self.blockers),
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "checkpoint": self.checkpoint,
            "history": list(self.history),
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "MissionRecord":
        return cls(
            mission_id=str(data["mission_id"]),
            objective=str(data.get("objective", "")),
            target=str(data.get("target", "")),
            scope=list(data.get("scope", [])),
            non_goals=list(data.get("non_goals", [])),
            deliverables=list(data.get("deliverables", [])),
            criteria=[Criterion.from_dict(c) for c in data.get("criteria", [])],
            phase=str(data.get("phase", "discovery")),
            completed=list(data.get("completed", [])),
            outstanding=list(data.get("outstanding", [])),
            evidence=list(data.get("evidence", [])),
            blockers=list(data.get("blockers", [])),
            status=str(data.get("status", ACTIVE)),
            created_at=str(data.get("created_at", "")),
            updated_at=str(data.get("updated_at", "")),
            checkpoint=data.get("checkpoint"),
            history=list(data.get("history", [])),
            digest=str(data.get("digest", "")),
        )


@dataclass
class GuardDecision:
    allowed: bool
    kind: str
    action: str
    reason: str
    recorded: bool = False

    def to_dict(self) -> dict:
        return {"allowed": self.allowed, "kind": self.kind, "action": self.action,
                "reason": self.reason, "recorded": self.recorded}


class MissionController:
    """Persist one mission, guard its actions, and verify its completion."""

    def __init__(self, path: str | Path, record: MissionRecord):
        self.path = Path(path).expanduser()
        self.record = record
        self._maintenance_depth = 0
        self._maintenance_stack: list[str] = []

    # ------------------------------------------------------------------ #
    # Creation and persistence
    # ------------------------------------------------------------------ #
    @classmethod
    def start(
        cls,
        path: str | Path,
        *,
        objective: str,
        target: str = "",
        scope: Any = (),
        non_goals: Any = (),
        deliverables: Any = (),
        criteria: Any = (),
        phase: str = "discovery",
        mission_id: str = "",
    ) -> "MissionController":
        """Create and persist a new mission. The assignment fields are fixed."""
        if not objective or not objective.strip():
            raise ValueError("a mission needs an objective")
        crits: list[Criterion] = []
        for index, item in enumerate(criteria or ()):
            if isinstance(item, Criterion):
                crits.append(item)
            elif isinstance(item, dict):
                crits.append(Criterion(id=str(item.get("id") or f"c{index + 1}"),
                                       text=str(item.get("text", ""))))
            elif isinstance(item, str) and ":" in item:
                cid, text = item.split(":", 1)
                crits.append(Criterion(id=cid.strip(), text=text.strip()))
            else:
                crits.append(Criterion(id=f"c{index + 1}", text=str(item)))
        if len({c.id for c in crits}) != len(crits):
            raise ValueError("criterion ids must be unique")
        record = MissionRecord(
            mission_id=mission_id or _new_id(),
            objective=objective.strip(),
            target=target.strip(),
            scope=[str(s) for s in scope or ()],
            non_goals=[str(s) for s in non_goals or ()],
            deliverables=[str(s) for s in deliverables or ()],
            criteria=crits,
            phase=phase,
        )
        controller = cls(path, record)
        controller.record.history.append(
            {"at": utcnow(), "kind": "lifecycle", "action": "start", "progress": True})
        controller.save()
        # The mission is in force from here: a caller that never passes the
        # controller still gets the guard (unless discovery was switched off).
        if os.environ.get(MISSION_ENV, "").strip().lower() not in _OFF:
            try:
                register_active(controller.path)
            except OSError as exc:
                # The record is the assignment; the registration is how the guard
                # finds it. A home that cannot be written leaves the guard off,
                # and that is said rather than assumed.
                controller.record.history.append({
                    "at": utcnow(), "kind": "lifecycle",
                    "action": f"register failed: {exc}", "progress": False})
                controller.save()
        return controller

    @classmethod
    def load(cls, path: str | Path) -> "MissionController":
        p = Path(path).expanduser()
        if not p.exists():
            raise MissionIntegrityError(f"no mission record at {p}")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise MissionIntegrityError(f"unreadable mission record {p}: {exc}") from exc
        digest = data.pop("digest", "")
        if digest and sha256_of(data) != digest:
            raise MissionIntegrityError(
                f"mission record {p} failed its digest check; it was edited outside the controller")
        return cls(p, MissionRecord.from_dict(data))

    def save(self) -> None:
        self.record.updated_at = utcnow()
        payload = self.record.to_dict()
        payload.pop("digest", None)
        payload["digest"] = sha256_of(payload)
        self.record.digest = payload["digest"]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    # ------------------------------------------------------------------ #
    # Checkpoints and recovery
    # ------------------------------------------------------------------ #
    def _state_snapshot(self) -> dict:
        return {
            "phase": self.record.phase,
            "completed": list(self.record.completed),
            "outstanding": list(self.record.outstanding),
            "evidence": list(self.record.evidence),
            "blockers": list(self.record.blockers),
            "criteria": [c.to_dict() for c in self.record.criteria],
            "status": self.record.status,
        }

    def checkpoint(self, label: str = "") -> dict:
        """Record a verified checkpoint; recovery returns here, not to the last attempt."""
        self.record.checkpoint = {
            "label": label,
            "at": utcnow(),
            "state": self._state_snapshot(),
        }
        self.record.history.append(
            {"at": utcnow(), "kind": "lifecycle", "action": f"checkpoint:{label}",
             "progress": False})
        self.save()
        return self.record.checkpoint

    def recover(self) -> MissionRecord:
        """Restore the last verified checkpoint. Refuses when there is none."""
        if not self.record.checkpoint:
            raise MissionIntegrityError("no checkpoint to recover from")
        state = self.record.checkpoint.get("state", {})
        self.record.phase = state.get("phase", self.record.phase)
        self.record.completed = list(state.get("completed", []))
        self.record.outstanding = list(state.get("outstanding", []))
        self.record.evidence = list(state.get("evidence", []))
        self.record.blockers = list(state.get("blockers", []))
        self.record.criteria = [Criterion.from_dict(c) for c in state.get("criteria", [])]
        self.record.status = state.get("status", ACTIVE)
        self.record.history.append(
            {"at": utcnow(), "kind": "lifecycle",
             "action": f"recover:{self.record.checkpoint.get('label', '')}", "progress": False})
        self.save()
        return self.record

    # ------------------------------------------------------------------ #
    # Working state
    # ------------------------------------------------------------------ #
    def set_phase(self, phase: str) -> None:
        self.record.phase = phase
        self.save()

    def add_outstanding(self, item: str) -> None:
        if item not in self.record.outstanding:
            self.record.outstanding.append(item)
            self.save()

    def add_blocker(self, text: str) -> None:
        if text not in self.record.blockers:
            self.record.blockers.append(text)
            self.save()

    def resolve_blocker(self, text: str) -> None:
        if text in self.record.blockers:
            self.record.blockers.remove(text)
            self.save()

    def complete(self, criterion_id: str, *, evidence: Any = ()) -> Criterion:
        """Mark a criterion MET. Requires evidence: an unproven claim is not completion."""
        criterion = next((c for c in self.record.criteria if c.id == criterion_id), None)
        if criterion is None:
            raise KeyError(f"no criterion {criterion_id!r}")
        refs = [str(e) for e in evidence] if isinstance(evidence, (list, tuple, set)) else [str(evidence)]
        if not refs:
            raise ValueError(
                f"criterion {criterion_id!r} needs evidence; a timeout, an empty response "
                "or a tool failure is never completion")
        criterion.status = MET
        criterion.evidence.extend(r for r in refs if r not in criterion.evidence)
        self.record.evidence.extend(r for r in refs if r not in self.record.evidence)
        self.record.completed.append({"at": utcnow(), "criterion": criterion_id, "evidence": refs})
        self.record.history.append(
            {"at": utcnow(), "kind": "lifecycle", "action": f"complete:{criterion_id}",
             "progress": True})
        self.save()
        return criterion

    def fail(self, criterion_id: str, reason: str) -> None:
        criterion = next((c for c in self.record.criteria if c.id == criterion_id), None)
        if criterion is None:
            raise KeyError(f"no criterion {criterion_id!r}")
        criterion.status = FAILED
        if reason:
            self.record.blockers.append(f"{criterion_id}: {reason}")
        self.save()

    def log(self, kind: str, action: str, *, reason: str = "", scope: Any = (),
            return_to: str = "", result: str = "", evidence: Any = ()) -> dict:
        entry = {
            "at": utcnow(), "kind": kind, "action": action, "reason": reason,
            "scope": [str(s) for s in scope or ()], "return_to": return_to,
            "result": result, "progress": False,
        }
        if evidence:
            entry["evidence"] = list(evidence) if isinstance(evidence, (list, tuple, set)) else [str(evidence)]
        self.record.history.append(entry)
        self.save()
        return entry

    # ------------------------------------------------------------------ #
    # The guard
    # ------------------------------------------------------------------ #
    def _relevant(self, action: str) -> bool:
        """A research action is relevant when it shares a token with the mission."""
        text = action.lower()
        if any(word in text for word in ("mission", "checkpoint", "report", "verify", "evidence")):
            return True
        corpus = _tokens(" ".join(
            [self.record.objective, self.record.target, *self.record.scope,
             *self.record.outstanding, *self.record.deliverables]))
        if not corpus:
            return True  # nothing to judge against; do not invent a refusal
        return bool(_tokens(action) & corpus)

    def guard(self, action: str, *, kind: str = RESEARCH, reason: str = "",
              scope: Any = (), return_to: str = "") -> GuardDecision:
        """Decide whether an action may run under the mission, and record it.

        Every decision -- allowed or refused -- is written to the record, so a
        refusal is evidence rather than a silence, exactly as the loop's audit log
        keeps every attempt.
        """
        decision = self._decide(action, kind=kind, reason=reason, return_to=return_to)
        decision.recorded = True
        self.record.history.append({
            "at": utcnow(), "kind": "guard", "action": action, "action_kind": kind,
            "allowed": decision.allowed, "reason": decision.reason,
            "scope": [str(s) for s in scope or ()], "return_to": return_to,
            "progress": False,
        })
        self.save()
        return decision

    def _decide(self, action: str, *, kind: str = RESEARCH, reason: str = "",
                return_to: str = "") -> GuardDecision:
        if kind not in KINDS:
            return GuardDecision(False, kind, action, f"unknown action kind {kind!r}")
        if self.record.status != ACTIVE:
            return GuardDecision(False, kind, action,
                                 f"mission is {self.record.status}; no action runs under it")

        if kind == MAINTENANCE:
            if not reason.strip():
                return GuardDecision(False, kind, action,
                                     "maintenance needs a reason (why it supports the mission)")
            if not return_to.strip():
                return GuardDecision(False, kind, action,
                                     "maintenance needs a return path to the interrupted task")
            if self._maintenance_depth >= MAX_MAINTENANCE_DEPTH:
                return GuardDecision(False, kind, action,
                                     "recursive maintenance is refused; finish the current repair first")
            return GuardDecision(True, kind, action, "bounded maintenance with a reason and return path")

        if kind == RESEARCH and not self._relevant(action):
            return GuardDecision(False, kind, action,
                                 "unrelated to the active objective; it cannot displace the assignment")
        return GuardDecision(True, kind, action, "subordinate to the active mission")

    def enter_maintenance(self, action: str, *, reason: str, scope: Any = (),
                          return_to: str = "") -> GuardDecision:
        """Open a supporting operation; pair with :meth:`exit_maintenance` in a finally."""
        decision = self.guard(action, kind=MAINTENANCE, reason=reason, scope=scope,
                              return_to=return_to)
        if not decision.allowed:
            raise MissionGuardError(decision.reason)
        self._maintenance_depth += 1
        self._maintenance_stack.append(return_to or self.record.phase)
        self.log(MAINTENANCE, action, reason=reason, scope=scope, return_to=return_to,
                 result="started")
        return decision

    def exit_maintenance(self, action: str, *, reason: str = "", scope: Any = (),
                         return_to: str = "", result: str = "returned") -> None:
        """Close a supporting operation and return control to the interrupted phase."""
        target = self._maintenance_stack.pop() if self._maintenance_stack else return_to
        if self._maintenance_depth > 0:
            self._maintenance_depth -= 1
        if target:
            self.record.phase = target
        self.log(MAINTENANCE, action, reason=reason, scope=scope, return_to=return_to,
                 result=result)

    @contextmanager
    def maintenance(self, action: str, *, reason: str, scope: Any = (),
                    return_to: str = "") -> Iterator[GuardDecision]:
        """Run a supporting operation, then return control to the interrupted phase."""
        decision = self.enter_maintenance(action, reason=reason, scope=scope, return_to=return_to)
        try:
            yield decision
        finally:
            self.exit_maintenance(action, reason=reason, scope=scope, return_to=return_to)

    # ------------------------------------------------------------------ #
    # Stall and drift detection
    # ------------------------------------------------------------------ #
    def stall(self, window: int = 8) -> dict:
        """Detect repeated actions, circular work and no-progress runs."""
        # A guard entry is a decision about an action, not the action itself.
        history = [e for e in self.record.history
                   if e.get("kind") not in ("lifecycle", "guard")]
        recent = history[-window:]
        actions = [e.get("action", "") for e in recent]
        for action in set(actions):
            if action and actions.count(action) >= 3:
                return {"status": REPEATED, "action": action,
                        "detail": f"{actions.count(action)} identical actions in the last {len(recent)}"}
        if len(actions) >= 4 and actions[-4] == actions[-2] and actions[-3] == actions[-1] \
                and actions[-4] != actions[-3]:
            return {"status": CIRCULAR, "actions": actions[-4:],
                    "detail": "two actions alternate without progress"}
        if len(recent) >= window and not any(e.get("progress") for e in recent):
            return {"status": STALLED,
                    "detail": f"no completed work in the last {window} actions"}
        return {"status": OK, "detail": ""}

    # ------------------------------------------------------------------ #
    # Completion
    # ------------------------------------------------------------------ #
    def completion(self) -> dict:
        unmet = [c.id for c in self.record.criteria if c.status != MET]
        met = [c.id for c in self.record.criteria if c.status == MET]
        return {"status": "COMPLETE" if not unmet else "INCOMPLETE",
                "met": met, "unmet": unmet}

    def finish(self) -> dict:
        """Mark the mission COMPLETED only when every criterion is MET."""
        report = self.completion()
        if report["status"] != "COMPLETE":
            raise MissionIncompleteError(
                f"cannot finish: {len(report['unmet'])} acceptance criteria unmet: {report['unmet']}")
        self.record.status = COMPLETED
        self.record.phase = "complete"
        self.record.history.append(
            {"at": utcnow(), "kind": "lifecycle", "action": "finish", "progress": True})
        self.save()
        clear_active(self.path)  # a completed mission is no longer in force
        return report

    def pause(self) -> None:
        self.record.status = PAUSED
        self.save()

    def cancel(self) -> None:
        self.record.status = CANCELLED
        self.save()
        clear_active(self.path)

    def amend(self, field_name: str, value: Any, *, by_user: bool = False) -> None:
        """Change an assignment field. Only an explicit user change is allowed."""
        if not by_user:
            raise MissionIntegrityError(
                "the assignment is immutable; amend requires an explicit user change (by_user=True)")
        allowed = {"objective", "target", "scope", "non_goals", "deliverables", "criteria"}
        if field_name not in allowed:
            raise ValueError(f"cannot amend {field_name!r}")
        old = getattr(self.record, field_name)
        if field_name == "criteria":
            value = [Criterion.from_dict(c) if isinstance(c, dict) else c for c in value]
        setattr(self.record, field_name, value)
        self.record.history.append(
            {"at": utcnow(), "kind": "lifecycle", "action": f"amend:{field_name}",
             "progress": False, "old": old, "new": value})
        self.save()

    # ------------------------------------------------------------------ #
    # Reporting
    # ------------------------------------------------------------------ #
    def in_force(self) -> bool:
        """Whether the guard will find *this* record when nothing is passed."""
        try:
            registered = json.loads(active_pointer_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        return str(registered.get("path", "")) == str(Path(self.path).expanduser().resolve())

    def summary(self) -> dict:
        report = self.completion()
        return {
            "mission_id": self.record.mission_id,
            "objective": self.record.objective,
            "target": self.record.target,
            "status": self.record.status,
            "phase": self.record.phase,
            "criteria": {c.id: c.status for c in self.record.criteria},
            "completion": report,
            "blockers": list(self.record.blockers),
            "outstanding": list(self.record.outstanding),
            "checkpoint": (self.record.checkpoint or {}).get("label", ""),
            "in_force": self.in_force(),
            "stall": self.stall(),
        }


# ---------------------------------------------------------------------- #
# CLI: python -m blackheart.mission_integrity <command> ...
# ---------------------------------------------------------------------- #
def _resolve(path: str) -> "MissionController":
    """A named record, else the mission in force, else a refusal."""
    if path:
        return MissionController.load(path)
    controller = find_active_mission()
    if controller is None:
        raise MissionIntegrityError(
            "no mission record was named and no mission is in force; "
            "pass --path or start a mission")
    return controller


def _print(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, default=str))


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="blackheart.mission_integrity",
                                     description="Persistent mission record and guard")
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start", help="create a mission")
    p_start.add_argument("--path", required=True)
    p_start.add_argument("--objective", required=True)
    p_start.add_argument("--target", default="")
    p_start.add_argument("--scope", action="append", default=[])
    p_start.add_argument("--non-goal", action="append", default=[])
    p_start.add_argument("--deliverable", action="append", default=[])
    p_start.add_argument("--criterion", action="append", default=[], metavar="ID:TEXT")

    p_status = sub.add_parser("status", help="show the mission in force (or --path)")
    p_status.add_argument("--path", default="", help="a record path (default: the mission in force)")

    p_guard = sub.add_parser("guard", help="ask whether an action may run")
    p_guard.add_argument("--path", default="", help="a record path (default: the mission in force)")
    p_guard.add_argument("--kind", default=RESEARCH, choices=KINDS)
    p_guard.add_argument("--action", required=True)
    p_guard.add_argument("--reason", default="")
    p_guard.add_argument("--return-to", default="")

    p_done = sub.add_parser("complete", help="mark a criterion MET with evidence")
    p_done.add_argument("--path", default="", help="a record path (default: the mission in force)")
    p_done.add_argument("--criterion", required=True)
    p_done.add_argument("--evidence", action="append", required=True)

    p_finish = sub.add_parser("finish", help="complete the mission when every criterion is MET")
    p_finish.add_argument("--path", default="", help="a record path (default: the mission in force)")

    p_ckpt = sub.add_parser("checkpoint", help="record a verified checkpoint")
    p_ckpt.add_argument("--path", default="", help="a record path (default: the mission in force)")
    p_ckpt.add_argument("--label", default="")

    p_recover = sub.add_parser("recover", help="restore the last verified checkpoint")
    p_recover.add_argument("--path", default="", help="a record path (default: the mission in force)")

    p_active = sub.add_parser("active", help="the mission in force, or none")
    p_active.add_argument("--clear", action="store_true",
                          help="drop the registration instead of reporting it")

    args = parser.parse_args(argv)
    try:
        if args.command == "active":
            if args.clear:
                cleared = clear_active()
                _print({"cleared": cleared, "pointer": str(active_pointer_path())})
                return 0 if cleared else 2
            ctl = find_active_mission()
            if ctl is None:
                _print({"mission": None, "detail": "no mission is in force"})
                return 2
            _print(ctl.summary())
            return 0
        if args.command == "start":
            ctl = MissionController.start(
                args.path, objective=args.objective, target=args.target, scope=args.scope,
                non_goals=args.non_goal, deliverables=args.deliverable,
                criteria=args.criterion)
            _print(ctl.summary())
            return 0
        ctl = _resolve(args.path)
        if args.command == "status":
            _print(ctl.summary())
            return 0
        if args.command == "guard":
            decision = ctl.guard(args.action, kind=args.kind, reason=args.reason,
                                 return_to=args.return_to)
            _print(decision.to_dict())
            return 0 if decision.allowed else 2
        if args.command == "complete":
            ctl.complete(args.criterion, evidence=args.evidence)
            _print(ctl.summary())
            return 0
        if args.command == "finish":
            _print(ctl.finish())
            return 0
        if args.command == "checkpoint":
            _print(ctl.checkpoint(args.label))
            return 0
        if args.command == "recover":
            _print(ctl.recover().to_dict())
            return 0
    except (MissionIntegrityError, MissionGuardError, MissionIncompleteError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
