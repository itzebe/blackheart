"""Declarative specs for *real* third-party applications used in evaluation.

Mission 02's executable targets were BLACKHEART's own harness apps. Mission 03
requires an *independent* corpus: real, third-party applications with documented
vulnerable and secure versions. This module holds the declarative description of
such an application -- its operations, actors, observable state, and the security
invariants it must uphold -- so the engine can drive it through its real runtime
execution path without any of the code being written for BLACKHEART.

A :class:`CorpusAppSpec` carries two things that must be kept apart:

  * the **model** the engine is allowed to see (operations, actors, invariants,
    entry points) -- this is target information an attacker could enumerate; and
  * the **ground truth** (the vulnerable sequence, the class, the advisory) -- this
    is held by the evaluation controller and is *never* given to the discovery
    engine. Keeping them in one record but reading only the former is how the
    blind discipline is enforced in code.

Every claim in a spec cites its provenance (``source``): the upstream file and
line the operation or invariant was read from, so a reviewer can check the model
against the real application rather than trusting it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional


@dataclass(frozen=True)
class CorpusOp:
    """One real HTTP operation of a corpus application."""

    name: str
    method: str
    path: str                       # may contain {username} / {book_title}
    roles: tuple[str, ...]          # roles allowed to invoke it (empty = public)
    sensitive: bool = False         # is a stated invariant about it?
    param_domain: dict[str, list[Any]] = field(default_factory=dict)
    guard: str = ""                 # the authorization the app *claims*
    guard_roles: tuple[str, ...] = ()
    source: str = ""                # upstream file:line this was read from

    def to_dict(self) -> dict:
        return {
            "name": self.name, "method": self.method, "path": self.path,
            "roles": list(self.roles), "sensitive": self.sensitive,
            "param_domain": {k: list(v) for k, v in self.param_domain.items()},
            "guard": self.guard, "guard_roles": list(self.guard_roles),
            "source": self.source,
        }


@dataclass(frozen=True)
class CorpusInvariant:
    """A security property the application states it must uphold.

    ``predicate`` is evaluated over the application's *observed* state (the dict
    returned by the spec's state oracle), so a violation is a fact about the
    running application, not a model prediction.
    """

    inv_id: str
    statement: str
    predicate: Callable[[dict], bool]
    severity: str = "high"
    source: str = ""

    def holds(self, state: dict) -> bool:
        try:
            return bool(self.predicate(state))
        except Exception:  # noqa: BLE001 -- an oracle error is not a violation
            return True

    def to_dict(self) -> dict:
        return {"inv_id": self.inv_id, "statement": self.statement,
                "severity": self.severity, "source": self.source}


@dataclass
class GroundTruth:
    """The evaluation controller's private record of the intended flaw.

    Held separately from the model the engine sees. ``expected_sequence`` is the
    reference vulnerable sequence (actor, operation) pairs established *before* the
    engine runs; it is used only to score a finding, never to seed the search.
    """

    inv_id: str
    vulnerability_class: str
    expected_sequence: list[tuple[str, str]]
    impact: str
    already_public: bool
    advisory: str = ""
    reproduction: str = ""

    def to_dict(self) -> dict:
        return {
            "inv_id": self.inv_id,
            "vulnerability_class": self.vulnerability_class,
            "expected_sequence": [list(s) for s in self.expected_sequence],
            "impact": self.impact,
            "already_public": self.already_public,
            "advisory": self.advisory,
            "reproduction": self.reproduction,
        }


@dataclass
class CorpusAppSpec:
    """A real application plus the model the engine may see and its ground truth."""

    name: str
    group: str                       # "development" | "validation" | "blind"
    upstream: str
    pinned: str                      # the exact commit SHA under test
    licence: str
    variant: str                     # "vulnerable" | "secure"
    base_url: str
    summary: str
    roles: dict[str, tuple[str, ...]]
    actors: dict[str, dict[str, str]]   # actor -> credentials (non-secret test creds)
    ops: list[CorpusOp]
    invariants: list[CorpusInvariant]
    state_path: str                     # observable-state oracle
    state_parser: Callable[[dict], dict]
    reset_paths: list[tuple[str, str]]  # (method, path) reset steps, in order
    bootstrap: Callable[["Any"], None]  # extra setup after reset (registers actors)
    ground_truth: list[GroundTruth] = field(default_factory=list)
    intended_behaviours: list[str] = field(default_factory=list)
    #: Ops after which the acting identity obtains a fresh session token (the app
    #: logs a user in on register). Modelled so a "create identity then act as it"
    #: chain is expressible without special-casing the engine.
    post_login_ops: tuple[str, ...] = ()
    login_path: str = ""
    notes: str = ""

    def op(self, name: str) -> Optional[CorpusOp]:
        for o in self.ops:
            if o.name == name:
                return o
        return None
