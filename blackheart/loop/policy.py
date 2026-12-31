"""The guard every proposed action passes before it reaches an executor.

One decision, three rules, all fail-closed:

1. A tool that acts on an external asset needs a verified
   :class:`~blackheart.models.AuthorizationRecord` that covers that asset. The
   gate is :func:`blackheart.authz.assert_authorized` -- the same one every
   engine boundary uses -- so the loop cannot invent a weaker check.
2. A *write* to an external asset needs the operator's explicit
   ``allow_active_writes`` in addition to that record. Reading a live target and
   mutating it are different permissions and are never inferred from one another.
3. A local tool is allowed: the operator started the loop, and the tool acts on
   the workspace under the same authorization the operator already has.

The guard never executes anything. It returns a decision the loop records in its
audit log, so a refused action is evidence rather than a silence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..authz import assert_authorized
from ..authz import AuthorizationError
from ..mission_integrity import MissionIntegrityError, find_active_mission
from .tools import Access, Effect, ToolSpec, effective_access, named_asset


@dataclass
class Decision:
    allowed: bool
    reason: str
    asset: str = ""
    blockers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "asset": self.asset,
            "blockers": self.blockers,
        }


def decide(
    spec: ToolSpec | None,
    args: dict[str, Any],
    *,
    authorization: Any = None,
    scope: str = "",
    allow_active_writes: bool = False,
    mission: Any = None,
    mission_kind: str = "research",
    mission_reason: str = "",
    mission_return_to: str = "",
) -> Decision:
    """Whether ``spec`` may run with ``args`` under the current authority."""
    if spec is None:
        return Decision(False, "unknown tool: not in the registry; nothing was run")

    access = effective_access(spec, args)
    if access is Access.LOCAL:
        return Decision(True, f"local {spec.effect.value} tool; no external asset reached")

    # A guard a caller must pass is advisory. The mission in force is discovered
    # here, so an external action is guarded even when the caller passed nothing.
    mission_obj = mission
    if mission_obj is None:
        try:
            mission_obj = find_active_mission()
        except MissionIntegrityError as exc:
            return Decision(
                False,
                f"mission guard: the registered mission is unreadable ({exc}); an external "
                "action does not run while the record that would authorise it is broken",
                asset=scope.strip(),
                blockers=["mission record unreadable"],
            )

    if mission_obj is not None:
        guarded = mission_obj.guard(f"{spec.name} {args}", kind=mission_kind,
                                    reason=mission_reason, return_to=mission_return_to)
        if not guarded.allowed:
            return Decision(False, f"mission guard: {guarded.reason}", asset=scope.strip())

    asset = scope.strip() or named_asset(args)
    if not asset:
        return Decision(
            False,
            f"'{spec.name}' reaches an external asset but no asset was named; "
            "pass --scope or name it in the action",
        )
    if authorization is None:
        return Decision(
            False,
            f"'{spec.name}' reaches '{asset}' with no authorization record; "
            "active testing requires a verified record",
            asset=asset,
            blockers=["no authorization record"],
        )

    try:
        assert_authorized(authorization, asset)
    except AuthorizationError as exc:
        return Decision(
            False,
            f"'{spec.name}' refused for '{asset}': {exc}",
            asset=asset,
            blockers=[str(exc)],
        )

    if spec.effect is Effect.WRITE and not allow_active_writes:
        return Decision(
            False,
            f"'{spec.name}' would write to '{asset}'; active writes require "
            "--allow-active-writes on top of a valid record",
            asset=asset,
            blockers=["active write not opted in"],
        )
    return Decision(
        True,
        f"'{spec.name}' authorized for '{asset}' ({spec.effect.value})",
        asset=asset,
    )


__all__ = ["Decision", "decide"]
