"""Derive a reproduction's attack calls from an engine witness.

The engine already produces typed ``AttackStep``s and a ``ContractSurface``
whose ``FunctionSurface.signature`` is ``name(types)``. This adapter turns those
into :class:`~blackheart.repro.spec.Call`s, so the witness -- the hard part --
comes from the engine and the operator supplies only the control and the
assertions.
"""

from __future__ import annotations

from typing import Iterable

from ..models import AttackStep
from .spec import Call, ReproCase, SpecError

#: The actors the generator knows how to render as a caller.
_ACTOR = {"attacker": "address(0xA11CE)", "victim": "address(0xB0B)"}


def _param_literal(value) -> str:
    from ..pocgen import _literal

    text = _literal(value)
    return _ACTOR.get(text, text)


def calls_from_steps(surface, steps: Iterable[AttackStep]) -> tuple[Call, ...]:
    """Map each witness step to a typed call, or raise ``SpecError``.

    A step that names an unknown function, a non-external function, another
    contract, or an actor with no rendered address is refused -- never guessed.
    """
    by_name = {}
    for fn in surface.functions:
        by_name.setdefault(fn.name, fn)
    calls: list[Call] = []
    for step in steps:
        name = step.action.split(".", 1)[-1]
        if step.target_contract and step.target_contract != surface.name:
            raise SpecError(
                f"step {step.index} targets {step.target_contract!r}, but the "
                f"reproduction deploys {surface.name!r}; a multi-contract witness "
                "is not a single-contract case"
            )
        fn = by_name.get(name)
        if fn is None:
            raise SpecError(f"the surface has no function {name!r}")
        if not fn.externally_callable:
            raise SpecError(f"function {name!r} is not externally callable")
        caller = _ACTOR.get(step.actor, "")
        if step.actor and not caller:
            raise SpecError(f"actor {step.actor!r} has no rendered address")
        calls.append(
            Call(
                role="target",
                signature=fn.signature,
                args=tuple(_param_literal(value) for value in step.params.values()),
                caller=caller,
            )
        )
    return tuple(calls)


def spec_from_steps(
    surface,
    steps: Iterable[AttackStep],
    *,
    case_id: str,
    source: str,
    control: str,
    vulnerable_assertions,
    control_assertions=(),
    control_attack=(),
    control_revert_at: int = -1,
    control_revert_reason: str = "",
    title: str = "",
    setup=(),
    funds=(),
    vulnerable_address: str = "",
    control_address: str = "",
    notes: str = "",
) -> ReproCase:
    """Build a case whose attack is derived from the witness."""
    return ReproCase(
        case_id=case_id,
        title=title,
        source=source,
        vulnerable=surface.name,
        control=control,
        funds=tuple(funds),
        setup=tuple(setup),
        attack=calls_from_steps(surface, steps),
        control_attack=tuple(control_attack),
        control_revert_at=control_revert_at,
        control_revert_reason=control_revert_reason,
        vulnerable_assertions=tuple(vulnerable_assertions),
        control_assertions=tuple(control_assertions),
        vulnerable_address=vulnerable_address,
        control_address=control_address,
        notes=notes,
    )
