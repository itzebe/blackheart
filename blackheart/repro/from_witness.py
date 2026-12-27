"""Derive a reproduction's attack calls from an engine witness.

The engine already produces typed ``AttackStep``s and a ``ContractSurface``
whose ``FunctionSurface.signature`` is ``name(types)`` in the *source* spelling.
A call is encoded from the ABI-canonical signature (``canonical_signature``), so
an enum parameter is ``uint8`` and a struct is its member tuple -- hashing the
source spelling would select a function that does not exist. This adapter turns those
into :class:`~blackheart.repro.spec.Call`s, so the witness -- the hard part --
comes from the engine and the operator supplies only the control and the
assertions.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from ..ingest.solidity import is_abi_type
from ..models import AttackStep
from .spec import Assertion, Call, ReproCase, SpecError

_CONSERVATION = re.compile(r"^conservation:(\w+)-(\w+)$")
_SOLVENCY = re.compile(r"^solvency:(\w+)-(\w+)$")
_BOUNDED = re.compile(r"^bounded:(\w+)-(-?\d+)$")
_AUTHORIZATION = re.compile(r"^authorization:(\w+)$")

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
    by_name: dict[str, Any] = {}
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
        signature = fn.canonical_signature or fn.signature
        if not fn.canonical_signature:
            types = signature.split("(", 1)[1].rstrip(")").split(",") if "(" in signature else []
            if not all(is_abi_type(t) for t in types if t):
                raise SpecError(
                    f"cannot spell the ABI signature of {fn.name!r}: a parameter is a "
                    "type this scan could not resolve (a struct or enum declared in a "
                    "file it did not read); hashing the source spelling would select a "
                    "function that does not exist")
        if "(" in signature.split("(", 1)[1]:
            raise SpecError(
                f"{fn.name!r} takes a struct parameter "
                f"({fn.canonical_signature}); the reproducer cannot ABI-encode a "
                "tuple argument, so the witness is not rendered as calldata")
        calls.append(
            Call(
                role="target",
                signature=signature,
                args=tuple(_param_literal(value) for value in step.params.values()),
                caller=caller,
            )
        )
    return tuple(calls)


def assertion_from_invariant(invariant_id: str, *, initial_owner: str = "") -> Assertion:
    """Derive the violated property's assertion from an invariant id.

    The four forms match :func:`blackheart.pocgen.render_source_poc`. An
    ``authorization`` invariant needs the pre-attack owner, which no invariant id
    carries, so it is refused rather than guessed.
    """
    if match := _CONSERVATION.match(invariant_id):
        mapping, total = match.groups()
        return Assertion(
            "ne",
            f"target.{mapping}(attacker) + target.{mapping}(victim)",
            f"target.{total}()",
            "conservation violated",
        )
    if match := _SOLVENCY.match(invariant_id):
        asset, liability = match.groups()
        return Assertion("lt", f"target.{asset}()", f"target.{liability}()",
                         "solvency violated")
    if match := _BOUNDED.match(invariant_id):
        field, bound = match.groups()
        return Assertion("gt", f"target.{field}()", bound, "bound violated")
    if match := _AUTHORIZATION.match(invariant_id):
        if not initial_owner:
            raise SpecError(
                "an authorization invariant needs the pre-attack owner; "
                "pass initial_owner"
            )
        return Assertion("ne", f"target.{match.group(1)}()", initial_owner,
                         "authorization violated")
    raise SpecError(f"unsupported invariant {invariant_id!r}")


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


def spec_from_certificate(
    certificate,
    surface,
    steps: Iterable[AttackStep],
    *,
    case_id: str,
    source: str,
    control: str,
    initial_owner: str = "",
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
    """Build a case from a certificate: the assertion comes from its invariant.

    The attack is derived from the witness and the violated property from the
    invariant id, so the operator supplies the control and its own assertions.
    """
    invariant = getattr(certificate, "invariant", certificate)
    invariant_id = getattr(invariant, "inv_id", str(invariant))
    assertion = assertion_from_invariant(invariant_id, initial_owner=initial_owner)
    return spec_from_steps(
        surface,
        steps,
        case_id=case_id,
        source=source,
        control=control,
        vulnerable_assertions=(assertion,),
        control_assertions=control_assertions,
        control_attack=control_attack,
        control_revert_at=control_revert_at,
        control_revert_reason=control_revert_reason,
        title=title,
        setup=setup,
        funds=funds,
        vulnerable_address=vulnerable_address,
        control_address=control_address,
        notes=notes,
    )
