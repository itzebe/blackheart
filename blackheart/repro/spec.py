"""Declarative reproduction specs -- data, not a hand-written harness.

A :class:`ReproCase` names the contracts to deploy, a setup sequence, the
attacker's witness calls and the assertions that must hold. The renderer
(:mod:`blackheart.repro.render`) turns that data into a Foundry test, so adding
a reproduction is editing a spec, never writing a test by hand.

Every Solidity fragment in a spec is validated as a single expression: a spec
that tries to smuggle a statement (``;``, braces, comment markers) is rejected,
because the case data is concatenated into generated source.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_IDENT = re.compile(r"^[A-Za-z_]\w*$")
_SIGNATURE = re.compile(r"^[A-Za-z_]\w*\([A-Za-z0-9_, \[\]]*\)$")
_TYPE = re.compile(r"^[A-Za-z_]\w*(?:\[\d*\])*$")
_CASE_ID = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_UNSAFE = re.compile(r"[;{}]|//|/\*|\*/|\n|\r")


def _signature_types(signature: str) -> tuple[str, ...]:
    inner = signature[signature.index("(") + 1:signature.rindex(")")]
    if not inner.strip():
        return ()
    return tuple(part.strip() for part in inner.split(","))


_OPS = ("gt", "ge", "eq", "lt", "le", "ne")


class SpecError(ValueError):
    """A reproduction spec that cannot be rendered honestly."""


def _ident(value: str, field_name: str) -> str:
    if not _IDENT.match(str(value or "")):
        raise SpecError(f"{field_name} must be a Solidity identifier, got {value!r}")
    return str(value)


def _expr(value: str, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise SpecError(f"{field_name} must not be empty")
    if _UNSAFE.search(text):
        raise SpecError(f"{field_name} must be a single Solidity expression, got {value!r}")
    return text


@dataclass(frozen=True)
class Fund:
    """A ``vm.deal`` before the sequence (gas money the attacker must have)."""

    address: str
    amount: str

    def __post_init__(self) -> None:
        _expr(self.address, "fund.address")
        _expr(self.amount, "fund.amount")


@dataclass(frozen=True)
class Call:
    """One call in a sequence. ``role`` is ``target`` or ``harness``.

    ``signature`` is ``name(types)``; ``args`` are Solidity literals in order;
    ``caller`` empty means the test contract; ``value`` is a wei expression.
    """

    role: str
    signature: str
    args: tuple[str, ...] = ()
    caller: str = ""
    value: str = ""

    def __post_init__(self) -> None:
        _ident(self.role, "role")
        signature = str(self.signature or "").strip()
        if not _SIGNATURE.match(signature):
            raise SpecError(f"signature must be `name(types)`, got {self.signature!r}")
        types = _signature_types(signature)
        for typ in types:
            if not _TYPE.match(typ):
                raise SpecError(f"signature type {typ!r} is not a Solidity type")
        if len(types) != len(self.args):
            raise SpecError(
                f"signature {signature!r} declares {len(types)} argument(s) "
                f"but {len(self.args)} were given"
            )
        for index, arg in enumerate(self.args):
            _expr(arg, f"args[{index}]")
        if self.caller:
            _expr(self.caller, "caller")
        if self.value:
            _expr(self.value, "value")

    def to_dict(self) -> dict[str, Any]:
        return {"role": self.role, "signature": self.signature,
                "args": list(self.args), "caller": self.caller, "value": self.value}


@dataclass(frozen=True)
class Assertion:
    """``require(left <op> right, message)`` in the generated test."""

    op: str
    left: str
    right: str
    message: str = "assertion failed"

    def __post_init__(self) -> None:
        if self.op not in _OPS:
            raise SpecError(f"assertion op must be one of {_OPS}, got {self.op!r}")
        _expr(self.left, "assertion.left")
        _expr(self.right, "assertion.right")
        message = str(self.message or "")
        if not message or _UNSAFE.search(message) or '"' in message:
            raise SpecError("assertion.message must be non-empty plain text without quotes")


@dataclass(frozen=True)
class Deploy:
    """One contract to deploy before the calls run.

    ``contract`` may be ``"{target}"``, which resolves to the vulnerable contract
    on the vulnerable side and the control contract on the control side.
    """

    var: str
    contract: str
    args: tuple[str, ...] = ()
    zero_balance: bool = True

    def __post_init__(self) -> None:
        _ident(self.var, "deploy.var")
        if self.contract != "{target}":
            _ident(self.contract, "deploy.contract")
        for index, arg in enumerate(self.args):
            _expr(arg, f"deploy.args[{index}]")


@dataclass(frozen=True)
class Import:
    """A source file to write under ``src/`` and import from the test."""

    dest: str        # path under src/, e.g. "token/AdversarialERC20.sol"
    source: str      # file to read
    names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        dest = str(self.dest or "").replace("\\", "/").strip("/")
        if not dest or ".." in dest.split("/") or not dest.endswith(".sol"):
            raise SpecError("import dest must be a .sol path under src/")
        if not str(self.source or "").strip():
            raise SpecError("import source is required")
        for name in self.names:
            _ident(name, "import name")


@dataclass(frozen=True)
class ReproCase:
    """One reproduction: vulnerable contract, control contract, and the witness."""

    case_id: str
    title: str
    source: str                        # a .sol file, or "" when imports are used
    vulnerable: str
    control: str
    vulnerable_harness: str = ""       # optional helper whose constructor takes the target
    control_harness: str = ""
    imports: tuple[Import, ...] = ()
    deploys: tuple[Deploy, ...] = ()
    funds: tuple[Fund, ...] = ()
    setup: tuple[Call, ...] = ()
    attack: tuple[Call, ...] = ()
    control_attack: tuple[Call, ...] = ()   # defaults to ``attack`` when empty
    control_revert_at: int = -1
    control_revert_reason: str = ""
    vulnerable_assertions: tuple[Assertion, ...] = ()
    control_assertions: tuple[Assertion, ...] = ()
    vulnerable_address: str = ""      # attach instead of deploying the vulnerable side
    control_address: str = ""         # attach instead of deploying the control side
    zero_deployed_balances: bool = True
    notes: str = ""

    def __post_init__(self) -> None:
        if not _CASE_ID.match(str(self.case_id or "")):
            raise SpecError("case_id must be lowercase words joined by hyphens")
        _ident(self.vulnerable, "vulnerable")
        _ident(self.control, "control")
        for name in (self.vulnerable_harness, self.control_harness):
            if name:
                _ident(name, "harness")
        if self.deploys:
            self._validate_deploys()
        else:
            self._validate_legacy()
        if not self.attack:
            raise SpecError("a reproduction needs at least one attack call")
        effective = self.control_attack or self.attack
        if not -1 <= self.control_revert_at < len(effective):
            raise SpecError("control_revert_at is outside the control attack sequence")
        if not self.vulnerable_assertions:
            raise SpecError("a reproduction needs at least one vulnerable assertion")
        for label, value in (("vulnerable_address", self.vulnerable_address),
                             ("control_address", self.control_address)):
            if value and not _ADDRESS.match(value):
                raise SpecError(f"{label} must be a 20-byte 0x address")
        if self.control_revert_reason:
            _expr(self.control_revert_reason, "control_revert_reason")
            if '"' in self.control_revert_reason:
                raise SpecError("control_revert_reason must not contain a quote")

    def _validate_legacy(self) -> None:
        if not str(self.source or "").strip():
            raise SpecError("source is required")
        if self.control_harness and not self.vulnerable_harness:
            raise SpecError("control_harness requires vulnerable_harness")
        for call in (*self.setup, *self.attack, *self.effective_control_attack):
            if call.role not in ("target", "harness"):
                raise SpecError("a legacy case calls 'target' or 'harness'")

    def _validate_deploys(self) -> None:
        if self.vulnerable_harness or self.control_harness:
            raise SpecError("a deploy plan does not use harnesses")
        if self.vulnerable_address or self.control_address:
            raise SpecError("attach and a deploy plan are mutually exclusive")
        if not self.imports:
            raise SpecError("a deploy plan needs at least one import")
        variables = [deploy.var for deploy in self.deploys]
        if len(set(variables)) != len(variables):
            raise SpecError("deploy variables must be unique")
        imported = {name for item in self.imports for name in item.names}
        for deploy in self.deploys:
            if deploy.contract != "{target}" and deploy.contract not in imported:
                raise SpecError(
                    f"deploy {deploy.var!r} uses {deploy.contract!r}, "
                    "which no import declares"
                )
        allowed = set(variables)
        for call in (*self.setup, *self.attack, *self.effective_control_attack):
            if call.role not in allowed:
                raise SpecError(
                    f"call role {call.role!r} is not a deployed variable"
                )

    @property
    def test_id(self) -> str:
        return self.case_id.replace("-", "_")

    @property
    def effective_control_attack(self) -> tuple[Call, ...]:
        return self.control_attack or self.attack

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "source": self.source,
            "vulnerable": self.vulnerable,
            "control": self.control,
            "vulnerable_harness": self.vulnerable_harness,
            "control_harness": self.control_harness,
            "funds": [{"address": f.address, "amount": f.amount} for f in self.funds],
            "setup": [c.to_dict() for c in self.setup],
            "attack": [c.to_dict() for c in self.attack],
            "control_attack": [c.to_dict() for c in self.control_attack],
            "control_revert_at": self.control_revert_at,
            "vulnerable_address": self.vulnerable_address,
            "control_address": self.control_address,
            "imports": [
                {"dest": i.dest, "source": i.source, "names": list(i.names)}
                for i in self.imports
            ],
            "deploys": [
                {"var": d.var, "contract": d.contract,
                 "args": list(d.args), "zero_balance": d.zero_balance}
                for d in self.deploys
            ],
            "zero_deployed_balances": self.zero_deployed_balances,
            "vulnerable_assertions": [
                {"op": a.op, "left": a.left, "right": a.right, "message": a.message}
                for a in self.vulnerable_assertions
            ],
            "control_assertions": [
                {"op": a.op, "left": a.left, "right": a.right, "message": a.message}
                for a in self.control_assertions
            ],
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ReproCase":
        """Build a case from JSON (the shape :meth:`to_dict` emits).

        This is how a finding pipeline hands a witness to the renderer without
        writing Python: the spec is data.
        """

        def calls(items: Any) -> tuple[Call, ...]:
            return tuple(
                Call(
                    role=item["role"],
                    signature=item["signature"],
                    args=tuple(item.get("args", ())),
                    caller=item.get("caller", ""),
                    value=item.get("value", ""),
                )
                for item in items or ()
            )

        def assertions(items: Any) -> tuple[Assertion, ...]:
            return tuple(
                Assertion(
                    op=item["op"],
                    left=item["left"],
                    right=item["right"],
                    message=item.get("message", "assertion failed"),
                )
                for item in items or ()
            )

        imports = tuple(
            Import(dest=item["dest"], source=item["source"],
                   names=tuple(item.get("names", ())))
            for item in payload.get("imports", ())
        )
        deploys = tuple(
            Deploy(var=item["var"], contract=item["contract"],
                   args=tuple(item.get("args", ())),
                   zero_balance=bool(item.get("zero_balance", True)))
            for item in payload.get("deploys", ())
        )
        return cls(
            case_id=payload["case_id"],
            title=payload.get("title", ""),
            source=payload.get("source", ""),
            vulnerable=payload["vulnerable"],
            control=payload["control"],
            vulnerable_harness=payload.get("vulnerable_harness", ""),
            control_harness=payload.get("control_harness", ""),
            imports=imports,
            deploys=deploys,
            funds=tuple(
                Fund(address=fund["address"], amount=fund["amount"])
                for fund in payload.get("funds", ())
            ),
            setup=calls(payload.get("setup")),
            attack=calls(payload.get("attack")),
            control_attack=calls(payload.get("control_attack")),
            control_revert_at=int(payload.get("control_revert_at", -1)),
            control_revert_reason=payload.get("control_revert_reason", ""),
            vulnerable_assertions=assertions(payload.get("vulnerable_assertions")),
            control_assertions=assertions(payload.get("control_assertions")),
            vulnerable_address=payload.get("vulnerable_address", ""),
            control_address=payload.get("control_address", ""),
            zero_deployed_balances=bool(payload.get("zero_deployed_balances", True)),
            notes=payload.get("notes", ""),
        )
