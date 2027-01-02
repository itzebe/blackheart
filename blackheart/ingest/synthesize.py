"""Synthesise an executable model from an ingested contract surface.

This is the step that turns ``ingest`` from a triage sheet into the front of a
search. It reads a :class:`~blackheart.ingest.solidity.ContractSurface`, builds a
:class:`~blackheart.invariants.engine.Target` whose operations are the contract's
own externally callable functions, and hands it to the existing certifier.

Two rules keep it honest.

1. **It only models what it can read.** A tiny interpreter understands a fixed
   set of statement shapes -- assignment, ``+=``/``-=``, mapping writes, and
   ``require``/``if ... revert`` guards. An operation containing anything else is
   marked *unmodelled* and its effects are not simulated at all. Half-simulating
   a function is how a model lies.

2. **It models only the unprivileged attacker.** The actors are ``attacker`` and
   ``victim``; the owner slot is a sentinel that no actor holds. A guarded
   function is therefore unreachable until an *unguarded* function lets an actor
   take the slot -- which is exactly the bug the search is meant to find.

A violation in this model is a *lead about the source*: it says an unprivileged
actor can drive a state sequence that breaks a declared property, under the
modelled subset. It is confirmed only against the real contract.
"""

from __future__ import annotations

import copy
import hashlib
import posixpath
import re
from functools import lru_cache
from dataclasses import dataclass, field, replace
from decimal import Decimal
from typing import Any, Iterable, Mapping, Optional

from ..invariants.engine import InvariantSpec, OpSpec, PureState, Target
from .semantics import CallResult
from .solidity import (ContractSurface, FunctionSurface,
                       _legacy_constructor_pragma, strip_noise)

ACTORS = ("attacker", "victim")
OWNER_SENTINEL = "admin"
ADDRESS_DOMAIN = ["attacker", "victim", "admin"]
UINT_DOMAIN = [0, 1, 2, 100]
#: Pre-0.8 arithmetic wraps, so the maximum values are reachable inputs.
LEGACY_UINT_DOMAIN = [0, 1, 2, 100, 2 ** 255, 2 ** 256 - 1]
UINT_MOD = 2 ** 256
#: The contract's own ether, as a state slot. Materialised only for a contract
#: that handles value, so a contract with no ether keeps its exact state shape.
_ETHER = "__balance__"
#: A contract that pays out ``address(this).balance`` without a payable entry
#: holds ether the model cannot source (donations, a prior deployment). The
#: balance is real but unknown, so it starts at a nominal value and the model
#: says so: a drain of it is a true statement about the code, and no solvency is
#: asserted from a ledger it cannot account for.
EXOGENOUS_ETHER = 1
#: Fixed-point scale for the ether-per-share price an invariant compares. The
#: price is ``balance * SCALE // supply``; an integer ratio loses a division of
#: dust that a 20x-share token would otherwise round to the same price.
PRICE_SCALE = 10 ** 18
#: Per-actor net ether flow, as a state slot: ``{actor: received - sent}``.
#: Materialised beside the ether ledger so the value accounting can attribute the
#: cash a sequence moves. Without it a drain is only visible as a contract going
#: short, never as the actor who ended up holding the ether; a deposit is only
#: visible as a claim, never as the capital that paid for it.
_ETHER_FLOW = "__ether__"
#: ``msg.value`` is an input the actor picks: a small covering set, not a range.
#: Zero is included so a ``require(msg.value == 0)`` path is reachable rather
#: than silently unexplored.
VALUE_DOMAIN = [0, 1, 2, 100]
#: ``block.timestamp`` is an input the caller picks by choosing *when* to send:
#: waiting is free and needs no privilege. It is offered only to an operation
#: whose reachability depends on the clock (a guard compares it), so an accrual
#: that merely reads the time is not multiplied by it. The base is the model's
#: constant ``1``; the rest are +1s, +1 day, +30 days and +1 year, which pass any
#: deadline the contract stored at the base time.
TIME_DOMAIN = [1, 2, 86401, 2592001, 31536001]
_MISSING = object()
_IGNORED = ("emit", "//", "/*")


# --------------------------------------------------------------------------- #
# A tiny expression language: tokenise, parse, evaluate
# --------------------------------------------------------------------------- #

_TOKEN_RE = re.compile(
    r"\s*(0[xX][0-9a-fA-F_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?"
    r"|[A-Za-z_$][\w$]*|==|!=|<=|>=|&&|\|\||\*\*|<<|>>"
    r"|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'"
    r"|[-+*/%<>!\[\](),.&|^~?:{}])")
#: A literal: hex, decimal with ``_`` separators, and ``1e18``/``1.5e18``.
_NUMBER_RE = re.compile(
    r"0[xX][0-9a-fA-F_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?")
#: Solidity's literal units. ``8 weeks`` is 4838400 seconds, not two tokens.
_UNIT_FACTORS = {
    "wei": 1, "gwei": 10**9, "ether": 10**18,
    "seconds": 1, "minutes": 60, "hours": 60 * 60, "days": 24 * 60 * 60,
    "weeks": 7 * 24 * 60 * 60, "years": 365 * 24 * 60 * 60,
}
#: ``uint128``/``bytes8``/``fixed128x18`` are casts like ``uint256`` is.
_CAST_FAMILY_RE = re.compile(r"(?:u?int\d*|u?fixed[\d]+x[\d]+|bytes\d*)")
_CAST_NAMES = frozenset({
    "address", "payable", "uint", "uint8", "uint16", "uint32", "uint64",
    "uint128", "uint256", "int", "int8", "int16", "int32", "int64", "int128",
    "int256", "bool", "bytes", "bytes4", "bytes8", "bytes16", "bytes32",
    "string", "IERC20", "IERC4626",
})


_RECEIVER_CAST_RE = re.compile(r"^(?:payable|address)\s*\((.+)\)$")
_CAST_CALL_RE = re.compile(r"^(?P<name>[A-Za-z_]\w*)\s*\((?P<expr>.*)\)$", re.S)


#: ``type(IERC165).interfaceId`` is a compile-time constant the model cannot
#: compute (it is the XOR of the interface's selectors), so it becomes a
#: declared input of its own width. A fixed 0 would be a lie in one direction;
#: the full range is the only choice that never hides a path.
_TYPE_MEMBER_RE = re.compile(
    r"\btype\s*\(\s*(?P<name>[A-Za-z_][\w.]*)\s*\)\s*\.\s*"
    r"(?P<member>interfaceId)\b")


def _opaque_type_members(text: str, opaques: dict[str, tuple]) -> str:
    """Replace ``type(X).<member>`` with a declared input of the right width."""
    def swap(match: "re.Match[str]") -> str:
        member = match.group("member")
        key = "__opaque_type_%s_%s" % (
            member, re.sub(r"\W+", "_", match.group("name")))
        while key in opaques:
            key += "_"
        opaques[key] = (0, 2 ** 32 - 1)
        return key
    return _TYPE_MEMBER_RE.sub(swap, text)


def _balanced_parens(text: str) -> bool:
    """Whether every ``)`` closes an earlier ``(``.

    ``_CAST_CALL_RE`` is greedy, so ``A(B(x).f())`` would otherwise match with
    the inner text ``B(x).f(`` -- a slice of two expressions that is not one.
    A receiver built from that slice names a contract that does not exist.
    """
    depth = 0
    for char in text:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _unwrap_receiver(text):
    """A cast around a call receiver is identity: ``IERC20(token)`` -> ``token``.

    Only a *type* name is stripped (``payable``/``address``/``uint160`` or a
    capitalised contract/interface), so a function-typed variable or a library
    call is left alone. The statement-level call splitter captures the receiver
    greedily, and stripping only ``payable``/``address`` there left an interface
    cast in the receiver, which the executor could not resolve.
    """
    if not isinstance(text, str):
        # An array element resolved at the call may be an address the model
        # holds as a number; there is no cast to strip.
        return text
    text = text.strip()
    for _ in range(8):
        match = _CAST_CALL_RE.fullmatch(text)
        if match is None or not _is_cast_name(match.group("name")):
            break
        inner = match.group("expr").strip()
        if not _balanced_parens(inner):
            break
        if not _is_simple_reference(inner):
            # ``IRewardPool(IDistributor(distributor).rewardPool())``: the cast
            # names the type whose code runs, and its argument is a *call*.
            # Stripping it left the executor holding a call result it could not
            # type, so every function that began with such a call aborted as
            # UNMODELLED -- the whole reward flow of a staking protocol.
            break
        text = inner
    return text


_SIMPLE_REFERENCE_RE = re.compile(
    r"^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*(?:\s*\[[^\]]*\])*$")


def _is_simple_reference(expr: str) -> bool:
    """Whether ``expr`` names a value (``token``, ``msg.sender``, ``a[i].b``).

    A cast chain around one is still a reference (``address(this)``); a call
    (``x.rewardPool()``) is not, because its value has no declared type here.
    """
    text = expr.strip()
    for _ in range(8):
        match = _CAST_CALL_RE.fullmatch(text)
        if match is None or not _is_cast_name(match.group("name")):
            break
        text = match.group("expr").strip()
    return bool(_SIMPLE_REFERENCE_RE.match(text))


#: ``uintN``/``intN`` with N < 256 truncates; ``uint``/``uint256`` do not.
_NARROW_INT_RE = re.compile(r"^(u?)int(8|16|24|32|40|48|56|64|72|80|88|96|104|112"
                            r"|120|128|136|144|152|160|168|176|184|192|200|208"
                            r"|216|224|232|240|248)$")


def _narrowing_width(name: str) -> int | None:
    """The bit width a narrowing integer cast truncates to, else ``None``."""
    match = _NARROW_INT_RE.match(name)
    return int(match.group(2)) if match else None


def _is_cast_name(name: str) -> bool:
    """Whether ``name(expr)`` is a type conversion rather than a call.

    A capitalised name is a type or a contract in Solidity (``IERC20(x)``,
    ``Vault(x)``); a library call is dotted (``SafeCast.toUint(x)``) and never
    reaches this test.
    """
    if name in _CAST_NAMES or _CAST_FAMILY_RE.fullmatch(name):
        return True
    return name[:1].isupper()


def _number(text: str, multiplier: int = 1) -> int:
    """An exact integer for a Solidity literal, including ``1e18`` and ``0x``."""
    text = text.replace("_", "")
    if text[:2].lower() == "0x":
        return int(text, 16) * multiplier
    if "e" in text.lower() or "." in text:
        # ``1.5 ether`` scales to an exact integer through the unit suffix. A
        # bare fraction (``0.23`` in ``uint32(0.23 * 4_000_000_000)``) has no
        # exact integer in this parser: truncating it to 0 silently seeded the
        # wrong value, so it is refused and named as an unseeded constant.
        value = Decimal(text) * multiplier
        if value != value.to_integral_value():
            raise ValueError(f"fractional literal {text!r} has no exact integer")
        return int(value)
    return int(text) * multiplier


def _type_bound(type_name: str, member: str) -> int:
    """``type(uint8).max`` is 255: the width is in the name, so no invention.

    ``type(X).interfaceId`` (and ``creationCode``/``runtimeCode``) is not a
    bound: it is the XOR of X's selectors, which this model cannot compute
    without a keccak. Returning 0 made it a silent zero, so it refuses instead
    and the caller turns it into a declared input where it can.
    """
    if member in ("interfaceId", "creationCode", "runtimeCode", "name"):
        raise ValueError(f"type({type_name}).{member} has no value in this model")
    if member not in ("max", "min", ""):
        raise ValueError(f"type({type_name}).{member} is not a bound")
    match = re.fullmatch(r"(u?)int(\d*)", type_name)
    if match:
        bits = int(match.group(2)) if match.group(2) else 256
        if member == "min":
            return 0 if match.group(1) else -(2 ** (bits - 1))
        return 2 ** bits - 1
    match = re.fullmatch(r"bytes(\d*)", type_name)
    if match:
        size = int(match.group(1)) if match.group(1) else 32
        return 2 ** (8 * size) - 1
    return 0


def _tokenize(text: str) -> list[str]:
    text = text.replace("msg.sender", "__sender__").replace("msg.value", "__value__")
    tokens, i = [], 0
    while i < len(text):
        m = _TOKEN_RE.match(text, i)
        if not m:
            if text[i].isspace():
                i += 1
                continue
            raise ValueError(f"cannot tokenise {text[i]!r}")
        tokens.append(m.group(1))
        i = m.end()
    return tokens


class _Parser:
    """Recursive descent with the precedence Solidity expressions need here."""

    def __init__(self, tokens: list[str]) -> None:
        self.t = tokens
        self.i = 0

    def _peek(self) -> Optional[str]:
        return self.t[self.i] if self.i < len(self.t) else None

    def _eat(self, value: Optional[str] = None) -> str:
        tok = self._peek()
        if tok is None or (value is not None and tok != value):
            raise ValueError(f"expected {value!r}, got {tok!r}")
        self.i += 1
        return tok

    def parse(self) -> tuple:
        node = self._ternary()
        if self.i != len(self.t):
            raise ValueError(f"trailing tokens {self.t[self.i:]}")
        return node

    def _ternary(self) -> tuple:
        # Solidity's conditional is the lowest-precedence, right-associative
        # operator: ``a ? b : c``. The middle may itself be a conditional.
        cond = self._or()
        if self._peek() != "?":
            return cond
        self._eat("?")
        then = self._ternary()
        self._eat(":")
        otherwise = self._ternary()
        return ("ternary", cond, then, otherwise)

    def _or(self) -> tuple:
        node = self._and()
        while self._peek() == "||":
            self._eat("||")
            node = ("bin", "||", node, self._and())
        return node

    def _and(self) -> tuple:
        node = self._eq()
        while self._peek() == "&&":
            self._eat("&&")
            node = ("bin", "&&", node, self._eq())
        return node

    def _eq(self) -> tuple:
        node = self._cmp()
        while self._peek() in ("==", "!="):
            op = self._eat()
            node = ("bin", op, node, self._cmp())
        return node

    def _cmp(self) -> tuple:
        node = self._bit_or()
        while self._peek() in ("<", "<=", ">", ">="):
            op = self._eat()
            node = ("bin", op, node, self._bit_or())
        return node

    def _add(self) -> tuple:
        node = self._mul()
        while self._peek() in ("+", "-"):
            op = self._eat()
            node = ("bin", op, node, self._mul())
        return node

    def _mul(self) -> tuple:
        node = self._power()
        while self._peek() in ("*", "/", "%"):
            op = self._eat()
            node = ("bin", op, node, self._power())
        return node

    def _bit_or(self) -> tuple:
        node = self._bit_xor()
        while self._peek() == "|":
            self._eat("|")
            node = ("bin", "|", node, self._bit_xor())
        return node

    def _bit_xor(self) -> tuple:
        node = self._bit_and()
        while self._peek() == "^":
            self._eat("^")
            node = ("bin", "^", node, self._bit_and())
        return node

    def _bit_and(self) -> tuple:
        node = self._shift()
        while self._peek() == "&":
            self._eat("&")
            node = ("bin", "&", node, self._shift())
        return node

    def _shift(self) -> tuple:
        node = self._add()
        while self._peek() in ("<<", ">>"):
            op = self._eat()
            node = ("bin", op, node, self._add())
        return node

    def _power(self) -> tuple:
        node = self._unary()
        if self._peek() == "**":
            self._eat("**")
            # Solidity parses ``-a**b`` as ``(-a)**b`` (unary binds tighter)
            # and ``a**b**c`` as ``a**(b**c)`` (right associative).
            node = ("bin", "**", node, self._power())
        return node

    def _unary(self) -> tuple:
        if self._peek() == "!":
            self._eat("!")
            return ("not", self._unary())
        if self._peek() == "-":
            self._eat("-")
            return ("neg", self._unary())
        if self._peek() == "~":
            self._eat("~")
            return ("bnot", self._unary())
        return self._primary()

    def _primary(self) -> tuple:
        tok = self._peek()
        if tok is None:
            raise ValueError("unexpected end")
        if tok == "(":
            self._eat("(")
            node = self._ternary()
            self._eat(")")
            return node
        if tok == "[":
            # An array literal ``[a, b, c]`` (a fixed-size memory array's
            # initialiser). Every element is evaluated exactly, so the list it
            # builds carries the real values -- ``.length`` and ``x[i]`` then
            # work through the same paths a ``new T[](n)`` list does.
            self._eat("[")
            items: list[tuple] = []
            if self._peek() != "]":
                items.append(self._ternary())
                while self._peek() == ",":
                    self._eat(",")
                    items.append(self._ternary())
            self._eat("]")
            return ("array", tuple(items))
        if _NUMBER_RE.fullmatch(tok):
            token = self._eat()
            unit = self._peek()
            factor = 1
            if unit in _UNIT_FACTORS:
                self._eat()
                factor = _UNIT_FACTORS[unit]
            return ("num", _number(token, factor))
        if tok[0] in "\"'":
            return ("str", self._eat())
        if re.fullmatch(r"[A-Za-z_$][\w$]*", tok):
            name = self._eat()
            if name == "__sender__":
                node: tuple = ("sender",)
            elif name == "__value__":
                # ``msg.value`` is an input the actor chooses on a payable call.
                # Zero was a silent "this deposit moved nothing".
                node = ("id", "__value__")
            elif name == "true":
                node = ("num", 1)
            elif name == "false":
                node = ("num", 0)
            elif name == "type" and self._peek() == "(":
                # ``type(uint256).max`` is a constant, not a call.
                self._eat("(")
                type_name = self._eat()
                self._eat(")")
                member = ""
                if self._peek() == ".":
                    self._eat(".")
                    member = self._eat()
                node = ("num", _type_bound(type_name, member))
            elif _is_cast_name(name) and self._peek() == "(":
                # A type cast is an identity in this model: address(this) is
                # the contract, uint256(x) is x. The cast is not a call, and the
                # result can still be indexed or read: address(this).balance.
                self._eat("(")
                if self._peek() == "{":
                    # ``Exp({mantissa: r})`` is a struct *value*, not a cast:
                    # the type names which struct, and each field is an
                    # expression. Without it one statement in Compound's
                    # ``accrueInterest`` refused the whole contract.
                    self._eat("{")
                    fields: list[tuple[str, tuple]] = []
                    while self._peek() != "}":
                        field = self._eat()
                        self._eat(":")
                        fields.append((field, self._ternary()))
                        if self._peek() != ",":
                            break
                        self._eat(",")
                    self._eat("}")
                    self._eat(")")
                    node = ("struct", tuple(fields))
                else:
                    node = self._ternary()
                    self._eat(")")
                    width = _narrowing_width(name)
                    if width is not None:
                        # A narrowing cast truncates: ``uint128(x)`` is
                        # ``x mod 2**128``, never ``x``. Keeping the width is
                        # what lets a limit check read the truncated value
                        # while the payment uses the full one.
                        node = ("cast", width, name.startswith("int"), node)
            elif name.startswith("__opaque_"):
                # A declared input the model introduced for a call it cannot
                # read. The certifier binds its domain from ``opaques``.
                node = ("opaque", name)
            elif name == "now":
                # ``now`` is ``block.timestamp``; normalising here covers a
                # guard or condition that never passed through the statement
                # lowering.
                node = ("member", ("id", "block"), "timestamp")
            else:
                node = ("id", name)
            while True:
                if self._peek() == "[":
                    self._eat("[")
                    idx = self._ternary()
                    self._eat("]")
                    node = ("index", node, idx)
                elif self._peek() == ".":
                    self._eat(".")
                    field = self._eat()
                    node = ("member", node, field)
                elif self._peek() == "(":
                    self._eat("(")
                    _member = (node[2] if node[0] == "member"
                               else node[1] if node[0] == "id" else "")
                    if self._peek() == "{" and _member[:1].isupper():
                        # ``Lib.Type({...})``: a *qualified* struct literal used as
                        # a value or an argument (Euler passes
                        # ``ISwapRouterV3.ExactInputSingleParams({...})`` to the
                        # router). A named-field literal names the struct's own
                        # fields, so binding them is exact even when the tree does
                        # not carry the declaration (an interface's params struct
                        # lives in a dependency). The unqualified ``Foo({...})``
                        # form is the cast path above; ``_undeclared_struct_literal``
                        # still refuses a truly undeclared *unqualified* literal.
                        self._eat("{")
                        fields: list[tuple[str, tuple]] = []
                        while self._peek() != "}":
                            field = self._eat()
                            self._eat(":")
                            fields.append((field, self._ternary()))
                            if self._peek() != ",":
                                break
                            self._eat(",")
                        self._eat("}")
                        self._eat(")")
                        node = ("struct", tuple(fields))
                        continue
                    args = self._call_args()
                    self._eat(")")
                    if node[0] == "id":
                        node = ("call", node[1], args)
                    elif node[0] == "member":
                        node = ("mcall", node[1], node[2], args)
                    else:
                        raise ValueError("unsupported call target")
                else:
                    break
            return node
        raise ValueError(f"unexpected token {tok!r}")

    def _call_args(self) -> tuple[tuple, ...]:
        args: list[tuple] = []
        if self._peek() == ")":
            return ()
        while True:
            args.append(self._ternary())
            if self._peek() != ",":
                break
            self._eat(",")
        return tuple(args)


def parse_expression(text: str) -> tuple:
    # Legacy spellings live in expressions too, not only in statements: the
    # DAO's ``executeProposal`` compares the stored hash against
    # ``sha3(p.recipient, p.amount, _transactionData)`` inside its guard, and a
    # guard the parser could not read made the whole operation unmodelled --
    # which is the step that funds the DAO's reward ledger for a split.
    return _Parser(_tokenize(_lower_legacy(text))).parse()


def _div_trunc(left: int, right: int) -> int:
    """Solidity division truncates toward zero; Python floors."""
    quotient = abs(left) // abs(right)
    return -quotient if (left < 0) != (right < 0) else quotient


def _mod_trunc(left: int, right: int) -> int:
    """Solidity ``%`` takes the sign of the dividend."""
    return left - _div_trunc(left, right) * right


def _power_value(base: int, exponent: int, wrap: Optional[bool],
                 ctx: dict) -> int:
    """Exponentiation under the target's arithmetic mode.

    A large exponent is never materialised: when it cannot fit in 256 bits the
    answer is the modular power, and the wrap is recorded. ``0**0`` is 1, as on
    the EVM.
    """
    if exponent < 0:
        raise ValueError("negative exponent")
    if exponent == 0:
        return 1
    if base in (0, 1):
        return base
    if wrap is True:
        if exponent > 256:
            ctx["wrapped"] = True
            return pow(base, exponent, UINT_MOD)
        raw = base ** exponent
        if raw < 0 or raw >= UINT_MOD:
            ctx["wrapped"] = True
        return raw % UINT_MOD
    if wrap is False:
        if exponent > 256:
            raise ValueError("overflow")
        raw = base ** exponent
        if raw < 0 or raw >= UINT_MOD:
            raise ValueError("underflow" if raw < 0 else "overflow")
        return raw
    if exponent > 256:
        raise ValueError("exponent too large")
    return base ** exponent


def _zeroed_array_element(node: tuple, state: dict, actor: str,
                          params: dict, ctx: dict) -> bool:
    """Whether ``node`` is an in-bounds element of an array that carries a length.

    An array the model grew with ``length++``/``push()`` holds its ``length``; a
    mapping never does. An index at or past the length is Solidity's
    out-of-bounds revert, which the model must not turn into a zero read.
    """
    container = _eval(node[1], state, actor, params, ctx)
    if not isinstance(container, dict) or "length" not in container:
        return False
    key = _eval(node[2], state, actor, params, ctx)
    if not isinstance(key, int) or isinstance(key, bool):
        return False
    length = container.get("length")
    if not isinstance(length, int) or not 0 <= key < length:
        return False
    return key not in container


_MATH_LIBRARY_HELPERS = frozenset({
    "mulDiv", "mulDivRoundingUp", "min", "max", "sqrt", "average",
})


def _math_library_builtin(name: str, values) -> Any:
    """The exact value of a canonical OpenZeppelin ``Math`` pure helper, or ``None``.

    ``Math.mulDiv`` and friends are pure, well-defined arithmetic whose real body
    (full-precision assembly, a ``Panic``, a modular-inverse loop) the statement
    model cannot read -- and which, living in a dependency, is not composed at
    all. Computing the exact result (uint256-wrapped) keeps a vault's share maths
    reachable without guessing: ``mulDiv(a, b, c)`` is ``floor(a*b/c)`` over the
    full-width product, ``mulDivRoundingUp`` its ceiling, ``sqrt`` the integer
    root. Consulted only where a call is otherwise unresolved, so a contract's own
    modelled ``min``/``max`` is never shadowed.
    """
    base = name.split("__", 1)[0]
    if base not in _MATH_LIBRARY_HELPERS:
        return None
    try:
        nums = [int(value) for value in values]
    except (TypeError, ValueError):
        return None
    wrap = (1 << 256) - 1
    if base == "mulDiv" and len(nums) == 3:
        return None if nums[2] == 0 else ((nums[0] * nums[1]) // nums[2]) & wrap
    if base == "mulDivRoundingUp" and len(nums) == 3:
        if nums[2] == 0:
            return None
        return ((nums[0] * nums[1] + nums[2] - 1) // nums[2]) & wrap
    if base == "min" and len(nums) == 2:
        return min(nums[0], nums[1])
    if base == "max" and len(nums) == 2:
        return max(nums[0], nums[1])
    if base == "sqrt" and len(nums) == 1:
        import math

        return math.isqrt(nums[0])
    if base == "average" and len(nums) == 2:
        return ((nums[0] & nums[1]) + ((nums[0] ^ nums[1]) >> 1)) & wrap
    return None


def _is_math_builtin_call(node: Any) -> bool:
    """True when ``node`` is a call to a canonical ``Math`` helper computed exactly."""
    if not (isinstance(node, tuple) and node[:1] == ("call",)
            and len(node) > 1 and isinstance(node[1], str)):
        return False
    args = node[2] if len(node) > 2 and isinstance(node[2], (tuple, list)) else ()
    return _math_library_builtin(node[1], [1] * len(args)) is not None


def _eval(node: tuple, state: dict, actor: str, params: dict,
          ctx: Optional[dict] = None) -> Any:
    ctx = ctx or {}
    locals_ = ctx.get("locals", {})
    kind = node[0]
    if kind == "member" and node[1] == ("id", "block") and node[2] == "timestamp":
        return params.get("__block_timestamp__",
                          state.get("__block_timestamp__", 1))
    if kind == "fallback":
        # A resolvable call is exact; only an unresolvable one falls back to
        # the bounded input.
        try:
            return _eval(node[1], state, actor, params, ctx)
        except (ValueError, TypeError, KeyError):
            return _eval(node[2], state, actor, params, ctx)
    if kind == "member" and node[1] == ("id", "block") and node[2] == "timestamp":
        return params.get("__block_timestamp__",
                          state.get("__block_timestamp__", 1))
    if kind == "opaque":
        key = node[1]
        if key in params:
            return params[key]
        raise ValueError(f"opaque read {key!r} has no supplied value")
    if kind == "cast":
        width, signed, inner = node[1], node[2], node[3]
        value = int(_eval(inner, state, actor, params, ctx))
        modulus = 1 << width
        value %= modulus
        if signed and value >= 1 << (width - 1):
            value -= modulus
        return value
    if kind == "num":
        return node[1]
    if kind == "str":
        return node[1]
    if kind == "newarray":
        # ``new T[](n)`` in a local declaration: a bounded concrete list. A
        # length outside the model's bound is a declared gap, never a guess.
        length = _eval(node[1], state, actor, params, ctx)
        if (not isinstance(length, int) or isinstance(length, bool)
                or length < 0 or length > MAX_ARRAY):
            raise ValueError("array length outside the modelled bound")
        return [0] * length
    if kind == "array":
        return [_eval(item, state, actor, params, ctx) for item in node[1]]
    if kind == "sender":
        return actor
    if kind == "id":
        name = node[1]
        if name == "this":
            return "this"
        if name == "__value__":
            return params.get("__value__", 0)
        if name in locals_:
            return locals_[name]
        if name in params:
            return params[name]
        if name in state:
            # A deployment value is fixed by the first operation that carries
            # it. Until then the search may choose it; afterwards the state's
            # value is the deployment's, and a later operation's input must not
            # re-read it -- the executor keeps the first choice, so an
            # evaluation that took the second one would disagree with the run.
            chosen = params.get("__deploy__" + name)
            if chosen is not None:
                fixed = state.get(_DEPLOY_CHOSEN)
                if isinstance(fixed, tuple) and name in fixed:
                    chosen = None
            return state[name] if chosen is None else chosen
        prefix = name + "."
        fields = {key[len(prefix):]: value for key, value in state.items()
                  if key.startswith(prefix)}
        if fields:
            return fields
        raise ValueError(f"unknown identifier {name!r}")
    if kind == "call":
        name, args = node[1], node[2]
        if name in _HASH_FUNCTIONS:
            # A hash is deterministic: equal arguments give an equal value, and
            # that is all the model needs (a CREATE2 salt, a commitment key).
            # An argument it cannot read leaves the expression itself, which is
            # still the same value for the same expression.
            try:
                values = tuple(_eval(a, state, actor, params, ctx) for a in args)
            except (ValueError, TypeError, KeyError, ZeroDivisionError):
                values = args
            return f"{name}({values!r})"
        functions = ctx.get("functions") or {}
        model = functions.get(name)
        if model is None:
            # A view helper used as a condition: execute it on a copy of the
            # state so its return is exact and no state change escapes.
            target = ctx.get("target")
            helper = (ctx.get("all_helpers") or {}).get(name)
            if (target is not None and helper is not None and helper.modelled
                    and helper.mutability in ("view", "pure", "constant")):
                values = tuple(_eval(arg, state, actor, params, ctx)
                               for arg in args)
                bound = dict(zip(helper.params, values))
                # A view condition cannot enumerate its own opaques; probe the
                # declared representative so the condition can be evaluated.
                for key, domain in helper.opaque_domains:
                    if key in params:
                        bound[key] = params[key]
                    elif key not in bound and domain:
                        bound[key] = domain[0]
                trial = copy.deepcopy(state)
                frame: dict = {}
                if target.apply_ordered(trial, helper, actor, bound,
                                        frame_out=frame):
                    # The body's own frame holds its named return variables;
                    # the caller's locals must not shadow them, and an empty
                    # frame would leave a ``return z`` unresolvable.
                    return _eval_function_values(
                        helper, trial, actor, bound,
                        {**ctx, "locals": dict(frame)})[0]
            if (target is not None and helper is not None and helper.modelled
                    and helper.mutability not in ("view", "pure", "constant")):
                # A state-changing helper called from an expression runs in the
                # caller's frame: its writes are real and its return is the
                # value the expression reads. ``require(redeemInternal(...) ==
                # 0, ...)`` is how every Compound cToken spells redeem, borrow
                # and redeemUnderlying, and ``if (!isBlocked(msg.sender))`` is
                # how the DAO spells transfer. Skipping the body left those
                # operations unable to run at all.
                values = tuple(_eval(arg, state, actor, params, ctx)
                               for arg in args)
                bound = dict(zip(helper.params, values))
                frame: dict = {}
                if not target.apply_ordered(
                        state, helper, actor, bound,
                        on_call=ctx.get("on_call"), on_view=ctx.get("on_view"),
                        _stack=set(ctx.get("call_stack") or ()),
                        frame_out=frame):
                    # The callee aborted: an internal call that fails reverts
                    # the caller, so the operation does not apply.
                    raise ValueError(f"{name!r} did not complete")
                return _eval_function_values(
                    helper, state, actor, {**bound, **frame},
                    {**ctx, "locals": {}})[0]
            # A canonical OpenZeppelin ``Math`` pure helper resolves to its exact
            # value first -- before the opaque fallback -- so `mulDiv` is a
            # full-precision floor, never a free input, even though its real body
            # (assembly, a Panic, a modular-inverse loop) cannot be read.
            if _math_library_builtin(name, [1] * len(args)) is not None:
                try:
                    _math_args = [_eval(a, state, actor, params, ctx)
                                  for a in args]
                except (ValueError, TypeError, KeyError, ZeroDivisionError):
                    _math_args = None
                if _math_args is not None:
                    _math_value = _math_library_builtin(name, _math_args)
                    if _math_value is not None:
                        return _math_value
            if helper is not None and not helper.modelled:
                # A pure helper the model cannot read (fixed-point ``rpow`` in
                # assembly) returns a value the certifier must choose. Reading a
                # declared input keeps the arithmetic reachable without guessing
                # the result.
                key = f"__opaque_value_{name}"
                if key in params:
                    return params[key]
            raise ValueError(f"unknown function {name!r}")
        values = tuple(_eval(arg, state, actor, params, ctx) for arg in args)
        bound = dict(zip(model.params, values))
        return _eval_function(model, state, actor, bound, ctx)
    if kind == "mcall":
        receiver_node, method, args = node[1], node[2], node[3]
        if receiver_node[0] == "id":
            receiver = receiver_node[1]
        else:
            receiver = _eval(receiver_node, state, actor, params, ctx)
        if receiver == "abi" and method in _ABI_ENCODERS:
            # ``abi.encode(x, y)`` is the tuple of its values: two encodings of
            # the same values are the same bytes, which is what a salt needs.
            # ``abi.encodeWithSelector(BaseIRM.f.selector, x)`` names a function
            # the model cannot read; the expression itself still encodes the
            # same bytes every time, so it is kept rather than refused.
            try:
                return ("abi", method,
                        tuple(_eval(arg, state, actor, params, ctx) for arg in args))
            except (ValueError, TypeError, KeyError, ZeroDivisionError):
                return ("abi", method, args)
        values = tuple(_eval(arg, state, actor, params, ctx) for arg in args)
        # A library method ``a.add(b)`` is ``add(a, b)``: the receiver is the
        # first argument. Only a *helper* resolves this way -- an op is an
        # external function, and binding it here would apply the contract's
        # own function to a foreign receiver.
        model = (ctx.get("helpers") or {}).get(method)
        if (model is not None and model.modelled and not model.effects
                and not model.calls and len(model.params) == len(values) + 1):
            bound = dict(zip(model.params, (receiver,) + values))
            return _eval_function(model, state, actor, bound, ctx)
        resolver = ctx.get("on_view")
        if resolver is None:
            raise ValueError(f"no view resolver for {receiver}.{method}")
        return resolver(receiver, method, values, state)
    if kind == "create2":
        salt = _eval(node[1], state, actor, params, ctx)
        return f"create2:{node[2]}:{salt}"
    if kind == "ternary":
        return (_eval(node[2], state, actor, params, ctx)
                if _eval(node[1], state, actor, params, ctx)
                else _eval(node[3], state, actor, params, ctx))
    if kind == "index":
        base = state[node[1]] if isinstance(node[1], str) else _eval(
            node[1], state, actor, params, ctx)
        key = _eval(node[2], state, actor, params, ctx)
        if isinstance(base, dict):
            return base.get(key, 0)
        if isinstance(base, (list, tuple)):
            # An array parameter holds a bounded concrete list; ``users[i]``
            # reads its element. An out-of-range index is 0, matching Solidity's
            # zero for an absent mapping/array slot the model does not raise on.
            return (base[key] if isinstance(key, int) and not isinstance(key, bool)
                    and 0 <= key < len(base) else 0)
        return 0
    if kind == "member":
        base_node, field = node[1], node[2]
        if base_node[0] == "id" and base_node[1] == "this" and field == "balance":
            return state.get(_ETHER, 0)
        if base_node[0] == "id":
            name = base_node[1]
            flat = f"{name}.{field}"
            if flat in state:
                return state[flat]
            if name in locals_:
                base = locals_[name]
            elif name in params:
                base = params[name]
            elif name in state:
                base = state[name]
            else:
                prefix = name + "."
                base = {key[len(prefix):]: value for key, value in state.items()
                        if key.startswith(prefix)}
                if not base:
                    raise ValueError(f"unknown identifier {name!r}")
        else:
            base = _eval(base_node, state, actor, params, ctx)
        if (not isinstance(base, dict) and base_node[0] == "index"
                and _zeroed_array_element(base_node, state, actor, params, ctx)):
            # A storage array grows with ``length++``/``push()`` and every new
            # element starts zeroed, so a field of an element the model never
            # wrote is 0. Refusing the read made the DAO's ``splitDAO`` revert
            # at ``p.splitData[0].newDAO`` before its payout could run.
            return 0
        if isinstance(base, dict):
            if field in base:
                return base[field]
            if field == "length":
                keys = [int(key) for key in base if isinstance(key, int)]
                return max(keys) + 1 if keys else 0
            return 0
        if field == "length" and isinstance(base, str) and _HEX_LITERAL_RE.match(base):
            # A bytes literal's length is its *byte* length: ``0x`` is empty and
            # ``0x00`` is one byte. Counting characters made ``0x`` two bytes, so
            # every split proposal in the DAO read ``_transactionData.length != 0``
            # and refused -- the branch that creates the split was unreachable.
            return (len(base) - 2) // 2
        if field == "length" and isinstance(base, (list, str, bytes)):
            # ``returndata.length`` on a call's returned bytes, and on a string.
            return len(base)
        if field == "balance" and isinstance(base, str) and ctx.get("on_view"):
            # ``rewardAccount.balance``: the ether a contract-typed state var
            # holds lives in the composed state, not the caller's own slot.
            return ctx["on_view"](base, "__balance__", (), state)
        raise ValueError(f"cannot read .{field} from {base!r}")
    if kind == "struct":
        return {field: _eval(expr, state, actor, params, ctx)
                for field, expr in node[1]}
    if kind == "not":
        return not _eval(node[1], state, actor, params, ctx)
    if kind == "bnot":
        return (~_eval(node[1], state, actor, params, ctx)) % UINT_MOD
    if kind == "neg":
        value = _eval(node[1], state, actor, params, ctx)
        if ctx.get("wrap") is True:
            if value != 0:
                ctx["wrapped"] = True
            return (-value) % UINT_MOD
        return -value
    if kind == "bin":
        op = node[1]
        left = _eval(node[2], state, actor, params, ctx)
        # Solidity short-circuits, and the guarded loop unroll depends on it:
        # ``if (k < length_ && entries[k] == 0)`` must not read ``entries[k]``
        # when ``k`` is past the end.
        if op == "&&" and not left:
            return False
        if op == "||" and bool(left):
            return True
        right = _eval(node[3], state, actor, params, ctx)
        if op == "^" and (left == 0 or right == 0):
            # XOR with zero is identity, including for an address.
            return right if left == 0 else left
        if op == "&&":
            return bool(left) and bool(right)
        if op == "||":
            return bool(left) or bool(right)
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        if op == "<":
            return left < right
        if op == "<=":
            return left <= right
        if op == ">":
            return left > right
        if op == ">=":
            return left >= right
        wrap = ctx.get("wrap")
        if op in ("+", "-", "*"):
            result = (left + right if op == "+"
                      else left - right if op == "-" else left * right)
            if wrap is True:
                if result < 0 or result >= UINT_MOD:
                    ctx["wrapped"] = True
                return result % UINT_MOD
            if wrap is False and (result < 0 or result >= UINT_MOD):
                raise ValueError("underflow" if result < 0 else "overflow")
            return result
        if op == "**":
            return _power_value(left, right, wrap, ctx)
        if op == "<<":
            if right < 0:
                raise ValueError("negative shift")
            return 0 if right >= 256 else ((left % UINT_MOD) << right) % UINT_MOD
        if op == ">>":
            if right < 0:
                raise ValueError("negative shift")
            return 0 if right >= 256 else (left % UINT_MOD) >> right
        if op == "&":
            return (left % UINT_MOD) & (right % UINT_MOD)
        if op == "|":
            return (left % UINT_MOD) | (right % UINT_MOD)
        if op == "^":
            return (left % UINT_MOD) ^ (right % UINT_MOD)
        if op == "/":
            if right == 0:
                if ctx.get("legacy") is True:
                    return 0
                raise ValueError("division by zero")
            return _div_trunc(left, right)
        if op == "%":
            if right == 0:
                if ctx.get("legacy") is True:
                    return 0
                raise ValueError("modulo by zero")
            return _mod_trunc(left, right)
    raise ValueError(f"cannot evaluate {node!r}")


def _eval_function_values(model: "OpModel", state: dict, actor: str, params: dict,
                          ctx: dict, check_guards: bool = True) -> tuple[Any, ...]:
    """Evaluate every modelled return value of a view function, in order."""
    exprs = model.return_exprs or ((model.return_expr,) if model.return_expr else ())
    if not exprs:
        raise ValueError(f"function {model.name!r} has no modelled return")
    stack = ctx.setdefault("stack", set())
    if model.name in stack:
        raise ValueError(f"recursive internal call to {model.name!r}")
    stack.add(model.name)
    try:
        # A helper's require is a real precondition. Evaluating only its return
        # would drop SafeMath's divisor check (and every view guard).
        if check_guards:
            for guard in model.guards:
                if not _eval(guard, state, actor, params, ctx):
                    raise ValueError(f"guard failed in {model.name!r}")
        return tuple(_eval(expr, state, actor, params, ctx) for expr in exprs)
    finally:
        stack.discard(model.name)


def _eval_function(model: "OpModel", state: dict, actor: str, params: dict,
                   ctx: dict) -> Any:
    """Evaluate the first modelled return value, for single-value callers."""
    return _eval_function_values(model, state, actor, params, ctx)[0]


# --------------------------------------------------------------------------- #
# Statement interpretation
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Effect:
    kind: str                      # assign | add | sub | mul | div | mod | require
    target: str
    index: Optional[tuple]
    value: tuple
    #: A branch condition. ``None`` means the effect always applies after the
    #: operation's top-level guards; otherwise it applies only when true.
    condition: Optional[tuple] = None
    #: For ``pools[i].amount``: the struct member written inside the mapping
    #: entry. Empty for a scalar or a whole mapping element.
    member: str = ""
    #: A function-local scalar. It lives in the call frame's local map, never in
    #: the contract's persistent state, and it disappears when the frame ends.
    local: bool = False
    #: A second mapping key for ``allowance[owner][spender]`` (nested mapping).
    index2: Optional[tuple] = None
    #: A mapping key *inside* a struct member:
    #: ``proposals[id].votedYes[msg.sender]`` writes ``target[id][member][index3]``.
    index3: Optional[tuple] = None
    #: A generic lvalue path after ``target``: ``("member", name)`` or
    #: ``("index", expr)``. Handles nested storage such as
    #: ``assets[a].users[b].balance`` and ``assets[a].allowance[b][c]``.
    path: tuple[tuple[str, Any], ...] = ()
    #: ``None`` inherits the target's semantics; ``True`` wraps (unchecked);
    #: ``False`` is checked arithmetic (SafeMath).
    wrapping: Optional[bool] = None


@dataclass(frozen=True)
class _Call:
    """A statement-level external call, kept separate from local effects."""
    receiver: str
    op: str
    args: tuple[tuple, ...] = ()
    condition: Optional[tuple] = None
    assign_to: str = ""
    #: ``(x, y) = callee()``: one target per returned value, in order.
    assign_targets: tuple[str, ...] = ()
    #: ``balances[msg.sender] = token.balanceOf(...)``: an lvalue
    #: ``(base, index, index2, member)`` the first return value is written to.
    assign_lvalue: Optional[tuple] = None
    #: ``require(token.transfer(...))``: the call's boolean return gates the
    #: rest of the function; an unknown outcome aborts the path.
    require_return: bool = False
    #: An unlinked getter's return: a bounded input, never an assumed value.
    assign_fallback: Optional[tuple] = None
    #: One fallback per tuple target, for an unmodelled effect-free helper.
    assign_fallbacks: tuple[tuple, ...] = ()
    #: ``{value: x}`` on a low-level call, or the amount of ``transfer``/``send``:
    #: ether leaves the caller. ``None`` means the call moves no value.
    value: Optional[tuple] = None
    #: ``targets[i].call(...)``: the callee is an element of a caller-controlled
    #: array, so it is resolved from the frame at the call, never guessed at
    #: parse time. ``receiver`` is empty while this is set.
    receiver_expr: Optional[tuple] = None
    #: The call *is* the value of the branch it sits in -- a struct-typed ternary
    #: (``c ? f(a) : T({..})``) -- so the not-taken branch must not run. An
    #: ordinary conditional call stays an over-approximation (its effect is
    #: explored either way), but here running it would compute a value the
    #: program never computes, and a pure helper that reverts on the other
    #: branch (``div_`` by zero) would refuse a legal call.
    branch_value: bool = False

    def __post_init__(self) -> None:
        # ``payable(msg.sender).transfer(x)`` pays the actor: a cast around the
        # receiver does not change whose code runs.
        object.__setattr__(self, "receiver", _unwrap_receiver(self.receiver))


@dataclass
class OpModel:
    name: str
    params: tuple[str, ...]
    param_decls: tuple[str, ...] = ()
    guard_text: tuple[str, ...] = ()
    guards: tuple[tuple, ...] = ()
    effects: tuple[_Effect, ...] = ()
    calls: tuple[_Call, ...] = ()
    #: Local effects and calls in source order. ``effects`` and ``calls`` stay
    #: available for callers that only need one kind; protocol execution uses
    #: this list so a write after a call is not silently moved before it.
    ordered: tuple[_Effect | _Call, ...] = ()
    return_expr: Optional[tuple] = None
    def credited_mappings(self) -> tuple[str, ...]:
        """The per-address mappings this operation credits (``=``/``+=``).

        A ledger need not be named like one, so what an operation *does* is the
        only honest way to recognise it: a mapping credited while the contract
        takes tokens in is keeping accounts, whatever it is called.
        """
        out: list[str] = []
        for step in self.ordered:
            if (isinstance(step, _Effect) and not step.local
                    and step.index is not None and step.kind in ("assign", "add")
                    and step.target not in out):
                out.append(step.target)
        return tuple(out)

    def inflow_credited_mappings(self) -> tuple[str, ...]:
        """Mappings credited with the *same amount* a token transfer brings in.

        The stronger evidence that a mapping is an asset-denominated claim: the
        write and the transfer carry the same expression. A share ledger credits
        a derived amount (assets scaled by the share price) and a fee split
        credits less than the transfer moved; neither is asset-denominated, so
        neither qualifies and no invariant is derived from it.
        """
        amounts: list[tuple] = []
        for step in self.ordered:
            if not isinstance(step, _Call) or step.op not in ("transfer", "transferFrom"):
                continue
            index = 0 if step.op == "transfer" else 1
            if len(step.args) > index and step.args[index] == ("id", "this") \
                    and len(step.args) > index + 1:
                amounts.append(step.args[index + 1])
        if not amounts:
            return ()
        out: list[str] = []
        for step in self.ordered:
            if (isinstance(step, _Effect) and not step.local and step.index is not None
                    and step.kind in ("assign", "add") and step.value in amounts
                    and step.target not in out):
                out.append(step.target)
        return tuple(out)

    def token_inflows(self) -> tuple[str, ...]:
        """The token operations here that move tokens *into* this contract."""
        out: list[str] = []
        for step in self.ordered:
            if not isinstance(step, _Call) or step.op not in ("transfer", "transferFrom"):
                continue
            index = 0 if step.op == "transfer" else 1
            if len(step.args) > index and step.args[index] == ("id", "this") \
                    and step.op not in out:
                out.append(step.op)
        return tuple(out)

    #: Every declared return value, in declaration order. ``return_expr`` is
    #: kept as the first value for callers that only need one result.
    return_exprs: tuple[tuple, ...] = ()
    return_names: tuple[str, ...] = ()
    #: The declared return types, so a value the model cannot compute can be
    #: read for what it is (a factory's product is a contract of its type).
    return_types: tuple[str, ...] = ()
    return_text: str = ""
    #: A ``nonReentrant`` modifier is a real guard in the model. A recursive
    #: entry is refused instead of being silently unfolded.
    non_reentrant: bool = False
    #: A payable operation receives ``msg.value``: the model credits the
    #: contract's ether balance with it.
    payable: bool = False
    #: The declared mutability (``view``/``pure``/``constant``/``payable``).
    mutability: str = ""
    modelled: bool = True
    unmodelled: tuple[str, ...] = ()
    #: External-call return values a branch reads. Each is modelled as a declared
    #: input with a small domain, so both branches are explored instead of the
    #: function being refused. A bounded over-approximation, not a proof.
    opaques: tuple[str, ...] = ()
    #: ``(key, domain)`` per opaque: a narrow declared type must not be
    #: explored at a value it cannot hold.
    opaque_domains: tuple[tuple[str, tuple], ...] = ()
    #: Names the body declares as locals. A call's return assigned to one of
    #: these binds in the frame; writing it to ``state`` would invent a slot.
    locals: tuple[str, ...] = ()
    #: Locals whose declared type is a struct: they start as an empty mapping,
    #: so a field write has somewhere to land and a memory struct passed to a
    #: helper is shared by reference, as Solidity shares it.
    local_structs: tuple[str, ...] = ()
    #: Parameters used as a local-array length or a dynamic loop bound. Their
    #: domain is capped to the array bound so a loop is never unrolled short.
    bounded_params: frozenset[str] = frozenset()
    #: A struct-typed operation parameter expanded into per-field inputs so the
    #: certifier can explore it: ``(param, spec)`` where a spec entry is
    #: ``(field, synthetic_param)`` or ``(field, nested_spec)``. The frame
    #: rebuilds the struct from those inputs before the body is evaluated.
    struct_params: tuple[tuple[str, tuple], ...] = ()
    #: ``(namespace root, ((field, type), ...))`` for every namespaced-storage
    #: pointer this operation binds (``ERC20Storage storage $ = _get...()``).
    #: The root is ``__ns_<Type>``; the target seeds it so a read lands on a
    #: real slot instead of an absent key.
    namespaces: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()

    @property
    def has_conditional_effects(self) -> bool:
        return any(effect.condition is not None for effect in self.effects)


_LVALUE = r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*"
#: ``pools[i].amount`` is an array-of-struct element write. Keep the base,
#: index and member separate so the model can write the member without
#: pretending the whole struct is a scalar.
_SAFEMATH_RE = re.compile(
    r"^(?P<lhs>[A-Za-z_]\w*(?:\[[^\]]+\])?(?:\.[A-Za-z_]\w*)?)\s*=\s*"
    r"(?P<base>[A-Za-z_]\w*(?:\[[^\]]+\])?(?:\.[A-Za-z_]\w*)?)\s*\.\s*"
    r"(?P<op>add|sub|mul|div)\s*\((?P<arg>.*)\)$", re.S)
_ASSIGN_RE = re.compile(
    r"^(?P<base>[A-Za-z_]\w*)\s*(?:\[(?P<index>[^\]]+)\])?"
    r"(?:\[(?P<index2>[^\]]+)\])?"
    r"(?:\.(?P<member>[A-Za-z_]\w*))?"
    r"(?:\[(?P<index3>[^\]]+)\])?"
    r"\s*(?P<op>\+=|-=|\*=|/=|%=|=)\s*(?P<value>.+)$",
    re.S)
_UNARY_RE = re.compile(
    r"^(?:(\+\+|--)\s*(" + _LVALUE + r")|(" + _LVALUE + r")\s*(\+\+|--))$")
_DELETE_RE = re.compile(
    r"^delete\s+(?P<base>[A-Za-z_]\w*)"
    r"(?:\[(?P<index>[^\]]+)\])?"
    r"(?:\[(?P<index2>[^\]]+)\])?"
    r"(?:\.(?P<member>[A-Za-z_]\w*))?"
    r"(?:\[(?P<index3>[^\]]+)\])?$")
_PUSH_RE = re.compile(
    r"^(?P<base>[A-Za-z_]\w*)"
    r"(?:\[(?P<index>[^\]]+)\])?"
    r"(?:\[(?P<index2>[^\]]+)\])?"
    r"\.push\s*\((?P<value>.*)\)$", re.S)
#: A struct-field array (``s.items.push``): a dotted base, no index. Kept apart
#: so an indexed base (``_seals[a][b].push``) is never read as a flat dotted key.
_PUSH_MEMBER_RE = re.compile(
    r"^(?P<base>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)"
    r"\.push\s*\((?P<value>.*)\)$", re.S)
#: ``stored.pop()`` / ``accountAssets[msg.sender].pop()``: Solidity's array
#: length mutation. ``pop`` is a dynamic-array builtin exactly like ``push``, so
#: it is modelled as an array effect, never as an external call to a contract
#: named after the array (which read as an unresolved receiver and made a
#: function like Compound's ``exitMarket`` a coverage gap).
_POP_RE = re.compile(
    r"^(?P<base>[A-Za-z_]\w*)"
    r"(?:\[(?P<index>[^\]]+)\])?"
    r"(?:\[(?P<index2>[^\]]+)\])?"
    r"\.pop\s*\(\s*\)$")
_CALL_STMT_RE = re.compile(
    r"^(.+?)\.([A-Za-z_]\w*)"
    r"\s*(\{[^{}]*\})?\s*\((.*)\)$", re.S)


def _split_call(text: str) -> Optional[tuple[str, str, Optional[str], str]]:
    """Split ``RECEIVER.op{opts}(ARGS)`` at the **outermost** call.

    The call is the ``.op(`` whose ``(`` matches the trailing ``)`` at paren
    depth 0. ``a.b().c(x)`` calls ``c`` on ``a.b()``; ``f(g())`` calls ``f`` and
    keeps ``g()`` as an argument. Neither a non-greedy nor a greedy regex gets
    both right, so the split walks the parentheses.
    """
    text = text.strip()
    if not text.endswith(")"):
        return None
    depth = 0
    open_at = -1
    for i in range(len(text) - 1, -1, -1):
        ch = text[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                open_at = i
                break
    if open_at < 0:
        return None
    head, args = text[:open_at], text[open_at + 1:-1]
    match = re.match(
        r"^(?P<receiver>.+)\.(?P<op>[A-Za-z_]\w*)"
        r"\s*(?P<opts>\{[^{}]*\})?$", head, re.S)
    if match is None:
        return None
    receiver = match.group("receiver")
    if "=" in receiver:
        # ``x = token.balanceOf(...)`` is an assignment: the lvalue-aware paths
        # own it, and reading the whole ``x = token`` as a receiver loses the
        # write. Callers rely on this ``None``.
        return None
    # A call lifted out of a condition (``a && b && super.transfer(...)``) keeps
    # the whole expression as its receiver, which is not an address the model
    # can resolve -- and reads as an external call to nothing. The receiver is
    # the last operand, after the final operator.
    cut = max(receiver.rfind(ch) for ch in "&|!,;?<>=")
    if cut >= 0:
        receiver = receiver[cut + 1:].strip()
    if not receiver:
        return None
    return receiver, match.group("op"), match.group("opts"), args
#: ``{value: x, gas: g}`` -- only ``value`` moves ether the model tracks.
_CALL_VALUE_RE = re.compile(r"\bvalue\s*:\s*([^,}]+)")
#: A bare internal call statement with no receiver, e.g. ``_deposit(a, b)``.
#: Only treated as a call when the name is a known internal helper.
_BARE_INTERNAL_CALL_RE = re.compile(r"^([A-Za-z_]\w*)\s*\((.*)\)$", re.S)
#: A receiver: a name, a dotted path, or a cast around one (``payable(x)``).
_RECEIVER_PAT = r"(?:(?:payable|address)\s*\([^()]*\)|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
_CALL_ASSIGN_RE = re.compile(
    r"^(?P<target>[A-Za-z_]\w*)\s*=\s*(?P<receiver>" + _RECEIVER_PAT + r")"
    r"(?P<recvargs>\([^()]*\))?\."
    r"(?P<op>[A-Za-z_]\w*)"
    r"\s*(?:\{[^{}]*\})?\s*\((?P<args>.*)\)$", re.S)
_CALL_ASSIGN_LVALUE_RE = re.compile(
    r"^(?P<base>[A-Za-z_]\w*)\s*(?:\[(?P<index>[^\]]+)\])?"
    r"(?:\[(?P<index2>[^\]]+)\])?"
    r"(?:\.(?P<member>[A-Za-z_]\w*))?\s*=\s*"
    r"(?P<receiver>" + _RECEIVER_PAT + r")(?:\([^()]*\))?\.(?P<op>[A-Za-z_]\w*)"
    r"\s*(?:\{[^{}]*\})?\s*\((?P<args>.*)\)$", re.S)
def _split_tuple_call(stmt: str) -> Optional[tuple[str, str, str, str, str]]:
    """``(a, b) = Cast(x).method(args)`` with a nested-paren receiver.

    ``_TUPLE_CALL_ASSIGN_RE`` allows one *flat* paren group after the receiver, so
    ``ComptrollerLensInterface(address(cToken.comptroller)).markets(...)`` -- the
    Compound lens call, and the shape of every ``IX(addr).view()`` in DeFi --
    matched nothing and the statement became a gap. The receiver is split from
    the method by balanced parentheses instead: the last ``(...)`` is the
    argument list, the identifier before it is the method, and everything to its
    left is the receiver, however deeply nested.
    """
    text = stmt.strip()
    if not text.startswith("("):
        return None
    depth, close = 0, -1
    for index, char in enumerate(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                close = index
                break
    if close < 0:
        return None
    targets_text = text[1:close]
    if "(" in targets_text or ")" in targets_text:
        return None
    rest = text[close + 1:].lstrip()
    if not rest.startswith("="):
        return None
    call_text = rest[1:].strip()
    if not call_text.endswith(")"):
        return None
    depth = 0
    for index in range(len(call_text) - 1, -1, -1):
        if call_text[index] == ")":
            depth += 1
        elif call_text[index] == "(":
            depth -= 1
            if depth == 0:
                start = index
                break
    else:
        return None
    args_text = call_text[start + 1:-1]
    head = call_text[:start].rstrip()
    opts = ""
    if head.endswith("}"):
        depth = 0
        for index in range(len(head) - 1, -1, -1):
            if head[index] == "}":
                depth += 1
            elif head[index] == "{":
                depth -= 1
                if depth == 0:
                    opts = head[index:]
                    head = head[:index].rstrip()
                    break
    match = re.match(r"^(?P<receiver>.+)\.(?P<op>[A-Za-z_]\w*)$", head, re.S)
    if match is None:
        return None
    return (targets_text, match.group("receiver"), match.group("op"), opts,
            args_text)


_HEX_LITERAL_RE = re.compile(r"^0x[0-9a-fA-F]*$")
_TUPLE_CALL_ASSIGN_RE = re.compile(
    r"^\(([^()]*)\)\s*=\s*(?:(" + _RECEIVER_PAT + r")(?:\([^()]*\))?\.)?"
    r"([A-Za-z_]\w*)\s*(\{[^{}]*\})?\s*\((.*)\)$", re.S)
#: ``(bool ok, ) = payable(address(uint160(x))).call{value: v}("")``. The
#: receiver is matched lazily rather than by a nesting-limited pattern, because a
#: real cast nests four calls deep and refusing the statement hid every native
#: payout and every actor callback behind it.
_TUPLE_LOWLEVEL_CALL_RE = re.compile(
    r"^\((?P<targets>[^()]*)\)\s*=\s*(?P<receiver>.+?)\."
    r"(?P<op>call|delegatecall|staticcall|send|transfer)\s*"
    r"(?P<opts>\{[^{}]*\})?\s*\((?P<args>.*)\)$", re.S)
#: ``(address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) :
#: (tokenB, tokenA)``. The sorted-order swap is how every DEX pair is created.
_TUPLE_TERNARY_DECL_RE = re.compile(
    r"^\((?P<targets>[^()]*)\)\s*=\s*(?P<cond>.*?)\?\s*"
    r"\((?P<when>[^()]*)\)\s*:\s*\((?P<other>[^()]*)\)$", re.S)
#: ``(bytes memory from, uint256 id) = __opaque_abi_decode_bytes_uint256``: a
#: tuple declared from a value the model cannot read. Each element is a bounded
#: input of its declared type, never a shared guess.
_TUPLE_VALUE_ASSIGN_RE = re.compile(
    r"^\((?P<targets>[^()]*)\)\s*=\s*(?P<value>[^()]*)$", re.S)
#: ``(status) = abi.decode(result, (IRiskManager.LiquidityStatus))``: a single
#: named return decoded from a struct. The decoded bytes are the caller's, so
#: every field is a declared input; the one-element tuple is why the value regex
#: above (no parens) missed it.
_SINGLE_TUPLE_DECODE_RE = re.compile(
    r"^\(\s*(?P<target>[A-Za-z_]\w*)\s*\)\s*=\s*abi\.decode\s*\(\s*.*?"
    r",\s*\(\s*(?P<type>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\[\])*)\s*\)\s*\)$", re.S)
_NEW_ARRAY_ASSIGN_RE = re.compile(
    r"^([A-Za-z_]\w*)\s*=\s*new\s+[A-Za-z_]\w*(?:\[[^\]]*\])?\s*\((.*)\)$", re.S)
_INTERNAL_CALL_ASSIGN_RE = re.compile(
    r"^([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\((.*)\)$", re.S)
_LOCAL_DECL_RE = re.compile(
    r"^(?P<type>(?:mapping\s*\((?:[^()]|\([^()]*\))*\)"
    r"|uint\d*|int\d*|address(?:\s+payable)?|bool|bytes\d*|string"
    r"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?:\[[^\]]*\])*)"
    r"(?:\s+(?P<loc>memory|storage|calldata))?\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:=\s*(?P<value>.+))?$", re.S)
#: A fixed-size array type with a numeric size, ``T[N]`` (single dimension). A
#: literal-initialised local of this type (``uint24[4] memory fees = [a,b,c,d]``)
#: binds its exact elements -- the literals are known, so this invents no value,
#: unlike a zero-filled value array, which stays refused.
_FIXED_ARRAY_TYPE_RE = re.compile(
    r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\[\s*\d+\s*\]")
_IGNORED_CALL_RECEIVERS = frozenset({
    "msg", "block", "tx", "abi", "super", "this", "address", "type", "payable",
})
#: Call options only. A block body has no ``value:``/``gas:`` key, so stripping
#: these cannot turn a block statement into a simple one.
_CALL_OPTIONS_RE = re.compile(r"\{(?:[^{}]*\b(?:value|gas)\s*:)[^{}]*\}")
#: A statement keyword is never a type; ``delete y`` must reach its own rule.
_KEYWORD_TYPES = frozenset({
    "delete", "return", "emit", "if", "else", "for", "while", "do", "try",
    "catch", "assembly", "unchecked", "new", "throw", "break", "continue",
    "revert", "require", "assert",
})
#: ``super.f(x)`` runs the nearest base definition of ``f``, not this
#: contract's override. The receiver is kept so the call is dispatched to the
#: base model instead of recursing into the override.
_SUPER_CALL_RE = re.compile(
    r"^super\s*\.\s*(?P<name>[A-Za-z_]\w*)\s*\((?P<args>.*)\)$", re.S)
#: ``this.f(x)`` is an external call the contract makes to *itself*: it runs its
#: own ``f`` with ``msg.sender == address(this)``. It is modelled as a call to the
#: same callable, but never with the actor as the sender -- crediting
#: ``balances[msg.sender]`` to the actor would forge a witness. Only a real
#: function call matches (``address(this).call(...)`` is a different receiver).
_THIS_CALL_RE = re.compile(
    r"^this\s*\.\s*(?P<name>[A-Za-z_]\w*)\s*\((?P<args>.*)\)$", re.S)
_REQUIRE_RE = re.compile(r"^require\s*\((.*)\)$", re.S)
_REQUIRE_CALL_RE = re.compile(
    r"^require\s*\(\s*(?P<receiver>[A-Za-z_]\w*)(?:\([^()]*\))?\.(?P<op>[A-Za-z_]\w*)"
    r"\s*(?:\{[^{}]*\})?\s*\((?P<args>(?:[^()]|\([^()]*\))*)\)\s*\)$", re.S)
#: ``pair := create2(0, add(bytecode, 32), mload(bytecode), salt)``. The
#: address is a pure function of the salt, so two deployments with one salt name
#: the same contract -- the shape a re-initialisation or address-squatting bug
#: needs.
_ASSEMBLY_CREATE2_RE = re.compile(
    r"^assembly\s*(?:\([^)]*\))?\s*\{\s*(?P<target>[A-Za-z_]\w*)\s*:=\s*"
    r"create2\s*\((?P<args>.*)\)\s*\}$", re.S)
#: Hash functions whose value the model needs only to be a pure function of
#: the input: a CREATE2 salt, a commitment key.
_HASH_FUNCTIONS = frozenset({"keccak256", "sha256", "ripemd160"})
_ABI_ENCODERS = frozenset({"encode", "encodePacked", "encodeWithSelector",
                           "encodeWithSignature"})
_ASSERT_RE = re.compile(r"^assert\s*\((.*)\)$", re.S)
_IF_REVERT_RE = re.compile(r"^if\s*\((.*)\)\s*revert\b.*$", re.S)
#: ``revert("msg")`` and a custom-error ``revert SomeError(args)`` both abort
#: unconditionally; the error payload is not modelled, only the abort.
_REVERT_RE = re.compile(
    r"^revert\s*(?:\(.*\)|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\(.*\))?$", re.S)
#: ``assembly { revert(add(reason, 0x20), mload(reason)) }`` is how a modern
#: contract bubbles a caught revert. With no stateful opcode in the block, the
#: revert is all it does, so the path ends and no write survives it.
_ASSEMBLY_RE = re.compile(r"^assembly\b")
#: ``msgSender := shr(96, calldataload(sub(calldatasize(), 40)))`` reads an
#: address the caller appended to the calldata -- the proxy pattern Euler and
#: other module systems use. The value is an address the caller chose, so the
#: model treats it as a declared input rather than guessing one.
_ASM_TRAILING_PARAM_RE = re.compile(
    r"^(?:let\s+)?(?P<target>[A-Za-z_]\w*)\s*:=\s*shr\s*\(\s*96\s*,\s*"
    r"calldataload\s*\(\s*sub\s*\(\s*calldatasize\s*\(\s*\)\s*,\s*\d+\s*\)\s*\)"
    r"\s*\)$", re.S)
#: ``ok := call(gas(), <receiver>, <value>, ...)`` -- a low-level call written in
#: assembly. The receiver is a name the model resolves (a state variable, a
#: parameter, ``msg.sender``); an indexed or computed receiver refuses the block.
_ASM_CALL_RE = re.compile(
    r"^(?:let\s+)?(?:(?P<result>[A-Za-z_$]\w*)\s*:=\s*)?"
    r"(?P<op>call|staticcall|delegatecall)\s*\((?P<args>.*)\)$", re.S)
_ASM_RECEIVER_RE = re.compile(
    r"^(?:payable\s*\(\s*)?(?P<name>[A-Za-z_$][\w$]*(?:\.[A-Za-z_]\w*)?)"
    r"(?:\s*\))?$")
#: ``chainId := chainid()`` reads the EIP-155 chain id, a constant per chain. The
#: model treats it as a bounded declared input (it cannot know which chain the
#: target runs on) rather than guessing one, so a chain-id comparison is explored.
_ASM_CHAINID_RE = re.compile(
    r"^(?:let\s+)?(?P<target>[A-Za-z_]\w*)\s*:=\s*chainid\s*\(\s*\)$", re.S)
#: ``origFreeMemPtr := mload(0x40)`` / ``mstore(0x40, origFreeMemPtr)`` save and
#: restore the free-memory pointer. It is not contract state, so neither moves
#: anything the invariant search reads.
_ASM_FREEMEM_LOAD_RE = re.compile(
    r"^(?:let\s+)?(?P<target>[A-Za-z_]\w*)\s*:=\s*mload\s*\(\s*0x40\s*\)$", re.S)
_ASM_FREEMEM_STORE_RE = re.compile(r"^mstore\s*\(\s*0x40\s*,", re.S)
_ASM_LOCAL_DECL_RE = re.compile(r"^let\s+(?P<target>[A-Za-z_]\w*)\s*:=\s*(?P<value>.+)$", re.S)
_ASSEMBLY_REVERT_RE = re.compile(r"\brevert\s*\(")
#: ``sstore(<name>, <value>)`` / ``sstore(<name>.slot, <value>)``: a state write
#: whose slot the source names. A literal slot (``sstore(0, x)``) is a slot the
#: model cannot map to a variable, so it refuses the block instead of guessing.
_ASM_SSTORE_RE = re.compile(
    r"^sstore\s*\(\s*(?P<slot>[A-Za-z_$][\w$.]*)\s*,\s*(?P<value>.+?)\s*\)$",
    re.S)
_ASSEMBLY_STATEFUL_RE = re.compile(
    r"\b(?:sstore|call|delegatecall|callcode|create|create2|selfdestruct|log[0-4])\s*\(")
#: The delegator forward-the-result idiom: ``switch <ok> case 0 { revert }
#: default { return }`` after a ``delegatecall``. Compound's ``CErc20Delegator``,
#: ``GovernorBravoDelegator`` and ``Unitroller`` all end their ``fallback`` with
#: it. It is ``revert if !<ok>``, not a no-op: a no-op would let the fallback
#: "return" after a failed delegatecall, which is unsound when the delegate is an
#: unlinked address.
_ASM_FORWARDER_RE = re.compile(
    r"^(?P<pre>.*?)switch\s+(?P<var>[A-Za-z_$]\w*)\s+"
    r"case\s+0\s*\{[^}]*revert[^}]*\}\s*"
    r"default\s*\{[^}]*return[^}]*\}\s*$", re.S)
#: ``if eq(<ok>, 0) { revert(...) }`` -- the other spelling of the same forwarder
#: (Compound's ``delegateTo``/``delegateToViewImplementation``): revert when the
#: call failed, then return its data. Also ``revert if !<ok>``.
_ASM_IF_EQ_REVERT_RE = re.compile(
    r"^(?P<pre>.*?)if\s+eq\s*\(\s*(?P<var>[A-Za-z_$]\w*)\s*,\s*0\s*\)\s*"
    r"\{\s*revert\s*\([^}]*\)\s*\}\s*$", re.S)
#: ``let r := delegatecall(gas(), m, ...) ... switch r case 0 { revert } default
#: { return }`` -- a proxy dispatch (Euler's ``dispatch``). The delegate is a
#: module the model cannot name, so the call is opaque and the switch is the same
#: conditional revert: a failed dispatch fails the operation.
_ASM_DELEGATE_FORWARD_RE = re.compile(
    r"let\s+(?P<result>[A-Za-z_$]\w*)\s*:=\s*delegatecall\s*\(\s*gas\s*\(\s*\)\s*,\s*"
    r"(?P<target>[A-Za-z_$]\w*)\s*,.*?switch\s+(?P=result)\s+"
    r"case\s+0\s*\{\s*revert\s*\((?:[^()]|\([^()]*\))*\)\s*\}\s+"
    r"default\s*\{\s*return\s*\((?:[^()]|\([^()]*\))*\)\s*\}", re.S)
_PRIMITIVE_TYPE_RE = re.compile(
    r"^(?:uint\d*|int\d*|address(?:\s+payable)?|bool|bytes\d*|string|var)$")


def _var_struct_name(text: Optional[str]) -> str:
    """``var s = Foo({a: 1})`` infers the struct type from the literal."""
    if not text:
        return ""
    match = re.match(r"\s*([A-Za-z_]\w*)\s*\(\s*\{", text)
    return match.group(1) if match else ""


def _infer_var_type(text: Optional[str]) -> str:
    """The declared type ``var`` infers, for the opaque-domain clamp.

    Solidity's ``var`` copies the initializer's type. The model only needs the
    family (address / bool / uint) to bound an unlinked getter's return; a type
    it cannot see stays a uint256, never a guessed address.
    """
    raw = (text or "").strip()
    if raw in ("true", "false"):
        return "bool"
    if re.search(r"\b(?:address|payable)\s*\(", raw) or raw in ("msg.sender", "tx.origin"):
        return "address"
    try:
        node = parse_expression(raw)
    except ValueError:
        return "uint256"
    while node[0] == "ternary":
        node = node[2]
    if node[0] == "sender":
        return "address"
    if node[0] == "not":
        return "bool"
    if node[0] == "bin" and node[1] in ("==", "!=", "<", "<=", ">", ">=", "&&", "||"):
        return "bool"
    return "uint256"
#: A struct literal, e.g. ``Foo({a: 1, b: 2})``.
_STRUCT_LITERAL_RE = re.compile(
    r"^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*\s*\(\s*\{(?P<fields>.*)\}\s*\)$",
    re.S)


def _split_top_level_ternary(text: str) -> Optional[tuple[str, str, str]]:
    """``c ? a : b`` -> ``("c", "a", "b")`` at the top level; else ``None``.

    Compound's ``Double memory ratio = supplyTokens > 0 ? fraction(x, y) :
    Double({mantissa: 0});`` is a struct value chosen at run time, which the
    value parser cannot fold. Splitting it lets the model fork on the condition
    and keep the struct instead of refusing the whole operation.
    """
    depth = 0
    quote = ""
    question = -1
    for i, ch in enumerate(text):
        if quote:
            if ch == quote and (i == 0 or text[i - 1] != "\\"):
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and ch == "?" and question < 0:
            question = i
        elif depth == 0 and ch == ":" and question >= 0:
            return (text[:question].strip(), text[question + 1:i].strip(),
                    text[i + 1:].strip())
    return None


def _conjoin(condition, extra):
    """``condition && extra`` with the outer condition kept when it is absent."""
    return extra if condition is None else ("bin", "&&", condition, extra)


def _struct_literal_fields(text: str) -> Optional[tuple[tuple[str, str], ...]]:
    """``Foo({a: 1, b: 2})`` -> ``(("a", "1"), ("b", "2"))``; else ``None``."""
    match = _STRUCT_LITERAL_RE.match(text.strip())
    if not match:
        return None
    fields: list[tuple[str, str]] = []
    for part in _split_args(match.group("fields")):
        key, sep, value = part.partition(":")
        key, value = key.strip(), value.strip()
        if not sep or not value or not re.fullmatch(r"[A-Za-z_]\w*", key):
            return None
        fields.append((key, value))
    return tuple(fields)


_POSITIONAL_STRUCT_RE = re.compile(
    r"^([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*\((.*)\)$", re.S)


def _positional_struct_fields(
        text: str, structs: Optional[dict]) -> Optional[tuple[tuple[str, str], ...]]:
    """``Foo(a, b)`` -> ``(("f0", "a"), ("f1", "b"))`` when ``Foo`` is declared here.

    Solidity spells a struct literal two ways: named (``Foo({a: 1})``) and
    positional (``Foo(1, 2)``, the constructor-call form). The positional form
    only resolves when the name is a struct declared in this tree and the
    argument count matches its field count; anything else stays a call, so a
    function that happens to share a struct's name is not misread as a literal.
    """
    if not structs:
        return None
    match = _POSITIONAL_STRUCT_RE.match(text.strip())
    if not match:
        return None
    declared = structs.get(match.group(1))
    if not declared:
        return None
    # The scanner keeps ``(name, type)`` per field; the literal needs the name.
    names = tuple(field[0] if isinstance(field, (tuple, list)) else field
                  for field in declared)
    args_text = match.group(2).strip()
    args = _split_args(args_text) if args_text else []
    if len(args) != len(names):
        return None
    return tuple(zip(names, args))


#: An unqualified struct literal, ``Foo({a: 1})``; ``Lib.Foo({..})`` is skipped
#: because its declared name carries the qualifier.
_STRUCT_LITERAL_CALL_RE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)\s*\(\s*\{")


def _undeclared_struct_literal(text: str,
                               structs: Optional[dict]) -> Optional[str]:
    """The type of the first struct literal the tree does not declare, if any."""
    if structs is None:
        return None
    for match in _STRUCT_LITERAL_CALL_RE.finditer(text):
        if match.group(1) not in structs:
            return match.group(1)
    return None


def _struct_value(text: str, structs: Optional[dict]) -> Optional[tuple]:
    """A struct literal in either spelling, as the interpreter's value node."""
    fields = _struct_literal_fields(text)
    if fields is None:
        fields = _positional_struct_fields(text, structs)
    if fields is None:
        return None
    try:
        return ("struct", tuple((field, parse_expression(value))
                                for field, value in fields))
    except ValueError:
        return None


def _parse_value(text: str) -> tuple:
    """A value expression, accepting a struct literal ``Foo({a: 1})``."""
    fields = _struct_literal_fields(text)
    if fields is not None:
        return ("struct", tuple((field, parse_expression(value))
                                for field, value in fields))
    return parse_expression(text)


def _declared_call(assign_to: str, text: str, condition,
                   internal_names: frozenset[str]) -> Optional["_Call"]:
    """``bool ok = x.call{value: v}("")`` or ``ok = helper(...)`` as a call.

    Only a low-level operation becomes a call here. A getter's return is a
    bounded input (``assign_fallback``), and routing it as a call would drop
    that and invent a value.
    """
    lowered = _lower_legacy(text.strip())
    parts = _split_call(lowered)
    if parts is not None and parts[1] in _LOW_LEVEL_OPS:
        receiver, op, opts, args_text = parts
        if receiver in _IGNORED_CALL_RECEIVERS:
            return None
        try:
            args = tuple(parse_expression(arg) for arg in _split_args(args_text))
            value = _call_value(opts)
        except ValueError:
            return None
        return _Call(receiver, op, args, condition, assign_to=assign_to,
                     value=value)
    return _call_assignment(assign_to, text, condition, internal_names)


def _call_assignment(assign_to: str, text: str, condition,
                     internal_names: frozenset[str]) -> Optional["_Call"]:
    """``name = recv.method(args)`` or ``name = helper(args)`` as a call."""
    text = text.strip()
    match = re.match(r"^([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\((.*)\)$",
                     text, re.S)
    if match:
        receiver, op, args_text = match.groups()
    else:
        match = re.match(r"^([A-Za-z_]\w*)\s*\((.*)\)$", text, re.S)
        if not match:
            return None
        receiver, op, args_text = "", match.group(1), match.group(2)
    if op not in internal_names:
        return None
    try:
        args = tuple(parse_expression(arg) for arg in _split_args(args_text))
    except ValueError:
        return None
    # ``a.add(b)`` is ``add(a, b)``: the receiver is the first argument.
    call_args = ((("id", receiver),) + args) if receiver else args
    return _Call("", op, call_args, condition, assign_to=assign_to)


def _external_getter(assign_to: str, text: str,
                     condition) -> Optional["_Call"]:
    """``name = recv.method(args)`` on an external receiver, kept linkable."""
    match = re.match(r"^(.+?)\.([A-Za-z_]\w*)\s*\((.*)\)$", text.strip(), re.S)
    if not match:
        return None
    receiver, op, args_text = match.groups()
    try:
        args = tuple(parse_expression(arg) for arg in _split_args(args_text))
    except ValueError:
        return None
    return _Call(receiver, op, args, condition, assign_to=assign_to)


def _first_arg(text: str) -> str:
    depth = 0
    for i, c in enumerate(text):
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "," and depth == 0:
            return text[:i]
    return text


def _split_args(text: str | None) -> tuple[str, ...]:
    """Split an argument list; an absent list is a call with no arguments."""
    text = (text or "").strip()
    if not text:
        return ()
    parts: list[str] = []
    depth = 0
    start = 0
    for i, c in enumerate(text):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return tuple(part.strip() for part in parts if part.strip())


_NAMED_ARG_BLOCK_RE = re.compile(r"^\s*\{(?P<inner>.*)\}\s*$", re.S)
_NAMED_ARG_PAIR_RE = re.compile(r"^(?P<name>[A-Za-z_]\w*)\s*:\s*(?P<value>.+)$", re.S)


def named_argument_pairs(text: str) -> Optional[tuple[tuple[str, str], ...]]:
    """``{a: x, b: y}`` -> ``(('a', 'x'), ('b', 'y'))``; ``None`` otherwise.

    Solidity's named-argument call (``f({a: x, b: y})``) is not a struct
    literal: the names are the *callee's* parameters, and their order is the
    declaration's, not the written one. Reading it as a struct literal, or
    refusing it, is what left every modern contract (OpenZeppelin v5, the
    whitechain bridge) unmodelled.
    """
    match = _NAMED_ARG_BLOCK_RE.match(text or "")
    if match is None:
        return None
    pairs: list[tuple[str, str]] = []
    for part in _split_args(match.group("inner")):
        pair = _NAMED_ARG_PAIR_RE.match(part)
        if pair is None:
            return None
        pairs.append((pair.group("name"), pair.group("value").strip()))
    return tuple(pairs) if pairs else None


def positional_named_args(text: str,
                          names: Optional[tuple[str, ...]]) -> Optional[str]:
    """Rewrite a named-argument call to positional order, or refuse.

    ``None`` means the order cannot be derived -- the callee's parameters are
    unknown, a name is missing or extra, a name repeats, or a named block is
    mixed with positional arguments. The caller must then mark the operation
    unmodelled: guessing an order would silently swap two arguments, which is
    worse than a declared gap.
    """
    if "{" not in (text or ""):
        return text
    parts = _split_args(text)
    blocks = [named_argument_pairs(part) for part in parts]
    if not any(block is not None for block in blocks):
        return text
    if len(parts) != 1 or blocks[0] is None:
        return None
    pairs = blocks[0]
    if not names:
        return None
    provided = dict(pairs)
    if len(provided) != len(pairs) or set(provided) != set(names):
        return None
    return ", ".join(provided[name] for name in names)


#: SafeERC20 wraps the ERC-20 call and reverts when it returns false; the model
#: already reverts a transfer the balance cannot cover, so the alias is the same
#: state change with the same failure rule. It is applied only when the named
#: arguments have the token shape, and it is recorded as an assumption.
_SAFE_ERC20_ALIAS: dict[str, tuple[str, tuple[str, ...]]] = {
    "safeTransfer": ("transfer", ("to", "amount")),
    "safeTransferFrom": ("transferFrom", ("from", "to", "amount")),
    "safeApprove": ("approve", ("spender", "amount")),
    "forceApprove": ("approve", ("spender", "amount")),
}


#: The core ERC-20 parameter names, used only when the tree does not declare
#: them itself. It is the same narrow assumption `ingest/token_interface.py`
#: already makes (core ERC-20 only, never over a concrete implementation), and
#: it is recorded in the report when it is used to read a named-argument call.
_CANONICAL_TOKEN_PARAMS: dict[str, tuple[str, ...]] = {
    "transfer": ("to", "amount"),
    "transferFrom": ("from", "to", "amount"),
    "approve": ("spender", "amount"),
    "balanceOf": ("account",),
    "allowance": ("owner", "spender"),
}


def _named_call_table(registry: dict) -> dict[str, tuple[tuple[str, ...], ...]]:
    """Callee -> every declared parameter list, for the whole tree.

    An overloaded name keeps every signature: the written names are what select
    the overload, and a call whose names fit exactly one of them is not
    ambiguous. It used to keep one signature and drop the name on a second,
    so ``supportsInterface({account, interfaceId})`` (ERC1155's two-parameter
    overload) was refused because the table happened to hold the one-parameter
    declaration.
    """
    table: dict[str, list[tuple[str, ...]]] = {}
    for surface in registry.values():
        for func in getattr(surface, "functions", ()):
            names = tuple(_param_name(p) for p in func.params)
            table.setdefault(f"{surface.name}.{func.name}", []).append(names)
            bucket = table.setdefault(func.name, [])
            if names not in bucket:
                bucket.append(names)
    return {name: tuple(sigs) for name, sigs in table.items()}


_CALL_NAMED_RE = re.compile(
    r"(?P<op>[A-Za-z_]\w*)\s*\(\s*"
    r"(?P<block>\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})\s*\)")


def _rewrite_named_call(
        match: re.Match, table: dict[str, tuple[tuple[str, ...], ...]]
        ) -> tuple[str, Optional[str]]:
    """One ``op({...})`` -> ``op(a, b)`` in the callee's order; why when refused."""
    op, block = match.group("op"), match.group("block")
    pairs = named_argument_pairs(block)
    if pairs is None:
        return match.group(0), None
    written = [name for name, _ in pairs]
    signatures = table.get(op)
    names = None
    if signatures is not None:
        matches = [sig for sig in signatures
                   if sorted(sig) == sorted(written)
                   or ("amount" in sig
                       and sorted(sig) == sorted(
                           {"value": "amount"}.get(n, n) for n in written))]
        if len(matches) == 1:
            names = matches[0]
        elif not matches:
            alias = _SAFE_ERC20_ALIAS.get(op)
            if alias is not None:
                alias_op, alias_names = alias
                renamed = [{"value": "amount"}.get(name, name) for name in written]
                if sorted(renamed) == sorted(alias_names):
                    # The tree declares SafeERC20's own signature
                    # (`token, from, to, value`), so no declared list can equal
                    # the written names -- but the alias names are the order the
                    # wrapper is written in, and `value` is the amount.
                    provided = dict(
                        zip(renamed, [value for _, value in pairs], strict=True))
                    return (f"{alias_op}("
                            + ", ".join(provided[name] for name in alias_names)
                            + ")"), None
            candidates = sorted(set(signatures))
            if len(candidates) == 1:
                return match.group(0), (
                    f"{op}({{...}}): the named arguments {written} do not match "
                    f"the declared parameters {list(candidates[0])}")
            return match.group(0), (
                f"{op}({{...}}): the named arguments {written} do not match any "
                f"declared parameter list {candidates}")
        else:
            return match.group(0), (
                f"{op}({{...}}): the named arguments {written} fit more than "
                f"one overload {sorted(set(matches))}")
    target_op = op
    if op in _SAFE_ERC20_ALIAS:
        # SafeERC20 is `using ... for IERC20`, so its first parameter is the
        # token itself and the written names are the rest. A tree that declares
        # a real `safeTransfer` method (no leading token parameter) keeps it.
        alias_op, alias_names = _SAFE_ERC20_ALIAS[op]
        library_like = names is None or (
            len(names) == len(alias_names) + 1
            and names[0] in ("token", "self", "_token"))
        renamed = [{"value": "amount"}.get(name, name) for name in written]
        if library_like and sorted(renamed) == sorted(alias_names):
            provided = dict(zip(renamed, [value for _, value in pairs], strict=True))
            return (f"{alias_op}("
                    + ", ".join(provided[name] for name in alias_names) + ")"), None
    if names is None and op in _CANONICAL_TOKEN_PARAMS:
        names = _CANONICAL_TOKEN_PARAMS[op]
    if names is None:
        # A struct literal (`Foo({a: 1})`) or a library call: not a function of
        # this tree, so its parameter order is not ours to assume.
        return match.group(0), None
    if len(set(written)) != len(written):
        return match.group(0), f"{op}({{...}}): a named argument repeats"
    if sorted(written) != sorted(names):
        renamed = [{"value": "amount"}.get(name, name) for name in written]
        if "amount" in names and sorted(renamed) == sorted(names):
            written = renamed
        else:
            return match.group(0), (
                f"{op}({{...}}): the named arguments {written} do not match "
                f"the declared parameters {list(names)}")
    provided = dict(zip(written, [value for _, value in pairs], strict=True))
    return f"{target_op}(" + ", ".join(provided[name] for name in names) + ")", None


#: ``return totalAssetsDepositedOrReserved <= IERC20(asset).balanceOf(address(this));``
#: A predicate helper is the source's *own statement* that the reserve it records
#: is covered by the token balance it holds -- stronger evidence than a slot name,
#: which is only a guess.
_SOLVENCY_PREDICATE_RE = re.compile(
    r"return\s+([A-Za-z_]\w*)\s*(<=|<)\s*"
    r"(?:I?ERC20\w*\s*\(\s*)?([A-Za-z_][\w.]*)\s*\)?\s*\.\s*balanceOf\s*\(\s*"
    r"address\s*\(\s*this\s*\)\s*\)\s*;")


def _solvency_predicates(contract,
                         registry: Optional[dict] = None
                         ) -> dict[str, tuple[str, str]]:
    """``helper -> (reserve slot, token expression)`` from the helper's own body.

    Only a ``view``/``pure`` helper whose body is a single ``return S <=
    token.balanceOf(address(this))`` qualifies: the author has written the
    property down, so the claim is read (not guessed) and the caller's guard on
    that helper is a precondition the model evaluates symbolically, never a
    value it invents.

    An inherited helper counts: the live Twyne vault declares the predicate in
    ``CollateralVaultBase`` and guards its own functions from the derived
    contract, where a merged surface no longer carries the base's body.
    """
    out: dict[str, tuple[str, str]] = {}
    seen: set[str] = set()
    stack = [contract]
    while stack:
        surface = stack.pop()
        name = getattr(surface, "name", "")
        if name in seen:
            continue
        seen.add(name)
        for func in getattr(surface, "functions", ()):
            if func.mutability not in ("view", "pure"):
                continue
            match = _SOLVENCY_PREDICATE_RE.search(func.body or "")
            if match is not None:
                out.setdefault(func.name, (match.group(1), match.group(3)))
        for base in getattr(surface, "bases", ()) or ():
            resolved = (registry or {}).get(base)
            if resolved is not None:
                stack.append(resolved)
    return out


def enum_value_table(contract, registry: dict) -> dict[str, int]:
    """``Type.Enum.Member`` and ``Enum.Member`` -> the member's index.

    An enum member is a compile-time constant whose value is its declaration
    index. Leaving it as an identifier made every comparison against it an
    unresolvable read, so a function that branches on ``WithdrawType.None`` was
    refused outright -- on a real bridge that is ``bridgeTokens``, the payable,
    unprivileged entry point. A qualified name (``IMapper.WithdrawType.None``)
    is always safe to fold. A bare ``Enum.Member`` is folded only for an enum
    the contract itself declares or inherits, so a variable that happens to
    share an enum's name is never rewritten.
    """
    values: dict[str, int] = {}
    # The whole inheritance chain, not one level: ``ProposalState`` is declared
    # in ``IGovernor``, a base of ``Governor``, which is a base of the contract
    # being modelled.
    own: list = []
    seen: set[str] = set()
    stack = [contract.name, *getattr(contract, "bases", ())]
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        surface = contract if name == contract.name else registry.get(name)
        if surface is None:
            continue
        own.append(surface)
        stack.extend(getattr(surface, "bases", ()))
    #: Two bases declaring the same ``Enum.Member`` with different ordinals make
    #: the bare name ambiguous, so it stays a gap instead of being guessed.
    conflicting: set[str] = set()
    for surface in own:
        for enum_name, members in getattr(surface, "enums", ()):
            for index, member in enumerate(members):
                values[f"{surface.name}.{enum_name}.{member}"] = index
                bare = f"{enum_name}.{member}"
                if bare in conflicting:
                    continue
                if bare in values and values[bare] != index:
                    values.pop(bare)
                    conflicting.add(bare)
                    continue
                values[bare] = index
    for surface in registry.values():
        for enum_name, members in getattr(surface, "enums", ()):
            for index, member in enumerate(members):
                values.setdefault(
                    f"{surface.name}.{enum_name}.{member}", index)
    # An enum declared in *another file of the tree* is imported by name, so the
    # importing file writes it bare (``PauseState.Frozen``). It is a declaration,
    # not a guess, but a bare spelling is only safe when exactly one imported
    # enum declares that member: with two, the model cannot tell which one the
    # source means and leaves the gap.
    imported_paths = frozenset(getattr(contract, "imports", ()) or ())
    if imported_paths:
        def _imported(path: str) -> bool:
            # A surface's path is relative to the source root and an import
            # specifier is relative to the project, so they agree only on the
            # tail: ``src/TwyneFactory/F.sol`` imports ``TwyneFactory/F.sol``.
            return any(path == value
                       or value.endswith("/" + path)
                       or path.endswith("/" + value)
                       for value in imported_paths)

        candidates: dict[str, set[int]] = {}
        for surface in registry.values():
            path = getattr(surface, "path", None)
            if not path or not _imported(path):
                continue
            for enum_name, members in getattr(surface, "enums", ()):
                for index, member in enumerate(members):
                    candidates.setdefault(f"{enum_name}.{member}", set()).add(index)
        for bare, indices in candidates.items():
            if len(indices) == 1 and bare not in values:
                values[bare] = next(iter(indices))
    return values


def scoped_enum_values(values: dict[str, int], surface,
                       registry: Optional[dict] = None) -> dict[str, int]:
    """``values`` plus the bare ``Enum.Member`` names ``surface`` declares.

    ``enum_value_table`` folds a bare name only for an enum the *modelled*
    contract declares or inherits, because a variable may share an enum's name.
    Inside the surface that declares the enum the bare spelling is not
    ambiguous: a merged library body compares ``rounding == Rounding.Ceil``,
    which is ``Math.Rounding.Ceil`` written from inside ``Math``. Without this
    the merged body stayed unreadable and every caller of the overload fell
    with it.
    """
    if surface is None or not values:
        return values
    registry = registry or {}
    chain: list = []
    seen: set[str] = set()
    stack = [surface]
    while stack:
        current = stack.pop()
        if current is None or current.name in seen:
            continue
        seen.add(current.name)
        chain.append(current)
        stack.extend(registry.get(base) for base in getattr(current, "bases", ()))
    out = dict(values)
    for item in chain:
        for enum_name, members in getattr(item, "enums", ()):
            for index, member in enumerate(members):
                out.setdefault(f"{enum_name}.{member}", index)
    return out


def normalise_enum_members(body: str, values: dict[str, int]) -> str:
    """Fold every known enum member in ``body`` to its ordinal."""
    if not values or "." not in body:
        return body
    for name in sorted(values, key=len, reverse=True):
        if name in body:
            body = re.sub(_alias_pattern(name), str(values[name]), body)
    return body


def normalise_named_argument_calls(
        body: str, table: dict[str, tuple[tuple[str, ...], ...]],
        refused: Optional[list[str]] = None) -> str:
    """Rewrite every resolvable named-argument call in ``body`` to positional.

    The rewrite runs on the function text before interpretation, so the guards,
    the call order and the coverage ledger all see one spelling. A call whose
    callee is unknown or whose arguments do not match its declaration is left
    untouched (and the interpreter marks the operation unmodelled); a call whose
    names are known but do not fit is recorded in ``refused``.
    """
    def _sub(match: re.Match) -> str:
        text, reason = _rewrite_named_call(match, table)
        if reason and refused is not None and reason not in refused:
            refused.append(reason)
        return text

    return _CALL_NAMED_RE.sub(_sub, body)


def bind_modifier_arguments(body: str, params: tuple[str, ...],
                            invocation: str) -> str:
    """Replace a modifier's parameter names with the call's argument texts.

    ``modifier nonZeroAddress(address addr)`` invoked as
    ``nonZeroAddress(relayer)`` reads ``addr`` inside its body; binding it is
    what makes the guard a condition on the caller's argument instead of an
    unknown identifier. Arity mismatch leaves the body untouched, so a
    mis-parsed invocation stays a declared gap rather than a wrong guard.
    """
    open_paren = invocation.find("(")
    if open_paren < 0:
        return body
    args_text = invocation[open_paren + 1:invocation.rfind(")")] if \
        invocation.rstrip().endswith(")") else invocation[open_paren + 1:]
    args = _split_args(args_text)
    if len(args) != len(params):
        return body
    bound = body
    for name, value in zip(params, args, strict=True):
        bound = re.sub(rf"\b{re.escape(name)}\b", value.strip(), bound)
    return bound


def _alias_pattern(name: str) -> str:
    """A whole-identifier match that also works for ``$``.

    OpenZeppelin v5 names its storage pointer ``$``, which has no word
    boundary, so ``\b$\b`` never matches. The lookarounds use the identifier
    alphabet instead.
    """
    return rf"(?<![A-Za-z0-9_$]){re.escape(name)}(?![A-Za-z0-9_$])"


#: ``AccessControlStorage storage $ = _getAccessControlStorage();``
_STORAGE_ALIAS_RE = re.compile(
    r"^(?P<type>[A-Za-z_]\w*)\s+storage\s+(?P<name>[A-Za-z_$]\w*)\s*=\s*.+$")


def _storage_pointer_target(rhs: str, declared: str, aliases, state_names,
                            ) -> Optional[str]:
    """Where a ``T storage x = <rhs>`` pointer points, or ``None``.

    A storage pointer is a *reference*, never a value, so the three shapes that
    name one are resolved and nothing else is guessed:

    * a call (``_getStorage()``) names the type's namespace (``__ns_T``), the
      ERC-7201 shape;
    * a path off a known root (``s.assets[id]``) is that path, with the base
      alias already applied -- which is how a pointer to one mapping element
      keeps the element separation the contract relies on;
    * a bare state name is that name.
    """
    text = (rhs or "").strip()
    if not text:
        return None
    head = re.match(r"[A-Za-z_]\w*", text)
    if head is None:
        return None
    root = head.group(0)
    rest = text[len(root):]
    if rest.startswith("("):
        # A call returning the pointer names the type's namespace.
        return f"__ns_{declared}"
    if rest:
        if not rest.startswith((".", "[")):
            return None
        if (root not in (state_names or ()) and root not in (aliases or {})
                and not root.startswith("__ns_")):
            return None
        return f"{(aliases or {}).get(root, root)}{rest}"
    if root in (aliases or {}):
        # ``T storage a = b;`` re-points an existing reference.
        return aliases[root]
    if root in (state_names or ()):
        # ``S storage x = s;`` points at the state variable itself.
        return root
    return None


def _storage_pointer_struct(typ: str, structs) -> Optional[str]:
    """The struct ``X`` named by an ``X storage y`` declaration, if declared.

    A storage pointer binds a slot, not a value (OZ v5's ``$``, or Euler's
    ``(, AssetStorage storage assetStorage,,) = CALLER()``). Aliasing it to
    ``__ns_X`` -- as the single ``X storage y = ...`` form already does -- makes a
    later ``y.users[a].balance = v`` a real state write instead of an opaque one.
    """
    m = re.fullmatch(r"(?P<type>[A-Za-z_]\w*)\s+storage", (typ or "").strip())
    if m is not None and structs and m.group("type") in structs:
        return m.group("type")
    return None



def _callee_params(names, callee: str) -> Optional[tuple[str, ...]]:
    """The declared parameter names of an internal callee, when they are known."""
    if isinstance(names, dict):
        return names.get(callee)
    return None


def _used_as_receiver(text: str, start: int) -> bool:
    """Whether the expression ending at ``start`` is called or indexed.

    ``f(x).g()`` and ``payable(f(x)).g()`` both name a receiver the model must
    resolve; ``f(x) + 1`` does not.
    """
    i = start
    while i < len(text) and text[i] in " \t\n\r)":
        i += 1
    return i < len(text) and text[i] in ".["


_ABI_DECODE_RE = re.compile(r"\babi\s*\.\s*decode\s*\(")


def _opaque_abi_decode(text: str, opaques: dict[str, tuple],
                       struct_names: frozenset[str] = frozenset()) -> str:
    """Replace ``abi.decode(data, (T))`` with a declared input of type ``T``.

    The callee's returndata is not in the model: the decoded value is a bounded
    over-approximation, the same one an external getter's return already uses.
    The second argument is a *type*, not a value, so leaving it in the
    expression made the audit read ``bool`` as an unknown identifier and
    refused every ``(bool ok, bytes data) = token.call(...)`` helper --
    Uniswap's ``_safeTransfer`` and every wrapper like it.
    """
    pos = 0
    while True:
        match = _ABI_DECODE_RE.search(text, pos)
        if match is None:
            return text
        open_at = match.end() - 1
        close = _match_paren(text, open_at)
        if close < 0:
            return text
        args = _split_args(text[open_at + 1:close])
        decoded = args[1].strip().strip("()").strip() if len(args) >= 2 else ""
        if decoded.split("[")[0].strip() in struct_names:
            # A declared struct decodes to one actor input per field, built by
            # the struct-aware path from the type; replacing it with a single
            # opaque would erase the layout the caller can control.
            pos = close + 1
            continue
        if _used_as_receiver(text, close + 1):
            # ``payable(abi.decode(data, (address))).call{value: v}("")``: the
            # decoded value names the callee, so it is a receiver the model
            # cannot resolve, not an input it may choose. Leave it a gap.
            return text
        typ = decoded or "uint256"
        key = "__opaque_abi_decode_" + re.sub(r"\W+", "_", typ)
        while key in opaques:
            key += "_"
        opaques[key] = tuple(_opaque_domain(typ))
        text = text[:match.start()] + key + text[close + 1:]
        pos = match.start() + len(key)


def _match_paren(text: str, start: int) -> int:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def _match_brace(text: str, start: int) -> int:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def _skip_ws(text: str, i: int) -> int:
    while i < len(text) and text[i].isspace():
        i += 1
    return i


def _statement_end(text: str, start: int) -> int:
    """Return the index just past one statement, including a nested ``else``."""
    i = _skip_ws(text, start)
    if text.startswith("if", i) and (i + 2 >= len(text)
                                     or not (text[i + 2].isalnum() or text[i + 2] == "_")):
        j = _skip_ws(text, i + 2)
        if j < len(text) and text[j] == "(":
            close = _match_paren(text, j)
            k = _skip_ws(text, close + 1)
            if k < len(text) and text[k] == "{":
                end = _match_brace(text, k) + 1
            else:
                end = _semicolon_end(text, k)
            m = _skip_ws(text, end)
            if text.startswith("else", m):
                return _statement_end(text, m + 4)
            return end
    return _semicolon_end(text, i)


def _semicolon_end(text: str, start: int) -> int:
    depth = 0
    for j in range(start, len(text)):
        if text[j] in "([{":
            depth += 1
        elif text[j] in ")]}":
            depth -= 1
        elif text[j] == ";" and depth == 0:
            return j + 1
    return len(text)


def _parse_statements(text: str) -> list[tuple]:
    """Split a block into simple statements and ``if``/``else`` constructs."""
    out: list[tuple] = []
    i, n = 0, len(text)
    while i < n:
        i = _skip_ws(text, i)
        if i >= n:
            break
        if text.startswith("unchecked", i) and (
                i + 9 >= n or not (text[i + 9].isalnum() or text[i + 9] == "_")):
            k = _skip_ws(text, i + 9)
            if k < n and text[k] == "{":
                end = _match_brace(text, k)
                out.append(("unchecked", text[k + 1:end]))
                i = end + 1
                continue
        if text.startswith("assembly", i) and (
                i + 8 >= n or not (text[i + 8].isalnum() or text[i + 8] == "_")):
            # ``assembly { ... }`` needs no trailing semicolon, so the statement
            # after it would otherwise be glued on and refuse both.
            k = _skip_ws(text, i + 8)
            if k < n and text[k] == '"':
                q = text.find('"', k + 1)
                k = _skip_ws(text, q + 1) if q != -1 else k
            if k < n and text[k] == "{":
                end = _match_brace(text, k)
                out.append(("simple", text[i:end + 1]))
                i = end + 1
                continue
        if text[i] == "{":
            # A scoped block is a grouping, not a statement: its writes happen
            # in order. Treating it as one opaque statement refused every
            # function that scopes a temporary (Uniswap's swap, most routers).
            end = _match_brace(text, i)
            out.extend(_parse_statements(text[i + 1:end]))
            i = end + 1
            continue
        if text.startswith("try", i) and (
                i + 3 >= n or not (text[i + 3].isalnum() or text[i + 3] == "_")):
            k = _skip_ws(text, i + 3)
            brace = text.find("{", k)
            if brace != -1:
                call_text = text[k:brace].strip()
                end = _match_brace(text, brace)
                try_body = text[brace + 1:end]
                catch_bodies: list[str] = []
                catch_params: list[str] = []
                m = _skip_ws(text, end + 1)
                while text.startswith("catch", m) and (
                        m + 5 >= n or not (text[m + 5].isalnum() or text[m + 5] == "_")):
                    c = _skip_ws(text, m + 5)
                    cbrace = text.find("{", c)
                    if cbrace == -1:
                        break
                    cend = _match_brace(text, cbrace)
                    catch_bodies.append(text[cbrace + 1:cend])
                    catch_params.append(text[c:cbrace].strip())
                    m = _skip_ws(text, cend + 1)
                out.append(("try", call_text, try_body, catch_bodies,
                            catch_params))
                i = m
                continue
        if text.startswith("if", i) and (i + 2 >= n or not (text[i + 2].isalnum() or text[i + 2] == "_")):
            j = _skip_ws(text, i + 2)
            if j < n and text[j] == "(":
                close = _match_paren(text, j)
                condition = text[j + 1:close]
                k = _skip_ws(text, close + 1)
                if k < n and text[k] == "{":
                    end = _match_brace(text, k)
                    then = text[k + 1:end]
                    m = _skip_ws(text, end + 1)
                    otherwise = ""
                    if text.startswith("else", m):
                        e = _skip_ws(text, m + 4)
                        if e < n and text[e] == "{":
                            eend = _match_brace(text, e)
                            otherwise = text[e + 1:eend]
                            i = eend + 1
                        else:
                            eend = _statement_end(text, e)
                            otherwise = text[e:eend]
                            i = eend
                    else:
                        i = end + 1
                    out.append(("if", condition, then, otherwise))
                    continue
                # Single-statement if: ``if (c) return x;``. Without this the
                # whole branch was reported unmodelled even though its only
                # statement is a return the return extractor can read.
                end = _statement_end(text, k)
                then = text[k:end]
                m = _skip_ws(text, end)
                otherwise = ""
                if text.startswith("else", m):
                    e = _skip_ws(text, m + 4)
                    eend = (_match_brace(text, e) + 1 if e < n and text[e] == "{"
                            else _statement_end(text, e))
                    otherwise = text[e:eend]
                    end = eend
                out.append(("if", condition, then, otherwise))
                i = end
                continue
        j, depth = i, 0
        while j < n:
            c = text[j]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == ";" and depth == 0:
                break
            j += 1
        out.append(("simple", text[i:j]))
        i = j + 1
    return out


_ABI_ENCODE_RE = re.compile(
    r"\babi\s*\.\s*(?:encode|encodePacked|encodeWithSignature|"
    r"encodeWithSelector|encodeCall)\s*\(")


def _is_encoded_calldata(text: str) -> bool:
    """True when ``text`` is exactly one ``abi.encode*`` call.

    A nested use (``keccak256(abi.encode(x))``) is a deterministic hash, not
    free calldata; treating it as an arbitrary opaque value would invent keys.
    """
    text = text.strip()
    match = _ABI_ENCODE_RE.match(text)
    if match is None:
        return False
    depth = 0
    for i in range(match.end() - 1, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i == len(text) - 1
    return False


#: ``new bytes(n)`` / ``new T[](n)``: a value the model does not track.
_NEW_VALUE_RE = re.compile(
    r"^new\s+(?P<type>[A-Za-z_]\w*(?:\[\])?)\s*(?:\(.*\)|\[.*\])$", re.S)

#: A named-argument call the tree cannot resolve: ``Lib.f({a: x, b: y})``.
_UNRESOLVED_NAMED_CALL_RE = re.compile(
    r"(?P<lib>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(\s*"
    r"(?P<block>\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})\s*\)")


def opaque_named_calls(text: str, opaques: Optional[dict[str, tuple]],
                       structs: Optional[dict]) -> Optional[str]:
    """Replace an unresolvable named-argument call with a declared input.

    A guard the model cannot evaluate must not become a silent no-op, and it
    must not be guessed either. Used only where a *value* is read (a
    ``require``/``if`` condition or an initializer), never for a bare call
    statement, because a library call there can write the caller's storage.
    A struct literal (``Foo({a: 1})``) is a value the model builds, not a call.
    """
    if opaques is None or "{" not in text:
        return None
    changed = False

    def _sub(match: re.Match) -> str:
        nonlocal changed
        lib = match.group("lib")
        root = lib.split(".")[0]
        if structs and root in structs:
            return match.group(0)
        key = "__opaque_" + re.sub(r"\W+", "_", lib)
        while key in opaques:
            key += "_"
        opaques[key] = (0, 1, 10 ** 18)
        changed = True
        return key

    rewritten = _UNRESOLVED_NAMED_CALL_RE.sub(_sub, text)
    return rewritten if changed else None


def _parse_arg(text: str, opaques: Optional[dict[str, tuple]],
               *, structs=None) -> tuple:
    """Parse a call argument; encoded calldata is a bounded opaque value.

    ``abi.encode*`` builds bytes the model does not interpret. Treating it as an
    opaque input keeps the surrounding external call modelled (its outcome is
    already unknown) instead of refusing the whole operation. An ``abi.decode``
    of a declared struct becomes that struct, one input per field.
    """
    if opaques is not None and structs:
        decoded_type = _decode_type_name(text)
        if decoded_type is not None:
            value = _decode_struct_value(decoded_type, structs, opaques, "arg")
            if value is not None:
                return value
    if _is_encoded_calldata(text):
        if opaques is None:
            raise ValueError("encoded calldata without an opaque context")
        key = "__opaque_calldata"
        while key in opaques:
            key += "_"
        opaques[key] = (0, 1)
        return ("opaque", key)
    fresh = _NEW_VALUE_RE.match(text.strip())
    if fresh is None:
        # ``string(new bytes(0))`` / ``bytes(new bytes(n))`` is the freshly built
        # value under a bytes cast, which changes nothing about it.
        cast = _CAST_CALL_RE.fullmatch(text.strip())
        if cast is not None and cast.group("name") in ("string", "bytes"):
            fresh = _NEW_VALUE_RE.match(cast.group("expr").strip())
    if fresh is not None:
        # ``new bytes(n)`` / ``new T[](n)`` builds a value this model does not
        # track; it is a declared input, never a zero the callee then divides by.
        if opaques is None:
            raise ValueError("a freshly built value without an opaque context")
        safe_type = re.sub(r"\W+", "_", fresh.group("type"))
        key = f"__new_{safe_type}"
        while key in opaques:
            key += "_"
        opaques[key] = tuple(_opaque_domain(fresh.group("type")))
        return ("opaque", key)
    return parse_expression(text)


def _is_state_path(text: str, state_names) -> bool:
    """True when ``text`` starts with a declared state variable name."""
    base = re.match(r"[A-Za-z_]\w*", text.strip())
    return bool(base and state_names and base.group(0) in state_names)


_BITWISE_ASSIGN_RE = re.compile(
    r"^(?P<lhs>[A-Za-z_]\w*(?:\[[^\]]*\])*(?:\.[A-Za-z_]\w*)*)\s*"
    r"(?P<op>\|=|&=|\^=|<<=|>>=)\s*(?P<value>.+)$", re.S)
_ASSIGN_SPLIT_RE = re.compile(
    r"^(?P<lhs>.+?)\s*(?P<op>\+=|-=|\*=|/=|%=|=)\s*(?P<value>.+)$", re.S)


def _split_lvalue(text: str) -> Optional[tuple[str, tuple[tuple[str, Any], ...]]]:
    """Split ``base.member[key].member`` into a base and a typed path."""
    text = text.strip()
    match = re.match(r"[A-Za-z_]\w*", text)
    if match is None:
        return None
    base, rest = match.group(0), text[match.end():]
    path: list[tuple[str, Any]] = []
    while rest:
        if rest.startswith("."):
            member = re.match(r"\.([A-Za-z_]\w*)", rest)
            if member is None:
                return None
            path.append(("member", member.group(1)))
            rest = rest[member.end():]
        elif rest.startswith("["):
            depth = 0
            for index, char in enumerate(rest):
                if char == "[":
                    depth += 1
                elif char == "]":
                    depth -= 1
                    if depth == 0:
                        try:
                            expr = parse_expression(rest[1:index])
                        except ValueError:
                            return None
                        path.append(("index", expr))
                        rest = rest[index + 1:]
                        break
            else:
                return None
        else:
            return None
    return base, tuple(path)


def _legacy_effect_fields(path: tuple[tuple[str, Any], ...]) -> Optional[tuple]:
    """The old (index, index2, member, index3) shape, when the path fits it."""
    if not path:
        return ("plain", None, None, "", None)
    if len(path) == 1 and path[0][0] == "member":
        return ("member_only", None, None, path[0][1], None)
    if len(path) == 1 and path[0][0] == "index":
        return ("index", path[0][1], None, "", None)
    if len(path) == 2:
        if path[0][0] == "index" and path[1][0] == "member":
            return ("index_member", path[0][1], None, path[1][1], None)
        if path[0][0] == "index" and path[1][0] == "index":
            return ("index_index", path[0][1], path[1][1], "", None)
    if len(path) == 3:
        if path[0][0] == "index" and path[1][0] == "index" and path[2][0] == "member":
            return ("index_index_member", path[0][1], path[1][1], path[2][1], None)
        if path[0][0] == "index" and path[1][0] == "member" and path[2][0] == "index":
            return ("index_member_index", path[0][1], None, path[1][1], path[2][1])
    return None


def _split_ternary_text(text: str):
    """Split ``cond ? then : else`` at top level; None if not a ternary.

    Brackets are tracked so a ``?``/``:`` inside a call or index does not split.
    Nested ternaries in the ``then`` branch are balanced by counting ``?``.
    """
    text = text.strip()
    depth = 0
    q = -1
    for i, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "?" and depth == 0:
            q = i
            break
    if q == -1:
        return None
    depth = 0
    nested = 0
    colon = -1
    for i in range(q + 1, len(text)):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and ch == "?":
            nested += 1
        elif depth == 0 and ch == ":":
            if nested == 0:
                colon = i
                break
            nested -= 1
    if colon == -1:
        return None
    return text[:q].strip(), text[q + 1:colon].strip(), text[colon + 1:].strip()


def _struct_ternary(text: str, opaques, structs):
    """``cond ? A : B`` whose branch is a struct literal -> a value node.

    ``parse_expression`` cannot parse a struct literal as a branch, but the
    interpreter evaluates a ``("ternary", cond, then, else)`` node whose branches
    are struct values. Build it here when at least one branch is a struct
    literal (a scalar-only ternary is already handled by ``parse_expression``).
    """
    parts = _split_ternary_text(text)
    if parts is None:
        return None
    cond_text, then_text, else_text = parts
    try:
        cond = parse_expression(cond_text)
    except ValueError:
        return None
    branches = []
    for branch_text in (then_text, else_text):
        branch = _struct_value(branch_text, structs)
        if branch is None:
            try:
                branch = _parse_arg(branch_text, opaques, structs=structs)
            except ValueError:
                return None
        branches.append(branch)
    return ("ternary", cond, branches[0], branches[1])


def _parse_assignment(stmt: str, condition: Optional[tuple],
                      effects: list[_Effect], ordered: list[_Effect | _Call],
                      unmodelled: list[str], *, opaques: Optional[dict[str, tuple]],
                      state_names: Optional[frozenset],
                      wrapping: Optional[bool],
                      structs: Optional[dict] = None,
                      internal_names: frozenset[str] = frozenset()) -> bool:
    """Parse ``lhs op value`` and chained ``a = b = value`` assignments."""
    bit = _BITWISE_ASSIGN_RE.match(stmt)
    if bit is not None:
        # ``flags[x] |= mask`` is ``flags[x] = flags[x] | mask``: lower it so
        # the one assignment effect and the one expression evaluator handle it.
        # A bitmask write is how every authority and role registry works.
        symbol = {"|=": "|", "&=": "&", "^=": "^", "<<=": "<<",
                  ">>=": ">>"}[bit.group("op")]
        lhs = bit.group("lhs").strip()
        return _parse_assignment(
            f"{lhs} = {lhs} {symbol} ({bit.group('value').strip()})",
            condition, effects, ordered, unmodelled, opaques=opaques,
            state_names=state_names, wrapping=wrapping, structs=structs)
    match = _ASSIGN_SPLIT_RE.match(stmt)
    if match is None:
        return False
    lhs = match.group("lhs").strip()
    op = match.group("op")
    value_text = match.group("value").strip()
    if lhs.endswith(("=", "!", "<", ">")) or value_text.startswith("="):
        return False
    chained: list[str] = []
    compound: list[tuple[str, str, str]] = []
    if op == "=":
        while True:
            inner = _ASSIGN_SPLIT_RE.match(value_text)
            if inner is None:
                break
            inner_lhs = inner.group("lhs").strip()
            inner_op = inner.group("op")
            inner_value = inner.group("value").strip()
            if inner_lhs.endswith(("=", "!", "<", ">")) or inner_value.startswith("="):
                break
            if inner_op == "=":
                chained.append(inner_lhs)
                value_text = inner_value
                continue
            # ``x = y += 1`` evaluates ``y += 1`` first, then assigns the new
            # ``y``; the inner result is the value of the inner lvalue.
            compound.append((inner_lhs, inner_op, inner_value))
            value_text = inner_lhs
            break
    for inner_lhs, inner_op, inner_value in reversed(compound):
        if not _parse_assignment(
                f"{inner_lhs} {inner_op} {inner_value}", condition, effects,
                ordered, unmodelled, opaques=opaques, state_names=state_names,
                wrapping=wrapping, structs=structs, internal_names=internal_names):
            return False
    struct_value = _struct_value(value_text, structs) if value_text else None
    try:
        if struct_value is not None:
            value = struct_value
        else:
            value = _parse_arg(value_text, opaques, structs=structs)
    except ValueError:
        # A ternary whose branch is a struct literal (``c ? A(..) : B(..)``) is
        # not an expression ``parse_expression`` knows; build it from branches.
        value = (_struct_ternary(value_text, opaques, structs)
                 if value_text else None)
        if value is None:
            unmodelled.append(stmt)
            return False
    targets = [*reversed(chained), lhs]
    kind = {"=": "assign", "+=": "add", "-=": "sub", "*=": "mul",
            "/=": "div", "%=": "mod"}[op]
    for position, target_text in enumerate(targets):
        parsed = _split_lvalue(target_text)
        if parsed is None:
            unmodelled.append(stmt)
            return False
        base, path = parsed
        # An external call's return written into a field is a bounded input,
        # never an assumed value -- the same over-approximation a plain
        # ``uint x = extcall(...)`` uses. ``_opaque_value`` keeps the call exact
        # when a resolver can read it and falls back to a declared input
        # otherwise; the call's own state effects stay unmodelled.
        target_value = (_opaque_value(value, target_text, "", opaques, internal_names)
                        if value is not None else value)
        if position:
            # ``a = b = expr`` evaluates ``expr`` **once** and assigns the same
            # value to each target. Applying the expression per target re-read
            # whatever the earlier assignment just moved: Euler's
            # ``assetStorage.reserveBalance = assetCache.reserveBalance =
            # encodeSmallAmount(assetCache.reserveBalance + amount)`` credited
            # the reserve twice and reported 200 for a 100 transfer.
            try:
                target_value = _parse_arg(targets[position - 1], opaques,
                                          structs=structs)
            except ValueError:
                target_value = value
        legacy = _legacy_effect_fields(path)
        if legacy is None:
            effect = _Effect(kind, base, None, target_value, condition, local=False,
                             wrapping=wrapping, path=path)
        else:
            shape, index, index2, member, index3 = legacy
            target = f"{base}.{member}" if shape == "member_only" else base
            member_field = "" if shape == "member_only" else member
            effect = _Effect(kind, target, index, target_value, condition, member_field,
                             local=False, index2=index2, index3=index3,
                             wrapping=wrapping)
        effects.append(effect)
        ordered.append(effect)
    return True


def _top_level_assign(inner: str) -> Optional[tuple[str, str]]:
    """Split ``name = expr`` at a depth-zero ``=``, never at ``==``/``!=``."""
    depth = 0
    index = 0
    while index < len(inner):
        char = inner[index]
        if char in "\"'":
            index += 1
            while index < len(inner) and inner[index] != char:
                index += 2 if inner[index] == "\\" else 1
            index += 1
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "=" and depth == 0:
            before = inner[index - 1] if index else ""
            after = inner[index + 1] if index + 1 < len(inner) else ""
            if before in "=!<>+-*/%&|^" or after == "=":
                return None
            lhs, rhs = inner[:index].strip(), inner[index + 1:].strip()
            if re.fullmatch(r"[A-Za-z_]\w*(?:\s*\[[^\]]*\])?", lhs) and rhs:
                return lhs, rhs
            return None
        index += 1
    return None


def _hoist_guard_assignments(text: str) -> tuple[list[str], str]:
    """Move ``(name = expr)`` out of a guard condition.

    ``require((owner = _ownerOf[id]) != address(0))`` uses the assigned value in
    the same expression, and an assignment yields that value. A guard is a
    precondition evaluated before any effect, so the assignment becomes an
    effect and the guard keeps the expression it tested.
    """
    assignments: list[str] = []
    out: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char in "\"'":
            start = index
            index += 1
            while index < len(text) and text[index] != char:
                index += 2 if text[index] == "\\" else 1
            index += 1
            out.append(text[start:index])
            continue
        if char == "(":
            end = _match_paren(text, index)
            split = _top_level_assign(text[index + 1:end])
            if split is not None:
                lhs, rhs = split
                assignments.append(f"{lhs} = {rhs}")
                out.append(f"({rhs})")
                index = end + 1
                continue
        out.append(char)
        index += 1
    return assignments, "".join(out)


def _strip_comments(text: str) -> str:
    """Remove Solidity comments, leaving string and character literals intact.

    A comment is whitespace, never a no-op. A statement that is only a comment
    becomes empty; a comment glued in front of a real statement (the statement
    splitter joins them, because a comment carries no ``;``) must not make that
    statement disappear. It used to: ``// BUG: ...`` followed by
    ``token.transfer(msg.sender, amount);`` was dropped as an ignored prefix, so
    the operation modelled as a no-op and the target read clean.
    """
    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char in "\"'":
            end = index + 1
            while end < length and text[end] != char:
                if text[end] == "\\":
                    end += 1
                end += 1
            out.append(text[index:end + 1])
            index = end + 1
            continue
        if text.startswith("//", index):
            end = text.find("\n", index)
            index = length if end < 0 else end
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = length if end < 0 else end + 2
            out.append(" ")
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _asm_block_body(stmt: str) -> Optional[str]:
    """The statements inside ``assembly { ... }``, or ``None`` if unbraced."""
    match = re.fullmatch(r"assembly\s*(?:\([^)]*\))?\s*\{(?P<body>.*)\}\s*",
                         stmt, re.S)
    return match.group("body") if match else None


#: A run of Yul local bindings: ``let x := expr`` / ``x := expr``.
_ASM_BINDINGS_RE = re.compile(r"^(?:(?:let\s+)?[A-Za-z_]\w*\s*:=\s*[^;]+?\s*)+$", re.S)
#: Yul control flow: a ``revert`` under any of these is conditional.
_ASM_CONTROL_RE = re.compile(
    r"\b(?:if|switch|case|default|for|function|break|continue|leave)\b")
#: A Yul statement that changes state, calls out, or returns.
_ASM_WRITE_RE = re.compile(
    r"\b(?:sstore|mstore|mstore8|call|callcode|delegatecall|staticcall|create2?"
    r"|log[0-4]|selfdestruct|stop|return|invalid)\b")


def _asm_is_pure_revert(body: str) -> bool:
    """A block whose only statements revert, e.g. ``assembly { revert(0, 0) }``.

    A ``revert`` inside a branch, or beside any other opcode, is conditional.
    Reading the whole block as an unconditional revert decides a guard the model
    cannot see and hides every write behind it -- ``RPow.rpow`` is assembly with
    a guard revert, and it returns a value.
    """
    text = body.strip()
    if not text:
        return False
    # Yul statements need no semicolon, and the lexer hands the block over as
    # one line, so the block is read from its end: a ``revert(...)``, preceded
    # by nothing but pure local bindings. ``let size := mload(data)`` reads
    # memory; ``mstore``/``call``/``sstore`` in a binding would not be pure.
    match = re.search(r"\brevert\s*\(", text)
    if match is None:
        return False
    head, tail = text[:match.start()].strip(), text[match.start():]
    if _ASM_CONTROL_RE.search(text):
        return False
    if _ASM_WRITE_RE.search(head) or _ASM_WRITE_RE.search(tail):
        return False
    return not head or bool(_ASM_BINDINGS_RE.match(head))


#: The canonical post-call return-data check. A low-level call to a token
#: returns nothing (a non-standard ERC-20) or one word (its boolean); any other
#: size is a failure. Compound wrote it in ``doTransferIn``/``doTransferOut``
#: and SafeERC20 wraps the same logic, so it sits in front of most pre-SafeERC20
#: token movement in deployed code.
_ASM_RETURNDATA_RE = re.compile(
    r"switch\s+returndatasize\s*\(\s*\)"
    r"(?=.*\bcase\s+32\b)(?=.*\bmload\s*\(\s*0\s*\))"
    r"(?=.*\brevert\s*\()", re.S)
_ASM_RETURNDATA_TARGET_RE = re.compile(
    r"(?:^|[\s{;])(?:let\s+)?([A-Za-z_$]\w*)\s*:=", re.S)


def _model_returndata_check(body: str, condition: tuple, effects: list,
                            ordered: list, calls: list,
                            state_names: Optional[frozenset]) -> bool:
    """The return-data check after a token call -> a required call result.

    ``switch returndatasize() case 0 { s := not(0) } case 32 { s := mload(0) }
    default { revert(0, 0) }`` decides ``s`` from the data the last call
    returned: no data is success, one word is the returned boolean, anything
    else reverts. For a modelled token that is exactly ``require_return`` on the
    call, so the block lowers to "the call must have returned true" and ``s`` is
    1. Any other shape -- a second target, a stateful opcode, no preceding call
    -- is refused, so an ``sstore`` can never pass as this idiom.
    """
    if not _ASM_RETURNDATA_RE.search(body):
        return False
    if _ASSEMBLY_STATEFUL_RE.search(body):
        return False
    targets = set(_ASM_RETURNDATA_TARGET_RE.findall(body))
    if len(targets) != 1:
        return False
    target = targets.pop()
    call_index = next((index for index in range(len(ordered) - 1, -1, -1)
                       if isinstance(ordered[index], _Call)), None)
    if call_index is None:
        return False
    call = ordered[call_index]
    required = replace(call, require_return=True)
    ordered[call_index] = required
    for index, existing in enumerate(calls):
        if existing is call:
            calls[index] = required
            break
    effect = _Effect("assign", target, None, ("num", 1), condition,
                     local=(state_names is None or target not in state_names))
    effects.append(effect)
    ordered.append(effect)
    return True


def _model_forwarder_result(body: str, condition: Optional[tuple], effects: list,
                            ordered: list) -> bool:
    """``switch <ok> case 0 { revert } default { return }`` -> ``revert if !<ok>``.

    The delegator fallback's forward-the-result idiom. Modelled as a conditional
    revert so a failed delegatecall fails the operation; a bare no-op would let
    the fallback return after a failed call, which is unsound when the delegate
    is an unlinked address. Only a bare ``switch`` over a value the model holds is
    taken; a nested guard, a stateful opcode or an unreadable target refuses.
    """
    stripped = (body or "").strip()
    match = _ASM_FORWARDER_RE.match(stripped) or _ASM_IF_EQ_REVERT_RE.match(stripped)
    if match is None or _ASSEMBLY_STATEFUL_RE.search(body or ""):
        return False
    pre = (match.group("pre") or "").strip()
    # Before the switch only the free-memory pointer and the return-data copy may
    # appear; either is memory, not contract state.
    if re.search(r"\b(?:mstore|sload|sstore)\b", pre):
        return False
    if condition is not None:
        return False  # nested under a guard: refuse rather than mis-combine
    try:
        failed = ("not", parse_expression(match.group("var")))
    except ValueError:
        return False
    effect = _Effect("revert", "", None, ("num", 1), failed)
    effects.append(effect)
    ordered.append(effect)
    return True


def _model_dispatch_result(body: str, condition: Optional[tuple], effects: list,
                           ordered: list, calls: list,
                           opaques: Optional[dict]) -> bool:
    """``let r := delegatecall(gas(), m, ...) ... switch r case 0 { revert } default
    { return }`` -> a delegatecall to ``m`` then ``revert if !r``.

    A proxy dispatch: the delegate ``m`` is a module the model cannot name, so the
    call is recorded as an opaque delegatecall (its success ``r`` a declared
    input) and the switch is the conditional revert. Only this shape is taken;
    any other stateful opcode still refuses.
    """
    match = _ASM_DELEGATE_FORWARD_RE.search(body or "")
    if match is None or condition is not None or opaques is None:
        return False
    other = _ASM_DELEGATE_FORWARD_RE.sub("", body or "")
    if re.search(r"\b(?:sstore|sload|call|callcode|create|create2|selfdestruct|log[0-4])\s*\(",
                 other):
        return False
    target, result = match.group("target"), match.group("result")
    fallback = _opaque_assignment(result, opaques, "bool")
    if fallback is None:
        return False
    call = _Call(target, "delegatecall", (), condition,
                 assign_targets=(result,), assign_fallbacks=(fallback,),
                 receiver_expr=("id", target))
    calls.append(call)
    ordered.append(call)
    effect = _Effect("revert", "", None, ("num", 1), ("not", ("id", result)))
    effects.append(effect)
    ordered.append(effect)
    return True


def _asm_call(line: str, condition: tuple, opaques: Optional[dict],
              state_names: Optional[frozenset]) -> Optional[_Call]:
    """An assembly ``call``/``staticcall``/``delegatecall`` as a modelled call.

    ``call(gas(), to, value, ...)`` moves ``value`` to ``to`` and runs its code;
    with no calldata that is a native payment (the model already prices
    ``x.call{value: v}("")`` the same way), and with a receiver the caller chose it
    is a bounded callback. ``delegatecall`` is accepted only through a **declared
    state variable** -- an actor-chosen delegate is arbitrary code the model
    cannot bound, so it stays a gap rather than becoming a silent no-op. The
    success flag, when bound to a local, is a bounded input (0/1), so a
    ``switch``/``if`` on it explores both arms.
    """
    text = line.strip()
    # ``pop(call(...))`` discards the success flag; the call still happens.
    while text.startswith("pop(") and text.endswith(")"):
        text = text[len("pop("):-1].strip()
    match = _ASM_CALL_RE.match(text)
    if match is None:
        return None
    op = match.group("op")
    args = _split_args(match.group("args"))
    if len(args) < 2:
        return None
    raw_receiver = args[1].strip()
    # ``sload(implementation.slot)`` reads the delegation slot: the receiver is
    # the state variable the slot names, never a guessed address.
    sload = re.fullmatch(r"sload\s*\(\s*(?P<name>[A-Za-z_$][\w$]*)"
                         r"(?:\.slot)?\s*\)", raw_receiver)
    if sload is not None:
        raw_receiver = sload.group("name")
    # Yul's own names for the sender: ``caller()``/``origin()``.
    raw_receiver = {"caller()": "msg.sender", "origin()": "tx.origin",
                    "caller ()": "msg.sender", "origin ()": "tx.origin"}.get(
        raw_receiver, raw_receiver)
    receiver_match = _ASM_RECEIVER_RE.match(raw_receiver)
    if receiver_match is None:
        return None
    receiver = receiver_match.group("name")
    if receiver.startswith(("address.", "type.")) or "[" in receiver:
        return None
    if op == "delegatecall" and (state_names is None or receiver not in state_names):
        return None
    value: Optional[tuple] = None
    if op == "call" and len(args) >= 3:
        raw = args[2].strip()
        if raw not in ("", "0", "0x0"):
            try:
                value = _parse_value(raw)
            except ValueError:
                return None
    result = match.group("result") or ""
    fallback: Optional[tuple] = None
    if result:
        if opaques is None:
            return None
        key = "__opaque_asm_call_"
        while key in opaques:
            key += "_"
        opaques[key] = (0, 1)
        fallback = ("opaque", key)
    return _Call(receiver, op, (), condition, assign_to=result,
                 assign_fallback=fallback, value=value)


def _model_asm_block(body: str, condition: tuple, effects: list, ordered: list,
                     unmodelled: list, opaques: Optional[dict],
                     state_names: Optional[frozenset],
                     calls: Optional[list] = None) -> bool:
    """Model an assembly block made only of the recognised shapes.

    A trailing-parameter read is an address the caller appended to the calldata,
    so it becomes a declared input. A free-memory-pointer save/restore moves no
    contract state. ``sstore(<stateName>, <value>)`` writes the variable the
    source names, which is how a modern contract stores a packed slot or a proxy
    implementation address. Any other opcode in the block refuses the whole
    block, so an ``sload`` or a literal-slot ``sstore`` can never slip through as
    inert.
    """
    # The statement text is whitespace-collapsed, so a second assignment starts
    # after whitespace rather than on its own line.
    raw_lines = [line.strip() for line in re.split(
        r"[;\n]|\s+(?=[A-Za-z_$]\w*\s*:=)", body or "") if line.strip()]
    # ``let x := ...`` is split after the keyword by the declaration rule; a
    # bare ``let`` belongs to the statement that follows it.
    lines: list[str] = []
    for line in raw_lines:
        if line == "let":
            lines.append("let")
            continue
        if lines and lines[-1] == "let":
            lines[-1] = f"let {line}"
        else:
            lines.append(line)
    lines = [line for line in lines if line != "let"]
    if not lines:
        return False
    pending: list[tuple] = []
    for line in lines:
        call = _asm_call(line, condition, opaques, state_names)
        if call is not None:
            pending.append(("call", call))
            continue
        if _ASM_FREEMEM_STORE_RE.match(line):
            continue
        if _ASM_FREEMEM_LOAD_RE.match(line):
            pending.append(("effect", "assign",
                            _ASM_FREEMEM_LOAD_RE.match(line).group("target"),
                            None, ("num", 0), True))
            continue
        match = _ASM_SSTORE_RE.match(line)
        if match is not None:
            slot = match.group("slot").strip()
            if slot.endswith(".slot"):
                slot = slot[: -len(".slot")].strip()
            # Only a declared state variable: a literal slot is unreadable, and
            # a mapping/array element is not a slot name.
            if state_names is None or slot not in state_names or "." in slot:
                return False
            try:
                value = _parse_value(match.group("value"))
            except ValueError:
                return False
            pending.append(("effect", "assign", slot, None, value, False))
            continue
        match = _ASM_TRAILING_PARAM_RE.match(line)
        if match is not None:
            value = _opaque_assignment(match.group("target"), opaques, "address")
            if value is None:
                return False
            pending.append(("effect", "assign", match.group("target"), None,
                            value, True))
            continue
        match = _ASM_CHAINID_RE.match(line)
        if match is not None:
            value = _opaque_assignment(match.group("target"), opaques, "num")
            if value is None:
                return False
            pending.append(("effect", "assign", match.group("target"), None,
                            value, True))
            continue
        match = _ASM_LOCAL_DECL_RE.match(line)
        if match is not None:
            inner = _ASM_TRAILING_PARAM_RE.match(f"x := {match.group('value')}")
            if inner is not None:
                value = _opaque_assignment(match.group("target"), opaques, "address")
                if value is None:
                    return False
                pending.append(("effect", "assign", match.group("target"),
                                None, value, True))
                continue
        return False
    for item in pending:
        if item[0] == "call":
            call = item[1]
            if calls is not None:
                calls.append(call)
            ordered.append(call)
            continue
        _tag, kind, target, _index, value, local = item
        effect = _Effect(kind, target, None, value, condition, local=local)
        effects.append(effect)
        ordered.append(effect)
    return True


def _parse_with_hoisted_increments(
        stmt: str, increments: tuple[tuple[str, str], ...],
        condition: Optional[tuple], guards: list[tuple], guard_text: list[str],
        effects: list[_Effect], calls: list[_Call],
        ordered: list[_Effect | _Call], unmodelled: list[str], original: str,
        **kwargs) -> bool:
    """Parse a statement whose postfix increments were lifted out of it.

    The statement is parsed into its own lists so the increments land *after*
    everything it emits; on failure the whole statement is the gap, exactly as
    before, and a half-parsed condition never leaks a guard.
    """
    local_effects: list[_Effect] = []
    local_calls: list[_Call] = []
    local_ordered: list[_Effect | _Call] = []
    local_guards: list[tuple] = []
    local_guard_text: list[str] = []
    local_unmodelled: list[str] = []
    # ``_parse_simple``'s bool means "this statement moves state", not "it
    # parsed": a guard returns False because it writes nothing. Success is a
    # clean ``local_unmodelled``, or a hoisted ``require(x == n++)`` would be
    # declared a gap for the guard it correctly recorded.
    _parse_simple(
        stmt, condition, local_guards, local_guard_text, local_effects,
        local_calls, local_ordered, local_unmodelled, **kwargs)
    if local_unmodelled:
        unmodelled.append(original)
        return False
    for path, op in increments:
        compound = f"{path} {'+=' if op == '++' else '-='} 1"
        if not _parse_assignment(
                compound, condition, local_effects, local_ordered,
                local_unmodelled,
                opaques=kwargs.get("opaques"),
                state_names=kwargs.get("state_names"),
                wrapping=kwargs.get("wrapping"), structs=kwargs.get("structs"),
                internal_names=kwargs.get("internal_names", frozenset())):
            # A statement that is a gap must not move state: the caller's lists
            # are extended only once every part of it parsed.
            unmodelled.append(original)
            return False
    guards.extend(local_guards)
    guard_text.extend(local_guard_text)
    effects.extend(local_effects)
    calls.extend(local_calls)
    ordered.extend(local_ordered)
    return True


#: A postfix increment on an lvalue path: ``nonces[signatory]++``.
_POSTFIX_PATH_RE = re.compile(
    r"([A-Za-z_]\w*(?:\[[^\[\]]*\]|\.[A-Za-z_]\w*)*)\s*(\+\+|--)")


def _inside_string(text: str, position: int) -> bool:
    """Whether ``position`` sits inside a string literal (quote count is odd)."""
    quotes = 0
    index = 0
    while index < position:
        if text[index] == "\\":
            index += 2
            continue
        if text[index] in "\"'":
            quotes += 1
        index += 1
    return quotes % 2 == 1


def _hoist_postfix(text: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    """``require(x == nonces[s]++, "m")`` -> the statement plus the increment.

    A postfix increment reads the old value and writes the new one, so it is not
    a pure expression the parser can evaluate; leaving it in place made the whole
    statement a gap. It is stripped and re-emitted after the statement as
    ``path += 1`` -- a failed ``require`` reverts the whole call, so the two
    orders are observationally identical, and the nonce the statement advanced is
    never lost. Compound's ``delegateBySig`` and every EIP-2612 ``permit`` are
    written this way, so this is the signature-replay surface.
    """
    increments: list[tuple[str, str]] = []
    out = text
    while True:
        found = None
        for candidate in _POSTFIX_PATH_RE.finditer(out):
            if _inside_string(out, candidate.start()):
                continue
            if "(" in candidate.group(1):
                # ``arr[indexOf(x)]++``: the index expression is evaluated once
                # in Solidity and twice by a hoist, and a second evaluation can
                # read state the statement itself changed. The path is not
                # side-effect free, so the statement stays a gap instead.
                continue
            found = candidate
            break
        if found is None:
            break
        path, op = found.group(1), found.group(2)
        increments.append((path, op))
        out = out[:found.start()] + path + out[found.end():]
    return out, tuple(increments)


def _parse_simple(stmt: str, condition: Optional[tuple],
                  guards: list[tuple], guard_text: list[str],
                  effects: list[_Effect], calls: list[_Call],
                  ordered: list[_Effect | _Call], unmodelled: list[str],
                  *, allow_guard: bool = True, allow_locals: bool = False,
                  opaques: Optional[dict[str, tuple]] = None,
                  structs: Optional[dict] = None,
                  local_types: Optional[dict[str, str]] = None,
                  aliases: Optional[dict[str, str]] = None,
                  state_names: Optional[frozenset] = None,
                  internal_names: frozenset[str] = frozenset(),
                  bare_call_names: Optional[frozenset[str]] = None,
                  wrapping: Optional[bool] = None) -> bool:
    """Interpret one simple statement; return whether it can change state.

    A top-level ``require`` before any state write is a precondition and stays a
    guard. Once a statement can move state, a later ``require`` is emitted as an
    ordered effect: it must read the state produced by the statements before it,
    and a failure must roll the whole call back. That distinction is what makes
    ``x += 1; require(x < 5);`` mean what Solidity means.
    """
    raw = stmt
    stmt = _lower_legacy(_strip_comments(stmt))
    stmt = " ".join(stmt.split())
    if _undeclared_struct_literal(stmt, structs) is not None:
        # ``mul_(Unknown({mantissa: x}), b)`` names a struct nobody declares, so
        # the statement is unreadable -- not an argument the model may bind. Left
        # alone it was an opaque value, and the operation read as modelled.
        unmodelled.append(stmt)
        return False
    if stmt.endswith(("++", "--")) and _POSTFIX_PATH_RE.fullmatch(stmt.strip()):
        # A *bare* ``proposals[id].votes++`` is ``+= 1`` on a complex lvalue; the
        # unary rule only names a simple identifier. A statement that merely ends
        # in an increment (``uint id = proposals.length++;``) is not a bare
        # increment: rewriting it to ``uint id = proposals.length += 1`` made the
        # assignment read the *post*-increment length, so the DAO created
        # ``proposals[1]`` as its first proposal and every later index missed.
        op = "+=" if stmt.endswith("++") else "-="
        stmt = f"{stmt[:-2].rstrip()} {op} 1"
    if not stmt.startswith(("for", "while", "do")):
        hoisted, increments = _hoist_postfix(stmt)
        if increments:
            return _parse_with_hoisted_increments(
                hoisted, increments, condition, guards, guard_text, effects,
                calls, ordered, unmodelled, stmt,
                allow_guard=allow_guard, allow_locals=allow_locals,
                opaques=opaques, structs=structs, local_types=local_types,
                aliases=aliases, state_names=state_names,
                internal_names=internal_names,
                bare_call_names=bare_call_names, wrapping=wrapping)
    if not stmt or stmt.startswith(_IGNORED) or stmt == "_":
        return False
    m = _SUPER_CALL_RE.match(stmt)
    if m:
        try:
            super_args: Optional[tuple] = tuple(
                _parse_arg(arg, opaques, structs=structs)
                for arg in _split_args(m.group("args")))
        except ValueError:
            super_args = None
        if super_args is None:
            unmodelled.append(stmt)
            return False
        super_call = _Call("super", m.group("name"), super_args, condition)
        calls.append(super_call)
        ordered.append(super_call)
        return True
    m = _ASSEMBLY_CREATE2_RE.match(stmt)
    if m:
        create_args = _split_args(m.group("args"))
        try:
            salt = parse_expression(create_args[-1])
        except ValueError:
            salt = None
        if salt is not None:
            target = m.group("target")
            init = create_args[1].strip() if len(create_args) > 2 else ""
            effect = _Effect(
                "assign", target, None, ("create2", salt, init), condition,
                local=(state_names is None or target not in state_names))
            effects.append(effect)
            ordered.append(effect)
            return True
    if _ASSEMBLY_RE.match(stmt):
        block = _asm_block_body(stmt)
        if block is not None and _asm_is_pure_revert(block):
            effect = _Effect("revert", "", None, ("num", 1), condition)
            effects.append(effect)
            ordered.append(effect)
            return True
        if block is not None and _model_returndata_check(
                block, condition, effects, ordered, calls, state_names):
            return False
        if block is not None and _model_dispatch_result(
                block, condition, effects, ordered, calls, opaques):
            return False
        if block is not None and _model_forwarder_result(
                block, condition, effects, ordered):
            return False
        if block is not None:
            # The recognised shapes: a read of an address the caller appended to
            # calldata, a save/restore of the free-memory pointer, the return-data
            # check above, and ``sstore`` of a *named* state variable. Every other
            # opcode refuses the block inside ``_model_asm_block``, so a
            # literal-slot ``sstore`` or a ``call`` cannot pass as inert.
            if _model_asm_block(block, condition, effects, ordered, unmodelled,
                                opaques, state_names, calls):
                return False
        unmodelled.append(stmt)
        return False
    if stmt == "return" or stmt.startswith("return "):
        # A view function's return is folded into its value expression. In a
        # state-changing function an early return stops the remaining writes;
        # treating it as a no-op would apply code Solidity never reaches.
        if allow_locals:
            return False
        # A bare call to a function of the same contract is an *internal* call
        # even when the function is public: ``return createTokenProxy(x)`` in the
        # DAO's fallback runs the token issuance before it returns. Keying only on
        # ``internal_names`` dropped every public callee, so the fallback credited
        # no tokens and the whole deposit path was invisible to the search.
        callable_names = (bare_call_names if bare_call_names is not None
                          else internal_names)
        if stmt.startswith("return ") and callable_names:
            # ``return self._helper(args)`` runs the helper's effects before it
            # returns; a bare halt dropped them and modelled the whole
            # delegating body (Curve's exchange -> _exchange) as a no-op.
            expr = stmt[len("return "):].strip()
            tail = re.match(r"^([A-Za-z_]\w*)\s*\((.*)\)$", expr, re.S)
            if tail and tail.group(1) in callable_names:
                try:
                    tail_args: Optional[tuple] = tuple(
                        _parse_arg(arg, opaques, structs=structs)
                        for arg in _split_args(tail.group(2)))
                except ValueError:
                    tail_args = None
                if tail_args is not None:
                    tail_call = _Call("", tail.group(1), tail_args, condition)
                    calls.append(tail_call)
                    ordered.append(tail_call)
        effect = _Effect("halt", "", None, ("num", 1), condition)
        effects.append(effect)
        ordered.append(effect)
        return True
    # ``T storage x = ...`` binds a reference, never a value. Every branch below
    # models a declaration as a local holding its initialiser -- and the call
    # branch below *succeeds* on ``T storage x = _getStorage()``, so the pointer
    # became a local and each later ``x.field = v`` wrote a name no state holds:
    # a wrong model, silent, on every ERC-7201 contract. Resolve the reference
    # first, and refuse one that cannot be resolved.
    storage_pointer = _STORAGE_ALIAS_RE.match(stmt)
    if storage_pointer:
        declared_ptr = storage_pointer.group("type")
        pointer_name = storage_pointer.group("name")
        target = (_storage_pointer_target(
                      stmt.split("=", 1)[1] if "=" in stmt else "",
                      declared_ptr, aliases, state_names)
                  if structs and declared_ptr in structs
                  and aliases is not None and local_types is not None
                  else None)
        if target is None:
            unmodelled.append(stmt)
            return False
        aliases[pointer_name] = target
        local_types[pointer_name] = declared_ptr
        return True
    m = _LOCAL_DECL_RE.match(stmt)
    if m and m.group("type") not in _KEYWORD_TYPES:
        # A local in a view function is resolved by the return extractor. In a
        # state-changing function it is a real per-call value, not a contract
        # slot: model it in the call frame so later reads and writes see it.
        name, value_text = m.group("name"), m.group("value")
        declared = m.group("type")
        type_name = declared
        if declared == "var":
            struct_name = _var_struct_name(value_text)
            if struct_name:
                type_name = struct_name
                if local_types is not None:
                    local_types[name] = struct_name
            elif local_types is not None:
                local_types[name] = _infer_var_type(value_text)
        elif local_types is not None:
            local_types[name] = declared
        if (value_text is not None and value_text.strip().startswith("[")
                and (fixed := _FIXED_ARRAY_TYPE_RE.fullmatch(declared))):
            # ``uint24[4] memory fees = [uint24(3000), 10000, 500, 100]``: a
            # fixed-size array whose elements are literals. The exact values are
            # bound as the local (Euler's fee-tier selection loop reads
            # ``fees.length`` and ``fees[i]``), so nothing is invented -- a value
            # array with no literal initialiser is still refused below.
            arr_text = value_text.strip()
            if arr_text.endswith(";"):
                arr_text = arr_text[:-1].rstrip()
            try:
                arr_node = parse_expression(arr_text)
            except ValueError:
                arr_node = None
            if arr_node is not None and arr_node[0] == "array":
                if local_types is not None:
                    local_types[name] = fixed.group(1).strip()
                effect = _Effect("assign", name, None, arr_node,
                                 condition, local=True)
                effects.append(effect)
                ordered.append(effect)
                return False
        ternary_text = (_split_top_level_ternary(value_text)
                        if value_text is not None else None)
        if ternary_text is not None and _PRIMITIVE_TYPE_RE.match(type_name):
            # ``uint256 shares = c ? amount : Math.mulDiv(...)``: a scalar local
            # whose value is a ternary. Fork the value on the condition rather
            # than reading the call branch as the whole statement (which dropped
            # the condition, a silent wrong model, or refused it, a gap). Each
            # branch is evaluated by ``_eval``; a canonical ``Math`` helper in a
            # branch resolves through the exact builtin.
            c_text, t_text, e_text = (part.strip().rstrip(";").strip()
                                      for part in ternary_text)
            try:
                c_node = parse_expression(c_text)
                t_node = parse_expression(t_text)
                e_node = parse_expression(e_text)
            except ValueError:
                c_node = None
            if c_node is not None:
                effect = _Effect("assign", name, None,
                                 ("ternary", c_node, t_node, e_node),
                                 condition, local=True)
                effects.append(effect)
                ordered.append(effect)
                return True
        if m.group("loc") == "storage" and value_text is not None:
            # A storage pointer aliases the state slot it names: a write through
            # it is a write to that slot, so resolve it rather than drop it.
            # An alias of an alias (``p = pools[k]`` then ``d = p[addr]``)
            # expands to the whole path, and this runs before the array-local
            # rule so ``address[] storage a = m[k]`` is not read as a copy.
            text = value_text.strip()
            base = re.match(r"[A-Za-z_$]\w*", text)
            if base is not None and aliases is not None:
                root, rest = base.group(0), text[base.end():]
                if root in aliases:
                    aliases[name] = aliases[root] + rest
                    return True
                if state_names and root in state_names:
                    aliases[name] = text
                    return True
        if declared.endswith("[]"):
            new_match = re.match(r"^new\s+[\w.]+\s*\[\s*\]\s*\((.*)\)$",
                                 (value_text or "").strip(), re.S)
            if new_match is None:
                element = declared[:-2].strip()
                if _binds_a_contract_array(element, value_text, state_names,
                                           aliases, structs):
                    # ``CToken[] memory assets = accountAssets[who]``: the
                    # element *type* is what a call on ``assets[i]`` resolves,
                    # and the caller's list length is not in the source, so the
                    # array is modelled at the model's own bound (``MAX_ARRAY``)
                    # -- a declared over-approximation, exactly like
                    # ``new T[](n)`` at that length.
                    if local_types is not None:
                        local_types[name] = element
                    effect = _Effect("assign", name, None,
                                     ("newarray", ("num", MAX_ARRAY)),
                                     condition, local=True)
                    effects.append(effect)
                    ordered.append(effect)
                    return False
                if element in (structs or {}) and value_text is None:
                    # ``EulerBatchItemResponse[] memory response;``: a declared
                    # array of structs, later assigned ``new ...``. Bind it at
                    # MAX_ARRAY with the element type recorded, so ``response[i]``
                    # is an element of that struct rather than a refused shape.
                    if local_types is not None:
                        local_types[name] = element
                    effect = _Effect("assign", name, None,
                                     ("newarray", ("num", MAX_ARRAY)),
                                     condition, local=True)
                    effects.append(effect)
                    ordered.append(effect)
                    return False
                # Any other array local (an alias or a copy of a value array) is
                # left unmodelled rather than guessed: modelling ``uint[]``
                # elements as zeros would invent values.
                unmodelled.append(stmt)
                return False
            length_text = new_match.group(1).strip() or "0"
            try:
                length_node = parse_expression(length_text)
            except ValueError:
                unmodelled.append(stmt)
                return False
            effect = _Effect("assign", name, None, ("newarray", length_node),
                             condition, local=True)
            effects.append(effect)
            ordered.append(effect)
            return False
        if m.group("loc") == "storage" and value_text is not None:
            # A storage pointer aliases the state slot it names: a write through
            # it is a write to that slot, so resolve it rather than drop it.
            base = re.match(r"[A-Za-z_]\w*", value_text.strip())
            if base is not None and state_names:
                b = base.group(0)
                # A struct state var is flattened to ``s.field`` in the model, so
                # the bare name ``s`` is not itself in ``state_names``.
                if b in state_names or any(n.startswith(b + ".") for n in state_names):
                    if aliases is not None:
                        aliases[name] = value_text.strip()
                    return True
        if not _PRIMITIVE_TYPE_RE.match(type_name):
            ternary = (_split_top_level_ternary(value_text)
                       if value_text is not None else None)
            if ternary is not None and type_name in (structs or {}):
                # ``T memory x = c ? A : B;`` forks the value on the condition
                # instead of refusing the operation: each branch is the same
                # struct-local rule, under its own half of the condition.
                cond_text, then_text, else_text = ternary
                try:
                    cond_node = parse_expression(cond_text)
                except ValueError:
                    cond_node = None
                if cond_node is not None:
                    branches = []
                    for text, extra in ((then_text, cond_node),
                                        (else_text, ("not", cond_node))):
                        raw_branch = _struct_literal_fields(text)
                        if raw_branch is not None:
                            try:
                                value = ("struct", tuple(
                                    (field, parse_expression(item))
                                    for field, item in raw_branch))
                            except ValueError:
                                value = None
                            branches.append((value, None, extra))
                            continue
                        call = _call_assignment(
                            name, text, _conjoin(condition, extra),
                            internal_names)
                        if call is None:
                            call = _external_getter(
                                name, text, _conjoin(condition, extra))
                        if call is not None:
                            call = replace(call, branch_value=True)
                        fields = (structs or {}).get(type_name)
                        if call is not None and fields and opaques is not None:
                            call = replace(call, assign_fallback=_opaque_struct(
                                name, fields, opaques))
                        branches.append((None, call, extra))
                    if all(value is not None or call is not None
                           for value, call, _ in branches):
                        for value, call, extra in branches:
                            if value is not None:
                                effect = _Effect(
                                    "assign", name, None, value,
                                    _conjoin(condition, extra), local=True)
                                effects.append(effect)
                                ordered.append(effect)
                            else:
                                calls.append(call)
                                ordered.append(call)
                        return True
            # A positional struct literal ``User(3, 4, false)`` builds the
            # struct; it must win over the cast branch below, because
            # ``_is_cast_name`` treats any capitalised name as a type
            # conversion and would alias the local to the literal text, so a
            # later ``u.bal`` became ``User(3, 4, false).bal`` (unmodelled).
            positional = (_positional_struct_fields(value_text, structs)
                          if value_text is not None
                          and type_name in (structs or {}) else None)
            if positional is not None:
                try:
                    struct_local = ("struct", tuple(
                        (field, parse_expression(value))
                        for field, value in positional))
                except ValueError:
                    struct_local = None
                if struct_local is not None:
                    effect = _Effect("assign", name, None, struct_local,
                                     condition, local=True)
                    effects.append(effect)
                    ordered.append(effect)
                    return True
            # ``DAO dao = DAO(msg.sender)``: a contract-typed cast is identity,
            # so the local holds the cast expression and a call on it reaches
            # that address (the DAO calling itself through the caller).
            cast = _CAST_CALL_RE.match(value_text.strip()) if value_text else None
            if (cast is not None and cast.group("name") == type_name
                    and _is_cast_name(type_name)
                    and not cast.group("expr").strip().startswith("{")):
                if aliases is not None:
                    inner = cast.group("expr").strip()
                    # A cast of a *name* is identity: ``DAO dao = DAO(msg.sender)``
                    # holds the caller's address, so a call on it stays a call to
                    # that address. A cast of a *call result* keeps its type,
                    # because the value has no name to resolve:
                    # ``IRewardPool p = IRewardPool(distributor.rewardPool())``
                    # runs ``IRewardPool``'s code and nothing else says which
                    # contract that is.
                    aliases[name] = (inner if _is_simple_reference(inner)
                                     else f"{type_name}({inner})")
                return True
            if (m.group("loc") == "memory" and value_text is not None
                    and _is_state_path(value_text, state_names)):
                # A memory copy is a snapshot, not an alias: reads see the
                # values at copy time and a write through it moves the copy.
                # ``("id", path)`` evaluates the flattened fields into a dict,
                # which is exactly that snapshot.
                try:
                    value = parse_expression(value_text.strip())
                except ValueError:
                    value = None
                if value is not None:
                    effect = _Effect("assign", name, None, value, condition,
                                     local=True)
                    effects.append(effect)
                    ordered.append(effect)
                    return True
            # A struct-typed local: a literal becomes a field dict, an absent
            # initializer is the zero struct, and anything else is not a no-op
            # the model can honour -- leave it unmodelled, never skip silently.
            if (m.group("loc") == "memory" and value_text is not None
                    and _is_state_path(value_text, state_names)):
                # ``Info memory info = _default;`` copies the struct: a read
                # sees the copy and a write to ``info.x`` stays in the frame.
                # Aliasing it instead would turn a local write into a state
                # write the attacker never performs.
                try:
                    copied = parse_expression(value_text.strip())
                except ValueError:
                    copied = None
                if copied is not None:
                    effect = _Effect("assign", name, None, copied, condition,
                                     local=True)
                    effects.append(effect)
                    ordered.append(effect)
                    if local_types is not None:
                        local_types[name] = type_name
                    return False
            if (m.group("loc") in (None, "", "storage") and value_text is not None
                    and _is_state_path(value_text, state_names)):
                # Pre-0.5 struct locals default to storage, so this references
                # the slot rather than copying it: a write through it moves the
                # mapping element. 0.5+ requires memory/storage, so an absent
                # location only reaches here for legacy source.
                if aliases is not None:
                    aliases[name] = value_text.strip()
                return True
            decoded_type = _decode_type_name(value_text) if value_text else None
            if decoded_type is not None and opaques is not None:
                # ``T memory v = abi.decode(data, (T))``: the caller chose the
                # bytes, so every field is a declared input, never a zero.
                value = _decode_struct_value(
                    decoded_type if decoded_type in (structs or {}) else type_name,
                    structs, opaques, name)
                if value is not None:
                    effect = _Effect("assign", name, None, value, condition,
                                     local=True)
                    effects.append(effect)
                    ordered.append(effect)
                    return True
            raw = (_struct_literal_fields(value_text)
                   if value_text is not None else ())
            if raw is None:
                # A struct local copied from another struct's field
                # (``V3RelayData memory relay = exec.relay``) is that field's
                # value, not a call: project it so the dict is carried.
                if (type_name in (structs or {}) and value_text is not None
                        and re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+",
                                         value_text.strip())):
                    try:
                        node = parse_expression(value_text.strip())
                    except ValueError:
                        node = None
                    if node is not None:
                        effect = _Effect("assign", name, None, node, condition,
                                         local=True)
                        effects.append(effect)
                        ordered.append(effect)
                        return True
                # ``StakeOp memory op = ops[i]``: a struct-array element. The
                # array is a caller parameter, so every field of the element is
                # a declared input -- never a zero. Modelling it keeps the
                # surrounding loop and its arithmetic reachable.
                if (type_name in (structs or {}) and value_text is not None
                        and re.fullmatch(r"[A-Za-z_]\w*\s*\[[^\]]*\]",
                                         value_text.strip())
                        and opaques is not None):
                    value = _opaque_struct(type_name, structs[type_name], opaques)
                    effect = _Effect("assign", name, None, value, condition,
                                     local=True)
                    effects.append(effect)
                    ordered.append(effect)
                    if local_types is not None:
                        local_types[name] = type_name
                    return True
                # An enum (or user-defined value type) is a scalar: enum members
                # were normalised to their ordinals before interpretation, so
                # the initializer parses like a number.
                if type_name not in (structs or {}):
                    try:
                        scalar = (_parse_arg(value_text, opaques, structs=structs)
                                  if value_text is not None else ("num", 0))
                    except ValueError:
                        scalar = None
                    if scalar is not None:
                        scalar = _opaque_value(scalar, name, m.group("type"),
                                               opaques, internal_names)
                        effect = _Effect("assign", name, None, scalar, condition,
                                         local=True)
                        effects.append(effect)
                        ordered.append(effect)
                        return True
                # A struct local initialised by a modelled helper is that
                # helper's return value; an external getter's struct is a
                # bounded input per field when the type is declared here.
                call = _call_assignment(name, value_text or "", condition,
                                        internal_names)
                if call is None:
                    call = _external_getter(name, value_text or "", condition)
                if call is None:
                    unmodelled.append(stmt)
                    return False
                fields = (structs or {}).get(type_name)
                if fields and opaques is not None:
                    call = replace(call, assign_fallback=_opaque_struct(
                        name, fields, opaques))
                calls.append(call)
                ordered.append(call)
                return True
            try:
                # A field may be a side effect: ``depositId: numberOfDeposits++``
                # increments the counter as the literal is built. Lower it to an
                # ordered effect so the write is not silently dropped.
                before: list[_Effect] = []
                after: list[_Effect] = []
                fields: list[tuple[str, tuple]] = []
                for fname, text in raw:
                    unary = _UNARY_RE.match(text.strip())
                    if unary is not None:
                        target = unary.group(2) or unary.group(3)
                        op = unary.group(1) or unary.group(4)
                        eff = _Effect("add" if op == "++" else "sub", target,
                                      None, ("num", 1), condition,
                                      wrapping=wrapping)
                        (before if unary.group(1) else after).append(eff)
                        fields.append((fname, ("id", target)))
                        continue
                    fields.append((fname, parse_expression(text)))
                value = ("struct", tuple(fields))
            except ValueError:
                unmodelled.append(stmt)
                return False
            for eff in before:
                effects.append(eff)
                ordered.append(eff)
            effect = _Effect("assign", name, None, value, condition, local=True)
            effects.append(effect)
            ordered.append(effect)
            for eff in after:
                effects.append(eff)
                ordered.append(eff)
            return True
        declared_call = (_declared_call(name, value_text, condition,
                                        internal_names)
                         if value_text is not None else None)
        if declared_call is not None:
            if opaques is not None and declared_call.assign_fallback is None:
                declared_call = replace(
                    declared_call,
                    assign_fallback=_opaque_assignment(name, opaques, declared))
            calls.append(declared_call)
            ordered.append(declared_call)
            return True
        try:
            value = (_parse_arg(value_text, opaques, structs=structs) if value_text is not None
                     else ("num", 0))
        except ValueError:
            if opaques is None:
                unmodelled.append(stmt)
                return False
            # A complex initializer is a bounded input, never an assumed
            # constant: the local is in scope and its domain is declared.
            key = f"__opaque_value_{name}"
            while key in opaques:
                key += "_"
            opaques[key] = tuple(_opaque_domain(declared))
            value = ("opaque", key)
        value = _opaque_value(value, name, m.group("type"), opaques, internal_names)
        effect = _Effect("assign", name, None, value, condition, local=True)
        effects.append(effect)
        ordered.append(effect)
        return True
    # The brace guard rejects a block, not the `{value: x}` options a call
    # carries nor a `Foo({a: 1})` struct literal, which is a value expression.
    stripped_options = _CALL_OPTIONS_RE.sub("", raw)
    struct_value = (_struct_literal_fields(stripped_options)
                    is not None)
    push_match = _PUSH_RE.match(stmt) or _PUSH_MEMBER_RE.match(stmt)
    struct_push = bool(push_match and _struct_literal_fields(
        push_match.group("value")) is not None)
    assign_match = _ASSIGN_SPLIT_RE.match(stmt)
    struct_assign = bool(assign_match and _struct_literal_fields(
        assign_match.group("value").strip()) is not None)
    # A named-argument block is a value inside a call, not a block statement:
    # strip every call that carries one and reject only what still has braces.
    brace_text = stripped_options
    for pattern in (_CALL_NAMED_RE, _UNRESOLVED_NAMED_CALL_RE):
        brace_text = pattern.sub("", brace_text)
    if (not struct_value and not struct_push and not struct_assign
            and ("{" in brace_text or "}" in brace_text)):
        unmodelled.append(stmt)
        return False
    m = _REQUIRE_CALL_RE.match(stmt)
    if m and m.group("receiver") not in _IGNORED_CALL_RECEIVERS:
        # ``require(f(x), CustomError(y))`` carries a second argument: the fast
        # path would read it as part of ``f``'s arguments and refuse the whole
        # guard. Only a condition that *is* the call belongs here.
        inner = _REQUIRE_RE.match(stmt)
        if inner is not None and _first_arg(inner.group(1)).strip() != inner.group(1).strip():
            m = None
    if m and m.group("receiver") not in _IGNORED_CALL_RECEIVERS:
        try:
            args = tuple(_parse_arg(arg, opaques, structs=structs) for arg in _split_args(m.group("args")))
        except ValueError:
            # ``require(Lib.f({a: x}))``: the callee's arguments cannot be read,
            # so its outcome is a declared input. A guard is a value, never a
            # place a library writes storage, so this cannot hide a state change.
            call_text = f"{m.group('receiver')}.{m.group('op')}({m.group('args')})"
            rewritten = opaque_named_calls(call_text, opaques, structs)
            if rewritten is None:
                unmodelled.append(stmt)
                return False
            try:
                cond = parse_expression(rewritten)
            except ValueError:
                unmodelled.append(stmt)
                return False
            if condition is None and allow_guard:
                guards.append(cond)
                guard_text.append(f"require({rewritten})")
                return False
            effect = _Effect("require", "", None, cond, condition)
            effects.append(effect)
            ordered.append(effect)
            return True
        call = _Call(m.group("receiver"), m.group("op"), args, condition,
                     require_return=True)
        calls.append(call)
        ordered.append(call)
        return True
    m = _REQUIRE_RE.match(stmt) or _ASSERT_RE.match(stmt)
    if m:
        cond_text = _first_arg(m.group(1))
        hoisted, cond_text = _hoist_guard_assignments(cond_text)
        for assignment in hoisted:
            if not _parse_simple(
                    assignment, condition, guards, guard_text, effects, calls,
                    ordered, unmodelled, allow_guard=False,
                    allow_locals=allow_locals, opaques=opaques, structs=structs,
                    local_types=local_types, aliases=aliases,
                    state_names=state_names, internal_names=internal_names,
                    bare_call_names=bare_call_names, wrapping=wrapping):
                return False
        try:
            cond = parse_expression(cond_text)
        except ValueError:
            rewritten = opaque_named_calls(cond_text, opaques, structs)
            if rewritten is None:
                unmodelled.append(stmt)
                return False
            try:
                cond = parse_expression(rewritten)
            except ValueError:
                unmodelled.append(stmt)
                return False
            cond_text = rewritten
        cond = _opaque_foreign(cond, opaques)
        if (cond[0] == "mcall" and cond[1][0] == "id"
                and cond[1][1] not in _IGNORED_CALL_RECEIVERS):
            # ``require(registry.isVerified(to))``: the call itself must run,
            # and its return decides the guard. A plain guard would drop the
            # call's effects.
            call = _Call(cond[1][1], cond[2], cond[3], condition,
                         require_return=True)
            calls.append(call)
            ordered.append(call)
            return True
        if condition is None and allow_guard:
            keyword = "assert" if stmt.startswith("assert") else "require"
            guards.append(cond)
            guard_text.append(f"{keyword}({cond_text.strip()})")
            # A guard moves no state, so it must not close the guard window:
            # ``require(a); require(b); write();`` used to keep only the first
            # precondition and turn every later one into a conditional abort.
            return False
        effect = _Effect("require", "", None, cond, condition)
        effects.append(effect)
        ordered.append(effect)
        return True
    m = _SAFEMATH_RE.match(stmt)
    if m and re.sub(r"\s+", "", m.group("lhs")) == re.sub(
            r"\s+", "", m.group("base")):
        op = {"add": "+=", "sub": "-=", "mul": "*=", "div": "/="}[m.group("op")]
        return _parse_simple(
            f"{m.group('lhs')} {op} {m.group('arg')}", condition, guards,
            guard_text, effects, calls, ordered, unmodelled,
            allow_guard=allow_guard, allow_locals=allow_locals, opaques=opaques,
            structs=structs, local_types=local_types, aliases=aliases,
            state_names=state_names, internal_names=internal_names, wrapping=False)
    if _REVERT_RE.match(stmt):
        effect = _Effect("revert", "", None, ("num", 1), condition)
        effects.append(effect)
        ordered.append(effect)
        return True
    m = _IF_REVERT_RE.match(stmt)
    if m:
        # A brace-less ``if (!x.call(...)) throw;`` is a require on the call's
        # success. Lower it to a ``require_return`` call so the call actually
        # runs (and can re-enter); the guard path below would read a return
        # value the call never produced and revert every time -- the DAO's
        # ``createTokenProxy`` came out as an unconditional revert.
        lowered = _revert_on_failed_call(m.group(1), "revert;", "", condition)
        if lowered is not None:
            calls.append(lowered)
            ordered.append(lowered)
            return True
        cond_source = _first_arg(m.group(1))
        try:
            cond = parse_expression(cond_source)
        except ValueError:
            rewritten = opaque_named_calls(cond_source, opaques, structs)
            if rewritten is None:
                unmodelled.append(stmt)
                return False
            try:
                cond = parse_expression(rewritten)
            except ValueError:
                unmodelled.append(stmt)
                return False
        if condition is None and allow_guard:
            guards.append(("not", cond))
            guard_text.append(f"if ({m.group(1).strip()}) revert")
        else:
            effect = _Effect("require", "", None, ("not", cond), condition)
            effects.append(effect)
            ordered.append(effect)
        return True
    m = _TUPLE_TERNARY_DECL_RE.match(stmt)
    if m:
        parts = _split_args(m.group("targets"))
        targets = tuple(_assign_name(part) for part in parts)
        types = tuple(part.strip().rsplit(None, 1)[0]
                      if len(part.strip().split()) > 1 else "" for part in parts)
        when = _split_args(m.group("when"))
        other = _split_args(m.group("other"))
        if (not any(targets) or len(when) != len(targets)
                or len(other) != len(targets)
                or any(target and not re.fullmatch(r"[A-Za-z_]\w*", target)
                       for target in targets)):
            unmodelled.append(stmt)
            return False
        try:
            values = tuple(
                _parse_arg(f"({m.group('cond').strip()}) ? ({left}) : ({right})",
                           opaques)
                for left, right in zip(when, other))
        except ValueError:
            unmodelled.append(stmt)
            return False
        for name, typ, value in zip(targets, types, values):
            if not name:
                continue
            if local_types is not None:
                local_types.setdefault(name, typ)
            effect = _Effect("assign", name, None, value, condition, local=True)
            effects.append(effect)
            ordered.append(effect)
        return False
    m = _TUPLE_LOWLEVEL_CALL_RE.match(stmt)
    if m:
        # ``(bool ok, )`` declares a type with the name; the model needs the name.
        pairs = [part for part in _split_args(m.group("targets"))
                 if part and part.strip() not in ("_", "")]
        targets = tuple(part.split()[-1] for part in pairs)
        target_types = tuple(
            part.strip().rsplit(None, 1)[0]
            if len(part.strip().split()) > 1 else ""
            for part in pairs)
        receiver, receiver_expr = _receiver_parts(m.group("receiver"), local_types)
        if not receiver and receiver_expr is None:
            # A low-level call to an address produced by a call -- ``address(
            # Iface(address(cToken.comptroller()))).call(...)`` -- sends to an
            # address the model cannot name. Its outcome is opaque anyway, so the
            # target is a bounded declared input; a *high-level* call still needs
            # a name and stays a gap.
            receiver_expr = _lowlevel_receiver_expr(m.group("receiver"), opaques)
            if receiver_expr is None:
                unmodelled.append(stmt)
                return False
        try:
            # ``abi.encode*`` calldata is an opaque input the certifier
            # explores, never interpreted bytes.
            args = tuple(_parse_arg(arg, opaques, structs=structs)
                         for arg in _split_args(m.group("args")))
            value = _call_value(m.group("opts") or "")
        except ValueError:
            unmodelled.append(stmt)
            return False
        # A low-level call the model cannot link returns values the callee
        # chose: each target is a bounded declared input, so a guard that reads
        # them (``if (!success || data.length < 32)``) stays reachable.
        fallbacks: tuple[tuple, ...] = ()
        if opaques is not None:
            fallbacks = tuple(
                _opaque_assignment(target, opaques, typ) if target else ()
                for target, typ in zip(targets, target_types))
        call = _Call(receiver, m.group("op"), args, condition,
                     assign_targets=targets, value=value,
                     assign_fallbacks=fallbacks, receiver_expr=receiver_expr)
        if local_types is not None:
            for target in targets:
                if state_names is None or target not in state_names:
                    local_types.setdefault(target, "")
        calls.append(call)
        ordered.append(call)
        return True
    m = _SINGLE_TUPLE_DECODE_RE.match(stmt)
    if m and opaques is not None:
        # ``(status) = abi.decode(result, (T))``: the one target is a named
        # return decoded from caller-chosen bytes. A declared struct binds every
        # field as a declared input; any other type is a single bounded input.
        # Handled before the tuple-call splitter, which would read ``abi.decode``
        # as a call to a contract named ``abi``.
        target, typ = m.group("target"), m.group("type")
        value = _decode_struct_value(typ, structs, opaques, target)
        if value is None:
            key = f"__opaque_value_{target}"
            while key in opaques:
                key += "_"
            opaques[key] = tuple(_opaque_domain(typ))
            value = ("opaque", key)
        local = state_names is None or target not in state_names
        effect = _Effect("assign", target, None, value, condition, local=local)
        effects.append(effect)
        ordered.append(effect)
        if local_types is not None:
            local_types.setdefault(target, typ)
        return True
    # The balanced splitter is tried first: the regex's optional flat paren
    # group silently mis-parses a nested cast as the *method*, which turned
    # ``(bool l, uint cf) = Lens(address(x).comptroller()).markets(y)`` into
    # "trailing tokens" and dropped the whole statement.
    groups = _split_tuple_call(stmt)
    if groups is None:
        m = _TUPLE_CALL_ASSIGN_RE.match(stmt)
        groups = m.groups() if m is not None else None
    if groups:
        targets_text, receiver, op, opts, args_text = groups
        receiver = receiver or ""
        # ``(bool ok, bytes memory data) = x.call(...)`` declares its targets.
        # The name is the last token; the type adds nothing the model needs.
        parts = _split_args(targets_text)
        targets = tuple(_assign_name(part) for part in parts)
        target_types = tuple(
            part.strip().rsplit(None, 1)[0]
            if len(part.strip().split()) > 1 else ""
            for part in parts)
        # A target may be a struct path -- ``(oErr, vars.balance) =
        # asset.getAccountSnapshot(account)``, Compound's own shape. The model
        # holds a struct field as the flat key ``vars.balance``, so the path is
        # kept whole; taking only the last token would write an unrelated local.
        paths = tuple(_assign_path(part) for part in parts)
        # A tuple target declared ``X storage y`` is a storage pointer, not a
        # value: alias it to ``__ns_X`` (like the single ``X storage y = ...``
        # form) so ``y.users[a].balance = v`` becomes a real write. Euler binds
        # its module storage this way: ``(, AssetStorage storage assetStorage,,)
        # = CALLER()``. Exclude the pointer from the call's return binding.
        pointer_bound = False
        if aliases is not None or local_types is not None:
            for target, typ in zip(targets, target_types):
                struct_name = _storage_pointer_struct(typ, structs)
                if target and struct_name is not None:
                    if aliases is not None:
                        aliases[target] = f"__ns_{struct_name}"
                    if local_types is not None:
                        local_types[target] = struct_name
                    pointer_bound = True
        if pointer_bound:
            keep = tuple(
                i for i, (t, typ) in enumerate(zip(targets, target_types))
                if t and _storage_pointer_struct(typ, structs) is None)
            targets = tuple(targets[i] for i in keep)
            target_types = tuple(target_types[i] for i in keep)
            paths = tuple(paths[i] for i in keep)
        if ((not pointer_bound and not any(targets))
                or receiver in _IGNORED_CALL_RECEIVERS
                or any(path and not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*",
                                                 path)
                       for path in paths)):
            unmodelled.append(stmt)
            return False
        try:
            args = tuple(_parse_arg(arg, opaques, structs=structs)
                         for arg in _split_args(args_text) if arg.strip())
            value = _call_value(opts)
        except ValueError:
            unmodelled.append(stmt)
            return False
        if pointer_bound and not targets:
            # The statement binds only storage pointers: record the call (a
            # composition may still link it) but it assigns no value.
            calls.append(_Call(receiver, op, args, condition, value=value))
            ordered.append(calls[-1])
            return True
        if any("." in path for path in paths):
            # An interface call returns values the tree does not declare: each
            # target is a bounded declared input, the same over-approximation a
            # branch on an external call already uses. The call is still
            # recorded, so a protocol composition can link it instead.
            if opaques is None:
                unmodelled.append(stmt)
                return False
            calls.append(_Call(receiver, op, args, condition, value=value))
            ordered.append(calls[-1])
            for path, typ in zip(paths, target_types):
                key = f"__opaque_value_{re.sub(r'[^A-Za-z0-9_]', '_', path)}"
                while key in opaques:
                    key += "_"
                opaques[key] = tuple(_opaque_domain(typ))
                effect = _Effect("assign", path, None, ("opaque", key), condition)
                effects.append(effect)
                ordered.append(effect)
            return True
        fallbacks: tuple[tuple, ...] = ()
        if opaques is not None:
            fallbacks = tuple(
                _opaque_assignment(target, opaques, typ) if target else ()
                for target, typ in zip(targets, target_types))
        call = _Call(receiver, op, args, condition, assign_targets=targets,
                     assign_fallbacks=fallbacks, value=value)
        if local_types is not None:
            # A target that names a state variable is a write to storage; only a
            # name the contract does not hold is a local the audit must accept.
            for target in targets:
                if target and (state_names is None or target not in state_names):
                    local_types.setdefault(target, "")
        calls.append(call)
        ordered.append(call)
        return True
    m = _TUPLE_VALUE_ASSIGN_RE.match(stmt)
    if m:
        parts = _split_args(m.group("targets"))
        targets = tuple(_assign_name(part) for part in parts)
        target_types = tuple(
            part.strip().rsplit(None, 1)[0]
            if len(part.strip().split()) > 1 else ""
            for part in parts)
        try:
            value = _parse_arg(m.group("value"), opaques, structs=structs)
        except ValueError:
            value = None
        parsed_targets = tuple(_split_lvalue(t) if t else None for t in targets)
        if (value is None or value[0] != "opaque" or not targets
                or any(parsed is None for parsed in parsed_targets)):
            unmodelled.append(stmt)
            return False
        for target, typ, parsed in zip(targets, target_types, parsed_targets):
            key = "__opaque_value_" + re.sub(r"[^A-Za-z0-9_]", "_", target)
            while opaques is not None and key in opaques:
                key += "_"
            if opaques is not None:
                opaques[key] = tuple(_opaque_domain(typ))
            base, path = parsed
            # A struct/index field is held under the flat path key the model
            # writes and reads (``params.payload``); a bare name is a new local
            # (a typed tuple declaration) unless it is a state variable.
            local = False if path else (state_names is None or base not in state_names)
            effect = _Effect("assign", target, None, ("opaque", key), condition,
                             local=local)
            effects.append(effect)
            ordered.append(effect)
            if local_types is not None and not path:
                local_types.setdefault(target, typ)
        return True
    m = _NEW_ARRAY_ASSIGN_RE.match(stmt)
    if m:
        if opaques is None:
            unmodelled.append(stmt)
            return False
        name = m.group(1)
        key = f"__opaque_value_{name}"
        while key in opaques:
            key += "_"
        opaques[key] = tuple(_opaque_domain(""))
        effect = _Effect("assign", name, None, ("opaque", key), condition)
        effects.append(effect)
        ordered.append(effect)
        return True
    m = re.match(r"^([A-Za-z_]\w*)\s*=\s*(.+)$", stmt, re.S)
    if m and _is_encoded_calldata(m.group(2)):
        # ``callData = abi.encodePacked(...)`` builds bytes the model does not
        # interpret. Without this branch the call-assignment rule below treats
        # ``abi.encodePacked`` as an external call and refuses its nested casts.
        try:
            value = _parse_arg(m.group(2), opaques, structs=structs)
        except ValueError:
            unmodelled.append(stmt)
            return False
        effect = _Effect("assign", m.group(1), None, value, condition)
        effects.append(effect)
        ordered.append(effect)
        return True
    m = _CALL_ASSIGN_RE.match(stmt)
    if m:
        assign_to = m.group("target")
        receiver = m.group("receiver")
        recvargs = m.group("recvargs") or ""
        op = m.group("op")
        args_text = m.group("args")
        if receiver in _IGNORED_CALL_RECEIVERS:
            unmodelled.append(stmt)
            return False
        try:
            args = tuple(_parse_arg(arg, opaques, structs=structs) for arg in _split_args(args_text))
        except ValueError:
            unmodelled.append(stmt)
            return False
        if op in internal_names:
            # ``c = a.add(b)`` is ``add(a, b)``: a library method is its
            # receiver's first argument. When the receiver is itself a call,
            # ``sqrt(a).sub(b)`` passes that call's value, not the bare name.
            head = (parse_expression(receiver + recvargs) if recvargs
                    else ("id", receiver))
            call = _Call("", op, (head,) + args, condition, assign_to,
                         assign_fallback=_opaque_assignment(
                             assign_to, opaques,
                             (local_types or {}).get(assign_to, "")))
        else:
            call = _Call(receiver, op, args, condition, assign_to,
                         assign_fallback=_opaque_assignment(
                             assign_to, opaques,
                             (local_types or {}).get(assign_to, "")))
        calls.append(call)
        ordered.append(call)
        return True
    # The dotted form runs first: ``a(b).c(d)`` would otherwise match here.
    m = _INTERNAL_CALL_ASSIGN_RE.match(stmt)
    if m and not _balanced_parens(m.group(3)):
        # ``x = sqrt(a.mul(b)).sub(1)`` is an assignment whose right side is a
        # call chain, not ``x = sqrt(...)`` with a stray ``)``. Without this the
        # greedy argument group swallowed the chain and the statement was
        # refused; the expression parser handles it exactly.
        m = None
    if (m and m.group(2) not in internal_names
            and m.group(2) not in (bare_call_names or frozenset())):
        if m.group(2) in (structs or {}):
            # A whole-struct value is a declared gap: a flat slot and a field
            # path would disagree about what ``s.f`` reads, and an assignment
            # effect always writes state, never the call frame.
            unmodelled.append(f"{stmt}  [whole-struct value is not modelled]")
            return False
        if _is_cast_name(m.group(2)):
            # ``reserve0 = uint112(balance0)`` is a type conversion, a value.
            m = None
        else:
            # A bare ``x = f(a)`` is an internal call. A name the tree does not
            # resolve is not one: modelling it as a call invented a target, so
            # an ambiguous library helper read clean instead of as a gap.
            unmodelled.append(
                f"{stmt}  [bare call to a function the tree does not resolve]")
            return False
    if m:
        assign_to, op, args_text = m.groups()
        try:
            args = tuple(_parse_arg(arg, opaques, structs=structs) for arg in _split_args(args_text))
        except ValueError:
            unmodelled.append(stmt)
            return False
        call = _Call("", op, args, condition, assign_to)
        calls.append(call)
        ordered.append(call)
        return True
    m = _PUSH_RE.match(stmt) or _PUSH_MEMBER_RE.match(stmt)
    if m:
        base = m.group("base")
        value_text = m.group("value")
        struct_value = _struct_value(value_text, structs)
        if struct_value is not None:
            value = struct_value
        else:
            try:
                value = _parse_arg(_first_arg(value_text), opaques, structs=structs)
            except ValueError:
                unmodelled.append(stmt)
                return False
        groups = m.groupdict()
        index = index2 = None
        try:
            if groups.get("index"):
                index = parse_expression(groups["index"])
            if groups.get("index2"):
                index2 = parse_expression(groups["index2"])
        except ValueError:
            unmodelled.append(stmt)
            return False
        effect = _Effect("push", base, index, value, condition, index2=index2)
        effects.append(effect)
        ordered.append(effect)
        return True
    m = _POP_RE.match(stmt)
    if m:
        try:
            index = (parse_expression(m.group("index"))
                     if m.group("index") else None)
            index2 = (parse_expression(m.group("index2"))
                      if m.group("index2") else None)
        except ValueError:
            unmodelled.append(stmt)
            return False
        effect = _Effect("pop", m.group("base"), index, ("num", 0),
                         condition, index2=index2)
        effects.append(effect)
        ordered.append(effect)
        return True
    m = _THIS_CALL_RE.match(stmt)
    if m:
        # ``this.f(x)`` -- the contract calling its own function externally. The
        # receiver is kept so the executor runs it with ``msg.sender == this``.
        try:
            args = tuple(_parse_arg(arg, opaques, structs=structs)
                         for arg in _split_args(m.group("args")))
        except ValueError:
            unmodelled.append(stmt)
            return False
        call = _Call("this", m.group("name"), args, condition)
        calls.append(call)
        ordered.append(call)
        return True
    parts = _split_call(stmt)
    if parts and "=" not in parts[0]:
        receiver, op, opts, args_text = parts
        if receiver in _IGNORED_CALL_RECEIVERS:
            unmodelled.append(stmt)
            return False
        # A path receiver (``slots[i].target``) is resolved through the declared
        # types later, so the text is kept as it stands. An element of a *typed*
        # array local (``assets[i].f()``) names its element's contract, so the
        # receiver is that type and the callee is a resolvable edge.
        typed, typed_expr = _receiver_parts(receiver, local_types)
        if typed and typed != receiver:
            receiver, receiver_expr = typed, typed_expr
        else:
            receiver_expr = None
        try:
            args = tuple(_parse_arg(arg, opaques, structs=structs) for arg in _split_args(args_text))
            value = _call_value(opts)
        except ValueError:
            unmodelled.append(stmt)
            return False
        call = _Call(receiver, op, args, condition, value=value,
                     receiver_expr=receiver_expr)
        calls.append(call)
        ordered.append(call)
        return True
    m = _DELETE_RE.match(stmt)
    if m:
        try:
            index = (parse_expression(m.group("index"))
                     if m.group("index") else None)
            index2 = (parse_expression(m.group("index2"))
                      if m.group("index2") else None)
            index3 = (parse_expression(m.group("index3"))
                      if m.group("index3") else None)
        except ValueError:
            unmodelled.append(stmt)
            return False
        effect = _Effect("assign", m.group("base"), index, ("num", 0),
                         condition, member=m.group("member") or "",
                         index2=index2, index3=index3)
        effects.append(effect)
        ordered.append(effect)
        return True
    m = _UNARY_RE.match(stmt)
    if m:
        target = m.group(2) or m.group(3)
        op = m.group(1) or m.group(4)
        kind = "add" if op == "++" else "sub"
        effect = _Effect(kind, target, None, ("num", 1), condition,
                         wrapping=wrapping)
        effects.append(effect)
        ordered.append(effect)
        return True
    m = _CALL_ASSIGN_LVALUE_RE.match(stmt)
    if m and m.group("args").lstrip().startswith("{"):
        # ``x = T({a: 1})`` is a struct literal in the value position, not a
        # call into an lvalue. The qualified spelling ``I.T({...})`` matched
        # here and its named block was read as call arguments, so every
        # interface-qualified struct write was unmodelled while the bare
        # spelling was modelled.
        return _parse_assignment(
            stmt, condition, effects, ordered, unmodelled, opaques=opaques,
            state_names=state_names, wrapping=wrapping, structs=structs,
            internal_names=internal_names)
    if m:
        base = m.group("base")
        index_text = m.group("index")
        index2_text = m.group("index2")
        member = m.group("member")
        receiver = m.group("receiver")
        op = m.group("op")
        args_text = m.group("args")
        if receiver in _IGNORED_CALL_RECEIVERS:
            unmodelled.append(stmt)
            return False
        try:
            args = tuple(_parse_arg(arg, opaques, structs=structs) for arg in _split_args(args_text))
            index = parse_expression(index_text) if index_text else None
            index2 = parse_expression(index2_text) if index2_text else None
        except ValueError:
            unmodelled.append(stmt)
            return False
        call = _Call(receiver, op, args, condition,
                     assign_lvalue=(base, index, index2, member or ""),
                     assign_fallback=_lvalue_fallback(
                         base, member or "", op, opaques, internal_names))
        calls.append(call)
        ordered.append(call)
        return True
    bare_names = bare_call_names if bare_call_names is not None else internal_names
    if bare_names:
        bare = _BARE_INTERNAL_CALL_RE.match(stmt)
        if bare is not None and bare.group(1) in bare_names:
            args_text = positional_named_args(
                bare.group(2), _callee_params(bare_names, bare.group(1)))
            if args_text is None:
                unmodelled.append(
                    f"{stmt}  [named arguments: the callee's parameter names "
                    f"are unknown, so the argument order cannot be derived]")
                return False
            try:
                args = tuple(_parse_arg(arg, opaques, structs=structs)
                             for arg in _split_args(args_text))
            except ValueError:
                unmodelled.append(stmt)
                return False
            call = _Call("", bare.group(1), args, condition)
            calls.append(call)
            ordered.append(call)
            return True
    if _parse_assignment(
            stmt, condition, effects, ordered, unmodelled, opaques=opaques,
            state_names=state_names, wrapping=wrapping, structs=structs,
            internal_names=internal_names):
        return True
    try:
        node = parse_expression(stmt)
    except ValueError:
        node = None
    if node is not None and not _has_side_effect(node):
        # ``owner_;`` evaluates an expression and discards it: a no-op, not a
        # gap. A call or an assignment never reaches here.
        return True
    unmodelled.append(stmt)
    return False


_EFFECT_KINDS = frozenset({
    "call", "mcall", "delegate", "transfer", "send", "selfdestruct",
    "create", "create2", "new", "assign", "add", "sub", "mul", "div", "mod",
})


def _has_side_effect(node: tuple) -> bool:
    """Whether a discarded expression can change state or move value."""
    if not isinstance(node, tuple) or not node:
        return False
    if node[0] in _EFFECT_KINDS:
        return True
    return any(_has_side_effect(part) for part in node[1:] if isinstance(part, tuple))


def _opaque_domain(typ: str) -> list[Any]:
    """The bounded domain for a value opaque, clamped to its declared type.

    A 256-bit value is probed at a small set -- 0, 1 and a large number --
    not swept across a range: the model does arithmetic on Python integers
    without 256-bit wrapping, so probing the maximum uint256 would report a
    state the EVM cannot reach. A narrow type must not be explored at a
    value it cannot hold, or the search reports an impossible state as a
    violation.
    """
    head = typ.split()[0] if typ.split() else ""
    if head.startswith("address"):
        return list(ADDRESS_DOMAIN)
    if head.startswith("bool"):
        return [0, 1]
    match = re.fullmatch(r"(u?)int(\d*)", head)
    if match:
        width = int(match.group(2) or 256)
        if width < 256:
            if match.group(1):
                return [0, 1, 2 ** width - 1]
            return [-2 ** (width - 1), 0, 2 ** (width - 1) - 1]
    if head in ("bytes", "string") or re.fullmatch(r"bytes\d+", head):
        # A callee's return data is unknown: the model explores an empty return
        # and a full 32-byte word, so ``data.length`` guards are both reachable.
        return [b"", bytes(32)]
    return [0, 1, 10 ** 18]


def _opaque_struct(name: str, fields, opaques: dict[str, tuple]) -> tuple:
    """A bounded input per field of a struct whose type is declared locally."""
    entries = []
    for field_name, field_type in fields:
        key = f"__opaque_value_{name}_{field_name}"
        while key in opaques:
            key += "_"
        opaques[key] = tuple(_opaque_domain(field_type))
        entries.append((field_name, ("opaque", key)))
    return ("struct", tuple(entries))


# A whole expression that *is* one ``abi.decode`` call. The scanner above
# needs a search pattern; this one must not shadow it (a second binding of the
# same name made ``_opaque_abi_decode`` match nothing and refused every
# ``_safeTransfer``-shaped helper).
_ABI_DECODE_WHOLE_RE = re.compile(r"^abi\.decode\s*\((.*)\)\s*$", re.S)


def _decode_type_name(text: str) -> Optional[str]:
    """The struct type named by ``abi.decode(data, (Type))``, if it is one."""
    m = _ABI_DECODE_WHOLE_RE.match(text.strip())
    if m is None:
        return None
    parts = _split_args(m.group(1))
    if len(parts) != 2:
        return None
    typ = parts[1].strip()
    if typ.startswith("(") and typ.endswith(")"):
        typ = typ[1:-1].strip()
    return re.sub(r"\s+", "", typ) or None


def _decode_struct_value(type_name: str, structs, opaques: dict[str, tuple],
                         tag: str, seen: tuple[str, ...] = ()) -> Optional[tuple]:
    """``abi.decode`` of a declared struct: every field is an actor input.

    The decoded bytes are calldata the caller chose, so no field can be assumed.
    Each leaf becomes a bounded input and the struct is rebuilt with its own
    layout, which keeps ``relayData.recipient`` and a nested
    ``jit.relayData`` readable. A field the model cannot lay out (an array, an
    unknown type) refuses the whole decode rather than guess a shape.
    """
    fields = (structs or {}).get(type_name)
    if not fields or type_name in seen:
        return None
    entries = []
    for field_name, field_type in fields:
        base = re.sub(r"\b(?:memory|storage|calldata)\b", "", field_type).strip()
        if base.endswith("]") or base.startswith("mapping"):
            return None
        if base in (structs or {}):
            nested = _decode_struct_value(base, structs, opaques,
                                          f"{tag}_{field_name}",
                                          seen + (type_name,))
            if nested is None:
                return None
            entries.append((field_name, nested))
            continue
        key = f"__opaque_value_{tag}_{field_name}"
        while key in opaques:
            key += "_"
        opaques[key] = tuple(_opaque_domain(field_type))
        entries.append((field_name, ("opaque", key)))
    return ("struct", tuple(entries))


def _opaque_assignment(name: str, opaques: Optional[dict[str, tuple]],
                       typ: str = "") -> Optional[tuple]:
    """A bounded input for an unlinked getter's assignment target."""
    if opaques is None:
        return None
    key = f"__opaque_value_{name}"
    while key in opaques:
        key += "_"
    opaques[key] = tuple(_opaque_domain(typ))
    return ("opaque", key)


def _lvalue_fallback(base: str, member: str, op: str,
                     opaques: Optional[dict[str, tuple]],
                     internal_names: frozenset[str]) -> Optional[tuple]:
    """A bounded input for ``base[i].member = recv.op(...)`` when ``op`` is unlinked.

    ``swap.amountOut = router.exactInputSingle(...)`` has no callee the model can
    read, so the field is set from a declared input the certifier explores -- the
    same over-approximation a plain ``uint x = extcall(...)`` uses, never a silent
    zero that would make a downstream ``require(field >= min)`` wrongly
    unreachable. A link (an in-tree callee) resolves the call exactly and never
    uses the fallback; an internal helper is left to its own resolution, so a gap
    stays a gap.
    """
    if opaques is None or op in internal_names:
        return None
    key = f"__opaque_lvalue_{base}_{member}"
    while key in opaques:
        key += "_"
    opaques[key] = tuple(_opaque_domain(""))
    return ("opaque", key)


def _opaque_value(node: tuple, name: str, typ: str,
                  opaques: Optional[dict[str, tuple]],
                  internal_names: frozenset[str]) -> tuple:
    """An external getter's return is a bounded input, not an assumed value.

    ``uint256 x = vault.convertToShares(y)`` has no callee in the model. A
    protocol may still resolve it; when nothing does, the value becomes a
    declared input the certifier explores -- the same over-approximation a
    branch on an external call already uses. The call's state effects stay
    unmodelled and are never invented.
    """
    if opaques is None or node[0] != "mcall" or node[2] in internal_names:
        return node
    key = f"__opaque_value_{name}"
    while key in opaques:
        key += "_"
    opaques[key] = tuple(_opaque_domain(typ))
    return ("fallback", node, ("opaque", key))


def _mentions_foreign_code(node: tuple) -> bool:
    """True when an expression needs bytecode of an address the model lacks.

    ``to.code.length`` and ``Type.fn.selector`` both read a foreign contract:
    the model cannot know whether an address holds code or which selector it
    returns, and guessing either would decide a guard that is really unknown.
    """
    if node[0] == "member":
        if node[2] == "selector":
            return True
        if (node[2] == "length" and node[1][0] == "member"
                and node[1][2] == "code"):
            return True
        return _mentions_foreign_code(node[1])
    for child in node[1:]:
        if isinstance(child, tuple) and child and isinstance(child[0], str):
            if _mentions_foreign_code(child):
                return True
        elif isinstance(child, (tuple, list)):
            for item in child:
                if isinstance(item, tuple) and item and isinstance(item[0], str):
                    if _mentions_foreign_code(item):
                        return True
    return False


def _opaque_foreign(node: tuple, opaques: Optional[dict[str, tuple]]) -> tuple:
    """Make a foreign-code probe a declared input, so both outcomes are explored."""
    if opaques is None or not _mentions_foreign_code(node):
        return node
    key = "__opaque_foreign_guard"
    while key in opaques:
        key += "_"
    opaques[key] = (0, 1)
    return ("opaque", key)


def _lower_solvency_node(node, predicates: dict[str, tuple[str, str]],
                         opaques: dict[str, tuple]):
    """Replace a call to a solvency predicate with a declared input."""
    if isinstance(node, tuple):
        if node[:1] == ("call",) and len(node) > 1 and node[1] in predicates:
            key = f"__solvency_{node[1]}"
            opaques.setdefault(key, (0, 1))
            return ("opaque", key)
        return tuple(_lower_solvency_node(part, predicates, opaques)
                     for part in node)
    if isinstance(node, list):
        return [_lower_solvency_node(part, predicates, opaques) for part in node]
    return node


def _lower_solvency_steps(effects, ordered, predicates, opaques):
    """A mid-body ``require(predicate())`` is a step condition, not a guard."""
    def lower(step):
        changed: dict[str, object] = {}
        for slot in ("value", "condition", "index", "index2", "index3"):
            piece = getattr(step, slot, None)
            if piece is None:
                continue
            new = _lower_solvency_node(piece, predicates, opaques)
            if new is not piece:
                changed[slot] = new
        return replace(step, **changed) if changed else step

    return (tuple(lower(step) for step in effects),
            tuple(lower(step) for step in ordered))


def _lower_solvency_guards(guards: list, guard_text: list[str],
                           predicates: dict[str, tuple[str, str]],
                           opaques: dict[str, tuple]) -> tuple[list, list[str]]:
    """A guard on a solvency predicate is a precondition, both ways explored.

    ``require(_isNotExternallyLiquidated())`` compares a recorded reserve with a
    live token balance. Its value cannot be computed (it is a call out), but the
    claim it makes is derivable, so the branch becomes a declared input with the
    domain ``{0, 1}`` and the search explores both outcomes. The alternative --
    refusing the operation -- made every solvency-guarded payout a gap, which is
    the one class this rule exists to reach.
    """
    lowered = [_lower_solvency_node(guard, predicates, opaques)
               for guard in guards]
    text = list(guard_text)
    for index, line in enumerate(text):
        for name in predicates:
            if f"{name}()" in line:
                text[index] = (f"{line} [the predicate {name}() reads a live "
                               "balance; both outcomes are explored]")
                break
    return lowered, text


def _opaque_condition(node: tuple, opaques: Optional[dict[str, tuple]]) -> tuple:
    """Replace an external call inside a condition with a bounded input.

    A branch on ``vault.maxRedeem(pair)`` cannot be evaluated without the callee,
    but it can be *modelled*: the call's outcome becomes a declared input with a
    small domain, so the certifier explores both branches instead of refusing the
    whole function. This is a bounded over-approximation, not a proof.
    """
    if opaques is None:
        return node
    if _mentions_foreign_code(node):
        return _opaque_foreign(node, opaques)
    kind = node[0]
    if kind == "mcall":
        receiver = node[1][1] if node[1][0] == "id" else "call"
        key = f"__opaque_{receiver}_{node[2]}"
        opaques.setdefault(key, (0, 1, 10 ** 18))
        return ("opaque", key)
    if kind == "bin":
        return (kind, node[1], _opaque_condition(node[2], opaques),
                _opaque_condition(node[3], opaques))
    if kind in ("not", "neg"):
        return (kind, _opaque_condition(node[1], opaques))
    if kind == "ternary":
        return (kind, _opaque_condition(node[1], opaques),
                _opaque_condition(node[2], opaques),
                _opaque_condition(node[3], opaques))
    if kind in ("index", "member"):
        return (kind, _opaque_condition(node[1], opaques),
                _opaque_condition(node[2], opaques))
    if kind == "call":
        return (kind, node[1], tuple(_opaque_condition(a, opaques) for a in node[2]))
    return node


_PLACEHOLDER_ONLY_RE = re.compile(r"^\{?\s*_\s*;?\s*\}?$")


def _else_condition(condition: Optional[tuple], cond: tuple) -> tuple:
    """The condition under which an ``else`` branch runs.

    ``condition`` is the enclosing branch. The else runs when that branch holds
    *and* its own condition is false; negating ``condition && cond`` would run
    the else on a path where the enclosing ``if`` was false, which Solidity
    never reaches.
    """
    return ("not", cond) if condition is None else (
        "bin", "&&", condition, ("not", cond))


def _is_placeholder_block(text: str) -> bool:
    """True when a branch is only the modifier's ``_`` function placeholder."""
    return bool(_PLACEHOLDER_ONLY_RE.match(text.strip()))


_INDEX_INC_RE = re.compile(
    r"\[(\+\+|--)?\s*([A-Za-z_]\w*)\s*(\+\+|--)?\]")


def _expand_index_increments(stmt: str) -> list[str]:
    """``a[++i] = v`` is ``i += 1; a[i] = v``; ``a[i++] = v`` is the reverse.

    The increment is a state change in its own right, so the key it produces
    depends on it. Reading the bracket as an expression refused the whole
    statement (``_positions[++_nonce] = StakingPosition(...)``), which left a
    real write unmodelled. The rewrite is exact for both spellings.
    """
    m = _INDEX_INC_RE.search(stmt)
    if m is None or not (m.group(1) or m.group(3)):
        return [stmt]
    name = m.group(2)
    op = "+=" if (m.group(1) or m.group(3)) == "++" else "-="
    replaced = stmt[:m.start()] + f"[{name}]" + stmt[m.end():]
    step = f"{name} {op} 1"
    if m.group(1):
        return [step, replaced]
    # ``a[i++] = i`` reads the *new* ``i`` on the right, which this rewrite
    # cannot order exactly; leave it a gap rather than guess.
    if re.search(rf"\b{re.escape(name)}\b", stmt[m.end():]):
        return [stmt]
    return [replaced, step]


_ARG_ASSIGN_RE = re.compile(
    r"\(([A-Za-z_]\w*(?:\[[^\[\]]+\])*)\s*=(?![=>])\s*([^();]+)\)")


def _expand_argument_assignment(stmt: str) -> list[str]:
    """``f((x = a - b) > 0)`` is ``x = a - b; f(x > 0)``.

    A side effect inside an argument is evaluated before the call, so hoisting
    it is exact. The value must have no call or semicolon of its own, or the
    hoist could reorder a second side effect; such a statement stays a gap.
    """
    m = _ARG_ASSIGN_RE.search(stmt)
    if m is None:
        return [stmt]
    # A guard's assignment is part of the guard: hoisting it would weaken
    # ``require((x = f()) > 0)`` into an unconditional write plus ``require(x > 0)``,
    # and the guard text the certifier reads would be lost. Guards are modelled
    # by their own path.
    callee = re.search(r"([A-Za-z_]\w*)\s*\(\s*$", stmt[:m.start()])
    if callee and callee.group(1) in ("require", "assert", "revert"):
        return [stmt]
    name, value = m.group(1), m.group(2).strip()
    if not value:
        return [stmt]
    replaced = stmt[:m.start()] + f"({name})" + stmt[m.end():]
    return [f"{name} = {value}", replaced]


def _expand_statement(stmt: str) -> list[str]:
    """Every exact rewrite, to a fixpoint: a statement may carry more than one
    hoistable side effect."""
    out: list[str] = []
    for piece in _expand_index_increments(stmt):
        current = [piece]
        for _ in range(4):
            nxt: list[str] = []
            for text in current:
                nxt.extend(_expand_argument_assignment(text))
            if len(nxt) == len(current):
                break
            current = nxt
        out.extend(current)
    return out


_NEW_DEPLOY_RE = re.compile(r"\bnew\s+([A-Za-z_]\w*)\s*\(")


def _replace_new_deployments(text: str) -> str:
    """Rewrite a ``new T(...)`` deployment to the string literal ``"T#2"``.

    A contract the source deploys at run time (the DAO's ``new DAO(...)`` inside
    ``DAO_Creator.createDAO``) is a *fresh instance* of ``T``. The model has no
    deployment, so it names the child with a second-instance marker the
    composition registers; a call on the result then runs the child's code
    instead of being silently dropped -- which left the local at 0 and fired a
    caller's ``if (address(x) == 0) throw``, a false clean. Only a capitalised
    type is a contract: ``new bytes(n)``/``new uint[](n)`` are values, left as
    written. An unbalanced call is left untouched, never half-rewritten.
    """
    if "new " not in text:
        return text
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        m = _NEW_DEPLOY_RE.search(text, i)
        if m is None:
            out.append(text[i:])
            break
        name = m.group(1)
        if not name[:1].isupper():
            # ``new bytes(...)`` / a primitive: not a deployment.
            out.append(text[i:m.end()])
            i = m.end()
            continue
        open_idx = m.end() - 1
        depth, j = 0, open_idx
        while j < n:
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth != 0:
            out.append(text[i:])
            break
        out.append(text[i:m.start()])
        out.append(f'"{name}#2"')
        i = j + 1
    return "".join(out)


def _parse_block(text: str, condition: Optional[tuple],
                 guards: list[tuple], guard_text: list[str],
                 effects: list[_Effect], calls: list[_Call],
                 ordered: list[_Effect | _Call], unmodelled: list[str],
                 *, allow_guards: bool = True, allow_locals: bool = False,
                 opaques: Optional[dict[str, tuple]] = None,
                 structs: Optional[dict] = None,
                 local_types: Optional[dict[str, str]] = None,
                 aliases: Optional[dict[str, str]] = None,
                 state_names: Optional[frozenset] = None,
                 internal_names: frozenset[str] = frozenset(),
                 bare_call_names: Optional[frozenset[str]] = None,
                 wrapping: Optional[bool] = None) -> bool:
    """Parse a block; return whether any statement in it can move state."""
    wrote = False
    bare_names = bare_call_names if bare_call_names is not None else internal_names
    for item in _parse_statements(text):
        if item[0] == "simple":
            stmt = item[1]
            if aliases:
                decl = _LOCAL_DECL_RE.match(stmt)
                if decl is not None:
                    # A redeclaration (a loop body re-run per unrolled iteration)
                    # resets the name's alias; substituting the stale one would
                    # corrupt the declaration itself (``cToken`` -> ``cTokens[0]``).
                    aliases.pop(decl.group("name"), None)
                for alias, target in aliases.items():
                    stmt = re.sub(_alias_pattern(alias), target, stmt)
            for piece in _expand_statement(stmt):
                if _parse_simple(piece, condition, guards, guard_text, effects,
                                 calls, ordered, unmodelled,
                                 allow_guard=allow_guards and not wrote,
                                 allow_locals=allow_locals,
                                 opaques=opaques,
                                 structs=structs, local_types=local_types, aliases=aliases, state_names=state_names,
                                 internal_names=internal_names, bare_call_names=bare_names,
                                 wrapping=wrapping):
                    wrote = True
            continue
        if item[0] == "unchecked":
            if _parse_block(item[1], condition, guards, guard_text, effects,
                            calls, ordered, unmodelled, allow_guards=False,
                            allow_locals=allow_locals, opaques=opaques,
                            structs=structs, local_types=local_types,
                            aliases=aliases, state_names=state_names,
                            internal_names=internal_names, bare_call_names=bare_names,
                            wrapping=True):
                wrote = True
            continue
        if item[0] == "try":
            if _parse_try(item, condition, guards, guard_text, effects, calls,
                          ordered, unmodelled, allow_locals=allow_locals,
                          opaques=opaques, structs=structs,
                          local_types=local_types, aliases=aliases,
                          state_names=state_names,
                          internal_names=internal_names,
                          bare_call_names=bare_names, wrapping=wrapping):
                wrote = True
            continue
        _kind, cond_text, then, otherwise = item
        if aliases:
            for alias, target in aliases.items():
                cond_text = re.sub(_alias_pattern(alias), target, cond_text)
        if allow_guards and not otherwise and _is_placeholder_block(then):
            # A modifier written as ``if (cond) _;`` guards the function: the
            # placeholder is the function body, so it runs only when ``cond``
            # holds. Register it as a precondition; parsing ``_`` as a dead
            # branch would silently drop the guard and make every ``if (...) _;``
            # modifier bypassable.
            try:
                cond = parse_expression(cond_text)
            except ValueError:
                unmodelled.append(f"if ({cond_text}) _")
                continue
            cond = _opaque_condition(cond, opaques)
            combined = cond if condition is None else ("bin", "&&", condition, cond)
            guards.append(combined)
            guard_text.append(f"if ({cond_text.strip()}) _")
            continue
        reverted_call = _revert_on_failed_call(cond_text, then, otherwise,
                                               condition)
        if reverted_call is not None:
            calls.append(reverted_call)
            ordered.append(reverted_call)
            wrote = True
            continue
        if (allow_guards and not wrote and not otherwise
                and _REVERTS_ONLY_RE.match(" ".join(then.split()))):
            # ``if (cond) throw;`` before any effect is a *precondition*: the
            # operation proceeds only when ``cond`` is false, so it is a guard
            # and not a branch. Recording it as a branch left ``guards`` empty,
            # and a guard the planner cannot read is a guard it cannot chain
            # against -- the DAO's ``onlyTokenholders`` (``balanceOf(msg.sender)
            # == 0``) came out as a declared input, so ``newProposal`` refused at
            # step 0 with no way back to the deposit that would satisfy it.
            try:
                cond = parse_expression(cond_text)
            except ValueError:
                cond = None
            if cond is not None:
                negated = _opaque_condition(("not", cond), opaques)
                combined = (negated if condition is None
                            else ("bin", "&&", condition, negated))
                guards.append(combined)
                guard_text.append(f"if ({cond_text.strip()}) revert")
                continue
        tested_call = (_call_in_condition(cond_text, condition,
                                          assign_to=_cond_call_key(cond_text),
                                          internal_names=bare_names)
                       if opaques is not None else None)
        if tested_call is not None:
            # ``if (x.call(...)) { body }``: the call executes, and the body runs
            # only when it succeeds. The branch reads the call's *actual* return
            # (so a reentry's success gates the body); an unmodelled callee falls
            # back to the declared opaque, keeping both branches reachable.
            calls.append(tested_call)
            ordered.append(tested_call)
            if tested_call.assign_fallback is not None:
                opaques.setdefault(tested_call.assign_fallback[1],
                                   (0, 1, 10 ** 18))
            branch = ("id", tested_call.assign_to)
            combined = (branch if condition is None
                        else ("bin", "&&", condition, branch))
            if _parse_block(then, combined, guards, guard_text, effects, calls,
                            ordered, unmodelled, allow_guards=False,
                            allow_locals=allow_locals, opaques=opaques,
                            structs=structs, local_types=local_types,
                            aliases=aliases, state_names=state_names,
                            internal_names=internal_names, bare_call_names=bare_names,
                            wrapping=wrapping):
                wrote = True
            if otherwise and _parse_block(
                    otherwise, _else_condition(condition, branch), guards, guard_text, effects,
                    calls, ordered, unmodelled, allow_guards=False,
                    allow_locals=allow_locals, opaques=opaques, structs=structs,
                    local_types=local_types, aliases=aliases,
                    state_names=state_names, internal_names=internal_names,
                    bare_call_names=bare_names, wrapping=wrapping):
                wrote = True
            continue
        try:
            cond = parse_expression(cond_text)
        except ValueError:
            unmodelled.append(f"if ({cond_text})")
            continue
        cond = _opaque_condition(cond, opaques)
        combined = cond if condition is None else ("bin", "&&", condition, cond)
        if _parse_block(then, combined, guards, guard_text, effects, calls,
                        ordered, unmodelled, allow_guards=False,
                        allow_locals=allow_locals, opaques=opaques,
                        structs=structs, local_types=local_types, aliases=aliases, state_names=state_names, internal_names=internal_names, bare_call_names=bare_names, wrapping=wrapping):
            wrote = True
        if otherwise and _parse_block(otherwise, _else_condition(condition, cond), guards, guard_text,
                                      effects, calls, ordered, unmodelled,
                                      allow_guards=False, allow_locals=allow_locals,
                                      opaques=opaques, structs=structs, local_types=local_types, aliases=aliases, state_names=state_names, internal_names=internal_names, bare_call_names=bare_names, wrapping=wrapping):
            wrote = True
    return wrote


def _parse_try(item: tuple, condition: Optional[tuple],
               guards: list[tuple], guard_text: list[str],
               effects: list[_Effect], calls: list[_Call],
               ordered: list[_Effect | _Call], unmodelled: list[str],
               *, allow_locals: bool = False,
               opaques: Optional[dict[str, tuple]] = None,
               structs: Optional[dict] = None,
               local_types: Optional[dict[str, str]] = None,
               aliases: Optional[dict[str, str]] = None,
               state_names: Optional[frozenset] = None,
               internal_names: frozenset[str] = frozenset(),
               bare_call_names: Optional[frozenset[str]] = None,
               wrapping: Optional[bool] = None) -> bool:
    """Lower ``try call { ok } catch { fail }`` as a branch on the call outcome.

    The call's success is a bounded input: the try body runs under
    ``outcome == 1`` and every catch body under ``outcome == 0``. Both are
    explored, so a violation reachable only through one branch is still found;
    this is an over-approximation recorded in ``opaques``, never a proof.
    """
    call_text, try_body, catch_bodies = item[1], item[2], item[3]
    catch_params = item[4] if len(item) > 4 else [""] * len(catch_bodies)
    # ``try X() returns (T v) { ... }``: the return binding is an opaque input
    # (the call's return value is not modelled) and the call is parsed without
    # the clause -- a ``returns`` clause never changes which call runs.
    returns_match = re.search(r"\breturns\s*\(([^)]*)\)", call_text)
    if returns_match:
        if opaques is not None:
            for binding in returns_match.group(1).split(","):
                name_m = re.search(r"([A-Za-z_]\w*)\s*$", binding.strip())
                if name_m:
                    opaques.setdefault(name_m.group(1), (0, 1, 10 ** 18))
        call_text = call_text[:returns_match.start()].strip()
    if opaques is None:
        unmodelled.append(f"try {call_text}")
        return False
    wrote = _parse_simple(call_text, condition, guards, guard_text, effects,
                          calls, ordered, unmodelled, allow_guard=False,
                          allow_locals=allow_locals, opaques=opaques,
                          structs=structs, local_types=local_types,
                          aliases=aliases, state_names=state_names,
                          internal_names=internal_names,
                          bare_call_names=bare_call_names, wrapping=wrapping)
    key = "__opaque_try_"
    while key in opaques:
        key += "_"
    opaques[key] = (0, 1)
    success = ("opaque", key)
    combined = success if condition is None else ("bin", "&&", condition, success)
    # The catch runs when the enclosing branch holds *and* the call failed.
    # Negating ``combined`` would run the handler on a path where the
    # enclosing ``if`` was false, which Solidity never reaches.
    failed = ("not", success) if condition is None else (
        "bin", "&&", condition, ("not", success))
    if try_body and _parse_block(
            try_body, combined, guards, guard_text, effects, calls, ordered,
            unmodelled, allow_guards=False, allow_locals=allow_locals,
            opaques=opaques, structs=structs, local_types=local_types,
            aliases=aliases, state_names=state_names,
            internal_names=internal_names, bare_call_names=bare_call_names,
            wrapping=wrapping):
        wrote = True
    for index, cb in enumerate(catch_bodies):
        # ``catch (bytes memory reason)`` binds the callee's revert payload; the
        # model cannot read a foreign revert, so it is a bounded input.
        declared = catch_params[index].strip()
        # ``catch Error(string memory err)`` / ``catch Panic(uint256 code)`` bind
        # the payload *inside* the named error's parentheses; the inner clause is
        # ``(string memory err)``. Extracting it is what binds ``err`` -- without
        # it every ``catch Error(...)`` body that reads its reason (Euler's
        # ``revert(abi.encodePacked(..., err))``) was an unknown identifier.
        named = re.fullmatch(r"(?:Error|Panic)\s*\((.*)\)", declared, re.S)
        if named is not None:
            declared = named.group(1)
        if declared.startswith("(") and declared.endswith(")"):
            declared = declared[1:-1]
        for part in _split_args(declared):
            name = _param_name(part)
            if not name or not re.fullmatch(r"[A-Za-z_]\w*", name):
                continue
            key = f"__opaque_catch_{name}"
            while key in opaques:
                key += "_"
            typ = part.strip().rsplit(None, 1)[0] if len(part.strip().split()) > 1 else ""
            opaques[key] = tuple(_opaque_domain(typ))
            value: tuple = ("opaque", key)
            if typ.startswith("bytes"):
                # ``reason.length`` is read by every bubbled revert; the payload
                # is a foreign value, so its length is its own bounded input.
                length_key = f"{key}_length"
                while length_key in opaques:
                    length_key += "_"
                opaques[length_key] = (0, 1, 32)
                value = ("struct", (("length", ("opaque", length_key)),))
            if local_types is not None:
                local_types.setdefault(name, typ)
            effect = _Effect("assign", name, None, value, failed, local=True)
            effects.append(effect)
            ordered.append(effect)
        if cb and _parse_block(
                cb, failed, guards, guard_text, effects, calls,
                ordered, unmodelled, allow_guards=False,
                allow_locals=allow_locals, opaques=opaques, structs=structs,
                local_types=local_types, aliases=aliases,
                state_names=state_names, internal_names=internal_names,
                bare_call_names=bare_call_names, wrapping=wrapping):
            wrote = True
    return wrote


_LOOP_RE = re.compile(r"(for|while)\s*\(([^)]*)\)\s*\{([^{}]*)\}", re.S)
#: ``for (uint256 i = 0; ...)`` and the ``for (uint256 i; ...)`` form, whose
#: counter starts at zero -- every gas-conscious batch loop is written the
#: second way, and requiring ``=`` refused the whole loop.
_LOOP_VAR_RE = re.compile(
    r"for\s*\(\s*(?:uint\d*|int\d*|var)?\s*([A-Za-z_]\w*)\s*(?:=|;)")
_WHILE_VAR_RE = re.compile(r"while\s*\(\s*([A-Za-z_]\w*)\s*<")
_REVERTS_ONLY_RE = re.compile(r"^(?:revert\s*(?:\([^;]*\))?|throw)\s*;?$")


def _call_in_condition(cond_text: str,
                       condition: Optional[tuple],
                       assign_to: str = "",
                       internal_names: frozenset[str] = frozenset()
                       ) -> Optional[_Call]:
    """The call a bare ``if (<call>)`` condition makes, if the condition is one."""
    text = cond_text.strip()
    if text.startswith("!"):
        return None
    lowered = _lower_legacy(text)
    parts = _split_call(lowered)
    if parts is None:
        # ``if (callNoReturn(target, value, data))``: a bare internal helper
        # whose return gates the branch. Without this the call is a condition
        # expression the model cannot evaluate, so the whole path is refused --
        # and the ether it moves disappears.
        bare = _BARE_INTERNAL_CALL_RE.match(lowered)
        if bare is None or bare.group(1) not in internal_names:
            return None
        receiver, op, opts, args_text = "", bare.group(1), None, bare.group(2)
    else:
        receiver, op, opts, args_text = parts
        if receiver in _IGNORED_CALL_RECEIVERS:
            return None
    try:
        args = tuple(parse_expression(arg) for arg in _split_args(args_text))
        value = _call_value(opts)
    except ValueError:
        return None
    # The body runs only when the call succeeds. The branch reads the call's
    # *actual* return (bound to ``assign_to``); when the call's outcome is
    # unknown (an unmodelled callee) it falls back to the declared opaque, so
    # both branches stay reachable rather than the whole path being refused.
    fallback = ("opaque", f"__opaque_{receiver}_{op}") if assign_to else None
    return _Call(receiver, op, args, condition, assign_to=assign_to,
                 assign_fallback=fallback, value=value)


def _revert_on_failed_call(cond_text: str, then: str, otherwise: str,
                           condition: Optional[tuple]) -> Optional[_Call]:
    """``if (!x.call(...)) revert;`` is a require on the call's success.

    The pre-0.8 idiom wraps the low-level call in a condition, so the call is
    not a statement of its own. Left alone it makes the whole function
    unmodelled -- and that is the exact shape of the DAO withdrawal. Lowering it
    to a ``require_return`` call keeps the call's position in the effect order,
    which is what a re-entrancy model needs.
    """
    if otherwise.strip():
        return None
    if not _REVERTS_ONLY_RE.match(" ".join(then.split())):
        return None
    text = cond_text.strip()
    if text.startswith("!"):
        call_text = text[1:].strip()
    else:
        # ``if (x.call(...) == false) throw;`` is the same require on success.
        failed = re.fullmatch(r"(.+?)\s*==\s*false", text)
        if failed is None:
            failed = re.fullmatch(r"false\s*==\s*(.+)", text)
        if failed is None:
            return None
        call_text = failed.group(1).strip()
    parts = _split_call(_lower_legacy(call_text))
    if parts is None:
        return None
    receiver, op, opts, args_text = parts
    if receiver in _IGNORED_CALL_RECEIVERS:
        return None
    try:
        args = tuple(parse_expression(arg) for arg in _split_args(args_text))
        value = _call_value(opts)
    except ValueError:
        return None
    return _Call(receiver, op, args, condition, require_return=True, value=value)


#: The actor as a call receiver: its own code, which it may run at the call.
_ACTOR_NAMES = frozenset({"msg.sender", "__sender__", "tx.origin"})
_PAYMENT_OPS = frozenset({"call", "transfer", "send"})
_LOW_LEVEL_OPS = frozenset({"call", "transfer", "send", "delegatecall", "staticcall"})


def is_native_transfer(call: "_Call") -> bool:
    """True for ``x.transfer(amount)`` / ``x.send(amount)``: one argument, ether.

    ``token.transfer(to, amount)`` takes two arguments and is an external token
    call, not a payment.
    """
    return call.op in ("transfer", "send") and len(call.args) == 1


def is_value_only_call(call: "_Call") -> bool:
    """True for a low-level ``x.call.value(v)()`` with no calldata.

    It pays ``x`` and runs only its ether intake (receive/fallback), which the
    model treats as a native payment. A ``.call`` that carries calldata runs a
    real function and is not a payment.
    """
    return call.op == "call" and not call.args and call.value is not None


def _is_actor_receiver(call: "_Call", params: dict, actor: str) -> bool:
    """Whether this call reaches code the actor controls.

    ``msg.sender``/``tx.origin`` are the actor by construction; a payment to an
    ``address`` parameter is one when the caller passes the actor (``_pay(to)``).
    """
    if call.receiver in _ACTOR_NAMES:
        return True
    return call.op in _PAYMENT_OPS and params.get(call.receiver) == actor


def _assign_path(part: str) -> str:
    """A tuple target's whole path: ``Vars memory v, uint x`` -> ``v``/``x``.

    ``vars.balance`` keeps its path, because the model holds a struct field under
    the flat key the path names.
    """
    tokens = part.split()
    if not tokens:
        return ""
    return tokens[-1]


def _assign_name(part: str) -> str:
    """The local a tuple-declaration target binds: ``bytes memory data`` -> ``data``."""
    tokens = part.split()
    return tokens[-1] if tokens else ""


def _call_value_expr(call: "_Call", params: dict, actor: str) -> Optional[tuple]:
    """The ether a call moves.

    ``{value: x}`` is always ether. A bare ``transfer``/``send`` amount is ether
    when the call takes **one** argument: the native form is
    ``payable(x).transfer(amount)``, while ``token.transfer(to, amount)`` takes two
    and moves tokens, so debiting the contract's ether for it would be a
    fabrication. Arity, not the receiver's name, is what distinguishes them -- a
    ``transfer`` to a fixed address (``payable(owner).transfer(x)``) is a payment
    like any other, and leaving it out of the ledger hid every payout a contract
    makes with ``transfer`` instead of a low-level ``call``.
    """
    if call.value is not None:
        return call.value
    if call.op in ("transfer", "send") and len(call.args) == 1:
        return call.args[0]
    return None


def _transfer_recipient(call: "_Call", state: dict, actor: str, params: dict,
                        ctx: dict) -> Optional[str]:
    """Who the ether lands with, when the model can name them.

    ``msg.sender``/``tx.origin`` is the actor; a state variable that holds an
    address name (``owner`` -> ``"admin"``) resolves to that name. A receiver the
    model cannot name credits nobody rather than inventing a beneficiary.
    """
    receiver = str(call.receiver)
    if receiver in ("msg.sender", "tx.origin", "__sender__", "sender"):
        return actor
    try:
        value = _eval(("id", receiver), state, actor, params, ctx)
    except (ValueError, TypeError, KeyError):
        return None
    return value if isinstance(value, str) else None


def _spend_ether(call: "_Call", state: dict, actor: str, params: dict,
                 ctx: dict, recipient: Optional[str] = None) -> Optional[bool]:
    """Move the call's value out of the caller.

    ``None``: the call carries no value. ``True``: it was transferred. ``False``:
    the balance did not cover it, so the EVM does *not* transfer and the call
    fails -- ``transfer`` reverts the caller, ``call``/``send`` return false.
    That distinction is why a modern, checked-arithmetic vault is not exploitable
    by the DAO order: the second payout has nothing to pay from.
    """
    if _ETHER not in state:
        # No ledger: the contract takes no value in, so its ether is not
        # something the model can account for. The payout succeeds and no
        # balance moves -- the pre-value-flow behaviour, kept honest.
        return None
    expr = _call_value_expr(call, params, actor)
    if expr is None:
        return None
    value = _eval(expr, state, actor, params, ctx)
    if not isinstance(value, int) or value < 0:
        raise ValueError(f"call value is not an amount: {value!r}")
    balance = state.get(_ETHER, 0)
    if value > balance:
        return False
    state[_ETHER] = balance - value
    payee = recipient if recipient is not None else actor
    if value and _ETHER_FLOW in state and payee:
        # The cash is the recipient's, and the ledger says so instead of letting
        # it leave unowned. A receiver the model cannot name is not credited.
        flow = state[_ETHER_FLOW]
        flow[payee] = flow.get(payee, 0) + value
    return True


def _binds_a_contract_array(element: str, value_text: Optional[str],
                            state_names: Optional[frozenset],
                            aliases: Optional[dict[str, str]],
                            structs: Optional[dict] = None) -> bool:
    """Whether ``T[] memory x = <state>`` names an array of *contract* references.

    The elements of a reference array are only ever used as call receivers, and
    the receiver's declared *type* is what names the code that runs, so binding
    the array loses nothing. A value array (``uint[]``, ``address[]``) or a
    struct array is refused: modelling its elements as zeros would invent values.
    """
    if not re.fullmatch(r"(?:I[A-Z]\w*|[A-Z]\w*(?:\.[A-Z]\w*)*)", element or ""):
        return False
    if structs and element in structs:
        return False
    text = (value_text or "").strip()
    root = re.match(r"[A-Za-z_$]\w*", text)
    if root is None:
        return False
    base = root.group(0)
    if aliases and base in aliases:
        return True
    return bool(state_names and base in state_names)


def _receiver_parts(text: str,
                    local_types: Optional[dict[str, str]] = None
                    ) -> tuple[str, Optional[tuple]]:
    """A call receiver: a name the model resolves, or an expression it evaluates.

    ``targets[i].call(...)`` has no fixed callee -- the address is an element of
    a caller-controlled array. Resolving it at the call (from the frame, through
    the array model) is exact; refusing the statement hid every batch loop, and
    reading the text as a contract name invented one.

    ``assets[i].f()`` is the other case: an element of a *typed* array local. Its
    address is not the actor's to choose, and the element type is what names the
    code, so the receiver is that type -- the same rule a cast receiver follows.
    """
    indexed = re.fullmatch(r"([A-Za-z_]\w*)\s*\[[^\]]*\]", text.strip())
    if indexed is not None:
        typ = (local_types or {}).get(indexed.group(1), "")
        # A value array's element is a value the frame holds, not a type; only a
        # declared reference type names the code the element runs.
        if typ and not typ.endswith("[]") and not _PRIMITIVE_TYPE_RE.match(typ):
            return typ, None
    normal = _normalise_receiver(text)
    if normal:
        return normal, None
    try:
        expr = parse_expression(text.strip())
    except ValueError:
        return "", None
    # Only an element of a caller-controlled array names a callee the frame can
    # resolve. A call in the receiver position (``abi.decode(data, (address))``)
    # is not a cast: the model cannot name the target and must stay a gap.
    if isinstance(expr, tuple) and expr[0] in ("index", "member"):
        return "", expr
    return "", None


def _normalise_receiver(text: str) -> str:
    """Strip a cast from a call receiver: ``payable(_msgSender())`` -> ``sender``.

    A cast is identity, and a receiver the actor names is a callback the model
    must see as one. An unparsable receiver returns "" so the caller marks the
    statement unmodelled instead of inventing a target.
    """
    inner = text.strip()
    for _ in range(8):
        cast = re.fullmatch(
            r"(?:payable|address|u?int\d*|bytes\d*|I[A-Za-z0-9_]*"
            r"|[A-Z][A-Za-z0-9_]*)\s*\((.*)\)",
            inner, re.S)
        if cast is None:
            break
        inner = cast.group(1).strip()
    if inner in ("_msgSender()", "msg.sender", "__sender__"):
        return "msg.sender"
    if inner == "tx.origin":
        return inner
    if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", inner):
        return inner
    if re.fullmatch(r"[A-Za-z_]\w*\s*\([^()]*\)", inner):
        # A zero-argument accessor of the actor (``_msgSender()`` and friends).
        return "msg.sender" if "sender" in inner.lower() else ""
    return ""


def _lowlevel_receiver_expr(text: str,
                            opaques: Optional[dict]) -> Optional[tuple]:
    """The address a low-level call sends to, when its receiver is a call.

    ``address(Iface(address(cToken.comptroller()))).call(...)`` sends to the
    address ``cToken.comptroller()`` returns, which the model cannot name (there
    is no view resolver for it). A low-level call's outcome is opaque anyway, so
    the target is a bounded declared input (an address), not a gap. Only a *call*
    receiver is taken; a high-level call still needs a name and stays a gap.
    """
    inner = text.strip()
    for _ in range(8):
        cast = re.fullmatch(
            r"(?:payable|address|u?int\d*|bytes\d*|I[A-Za-z0-9_]*"
            r"|[A-Z][A-Za-z0-9_]*)\s*\((.*)\)", inner, re.S)
        if cast is None:
            break
        inner = cast.group(1).strip()
    try:
        expr = parse_expression(inner)
    except ValueError:
        return None
    if not (isinstance(expr, tuple) and expr[0] in ("mcall", "call")):
        return None
    # `abi.decode(data, (address))` is the ABI codec, not a call to a contract:
    # the address it yields is the caller's own bytes, so treating it as a target
    # would let the model send the contract's ether wherever an attacker asks.
    # `cToken.comptroller()` is a call on a named contract and stays a target.
    if expr[0] == "mcall" and expr[1] in {("id", "abi"), ("id", "type")}:
        return None
    if opaques is None:
        return None
    key = "__opaque_call_target"
    while key in opaques:
        key += "_"
    opaques[key] = (0, 2 ** 160 - 1)
    return ("opaque", key)


def _call_value(opts: Optional[str]) -> Optional[tuple]:
    """The ``value:`` expression of a call's options, if it carries one."""
    if not opts:
        return None
    match = _CALL_VALUE_RE.search(opts)
    if match is None:
        return None
    return parse_expression(match.group(1))


def _mentions_ether(node: Optional[tuple]) -> bool:
    """Whether an expression reads the contract's ether or ``msg.value``."""
    if not isinstance(node, tuple):
        return False
    if node and node[0] == "id" and node[1] == "__value__":
        return True
    if node and node[0] == "member" and node[1] == ("id", "this") and node[2] == "balance":
        return True
    return any(_mentions_ether(part) for part in node[1:] if isinstance(part, tuple)) or any(
        _mentions_ether(item) for part in node[1:] if isinstance(part, (tuple, list))
        for item in (part if isinstance(part, list) else ()))


def _lower_value_option(text: str) -> str:
    """Rewrite ``f.value(v)(args)`` to ``f{value: v}(args)``.

    The legacy ``.value(v)(args)`` spelling is used by any external call, not
    only ``.call``. A regex over ``[^)]*`` breaks on a nested expression such as
    ``address(this).balance``, so the parentheses are matched exactly.
    """
    out: list[str] = []
    i = 0
    while True:
        j = text.find(".value", i)
        if j < 0:
            out.append(text[i:])
            return "".join(out)
        k = j + len(".value")
        while k < len(text) and text[k].isspace():
            k += 1
        if k >= len(text) or text[k] != "(":
            out.append(text[i:j + len(".value")])
            i = j + len(".value")
            continue
        depth, m = 0, k
        while m < len(text):
            if text[m] == "(":
                depth += 1
            elif text[m] == ")":
                depth -= 1
                if depth == 0:
                    break
            m += 1
        if m >= len(text):
            out.append(text[i:])
            return "".join(out)
        inner = text[k + 1:m]
        n = m + 1
        while n < len(text) and text[n].isspace():
            n += 1
        if n >= len(text) or text[n] != "(":
            out.append(text[i:m + 1])
            i = m + 1
            continue
        depth, p = 0, n
        while p < len(text):
            if text[p] == "(":
                depth += 1
            elif text[p] == ")":
                depth -= 1
                if depth == 0:
                    break
            p += 1
        if p >= len(text):
            out.append(text[i:])
            return "".join(out)
        args = text[n + 1:p]
        prefix = text[i:j]
        # ``.call.gas(g).value(v)(...)`` is the legacy spelling of
        # ``.call{value: v}(...)``; gas is not modelled, so drop it.
        gas = re.search(r"\.gas\s*\([^()]*\)\s*$", prefix)
        if gas:
            prefix = prefix[:gas.start()]
        out.append(prefix)
        out.append("{value: " + inner + "}(" + args + ")")
        i = p + 1


def _lower_legacy(stmt: str) -> str:
    """Normalise pre-0.5 syntax to the spelling the model already parses."""
    text = stmt
    if re.fullmatch(r"throw\s*;?", text.strip()):
        return "revert()"
    text = re.sub(r"\bsuicide\s*\(", "selfdestruct(", text)
    text = re.sub(r"\bsha3\s*\(", "keccak256(", text)
    text = re.sub(r"\bmsg\.gas\b", "gasleft()", text)
    text = re.sub(r"\bnow\b", "block.timestamp", text)
    return _lower_value_option(text)
_BOUND_RE = re.compile(r"<\s*(\d+)")
MAX_UNROLL = 8
#: A function with many sequential loops unrolls each of them, but never
#: without bound: the body grows by a factor of MAX_UNROLL per pass.
MAX_LOOPS_PER_FUNCTION = 8


def _loop_bound(header: str) -> Optional[str]:
    """The ``< bound`` expression of a ``for (init; cond; step)`` header."""
    parts = header.split(";")
    cond = parts[1].strip() if len(parts) == 3 else header.strip()
    match = re.search(r"<\s*(.+)$", cond)
    return match.group(1).strip() if match else None


def _descending_loop(header: str) -> Optional[tuple[str, str, str]]:
    """``i = N; i > B; i--`` -> ``(init, bound, var)``.

    The ascending reader saw no ``<`` in the condition, so a reverse walk over
    a storage array -- the shape every "highest tier that fits" lookup uses --
    was never unrolled and the helper that held it stayed unmodelled.
    """
    parts = header.split(";")
    if len(parts) != 3:
        return None
    variable = _LOOP_VAR_RE.search(f"for ({header})")
    if not variable:
        return None
    var = variable.group(1)
    init = parts[0].split("=", 1)[-1].strip()
    condition = re.fullmatch(rf"{re.escape(var)}\s*>\s*(.+)", parts[1].strip())
    step = re.fullmatch(rf"{re.escape(var)}\s*--|{re.escape(var)}\s*-=\s*1",
                        parts[2].strip())
    if not condition or not step or not init:
        return None
    return init, condition.group(1).strip(), var


def _subst_loop_expr(text: str, var: str, value: str) -> str:
    """Replace the loop variable with an index *expression*, word-bounded."""
    return re.sub(rf"\b{re.escape(var)}\b", value, text)


def _subst_loop_var(text: str, var: str, value: int) -> str:
    """Replace the loop variable with a literal index, word-bounded."""
    return re.sub(rf"\b{re.escape(var)}\b", str(value), text)


def _strip_increment(body: str, var: str) -> str:
    """Drop a ``while`` body's own increment of the loop variable.

    A ``for`` header carries the step; a ``while`` carries ``i++`` in the body,
    and substituting ``i`` -> ``k`` would make it ``0++`` (not an lvalue). The
    unroll drives ``k``, so the step is removed wherever it is a statement --
    including after a nested block's ``}`` -- and ``a[i]`` -> ``a[k]`` stays.
    """
    v = re.escape(var)
    for pat in (rf"\b{v}\s*\+\+\s*;", rf"\+\+\s*{v}\s*;",
                rf"\b{v}\s*\+=\s*1\s*;", rf"\b{v}\s*=\s*{v}\s*\+\s*1\s*;"):
        body = re.sub(pat, "", body)
    return body


def _iteration_cap(bound_text: Optional[str],
                   array_bounds: frozenset[str]) -> int:
    """How many guarded iterations a dynamic loop needs to be exact.

    An array in the model never holds more than ``MAX_ARRAY`` elements, so
    ``if (k < arr.length)`` is dead for ``k >= MAX_ARRAY``: unrolling a
    ``.length`` bound further is not more precise, only bigger. A nested loop
    cost ``MAX_UNROLL ** 2`` statements and blew the per-function loop budget,
    which is why Compound's ``claimComp`` (an outer loop over markets, an inner
    loop over holders) kept both loops unmodelled and every operation calling it
    with them. ``array_bounds`` carries the same fact through an alias: a local
    assigned ``<array>.length`` (``uint len = userAssetList.length``) is bounded
    by ``MAX_ARRAY`` exactly as the ``.length`` it mirrors, so following the
    alias keeps the unroll small. A bound that is *not* an array length can be
    any value a caller supplies, so it keeps the full ``MAX_UNROLL``.
    """
    if bound_text is None:
        return MAX_UNROLL
    if bound_text.endswith(".length") or bound_text in array_bounds:
        return MAX_ARRAY
    return MAX_UNROLL


def _unroll(body: str, safe_bounds: frozenset[str] = frozenset(),
            notes: Optional[list[str]] = None,
            array_bounds: Optional[frozenset[str]] = None) -> tuple[str, bool]:
    """Unroll a bounded ``for`` loop, or leave it for ``interpret`` to report.

    A literal bound within ``MAX_UNROLL`` is unrolled exactly. A dynamic bound is
    unrolled as ``MAX_UNROLL`` *guarded* iterations -- ``if (k < bound) { body }``
    -- so the count is the bound's own value at run time: a state array of one
    element runs one iteration, exactly. A bound the model can evaluate is
    therefore not approximated. Only a loop longer than ``MAX_UNROLL`` is
    under-approximated, and that is recorded in the report's notes rather than
    passed off as complete; the earlier rule refused every state-derived bound,
    which left the whole reward distribution of a staking protocol unmodelled.
    """
    if array_bounds is None:
        array_bounds = safe_bounds
    changed = False
    for _ in range(MAX_LOOPS_PER_FUNCTION):
        dofound = _find_do_while(body)
        if dofound is not None:
            start, end, cond, inner = dofound
            variable = _WHILE_VAR_RE.search(f"while ({cond})")
            if variable is None:
                break
            var = variable.group(1)
            inner = _strip_increment(inner, var)
            # ``do { BODY } while (cond)`` runs BODY once, then BODY again while
            # ``cond`` holds. The first pass is unconditional; each later pass is
            # guarded by ``cond`` evaluated at that iteration's index.
            first = _rewrite_continue(_subst_loop_var(inner.strip(), var, 0))
            if first is None:
                return body, changed
            iterations = [first]
            for k in range(1, MAX_UNROLL):
                chunk = _rewrite_continue(_subst_loop_var(inner.strip(), var, k))
                if chunk is None:
                    return body, changed
                guard = _subst_loop_var(cond, var, k)
                iterations.append(f"if ({guard}) {{ {chunk} }}")
            bound_text = _loop_bound(cond)
            if (notes is not None
                    and (bound_text is None
                         or not re.fullmatch(r"\d+", bound_text)
                         or int(bound_text) > MAX_UNROLL)):
                notes.append(
                    f"do/while condition `{cond}` is unrolled to at most "
                    f"{MAX_UNROLL} iterations: a longer loop is "
                    "under-approximated, not proved")
            body = body[:start] + " ".join(iterations) + body[end:]
            changed = True
            continue
        found = _find_innermost_loop(body)
        if found is None:
            break
        start, end, header, inner, kind = found
        variable = (_LOOP_VAR_RE.search(f"for ({header})") if kind == "for"
                    else _WHILE_VAR_RE.search(f"while ({header})"))
        if not variable:
            break
        var = variable.group(1)
        # The unroller drives the counter, so the body's own step is dropped --
        # for a ``while`` and for the ``for (uint i; i < n; ) { ... ++i; }``
        # form every gas-conscious contract writes, whose ``++i`` lives in an
        # ``unchecked`` block and would otherwise become ``++0``.
        inner = _strip_increment(inner, var)
        if kind == "while" and re.search(rf"\b{re.escape(var)}\s*(?:[-+*/]?=)", inner):
            # A convergence loop (a binary search) reassigns its own variable
            # (``lo = mid + 1``), so a counter substitution corrupts the body
            # into an invalid statement (``0 = mid + 1``) and the whole operation
            # falls out. Model it as MAX_UNROLL guarded iterations of the body as
            # written: the condition is re-evaluated each pass, and a longer loop
            # is under-approximated, recorded rather than proved.
            cond = header.strip()
            chunks = [f"if ({cond}) {{ {inner.strip()} }}" for _ in range(MAX_UNROLL)]
            if notes is not None:
                notes.append(
                    f"data-dependent `while ({cond})` is unrolled to at most "
                    f"{MAX_UNROLL} guarded iterations: a longer loop is "
                    "under-approximated, not proved")
            body = body[:start] + " ".join(chunks) + body[end:]
            changed = True
            continue
        bound_text = _loop_bound(header)
        if bound_text is None:
            reverse = _descending_loop(header)
            if reverse is None:
                break
            init_text, stop_text, _var = reverse
            literal_init = (int(init_text) if re.fullmatch(r"\d+", init_text)
                            else None)
            if literal_init is not None:
                stop = int(stop_text) if re.fullmatch(r"\d+", stop_text) else 0
                if literal_init > MAX_UNROLL:
                    break
                indices = range(literal_init, stop, -1)
                iterations = []
                for index in indices:
                    chunk = _rewrite_continue(
                        _subst_loop_expr(inner.strip(), var, str(index)))
                    if chunk is None:
                        return body, changed
                    iterations.append(chunk)
                body = body[:start] + " ".join(iterations) + body[end:]
                changed = True
                continue
            cap = _iteration_cap(init_text, array_bounds)
            chunks = []
            for k in range(cap):
                index = f"({init_text}) - {k}"
                chunk = _rewrite_continue(_subst_loop_expr(inner.strip(), var, index))
                if chunk is None:
                    return body, changed
                chunks.append(f"if ({init_text} > {stop_text} + {k}) {{ {chunk} }}")
            if (notes is not None and not init_text.endswith(".length")
                    and init_text not in safe_bounds):
                notes.append(
                    f"reverse loop bound `{init_text}` is unrolled to at most "
                    f"{MAX_UNROLL} guarded iterations: a longer loop is "
                    "under-approximated, not proved")
            body = body[:start] + " ".join(chunks) + body[end:]
            changed = True
            continue
        literal = int(bound_text) if re.fullmatch(r"\d+", bound_text) else None
        if literal is not None:
            if literal < 0 or literal > MAX_UNROLL:
                break
            iterations = []
            for k in range(literal):
                chunk = _rewrite_continue(_subst_loop_var(inner.strip(), var, k))
                if chunk is None:
                    return body, changed
                iterations.append(chunk)
            body = body[:start] + " ".join(iterations) + body[end:]
            changed = True
            continue
        cap = _iteration_cap(bound_text, array_bounds)
        chunks = []
        for k in range(cap):
            chunk = _rewrite_continue(_subst_loop_var(inner.strip(), var, k))
            if chunk is None:
                return body, changed
            chunks.append(f"if ({k} < {bound_text}) {{ {chunk} }}")
        if (notes is not None and not bound_text.endswith(".length")
                and bound_text not in safe_bounds):
            notes.append(
                f"loop bound `{bound_text}` is unrolled to at most {cap} "
                "guarded iterations: a longer loop is under-approximated, not proved")
        body = body[:start] + " ".join(chunks) + body[end:]
        changed = True
    return body, changed


def _find_loop(body: str) -> Optional[tuple[int, int, str, str, str]]:
    """The first ``for (...) { ... }`` with a *balanced* body.

    ``_LOOP_RE`` required a brace-free body, so a loop containing an ``if`` was
    never unrolled at all -- the whole reward distribution of a staking protocol
    stayed unmodelled for want of a nested block.
    """
    match = re.search(r"\b(for|while)\s*\(", body)
    if match is None:
        return None
    depth, close = 0, -1
    for i in range(match.end() - 1, len(body)):
        if body[i] == "(":
            depth += 1
        elif body[i] == ")":
            depth -= 1
            if depth == 0:
                close = i
                break
    if close < 0:
        return None
    brace = re.match(r"\s*\{", body[close + 1:])
    if brace is None:
        return None
    open_at = close + 1 + brace.end() - 1
    depth, close_brace = 0, -1
    for i in range(open_at, len(body)):
        if body[i] == "{":
            depth += 1
        elif body[i] == "}":
            depth -= 1
            if depth == 0:
                close_brace = i
                break
    if close_brace < 0:
        return None
    return (match.start(), close_brace + 1,
            body[match.end():close], body[open_at + 1:close_brace], match.group(1))


def _find_innermost_loop(body: str) -> Optional[tuple[int, int, str, str, str]]:
    """The first loop whose own body holds no other loop.

    Unrolling the outer loop first copies the inner loop once per iteration, so
    a two-level loop spends the whole ``MAX_LOOPS_PER_FUNCTION`` budget on the
    inner copies and the rest of the function stays unmodelled -- Ethos's
    ``_ensureNoTimeConflicts`` (occurrences x pending auctions) failed exactly
    that way. Innermost-first costs one pass per nesting level, produces the
    same text, and handles a ``continue`` in the inner loop before the outer
    pass could claim it.
    """
    start = 0
    while True:
        found = _find_loop(body[start:])
        if found is None:
            return None
        loop_start, loop_end, header, inner, kind = found
        loop_start += start
        loop_end += start
        if _find_loop(inner) is None and _find_do_while(inner) is None:
            return (loop_start, loop_end, header, inner, kind)
        start = loop_start + 1


def _find_do_while(body: str) -> Optional[tuple[int, int, str, str]]:
    """The first ``do { ... } while (cond);`` as ``(start, end, cond, inner)``.

    A ``do``/``while`` runs its body at least once *before* the condition, so
    ``_find_loop`` (which wants ``while (...) { ... }``) never matches it and the
    whole loop stayed unmodelled. The body-first shape is recovered here.
    """
    match = re.search(r"\bdo\s*\{", body)
    if match is None:
        return None
    open_at = match.end() - 1
    depth, close_brace = 0, -1
    for i in range(open_at, len(body)):
        if body[i] == "{":
            depth += 1
        elif body[i] == "}":
            depth -= 1
            if depth == 0:
                close_brace = i
                break
    if close_brace < 0:
        return None
    tail = re.match(r"\s*while\s*\(", body[close_brace + 1:])
    if tail is None:
        return None
    cond_open = close_brace + 1 + tail.end() - 1
    depth, cond_close = 0, -1
    for i in range(cond_open, len(body)):
        if body[i] == "(":
            depth += 1
        elif body[i] == ")":
            depth -= 1
            if depth == 0:
                cond_close = i
                break
    if cond_close < 0:
        return None
    end = cond_close + 1
    semi = re.match(r"\s*;", body[end:])
    if semi is not None:
        end += semi.end()
    return (match.start(), end, body[cond_open + 1:cond_close],
            body[open_at + 1:close_brace])


def _library_owner(libraries: dict, name: str,
                   preferred: frozenset = frozenset()) -> Optional[ContractSurface]:
    """The one library that defines ``name`` (no body-less declaration).

    When two libraries define it, a ``using Lib for T;`` directive in the
    contract picks the library the source meant, so that is not a guess.
    """
    owners = [surface for surface in libraries.values()
              if any(f.name == name and not f.declaration_only
                     for f in surface.functions)]
    if len(owners) == 1:
        return owners[0]
    chosen = [surface for surface in owners if surface.name in preferred]
    return chosen[0] if len(chosen) == 1 else None


def _helper_call_name(owner: ContractSurface, name: str, args: list,
                      types: Optional[dict],
                      structs: Optional[dict] = None) -> Optional[str]:
    """The merged name to emit for a helper call, or ``None`` to leave it alone.

    A library that defines the name once is called by its plain name. An
    overloaded helper is merged under a signature-suffixed name, so the call
    site must pick the overload from its argument types; a call the model cannot
    type is left untouched and stays an honest gap.
    """
    overloads = [f for f in owner.functions
                 if f.name == name and not f.declaration_only]
    if len(overloads) == 1:
        return name
    picked = _select_overload(overloads, args, types or {}, structs)
    return name + _overload_suffix(picked) if picked is not None else None


@lru_cache(maxsize=16384)
def _library_dot_call_pattern(name: str, function: str) -> re.Pattern:
    """``Lib.f(`` -- the qualified spelling, compiled once per name pair."""
    return re.compile(rf"\b{re.escape(name)}\s*\.\s*"
                      rf"{re.escape(function)}\s*\(")


@lru_cache(maxsize=16384)
def _library_helper_pattern(function: str) -> re.Pattern:
    """``f(`` -- the bare ``using Lib for T`` spelling."""
    return re.compile(rf"(?<![A-Za-z0-9_$.]){re.escape(function)}\s*\(")


@lru_cache(maxsize=16384)
def _library_qualified_helper_pattern(lib: str, function: str) -> re.Pattern:
    """``Lib.f(`` with the receiver boundary ``_normalise_library_calls`` needs."""
    return re.compile(rf"(?<![A-Za-z0-9_$]){re.escape(lib)}\s*\.\s*"
                      rf"{re.escape(function)}\s*\(")


@lru_cache(maxsize=16384)
def _array_receiver_call_pattern(receiver: str, function: str) -> re.Pattern:
    """``ids.f(`` -- a method on an array value can only be a library helper."""
    return re.compile(rf"\b{re.escape(receiver)}\s*\.\s*"
                      rf"{re.escape(function)}\s*\(")


@lru_cache(maxsize=1)
def _qualified_name_pattern() -> re.Pattern:
    """``Ident.`` -- every qualifier a body names, in one pass."""
    return re.compile(r"(?<![A-Za-z0-9_$])([A-Za-z_]\w*)\s*\.")


def _libraries_named_in(body: str, libraries: dict,
                        preferred: frozenset = frozenset()) -> dict:
    """Only the libraries this body can name, out of every library in the tree.

    A qualified call is the only way a library is reached from a body without a
    ``using`` clause, so filtering changes no rewrite and keeps a large
    declaration registry cheap: one pass over the body's qualifiers replaces a
    pattern compiled and searched per library per function body, which is what
    made a 368-contract registry take minutes.
    """
    if not libraries:
        return {}
    named = set(preferred)
    named.update(match.group(1) for match in _qualified_name_pattern().finditer(body))
    return {name: libraries[name] for name in libraries if name in named}


def normalise_extension_calls(body: str, libraries: dict,
                              own_names: frozenset = frozenset(),
                              types: Optional[dict] = None,
                              preferred: frozenset = frozenset(),
                              array_names: frozenset = frozenset()) -> str:
    """``(a - b).to18(d)`` -> ``to18((a - b), d)``; ``x.min(y)`` likewise.

    A method on a *value* can only be a library function applied through
    ``using Lib for T``: no contract has a method on a number, so the receiver
    names no code and the call resolved to nothing. A parenthesised expression
    is rewritten unconditionally; a plain identifier only when its declared type
    is an elementary value type, so ``token.transfer(x)`` is never touched. A
    library name is never rewritten here -- that is the qualified form.
    """
    if not libraries:
        return body
    named_libraries = _libraries_named_in(body, libraries, preferred)
    # ``ids.unsafeMemoryAccess(i)``: a method on an *array* can only be a
    # library function, because an array value has no members but ``length``.
    # OZ v5's ERC1155 reads every element that way, and leaving it unresolved
    # turned each element into an opaque scalar that could not be indexed.
    for receiver in sorted(array_names):
        for _name, surface in named_libraries.items():
            for func in surface.functions:
                if func.declaration_only or not func.params:
                    continue
                if not (func.params[0].split() or [""])[0].endswith("]"):
                    continue
                body = _rewrite_outside_strings(
                    body,
                    _array_receiver_call_pattern(receiver, func.name),
                    f"{func.name}({receiver}, ")
    for name, surface in named_libraries.items():
        if name in own_names:
            continue
        defined = {func.name for func in surface.functions
                   if not func.declaration_only and func.name not in own_names}
        for function in sorted(defined):
            # String-safe: ``require(ok, "Math.mul failed")`` is not a call.
            body = _rewrite_outside_strings(
                body,
                _library_dot_call_pattern(name, function),
                f"{function}(")
    body = _rewrite_parenthesised_extension(body, libraries, types,
                                             own_names, preferred)
    return _rewrite_identifier_extension(body, libraries, types,
                                         own_names, preferred)


def _rewrite_parenthesised_extension(body: str, libraries: dict,
                                     types: Optional[dict],
                                     own_names: frozenset = frozenset(),
                                     preferred: frozenset = frozenset()) -> str:
    """``(a - b).to18(d)`` -> ``to18((a - b), d)``, receiver matched by balance.

    The receiver is found by matching its own parenthesis rather than by a flat
    ``[^()]+`` pattern. The flat pattern could only see a receiver with no
    nested call, so a chained SafeMath expression --
    ``(x.mul(1e18)).div(y.mul(k))``, the interest-rate maths of every Compound
    fork -- either stayed unresolved or, worse, matched the *inner*
    ``(1e18))`` and rewrote the wrong sub-expression.
    """
    if not libraries:
        return body
    out: list[str] = []
    index, size = 0, len(body)
    while index < size:
        if body[index] != "(":
            out.append(body[index])
            index += 1
            continue
        close = _match_paren(body, index)
        if close < 0 or close >= size:
            out.append(body[index:])
            break
        match = re.match(r"\s*\.\s*([A-Za-z_]\w*)\s*\(",
                         body[close + 1:])
        if match is None:
            out.append(body[index])
            index += 1
            continue
        if index > 0 and (body[index - 1].isalnum() or body[index - 1] == "_"):
            # ``IERC20Metadata(token).decimals()``: the parenthesis belongs to a
            # cast, so the receiver is a type, not a value expression.
            out.append(body[index])
            index += 1
            continue
        name = match.group(1)
        inner = body[index + 1:close].strip()
        if not inner or name in _NATIVE_MEMBERS:
            out.append(body[index])
            index += 1
            continue
        arg_open = close + match.end()
        arg_close = _match_paren(body, arg_open)
        if arg_close <= arg_open:
            out.append(body[index])
            index += 1
            continue
        args = body[arg_open + 1:arg_close].strip()
        owner = _library_owner(libraries, name, preferred)
        call_args = [f"({inner})"] + (list(_split_args(args)) if args else [])
        if owner is None:
            # A method on a *value expression* has no other meaning, so the
            # bare helper call is the honest spelling: unresolved if the tree
            # cannot pick the library, merged if it can.
            helper = None if name in own_names else name
        else:
            helper = _helper_call_name(owner, name, call_args, types)
        if helper is None:
            out.append(body[index])
            index += 1
            continue
        # A library's internal function is *inlined* at the call site, so the
        # model sees a bare helper call -- exactly what ``using Lib for T``
        # means -- and ``_merge_library_helpers`` supplies the body.
        out.append(f"{helper}(({inner})")
        out.append(f", {args})" if args else ")")
        index = arg_close + 1
    return "".join(out)


_SAFE_ERC20_POSITIONAL_RE = re.compile(
    r"(?P<recv>[A-Za-z_][\w.]*(?:\s*\([^()]*\))?)\s*\.\s*"
    r"(?P<op>safeTransferFrom|safeTransfer|forceApprove|safeApprove)\s*\(")

_ERC20_CORE_OPS = frozenset({"transfer", "transferFrom"})

#: The canonical ERC20 interface names. SafeERC20 is ``using SafeERC20 for
#: IERC20``; when the interface lives in a vendored dependency the hygiene
#: loader skips, only these standard names are assumed to be a token. A name
#: that hints at an NFT is never treated as one.
_CANONICAL_TOKEN_TYPES = frozenset({
    "IERC20", "ERC20", "IERC20Metadata", "ERC20Metadata", "IERC20Permit"})
_NFT_TYPE_HINT = re.compile(r"(?i)(721|1155|nft|erc721|erc1155)")


def _declared_type_is_token(type_name: str, contracts: dict) -> bool:
    """Whether a declared type is an ERC-20 (core ops, no ``safeTransferFrom``).

    An ERC721 declares ``safeTransferFrom(from, to, tokenId)`` itself, so it is
    excluded; a token declares the ERC-20 core and leaves the ``safe*`` wrappers
    to SafeERC20. The two take the same argument count, so only the receiver's
    declared type tells them apart.
    """
    surface = contracts.get(type_name)
    if surface is None:
        return False
    seen: set[str] = set()
    stack = [surface]
    names: set[str] = set()
    declares_safe = False
    while stack:
        current = stack.pop()
        if current.name in seen:
            continue
        seen.add(current.name)
        for func in getattr(current, "functions", ()):
            names.add(func.name)
            if func.name == "safeTransferFrom":
                declares_safe = True
        for base in getattr(current, "bases", ()):
            base_surface = contracts.get(base)
            if base_surface is not None:
                stack.append(base_surface)
    return bool(_ERC20_CORE_OPS <= names) and not declares_safe


def _safe_erc20_token(type_name: str, contracts: dict) -> bool:
    """Whether a receiver's declared type is a token SafeERC20 may wrap.

    A type in the tree is judged by its declarations. A type the tree does not
    carry -- a dependency interface the hygiene loader skipped -- is assumed to
    be a token only for a canonical ERC20 name; an NFT-named type is never
    rewritten, so ``IERC721(...).safeTransferFrom`` keeps its own method.
    """
    name = (type_name or "").strip()
    if not name or _NFT_TYPE_HINT.search(name):
        return False
    if name in contracts:
        return _declared_type_is_token(name, contracts)
    return name in _CANONICAL_TOKEN_TYPES


def _resolve_token_type(expr: str, contract, contracts: dict,
                        params: Optional[dict[str, str]]) -> str:
    """The declared type of an expression, unwrapping a cast."""
    from .callgraph import _split_cast, declared_receiver_type
    expr = (expr or "").strip()
    cast_type, inner = _split_cast(expr)
    if inner:
        return cast_type
    return declared_receiver_type(expr, contract, contracts, params)


def normalise_safe_erc20_positional(body: str, contract, contracts: dict,
                                    params: Optional[dict[str, str]] = None
                                    ) -> str:
    """``token.safeTransferFrom(a, b, c)`` -> ``token.transferFrom(a, b, c)``.

    SafeERC20 is ``using SafeERC20 for IERC20``: ``token.safeTransferFrom`` is
    the library wrapper over ``token.transferFrom``, and ``safeApprove`` /
    ``forceApprove`` over ``approve``. The rewrite is applied only
    when the receiver's declared type is a token, so an ERC721's real
    ``safeTransferFrom(from, to, tokenId)`` -- the same three arguments -- keeps
    its own method. A named-argument call is left for the named-argument
    normaliser, and a type absent from the tree is rewritten only for a
    canonical ERC20 name.
    """
    if not any(name in body for name in _SAFE_ERC20_ALIAS):
        return body
    out, cursor = [], 0
    while True:
        match = _SAFE_ERC20_POSITIONAL_RE.search(body, cursor)
        if match is None:
            break
        recv, op = match.group("recv"), match.group("op")
        depth, close = 0, -1
        for i in range(match.end() - 1, len(body)):
            if body[i] == "(":
                depth += 1
            elif body[i] == ")":
                depth -= 1
                if depth == 0:
                    close = i
                    break
        if close < 0:
            out.append(body[cursor:match.end()])
            cursor = match.end()
            continue
        args_text = body[match.end():close]
        target = _SAFE_ERC20_ALIAS[op][0]
        wanted = len(_SAFE_ERC20_ALIAS[op][1])
        declared = _resolve_token_type(recv, contract, contracts, params)
        named = args_text.lstrip().startswith("{")
        args = _split_args(args_text)
        if named:
            out.append(body[cursor:match.end()])
            cursor = match.end()
        elif declared and _safe_erc20_token(declared, contracts) and len(args) == wanted:
            # ``token.safeTransferFrom(...)`` -> ``token.transferFrom(...)``
            out.append(body[cursor:match.start()])
            out.append(f"{recv}.{target}(")
            cursor = match.end()
        elif len(args) == wanted + 1 and not (
                declared and _safe_erc20_token(declared, contracts)):
            # ``Lib.safeTransferFrom(token, a, b, c)`` -> ``token.transferFrom(a, b, c)``.
            # The wrapper's first argument is the token; the receiver is a
            # utility library, not a token (else the branch above caught it).
            first = args[0].strip()
            first_type = _resolve_token_type(first, contract, contracts, params)
            recv_is_library = (
                recv in contracts
                and getattr(contracts[recv], "kind", "") == "library")
            if recv_is_library or (
                    first_type and _safe_erc20_token(first_type, contracts)):
                rest = ", ".join(arg.strip() for arg in args[1:])
                out.append(body[cursor:match.start()])
                out.append(f"{first}.{target}({rest})")
                cursor = close + 1
                continue
            out.append(body[cursor:match.end()])
            cursor = match.end()
        else:
            out.append(body[cursor:match.end()])
            cursor = match.end()
    if out:
        out.append(body[cursor:])
        body = "".join(out)
    # ``_normalise_library_calls`` strips ``TokenUtils.``, leaving the wrapper's
    # bare spelling ``safeTransferFrom(token, a, b, c)``, which has no receiver
    # for the pattern above to anchor on.
    return _rewrite_bare_safe_erc20(body, contract, contracts, params)

#: ``value.min(x)`` where ``value`` is a declared elementary type.
_IDENTIFIER_EXTENSION_RE = re.compile(
    r"(?<![A-Za-z0-9_.$])(?P<recv>[A-Za-z_]\w*)\s*\.\s*(?P<name>[A-Za-z_]\w*)\s*\(")
#: A declared *elementary value* type. A contract or interface type is
#: address-shaped for overload matching (``_type_family``), but it is not a
#: value: ``ADDRESSES_PROVIDER.getPool()`` is a real external call and must
#: never be read as a ``using Lib for T`` extension.
_ELEMENTARY_VALUE_RE = re.compile(
    r"(?:u?int\d*|bool|bytes\d*|string|address|payable|byte|u?fixed\d*x\d*)")


def _is_elementary_value(typ: str) -> bool:
    base = " ".join(w for w in typ.strip().split("[")[0].split()
                    if w not in _LOCATION_WORDS)
    return bool(base) and bool(_ELEMENTARY_VALUE_RE.fullmatch(base))
#: Built-in members of ``address``: never a library extension, whatever a
#: library happens to name.
_NATIVE_MEMBERS = frozenset({"transfer", "send", "call", "delegatecall",
                             "staticcall", "balance", "code", "codehash"})


def _rewrite_identifier_extension(body: str, libraries: dict,
                                  types: Optional[dict],
                                  own_names: frozenset = frozenset(),
                                  preferred: frozenset = frozenset()) -> str:
    if not types:
        return body
    out, cursor = [], 0
    for match in _IDENTIFIER_EXTENSION_RE.finditer(body):
        if match.start() < cursor:
            continue
        recv = match.group("recv")
        recv_type = types.get(recv, "")
        if match.group("name") in _NATIVE_MEMBERS:
            continue
        owner = _library_owner(libraries, match.group("name"), preferred)
        if recv == getattr(owner, "name", None):
            continue
        # An array is not an elementary value: it has its own ``push``/``pop``/
        # ``length`` members, and a library extension on an array is the
        # array-receiver branch's job. Reading ``uint256[]`` as ``uint256``
        # rewrote ``pendingAuctions.push(id)`` into ``push(pendingAuctions, id)``,
        # which no statement parser accepts -- an array write became a gap.
        # A struct-typed receiver extended by ``using Lib for Lib.Struct`` is a
        # library call too (``longTermOrders.performLongTermSwap(...)``); only a
        # struct of the *owning* library qualifies, so a contract method
        # (``token.transfer(...)``) is never rewritten.
        if "[" in recv_type or not _is_elementary_value(recv_type):
            if owner is None or not recv_type.startswith(f"{owner.name}."):
                continue
        close = _match_paren(body, match.end() - 1)
        if close < 0:
            continue
        args = body[match.end():close].strip()
        call_args = [recv] + (list(_split_args(args)) if args else [])
        if owner is None:
            # A method on an elementary value is a ``using Lib for T``
            # extension; with no single library the bare helper call is the
            # honest spelling -- unresolved, never a call on a number.
            helper = (None if match.group("name") in own_names
                      else match.group("name"))
        else:
            helper = _helper_call_name(owner, match.group("name"), call_args,
                                       types)
        if helper is None:
            continue
        call = f"{helper}({recv}"
        call += f", {args})" if args else ")"
        out.append(body[cursor:match.start()])
        out.append(call)
        cursor = close + 1
    if not out:
        return body
    out.append(body[cursor:])
    return "".join(out)


_SAFE_ERC20_BARE_RE = re.compile(
    r"(?<![\w.])(?P<op>safeTransferFrom|safeTransfer|forceApprove|safeApprove)\s*\(")


def _rewrite_bare_safe_erc20(text: str, contract, contracts: dict,
                             params: Optional[dict[str, str]]) -> str:
    """``safeTransferFrom(token, a, b, c)`` -> ``token.transferFrom(a, b, c)``.

    ``_normalise_library_calls`` strips the ``Lib.`` prefix, so the SafeERC20
    library wrapper (``TokenUtils.safeTransferFrom(token, ...)``) becomes a bare
    call whose first argument is the token. Rewrite only when the argument count
    is the wrapper's -- one more than the token method -- and the first argument
    is an address or a token, so a contract's own ``safeTransferFrom`` (an
    ERC721 takes ``wanted`` arguments, not ``wanted + 1``) is untouched.
    """
    out, cursor = [], 0
    while True:
        match = _SAFE_ERC20_BARE_RE.search(text, cursor)
        if match is None:
            break
        op = match.group("op")
        target = _SAFE_ERC20_ALIAS[op][0]
        wanted = len(_SAFE_ERC20_ALIAS[op][1])
        depth, close = 0, -1
        for i in range(match.end() - 1, len(text)):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
                if depth == 0:
                    close = i
                    break
        if close < 0:
            out.append(text[cursor:match.end()])
            cursor = match.end()
            continue
        args = _split_args(text[match.end():close])
        if len(args) == wanted + 1:
            first = args[0].strip()
            first_type = _resolve_token_type(first, contract, contracts, params)
            if first_type and (first_type == "address"
                               or _safe_erc20_token(first_type, contracts)):
                rest = ", ".join(arg.strip() for arg in args[1:])
                out.append(text[cursor:match.start()])
                out.append(f"{first}.{target}({rest})")
                cursor = close + 1
                continue
        out.append(text[cursor:match.end()])
        cursor = match.end()
    out.append(text[cursor:])
    return "".join(out)


def _rewrite_continue(chunk: str) -> Optional[str]:
    """``PRE if (COND) continue; POST`` -> ``PRE if (!(COND)) { POST }``.

    An unrolled iteration is a block, so ``continue`` means "stop this block".
    Only the guard shape is rewritten -- brace-less or braced, which is how
    ``for (...) { if (bad) { continue; } ... }`` is written -- and any other
    ``continue`` leaves the loop unmodelled rather than silently dropping the
    statements after it. A ``continue`` inside a nested block belongs to that
    block's own loop, so a chunk whose prefix opens a brace is refused.
    """
    text = chunk.strip()
    match = re.search(r"\bif\s*\(", text)
    if match is not None:
        depth, close = 0, -1
        for i in range(match.end() - 1, len(text)):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
                if depth == 0:
                    close = i
                    break
        if close > 0:
            head = text[:match.start()].strip()
            after = text[close + 1:]
            condition = text[match.end():close]
            for pattern in (r"\s*\{\s*continue\s*;\s*\}", r"\s*continue\s*;"):
                tail = re.match(pattern, after)
                if tail is None or "{" in head or "}" in head:
                    continue
                rest = after[tail.end():].strip()
                if re.match(r"else\b", rest):
                    return None
                body = f"if (!({condition})) {{ {rest} }}" if rest else ""
                return " ".join(part for part in (head, body) if part)
    if re.search(r"\bcontinue\s*;", text):
        return None
    return text


#: ``T[] memory name = ...`` / ``T[] storage name;``: a function-local array.
#: An array in the model never holds more than ``MAX_ARRAY`` elements (a contract
#: array is seeded there, ``new T[](n)`` is capped there), so a local that
#: mirrors its length is bounded by ``MAX_ARRAY``, not by a caller-supplied
#: ``MAX_UNROLL``.
_ARRAY_LOCAL_DECL_RE = re.compile(
    r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\[\s*\]\s*"
    r"(?:memory|storage|calldata)?\s*([A-Za-z_]\w*)\s*[=;]")


def _array_local_names(body: str) -> frozenset[str]:
    """Names of function-local arrays declared in ``body``."""
    return frozenset(m.group(1) for m in _ARRAY_LOCAL_DECL_RE.finditer(body or ""))


def _length_local_bounds(body: str, array_names: frozenset[str]) -> frozenset[str]:
    """Locals that mirror an array length, so a loop bound on them is provably
    within the array bound.

    ``array_names`` is every array the model holds at ``MAX_ARRAY``: array
    parameters and function-local arrays. A local that mirrors one of their
    ``.length`` (``uint len = userAssetList.length;``) is bounded the same way,
    so following the alias keeps the unroll at ``MAX_ARRAY`` instead of the
    larger ``MAX_UNROLL``. A local mirroring a *state* array's length is not
    included: a state array's source length is not bounded by the model, so its
    alias keeps the conservative cap.
    """
    safe: set[str] = set()
    for match in re.finditer(
            r"(?:uint\d*|int\d*|var)?\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\.length\b",
            body):
        if match.group(2) in array_names:
            safe.add(match.group(1))
    return frozenset(safe)


def _bounded_loop_params(body: str, params: tuple[str, ...]) -> frozenset[str]:
    """Parameters used as a local-array length or a dynamic loop bound.

    Such a parameter drives the number of unrolled iterations, so its domain is
    capped to the array bound: a loop is never silently unrolled short, and a
    local array is never requested larger than the model holds. An array-typed
    parameter is already capped by its own domain and is not listed here.
    """
    names: set[str] = set()
    for match in re.finditer(
            r"new\s+[\w.]+\s*\[\s*\]\s*\(\s*([A-Za-z_]\w*)\s*\)", body):
        names.add(match.group(1))
    for match in re.finditer(
            r"for\s*\([^;]*;\s*[A-Za-z_]\w*\s*<\s*([A-Za-z_]\w*)\s*;", body):
        names.add(match.group(1))
    for match in re.finditer(
            r"while\s*\(\s*[A-Za-z_]\w*\s*<\s*([A-Za-z_]\w*)\s*\)", body):
        names.add(match.group(1))
    return frozenset(names & set(params))


def _substitute(node: tuple, locals_: dict[str, tuple]) -> tuple:
    kind = node[0]
    if kind == "id":
        return locals_.get(node[1], node)
    if kind == "index":
        return ("index", _substitute(node[1], locals_), _substitute(node[2], locals_))
    if kind == "member":
        return ("member", _substitute(node[1], locals_), node[2])
    if kind == "struct":
        return ("struct", tuple((f, _substitute(e, locals_)) for f, e in node[1]))
    if kind == "call":
        return ("call", node[1], tuple(_substitute(arg, locals_) for arg in node[2]))
    if kind == "mcall":
        return ("mcall", _substitute(node[1], locals_), node[2],
                tuple(_substitute(arg, locals_) for arg in node[3]))
    if kind == "ternary":
        return ("ternary", _substitute(node[1], locals_),
                _substitute(node[2], locals_), _substitute(node[3], locals_))
    if kind == "fallback":
        return ("fallback", _substitute(node[1], locals_),
                _substitute(node[2], locals_))
    if kind in ("not", "neg"):
        return (kind, _substitute(node[1], locals_))
    if kind == "bin":
        return ("bin", node[1], _substitute(node[2], locals_),
                _substitute(node[3], locals_))
    return node


def _return_values(text: str) -> tuple[tuple, ...]:
    """Parse one Solidity return expression, including a tuple return."""
    text = text.strip()
    if not text:
        return ()
    if text.startswith("(") and _match_paren(text, 0) == len(text) - 1:
        text = text[1:-1]
    parts = _split_args(text)
    if not parts:
        return ()
    return tuple(_parse_value(part) for part in parts)


def _cond_call_key(cond_text: str) -> str:
    """A stable local name for the value of an ``if (<call>)`` condition.

    The statement walker binds the call's *actual* return to this local and the
    return-value folder reads the same name, so the branch and the returned value
    are one fact, not two decoupled approximations.
    """
    return "__callcond_" + re.sub(r"[^A-Za-z0-9_]", "_", cond_text.strip())


def _fold_return_condition(condition: tuple,
                           opaques: Optional[dict[str, tuple]]) -> tuple:
    """A return condition that needs an external call becomes a bounded input.

    ``if (amount <= comp.balanceOf(this)) return 0; return amount;`` folds to a
    ternary whose *value* is computable and whose *condition* is not. Refusing
    the whole return made the caller a gap for a reason unrelated to its own
    code (Compound's ``grantCompInternal``, and every ``*Internal`` helper
    written that way). The call's outcome becomes a declared input, so both
    returns are explored -- a bounded over-approximation, recorded in the
    report, never an invented value.
    """
    if opaques is None or not _mentions_external_call(condition):
        return condition
    return _opaque_condition(condition, opaques)


def _mentions_external_call(node: Any) -> bool:
    return any(isinstance(item, tuple) and item[:1] == ("mcall",)
               for item in _walk_nodes(node))


def _return_expressions(
        body: str,
        opaques: Optional[dict[str, tuple]] = None,
) -> tuple[tuple[tuple, ...], str]:
    """Read a function's return paths into one conditional expression per value.

    A view function such as ``convertToShares`` commonly has a local and two
    returns::

        uint256 supply = totalSupply;
        if (supply == 0) return assets;
        return (assets * supply) / totalAssets();

    The model needs the value, not the control flow. Local assignments are
    substituted, each return becomes a condition, and the paths are folded into
    nested ternaries. The same fold is applied per returned component, so a
    ``returns (uint256, uint256)`` function is not silently reduced to its first
    value. Anything that cannot be parsed yields no expressions -- a partial
    return would be a wrong value, not a partial one.
    """
    returns: list[tuple[Optional[tuple], tuple[tuple, ...]]] = []
    locals_: dict[str, tuple] = {}

    def walk(text: str, condition: Optional[tuple]) -> bool:
        for item in _parse_statements(text):
            if item[0] == "unchecked":
                if not walk(item[1], condition):
                    return False
                continue
            if item[0] == "simple":
                stmt = " ".join(item[1].split())
                if not stmt:
                    continue
                if stmt == "return":
                    continue
                if stmt.startswith("return "):
                    # ``return id++;``: the increment is a write the statement
                    # walker already applied; the value is the old ``id``. The
                    # raw ``x++`` is not a value the parser can read, which made
                    # every postfix-increment return a gap (Frax's TWAMM
                    # ``return longTermOrders.orderId++;``).
                    stmt, _ = _hoist_postfix(stmt)
                    try:
                        values = _return_values(stmt[len("return "):])
                    except ValueError:
                        return False
                    returns.append((condition, tuple(
                        _substitute(value, locals_) for value in values)))
                    continue
                m = _LOCAL_DECL_RE.match(stmt)
                if m:
                    name = m.group("name")
                    value_text = (m.group("value") or "").strip()
                    if not value_text:
                        locals_[name] = ("num", 0)
                        continue
                else:
                    # ``a = b = expr`` binds every target to one value. The
                    # statement walker models the chain, but the *return* reader
                    # read ``b = expr`` as the value of ``a`` and refused the
                    # whole return -- the Compound lens ``getCompSpeeds`` wrote
                    # ``compSupplySpeed = compBorrowSpeed = abi.decode(...)`` and
                    # its two callers were named unmodelled for that.
                    chain = re.match(
                        r"^((?:[A-Za-z_]\w*\s*=(?!=)\s*)+)(.+)$", stmt, re.S)
                    if chain is not None:
                        try:
                            value = _substitute(
                                parse_expression(chain.group(2)), locals_)
                        except ValueError:
                            return False
                        for target in re.findall(
                                r"([A-Za-z_]\w*)\s*=", chain.group(1)):
                            locals_[target] = value
                        continue
                    m = re.match(r"^([A-Za-z_]\w*)\s*=\s*(.+)$", stmt, re.S)
                    if not m:
                        continue
                    name, value_text = m.group(1), m.group(2)
                try:
                    locals_[name] = _substitute(parse_expression(value_text), locals_)
                except ValueError:
                    return False
                continue
            if item[0] == "try":
                # A ``return`` inside the try (success) body is a real function
                # return; its value is the try call's bound return. Bind the
                # ``returns (T v)`` names as opaque inputs so the value reads,
                # then walk the body. Skipping it made every ``try X() returns
                # (v) { return v; }`` helper a "return value could not be read"
                # gap (TwapOracle._fetchLatestPrice and every oracle refresh).
                returns_m = re.search(r"\breturns\s*\(([^)]*)\)", item[1])
                if returns_m:
                    for binding in returns_m.group(1).split(","):
                        nm = re.search(r"([A-Za-z_]\w*)\s*$", binding.strip())
                        if nm and nm.group(1) not in locals_:
                            locals_[nm.group(1)] = ("opaque", nm.group(1))
                if item[2] and not walk(item[2], condition):
                    return False
                for cb in item[3]:
                    if cb and not walk(cb, condition):
                        return False
                continue
            _kind, cond_text, then, otherwise = item
            try:
                cond = _substitute(parse_expression(cond_text), locals_)
            except ValueError:
                # ``if (x.call(...))``: the condition is the call's actual
                # success, bound by the statement walker to this local.
                cond = ("id", _cond_call_key(cond_text))
            combined = cond if condition is None else ("bin", "&&", condition, cond)
            if not walk(then, combined):
                return False
            if otherwise and not walk(otherwise, _else_condition(condition, cond)):
                return False
        return True

    if not walk(body, None) or not returns:
        return (), ""
    arity = len(returns[0][1])
    if arity == 0 or any(len(values) != arity for _condition, values in returns):
        return (), ""
    exprs: list[tuple] = []
    for index in range(arity):
        expr = ("num", 0)
        for condition, values in reversed(returns):
            expr = (values[index] if condition is None
                    else ("ternary", _fold_return_condition(condition, opaques),
                          values[index], expr))
        exprs.append(expr)
    return tuple(exprs), "conditional return"


def _singleton_array_returns(
        body: str, returns: tuple[str, ...]) -> Optional[tuple[tuple, ...]]:
    """``[element]`` for each return of a pure assembly singleton-array helper.

    OZ v5 builds a one-element array in inline assembly -- ``mstore(ptr, 1)``
    writes the length, ``mstore(add(ptr, 0x20), element)`` the element. The
    model cannot run that memory code, but the *value* is readable from the
    instruction, and a block with no stateful opcode is pure, so the helper
    returns exactly the singleton of that element. Without this a batch
    transfer's ``ids`` stayed an opaque scalar and ``ids.length`` refused the
    whole function at execution time -- a modelled operation that could only
    revert, which reads as a clean target.
    """
    if not returns or not all(
            (decl.split() or [""])[0].endswith("]") for decl in returns):
        return None
    text = _strip_comments(body).strip()
    match = re.fullmatch(r"assembly\s*(?:\([^)]*\))?\s*\{(.*)\}", text, re.S)
    if match is None or _ASSEMBLY_STATEFUL_RE.search(match.group(1)):
        return None
    exprs: list[tuple] = []
    for name in returns:
        var = _param_name(name)
        length = re.search(rf"mstore\s*\(\s*{re.escape(var)}\s*,\s*1\s*\)",
                           match.group(1))
        element = re.search(
            rf"mstore\s*\(\s*add\s*\(\s*{re.escape(var)}\s*,\s*0x20\s*\)"
            rf"\s*,\s*([^,)]+?)\s*\)", match.group(1))
        if length is None or element is None:
            return None
        try:
            exprs.append(("array", (parse_expression(element.group(1)),)))
        except ValueError:
            return None
    return tuple(exprs)


#: ``res := mload(add(add(arr, 0x20), mul(0x20, pos)))`` -- the memory layout
#: of a Solidity array is ``[length, e0, e1, ...]``, so this reads ``arr[pos]``.
_MEMORY_ARRAY_READ_RE = re.compile(
    r"(?P<ret>[A-Za-z_]\w*)\s*:=\s*mload\s*\(\s*add\s*\(\s*add\s*\(\s*"
    r"(?P<arr>[A-Za-z_]\w*)\s*,\s*0x20\s*\)\s*,\s*mul\s*\(\s*"
    r"(?:0x20\s*,\s*(?P<pos_a>[A-Za-z_]\w*)|(?P<pos_b>[A-Za-z_]\w*)\s*,\s*0x20)"
    r"\s*\)\s*\)\s*\)")


def _memory_array_read_returns(
        body: str, returns: tuple[str, ...]) -> Optional[tuple[tuple, ...]]:
    """``arr[pos]`` for a pure assembly helper that reads one memory element.

    OZ's ``Arrays.unsafeMemoryAccess`` is exactly this, and ERC1155 reads every
    ``ids``/``values`` element through it. The model cannot run the load, but
    the offset arithmetic is the declared memory layout, so the value is the
    element -- not an opaque that cannot be indexed.
    """
    if len(returns) != 1:
        return None
    text = _strip_comments(body).strip()
    match = re.fullmatch(r"assembly\s*(?:\([^)]*\))?\s*\{(.*)\}", text, re.S)
    if match is None or _ASSEMBLY_STATEFUL_RE.search(match.group(1)):
        return None
    read = _MEMORY_ARRAY_READ_RE.search(match.group(1))
    if read is None or read.group("ret") != _param_name(returns[0]):
        return None
    position = read.group("pos_a") or read.group("pos_b")
    return (("index", ("id", read.group("arr")), ("id", position)),)


def _return_expression(body: str) -> tuple[Optional[tuple], str]:
    """Backward-compatible single-value view of :func:`_return_expressions`."""
    exprs, text = _return_expressions(body)
    return (exprs[0] if exprs else None), text


_ENV_BASES = frozenset({"msg", "block", "tx", "abi", "address", "type", "this",
                        "super", "__value__"})


def _unknown_refs(node: tuple, scope: frozenset[str]) -> set[str]:
    """Identifiers an expression reads that the model cannot resolve.

    Evaluation raises on such a read, and the caller treats the raise as "this
    operation did not apply" -- which is indistinguishable from a guard that
    failed. Auditing statically is what keeps that from silently turning a
    modelled function into a no-op.
    """
    kind = node[0]
    if kind == "id":
        if node[1].startswith("__ns_"):
            # A namespaced-storage root the model itself introduced.
            return set()
        return set() if node[1] in scope or node[1] in _ENV_BASES else {node[1]}
    if kind in ("num", "sender", "opaque", "str"):
        return set()
    if kind == "member":
        if node[2] == "selector":
            # ``BaseIRM.computeInterestRate.selector`` is a compile-time
            # constant: the name before it is a type, not a storage read.
            return set()
        base = node[1]
        if base[0] == "id" and base[1] in _ENV_BASES:
            return set()
        return _unknown_refs(base, scope)
    if kind == "mcall":
        receiver, args = node[1], node[3]
        found = (_unknown_refs(receiver, scope)
                 if receiver[0] != "id" else set())
        for arg in args:
            found |= _unknown_refs(arg, scope)
        return found
    if kind == "struct":
        found: set[str] = set()
        for _field, expr in node[1]:
            found |= _unknown_refs(expr, scope)
        return found
    if kind == "fallback":
        return _unknown_refs(node[1], scope) | _unknown_refs(node[2], scope)
    found = set()
    for child in node[1:]:
        if isinstance(child, tuple) and child and isinstance(child[0], str):
            found |= _unknown_refs(child, scope)
        elif isinstance(child, (tuple, list)):
            for item in child:
                if isinstance(item, tuple) and item and isinstance(item[0], str):
                    found |= _unknown_refs(item, scope)
    return found


def _audit_refs(model_parts: tuple, scope: frozenset[str]) -> list[str]:
    """Mark an operation unmodelled when it reads something unresolvable."""
    effects, guards, calls = model_parts
    problems: list[str] = []
    for effect in effects:
        for expr in (effect.value, effect.condition, effect.index,
                     effect.index2, effect.index3):
            if not isinstance(expr, tuple):
                continue
            unknown = _unknown_refs(expr, scope)
            if unknown:
                problems.append(
                    f"{effect.kind} {effect.target or '?'}: unknown "
                    f"identifier(s) {', '.join(sorted(unknown))}")
    for guard in guards:
        unknown = _unknown_refs(guard, scope)
        if unknown:
            problems.append(
                f"guard: unknown identifier(s) {', '.join(sorted(unknown))}")
    for call in calls:
        for expr in call.args:
            unknown = _unknown_refs(expr, scope)
            if unknown:
                problems.append(
                    f"call {call.op}: unknown identifier(s) "
                    f"{', '.join(sorted(unknown))}")
    return problems


def _strip_event_emissions(body: str, events: frozenset[str]) -> str:
    """Remove declared event emissions: they emit a log, never move state.

    A call carrying a string literal is left alone: a ``;`` or ``)`` inside it
    would make a textual strip corrupt the body, and a corrupted body is worse
    than an honest gap.
    """
    for name in events:
        body = re.sub(rf"(?:emit\s+)?\b{re.escape(name)}\s*\([^;\"']*\)\s*;", "", body)
    return body


def _struct_param_spec(structs: Optional[dict], type_name: str, prefix: str,
                       decls: list[str], depth: int = 0) -> Optional[tuple]:
    """Per-field inputs for a struct-typed parameter, or ``None`` if unexpandable.

    A field that is itself a declared struct becomes a nested spec. An array
    field is refused outright: the model does not build arrays of structs, and
    guessing a shape is worse than leaving the parameter unexpanded.
    """
    fields = (structs or {}).get(type_name)
    if not fields or depth > 4:
        return None
    spec: list[tuple] = []
    for fname, ftype in fields:
        synthetic = f"{prefix}_{fname}"
        if ftype.endswith("[]"):
            return None
        if (structs or {}).get(ftype):
            nested = _struct_param_spec(structs, ftype, synthetic, decls, depth + 1)
            if nested is None:
                return None
            spec.append((fname, nested))
        else:
            decls.append(f"{ftype} {synthetic}")
            spec.append((fname, synthetic))
    return tuple(spec)


def _materialise_struct(spec: tuple, params: dict) -> dict:
    """Rebuild a struct value from the per-field inputs the certifier bound."""
    out: dict = {}
    for fname, value in spec:
        out[fname] = (_materialise_struct(value, params)
                      if isinstance(value, tuple) else params.get(value, 0))
    return out


def interpret(func: FunctionSurface, owner_var: str,
              internal_names: frozenset[str] = frozenset(),
              structs: Optional[dict] = None,
              state_names: Optional[frozenset] = None,
              events: frozenset[str] = frozenset(),
              bare_call_names: Optional[frozenset[str]] = None,
              modifier_bodies: Optional[dict[str, str]] = None,
              modifier_params: Optional[dict[str, tuple[str, ...]]] = None,
              expand_struct_params: bool = False,
              loop_notes: Optional[list[str]] = None,
              enums: Optional[dict[str, int]] = None,
              solvency_predicates: Optional[dict[str, tuple[str, str]]] = None
              ) -> OpModel:
    """Interpret one function into guards and effects, or mark it unmodelled."""
    guards: list[tuple] = []
    guard_text: list[str] = []
    effects: list[_Effect] = []
    calls: list[_Call] = []
    ordered: list[_Effect | _Call] = []
    unmodelled: list[str] = []
    opaques: dict[str, tuple] = {}
    local_types: dict[str, str] = {}
    aliases: dict[str, str] = {}

    body = func.body
    if _initialiser_consumed(func, modifier_bodies):
        guards.append(("lit", 0))
        guard_text.append(
            "initializer: deployment state, assumed already consumed")
        if loop_notes is not None:
            loop_notes.append(
                f"{func.name}: the initializer flag is unreadable (namespaced "
                "storage); the call is assumed already consumed by deployment")
    body = _replace_new_deployments(body)
    body = _opaque_type_members(body, opaques)
    body = _opaque_abi_decode(
        body, opaques, frozenset(structs or ()))
    func = replace(func, body=body)
    source_body = body
    if events:
        stripped_body = _strip_event_emissions(body, events)
        if stripped_body != body:
            body = stripped_body
            func = replace(func, body=body)
    param_names = tuple(_param_name(p) for p in func.params)
    array_params = frozenset(
        _param_name(p) for p in func.params if p.split()[0].endswith("]"))
    bounded = _bounded_loop_params(source_body, param_names)
    # A struct input is not a number the certifier can hand over. Expand it into
    # one input per leaf field so the call can be explored, and rebuild the
    # struct in the frame. Only a state-changing operation is expanded: a view's
    # arguments are bound positionally by its callers, so changing its arity
    # would break every internal call to it.
    struct_params: list[tuple[str, tuple]] = []
    struct_decls: list[str] = []
    if expand_struct_params and func.state_changing and structs:
        for decl in func.params:
            parts = decl.split()
            if len(parts) < 2 or parts[0].endswith("[]"):
                continue
            spec = _struct_param_spec(structs, parts[0], parts[-1], struct_decls)
            if spec is not None:
                struct_params.append((parts[-1], spec))
    param_decls = tuple(func.params) + tuple(struct_decls)
    params = tuple(_param_name(p) for p in param_decls)
    if "{" in body:
        # Arrays the model holds at ``MAX_ARRAY``: array parameters and local
        # arrays, plus any local that mirrors one of their ``.length``.
        array_bounds = (array_params | _array_local_names(source_body)
                        | _length_local_bounds(
                            source_body,
                            array_params | _array_local_names(source_body)))
        safe_bounds = array_bounds | bounded
        body, unrolled = _unroll(body, safe_bounds, loop_notes,
                                 array_bounds=array_bounds)
        if unrolled:
            func = replace(func, body=body)

    invocations = {call.split("(")[0].strip(): call
                   for call in func.modifier_calls}
    for mod in func.modifiers:
        if mod == "nonReentrant":
            continue
        body_text = (modifier_bodies or {}).get(mod)
        if body_text is not None:
            # The modifier's own parameters are bound from its invocation; they
            # are not inputs of the operation. Overwriting ``params`` here dropped
            # every argument of a function carrying an in-tree modifier -- the
            # DAO's ``splitDAO(_proposalID, _newCurator)`` came out with no
            # parameters, so the proposal it splits could never be chosen.
            mod_params = (modifier_params or {}).get(mod, ())
            invocation = invocations.get(mod)
            if mod_params and invocation:
                body_text = bind_modifier_arguments(body_text, mod_params, invocation)
            # A modifier argument is the call site's own text, so an enum member
            # it names (``whenNotPaused(PauseState.Frozen)``) is only readable
            # after the binding: folding the function body first and the
            # modifier last left ``pauseState < PauseState.Frozen`` as an unknown
            # identifier and took the whole operation down with it.
            if enums:
                body_text = normalise_enum_members(body_text, enums)
            # Inline the modifier faithfully: its body runs before the function
            # body, and its ``if (...) throw`` is a precondition. Assuming every
            # ``only*`` modifier guards the owner slot is wrong for a guard like
            # ``onlyTokenholders`` (which checks a balance, not the owner).
            _parse_block(body_text, None, guards, guard_text, effects, calls,
                         ordered, unmodelled, allow_guards=True,
                         allow_locals=False, opaques=opaques, structs=structs,
                         local_types=local_types, aliases=aliases,
                         state_names=state_names, internal_names=internal_names,
                         bare_call_names=bare_call_names)
        elif mod.startswith("only") and (state_names is None
                                          or owner_var in state_names):
            # A bodyless ``only*`` modifier and a declared owner slot: model it
            # as the owner guard it almost always is, and name the assumption.
            guards.append(("bin", "==", ("sender",), ("id", owner_var)))
            guard_text.append(f"{mod} -> msg.sender == {owner_var}")
        elif mod.startswith("only"):
            # A role modifier whose body is not in the tree (``onlyRole`` from
            # an unvendored OpenZeppelin) and no owner slot to guard on.
            # Inventing an ``owner`` identifier made every such function read as
            # "unknown identifier(s) owner"; the truthful record is the gap.
            unmodelled.append(
                f"guard: role modifier `{mod}` is not declared in the tree "
                "(vendor the dependency, or install node_modules, for its body)")

    # A body that is one assembly block *is* the return computation: parsing it
    # as statements would refuse the assembly and lose a value the model can
    # read exactly.
    assembly_return: Optional[tuple[tuple, ...]] = None
    assembly_note = ""
    if func.returns:
        assembly_return = _singleton_array_returns(func.body, tuple(func.returns))
        if assembly_return is not None:
            assembly_note = "singleton array from assembly"
        else:
            assembly_return = _memory_array_read_returns(
                func.body, tuple(func.returns))
            if assembly_return is not None:
                assembly_note = "memory array element from assembly"
    _parse_block(func.body if assembly_return is None else "", None, guards,
                 guard_text, effects, calls, ordered,
                 unmodelled, allow_locals=not func.state_changing, opaques=opaques,
                 structs=structs, local_types=local_types, aliases=aliases, state_names=state_names, internal_names=internal_names, bare_call_names=bare_call_names)

    # A namespaced-storage pointer (``$``) is an alias of the struct it names.
    # The return extractor reads the body as text, so it needs the rewrite the
    # statement walker already applied.
    return_body = func.body
    if any(root.startswith("__ns_") for root in aliases.values()):
        # A storage-pointer declaration binds a slot, not a value: leaving it in
        # made the extractor substitute ``$`` with the *call* that returns the
        # pointer, so the getter read a member off an unresolved call result.
        return_body = re.sub(
            r"(?m)^\s*[A-Za-z_]\w*\s+storage\s+[A-Za-z_$][\w$]*\s*=\s*[^;]+;",
            "", return_body)
        for alias_name, alias_root in aliases.items():
            if alias_root.startswith("__ns_"):
                return_body = re.sub(_alias_pattern(alias_name), alias_root,
                                     return_body)
    return_exprs, return_text = _return_expressions(return_body, opaques)
    if not return_exprs and assembly_return is not None:
        return_exprs, return_text = assembly_return, assembly_note
    if not return_exprs and func.returns:
        parts = [value.split() for value in func.returns]
        if all(len(part) >= 2 for part in parts):
            names = tuple(part[-1] for part in parts)
            return_exprs = tuple(("id", name) for name in names)
            return_text = "implicit return of " + ", ".join(names)
        elif re.search(r"\breturn\b", func.body):
            # ``returns (uint256) { return $._x; }``: an unnamed return the
            # parser could not read. Falling back to the declaration made the
            # getter return the identifier ``uint256`` -- a silent wrong model.
            unmodelled.append(f"{func.name}: return value could not be read")

    if solvency_predicates:
        guards, guard_text = _lower_solvency_guards(
            guards, guard_text, solvency_predicates, opaques)
        effects, ordered = _lower_solvency_steps(
            effects, ordered, solvency_predicates, opaques)

    if state_names is not None and not unmodelled:
        # A name the model itself writes is in scope, even when it was
        # declared inside a nested block: the audit catches unresolved reads,
        # not a local whose declaration the block walker scoped away.
        assigned = {effect.target for effect in effects if effect.target}
        assigned.update(effect.target.split(".")[0]
                        for effect in effects if effect.target)
        assigned.update(call.assign_to for call in calls if call.assign_to)
        for call in calls:
            assigned.update(target for target in call.assign_targets if target)
        scope = frozenset(
            [*(_param_name(p) for p in func.params),
             *(_param_name(r) for r in func.returns),
             *local_types, *aliases, *state_names, *internal_names,
             *assigned, *(bare_call_names or ()), *opaques]
        )
        problems = _audit_refs((effects, guards, calls), scope)
        if problems:
            unmodelled.extend(problems)

    # A named return variable is in scope for the whole body, and Solidity
    # zero-initialises it. Without it the body cannot read the value it fills
    # (Euler's ``loadAssetCache`` passes its ``assetCache`` to a helper).
    for decl in func.returns:
        parts = decl.split()
        if len(parts) < 2:
            continue
        local_types.setdefault(parts[-1], decl)
    # A ``storage`` local is an alias for a state slot, not a value struct: if
    # it did not resolve to the seeded mapping there is nowhere to write, and
    # inventing a fresh one would report a write the state never took.
    local_structs = tuple(
        name for name, decl in local_types.items()
        if decl and decl.split()[0] in (structs or {})
        and "storage" not in decl.split())

    return OpModel(
        name=func.name,
        params=params,
        param_decls=param_decls,
        struct_params=tuple(struct_params),
        namespaces=tuple(_namespaces_of(aliases, structs)),
        guard_text=tuple(guard_text),
        guards=tuple(guards),
        effects=tuple(effects),
        calls=tuple(calls),
        ordered=tuple(ordered),
        return_expr=return_exprs[0] if return_exprs else None,
        return_exprs=return_exprs,
        return_names=tuple(_param_name(value) for value in func.returns),
        return_types=tuple(_declared_type(value) for value in func.returns),
        return_text=return_text,
        non_reentrant=any(mod == "nonReentrant" for mod in func.modifiers),
        # Pre-0.5 sources have no ``payable`` keyword: a function that reads
        # ``msg.value`` accepts ether all the same (0.5+ rejects the combination,
        # so a non-view function reading it is always a payable entry). The DAO's
        # ``receiveEther`` is exactly this, and without the flag its ``msg.value``
        # guard evaluated at zero and the function could never fund the contract.
        payable=(func.mutability == "payable"
                 or (("msg.value" in (func.body or "")
                      or "__value__" in (func.body or ""))
                     and func.mutability not in ("view", "pure", "constant"))),
        mutability=func.mutability,
        modelled=not unmodelled,
        unmodelled=tuple(unmodelled),
        opaques=tuple(opaques),
        opaque_domains=tuple(opaques.items()),
        locals=tuple(local_types),
        local_structs=local_structs,
        bounded_params=bounded,
    )


def _param_name(param: str) -> str:
    parts = param.split()
    return parts[-1] if parts else param


def _param_domain(param: str, wrap: bool = False) -> list[Any]:
    typ = param.split()[0] if param.split() else ""
    # An array type is checked first: ``address[]`` also starts with
    # ``address``, and flattening it to a scalar address made ``users[i]`` and
    # ``users.length`` unreadable, so every loop over an array parameter was
    # unmodelled. An array parameter takes a bounded list of concrete elements.
    if typ.endswith("]"):
        return _array_domain(typ, wrap)
    if typ.startswith("address"):
        return ADDRESS_DOMAIN
    if typ.startswith("bool"):
        return [True, False]
    if typ.startswith(("uint", "int")):
        return LEGACY_UINT_DOMAIN if wrap else UINT_DOMAIN
    return ["0x"]


_COMPARISON_KINDS = ("<", ">", "<=", ">=", "==", "!=")


def _reads_time(node: Any) -> bool:
    return (isinstance(node, tuple) and node[:1] == ("member",)
            and len(node) == 3 and node[1] == ("id", "block")
            and node[2] == "timestamp")


def _time_gate(node: Any) -> tuple[bool, set[str]]:
    """``(compares the clock, called function names)`` for an expression tree.

    A guard that *compares* ``block.timestamp`` decides whether the operation
    applies at all, so the time the caller sends at is an input of that
    operation. A timestamp read inside arithmetic (an accrual) gates nothing and
    is deliberately not offered: multiplying every rate calculation by five
    would pay for itself in search cost and buy nothing.
    """
    hit = False
    calls: set[str] = set()
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, tuple):
            if _reads_time(item):
                continue
            if (item[:1] == ("bin",) and len(item) == 4
                    and item[1] in _COMPARISON_KINDS
                    and any(_reads_time(side) for side in item[2:])):
                hit = True
            if item[:1] == ("call",) and len(item) > 1 and isinstance(item[1], str):
                calls.add(item[1])
            stack.extend(part for part in item[1:] if isinstance(part, tuple))
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return hit, calls


def _reads_time_gate(model: Any, callables: dict, seen: Optional[set] = None) -> bool:
    """True when ``model``'s reachability depends on the clock, directly or
    through a helper it calls (``proposalPassed(id)`` is where the DAO's
    deadline lives)."""
    seen = set() if seen is None else seen
    if model is None or model.name in seen:
        return False
    seen.add(model.name)
    exprs: list[Any] = [*getattr(model, "guards", ())]
    for st in getattr(model, "ordered", ()):
        exprs.extend(value for value in vars(st).values() if isinstance(value, tuple))
    if model.return_expr is not None:
        exprs.append(model.return_expr)
    for expr in exprs:
        hit, calls = _time_gate(expr)
        if hit:
            return True
        for name in calls:
            helper = callables.get(name)
            if helper is not None and _reads_time_gate(helper, callables, seen):
                return True
    return False


#: Effect kinds that write a state slot. A ``revert``/``require`` aborts; a
#: ``call`` moves value or runs code. Neither stores an address for a later call.
_WRITE_EFFECT_KINDS = frozenset({"assign", "add", "sub", "mul", "div", "mod"})
#: A bare state-variable name (no index, member or call).
_IDENT_ONLY = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def _is_actor_value(value: Any, params: tuple[str, ...]) -> bool:
    """Whether an expression is a parameter or ``msg.sender`` (an actor choice)."""
    if not isinstance(value, tuple) or not value:
        return False
    if value[0] == "sender":
        return True
    return value[0] == "id" and len(value) > 1 and value[1] in params


def _slot_written_name(effect: Any) -> str:
    """The name a write stores into: a struct member, else a bare state slot."""
    if effect.member:
        return effect.member
    target = effect.target or ""
    return target if _IDENT_ONLY.fullmatch(target) else ""


def _actor_chosen_slots(models: Any) -> frozenset[str]:
    """State slots an operation stores a parameter or ``msg.sender`` into.

    ``newProposal(recipient, ...)`` writes ``p.recipient = _recipient``, so a
    later ``p.recipient.call(...)`` reaches an address the actor picked -- the
    same callback ``msg.sender.call`` already models, one hop removed. A slot
    written only from a literal or from another slot is not one of these: the
    actor does not choose the code at the other end.
    """
    out: set[str] = set()
    for model in models:
        params = tuple(getattr(model, "params", ()))
        for effect in getattr(model, "effects", ()):
            if effect.local or effect.kind not in _WRITE_EFFECT_KINDS:
                continue
            name = _slot_written_name(effect)
            if name and _is_actor_value(effect.value, params):
                out.add(name)
    return frozenset(out)


#: The longest array a parameter may hold, so the alphabet (and a loop over it)
#: stays finite. A longer runtime array is outside the model and is reported.
MAX_ARRAY = 2


def _array_domain(typ: str, wrap: bool = False) -> list[list[Any]]:
    """A bounded set of concrete arrays for an array-typed parameter.

    The element domain is the declared base type's domain; each candidate is a
    list of at most ``MAX_ARRAY`` elements drawn from it (plus the empty array),
    so ``users[i]`` reads a concrete address and ``users.length`` a concrete
    length. Sound for the declared bound; a longer array is a declared gap.
    """
    base_type = typ[: typ.rindex("[")]
    if base_type.startswith("address"):
        base = list(ADDRESS_DOMAIN)
    elif base_type.startswith("bool"):
        base = [True, False]
    elif base_type.startswith(("uint", "int")):
        base = list(LEGACY_UINT_DOMAIN if wrap else UINT_DOMAIN)
    else:
        base = ["0x"]
    candidates: list[list[Any]] = [[]]
    for length in range(1, MAX_ARRAY + 1):
        candidate = base[:length]
        if len(candidate) == length and candidate not in candidates:
            candidates.append(candidate)
    return candidates


# --------------------------------------------------------------------------- #
# The synthesised target
# --------------------------------------------------------------------------- #

@dataclass
class SynthesisReport:
    contract: str
    path: str
    modelled_ops: tuple[str, ...]
    unmodelled_ops: tuple[str, ...]
    unmodelled_statements: tuple[str, ...]
    invariants: tuple[str, ...]
    notes: tuple[str, ...] = field(default_factory=tuple)
    external_calls: tuple[str, ...] = ()
    #: The model-coverage ledger (see :mod:`blackheart.ingest.model_coverage`).
    model_coverage: dict = field(default_factory=dict)
    #: Every in-tree creation this contract makes, with the constructor state it
    #: applies to the child (or the reason it cannot). The composition applies
    #: the seed; an unapplied creation is a named coverage gap.
    creations: tuple[CreationBinding, ...] = ()
    #: True when arithmetic wraps (pre-0.8 semantics).
    wrap: bool = False
    #: The Solidity pragma the semantics were derived from, if any.
    pragma: str = ""


def apply_seed(state: dict, seed: dict) -> None:
    """Deep-merge a declared initial deployment state into ``state``.

    A seed is an explicit assumption about a configured deployment, never a
    guessed value: unknown keys are still merged, so the caller's test must
    assert the shape it expects.
    """
    for key, value in seed.items():
        if isinstance(value, dict) and isinstance(state.get(key), dict):
            apply_seed(state[key], value)
        else:
            state[key] = copy.deepcopy(value)


def _restore_in_place(target: dict, snapshot: dict) -> None:
    """Roll ``target`` back to ``snapshot``, keeping the identity of every
    mapping present in both, so a storage pointer bound before the rollback
    still aliases the state it was bound to."""
    for key in list(target):
        if key not in snapshot:
            del target[key]
    for key, value in snapshot.items():
        current = target.get(key)
        if isinstance(current, dict) and isinstance(value, dict):
            _restore_in_place(current, value)
        else:
            target[key] = copy.deepcopy(value)


class SynthesizedTarget(Target, PureState):
    """A Target whose operations are a contract's own external functions."""

    def __init__(self, contract: ContractSurface, op_models: tuple[OpModel, ...],
                 invariants: tuple[InvariantSpec, ...], owner_var: str,
                 mappings: tuple[str, ...], scalars: tuple[str, ...],
                 helpers: tuple[OpModel, ...] = (),
                 super_helpers: tuple[OpModel, ...] = (),
                 hooks: frozenset[str] = frozenset(),
                 no_effect: frozenset[str] = frozenset(),
                 may_revert: frozenset[str] = frozenset(),
                 wrap: bool = False,
                 stale_rate: Optional[tuple[str, tuple, str]] = None,
                 share_issuance: Optional[tuple[str, tuple[str, ...]]] = None,
                 share_price: Optional[tuple[str, str]] = None,
                 array_vars: tuple[tuple[str, str], ...] = (),
                 namespaces: dict[str, tuple[tuple[str, str], ...]] | None = None,
                 array_length: int = 2,
                 allowance_unmatched: frozenset[str] = frozenset(),
                 reserve_claims: tuple[tuple[str, str], ...] = ()) -> None:
        self.contract = contract
        self.name = f"ingest:{contract.name}"
        #: ``(reserve slot, token expression)`` the contract's own predicate
        #: asserts. The composition derives ``reserve-backing`` from it.
        self.reserve_claims = tuple(reserve_claims)
        self._op_models = {m.name: m for m in op_models}
        #: Why the last attempted operation could not apply, innermost first.
        #: The clean-search report names it instead of a generic refusal.
        self.last_failure: Optional[str] = None
        #: Internal/private helpers, resolvable as inlined calls but never
        #: offered to the certifier as operations of their own.
        self._helpers = {m.name: m for m in helpers}
        self._callables = {**self._helpers, **self._op_models}
        #: Base-chain models, keyed ``super.<name>`` so the recursion guard
        #: never confuses an override with the definition it shadows.
        self._super_helpers = {
            m.name[len("super."):] if m.name.startswith("super.") else m.name: m
            for m in super_helpers}
        #: ``internal virtual`` declarations with no body. The call is assumed
        #: to have no effect; the report says so.
        self._hooks = frozenset(hooks)
        #: Helpers proven to write none of this contract's state: a call is a no-op.
        self._no_effect = no_effect
        #: No-effect helpers that can still abort the caller; a call to one is
        #: executed, never skipped, because the abort is the guard.
        self._may_revert = frozenset(may_revert)
        self._invariants = invariants
        #: Operations that spend another holder's balance without consuming the
        #: allowance: the step records it so the invariant can read it.
        self._allowance_unmatched = allowance_unmatched
        self._owner_var = owner_var
        self._mappings = mappings
        self._scalars = scalars
        self._array_vars = array_vars
        self.array_length = array_length
        #: Pre-0.8 arithmetic wraps; 0.8+ reverts unless the effect is unchecked.
        self._wrap = wrap
        #: ``(stored variable, live expression, live source)`` when the contract
        #: settles a claim at a rate it cached earlier. The check is evaluated at
        #: the end of an operation that *reads* the cached rate, so a settlement
        #: that refreshes it first (``stored = live(); use(stored)``) is clean.
        self._stale_rate = stale_rate
        self._share_issuance = share_issuance
        #: ``(share supply scalar, ether slot)`` when the contract's ether backs a
        #: share token. The price ``ether / supply`` is the claim each share has
        #: on the balance; a payout that leaves without burning its shares lowers
        #: it, and the remaining holders absorb the difference.
        self._share_price = share_price
        #: Every construction input, so ``fresh_instance`` rebuilds the *same*
        #: model. Re-listing the fields there let a new one drift out of the
        #: verifier's re-run (the share-issuance flag was missing, so a real
        #: witness failed to reproduce on a weaker model).
        self._ctor_args: dict[str, Any] = dict(
            contract=contract, op_models=op_models, invariants=invariants,
            owner_var=owner_var, mappings=mappings, scalars=scalars,
            helpers=helpers, super_helpers=super_helpers, hooks=hooks,
            no_effect=no_effect, may_revert=may_revert, wrap=wrap,
            stale_rate=stale_rate, share_issuance=share_issuance,
            share_price=share_price, array_vars=array_vars,
            namespaces=namespaces, array_length=array_length,
        )
        #: ``__ns_<Type>`` -> the struct's fields. Seeded on every reset so a
        #: namespaced-storage read resolves to a slot the model owns.
        self._namespaces = dict(namespaces or {})
        #: A declared initial deployment state, merged on every reset.
        self.seed: dict = {}
        #: State slots the constructor copies from its own parameters. They are
        #: deployment inputs the search chooses (``__deploy__<slot>``), never a
        #: value the model assumes.
        self.deploy_inputs: tuple[str, ...] = ()
        #: Slots whose value is fixed at deployment and written nowhere in the
        #: source (a Vyper ``immutable``). Reading one as zero invents a
        #: deployment state -- ``N_COINS_128 = 0`` starts a coin loop at coin 0
        #: -- so each is a declared input of every operation that reads it.
        self.immutable_inputs: tuple[str, ...] = ()
        #: Filled by :func:`synthesize`; an absent ledger means "not recorded",
        #: never "complete".
        self.model_coverage: dict = {}
        #: Optional branch-hit ledger: op -> {effect index -> {True, False}}.
        #: ``None`` disables tracking; a caller enables it before a search.
        self.branch_hits: dict[str, dict[int, set[bool]]] | None = None
        #: Optional guard-hit ledger: op -> {guard index -> {True, False}}.
        self.guard_hits: dict[str, dict[int, set[bool]]] | None = None
        #: The transition reads and writes only the state argument, so the
        #: certifier deduplicates states instead of enumerating every sequence.
        #: The corpus differential pins that no violation is lost or invented.
        self._explore_states = True

    def enable_state_exploration(self) -> None:
        """Let the certifier explore the state space (the default)."""
        self._explore_states = True

    def disable_state_exploration(self) -> None:
        """Enumerate every sequence instead of deduplicating states."""
        self._explore_states = False

    def state_is_isolated(self) -> bool:
        """True when state exploration is enabled for this target."""
        return self._explore_states

    def inlined_steps(self, model: OpModel, depth: int = 4) -> tuple:
        """The operation's steps with internal calls the model executes in place.

        ``OpModel.ordered`` holds only the operation's own statements, so a
        write performed by an inlined helper was invisible to every summary the
        composition reads from it (which mappings an operation credits, which
        token it pulls in).
        """
        out: list = []
        for step in model.ordered:
            callee = (self._callables.get(step.op)
                      if isinstance(step, _Call) and not step.receiver else None)
            if callee is not None and callee is not model and depth > 0:
                binding = dict(zip(callee.params, step.args))
                out.extend(_subst_step(inner, binding)
                           for inner in self.inlined_steps(callee, depth - 1))
            else:
                out.append(step)
        return tuple(out)

    def inflow_claims(self, model: OpModel) -> set[str]:
        """Mappings credited, in the asset a transfer brought in, by this op."""
        steps = self.inlined_steps(model)
        state_names = set(self._mappings) | set(self._scalars) | set(self._namespaces)
        # An unindexed assignment to a name that is not state is a frame local
        # (``gross = amount + fee``). ``_Effect.local`` is not the marker here:
        # a mapping write carries it as ``None`` too.
        locals_: dict[str, tuple] = {}
        for step in steps:
            if (isinstance(step, _Effect) and step.kind == "assign"
                    and step.index is None and step.target
                    and step.target not in state_names):
                locals_[step.target] = step.value

        def resolve(expr):
            for _ in range(8):
                if not (isinstance(expr, tuple) and expr and expr[0] == "id"
                        and expr[1] in locals_):
                    break
                expr = locals_[expr[1]]
            return expr

        amounts = []
        for step in steps:
            if not isinstance(step, _Call) or step.op not in ("transfer", "transferFrom"):
                continue
            index = 0 if step.op == "transfer" else 1
            if (len(step.args) > index + 1 and step.args[index] == ("id", "this")):
                amounts.append(resolve(step.args[index + 1]))
        if not amounts:
            return set()
        out: set[str] = set()
        for step in steps:
            if (isinstance(step, _Effect) and not step.local and step.index is not None
                    and step.kind in ("assign", "add")):
                credited = resolve(step.value)
                if any(_asset_component(credited, amount) for amount in amounts):
                    out.add(step.target)
        return out

    def reset(self) -> dict:
        state: dict[str, Any] = {m: {} for m in self._mappings}
        for var in self._scalars:
            state[var] = OWNER_SENTINEL if var == self._owner_var else 0
        for var, typ in self._array_vars:
            state[var] = _seed_state_array(typ, self.array_length)
        for root, fields in self._namespaces.items():
            # A namespaced-storage struct (``ERC20Storage``) is a real slot: a
            # read must land on a zero, not on an absent key.
            state[root] = {name: ({} if "mapping" in typ
                                  else ("" if "string" in typ else 0))
                           for name, typ in fields}
        if self.uses_ether:
            state[_ETHER] = EXOGENOUS_ETHER if self._exogenous_ether else 0
            state[_ETHER_FLOW] = {}
        if self._stale_rate:
            state["__stale_rate__"] = 0
        if self._share_issuance:
            state["__zero_shares__"] = 0
        if self.seed:
            apply_seed(state, self.seed)
        return state

    @property
    def _exogenous_ether(self) -> bool:
        models = (*self._op_models.values(), *self._helpers.values())
        return not _models_use_ether(models) and any(
            _reads_own_balance(model) for model in models)

    @property
    def uses_ether(self) -> bool:
        """Whether this contract's model touches value: ``msg.value``, its own
        balance, or a payment. Only then does the state carry an ether slot."""
        return _models_use_ether(
            (*self._op_models.values(), *self._helpers.values())
        ) or self._exogenous_ether

    def _rate_scales(self) -> list[int]:
        """Values large enough to move the rate a stale-rate invariant measures.

        A settlement at a cached rate is only reachable if some operation can
        move the live rate by more than integer division truncates. Against a
        pool of 1000e18 and a 1e18-scaled price, a parameter domain of
        ``{0, 1, 2, 100}`` cannot move anything, so the defect is unreachable for
        a reason that has nothing to do with the code. The scales are derived
        from the contract's own seeded magnitudes, and only when such an
        invariant exists.
        """
        if not self._stale_rate:
            return []
        stored, live_expr, _ = self._stale_rate
        names: list[str] = [stored]

        def walk(node: Any) -> None:
            if isinstance(node, tuple):
                if node[:1] == ("id",) and len(node) > 1 and node[1] in self.seed:
                    names.append(node[1])
                for part in node[1:]:
                    walk(part)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        walk(live_expr)
        pool = [self.seed[n] for n in names
                if isinstance(self.seed.get(n), int) and self.seed[n] > 2]
        if not pool:
            return []
        base = min(pool)
        return [v for v in (base // 1000, base // 100, base // 10) if v > 2]

    def _threshold_scales(self) -> list[int]:
        """Values that cross a threshold the contract compares against.

        A cap invariant asserts ``supply <= cap``, but the declared domain of a
        mint amount is ``{0, 1, 2, 100}``; against a cap of 1000 no sequence can
        exceed it, so a cap break is unreachable for a reason that has nothing
        to do with the code. The values are the cap's own neighbours, derived
        from the seeded state and offered only when that invariant exists.
        """
        scalars = [k for k, v in self.seed.items()
                   if isinstance(v, int) and not isinstance(v, bool)]
        pair = _cap_pair(scalars)
        if pair is None:
            return []
        cap = self.seed[pair[1]]
        if not isinstance(cap, int) or cap <= 2:
            return []
        return sorted({cap, cap + 1, cap - 1})

    def state_changing_ops(self) -> frozenset[str]:
        """The modelled operations whose mutability allows a state write."""
        return frozenset(
            name for name, model in self._op_models.items()
            if model is not None and model.modelled
            and model.mutability not in ("view", "pure"))

    def ops(self) -> list[OpSpec]:
        specs: list[OpSpec] = []
        scales = self._rate_scales()
        thresholds = self._threshold_scales()
        for model in self._op_models.values():
            domain = {}
            for name, decl in zip(model.params, model.param_decls or model.params):
                domain[name] = _param_domain(decl, wrap=self._wrap)
                if scales and "int" in decl:
                    domain[name] = sorted({*domain[name], *scales})
                if thresholds and "int" in decl:
                    domain[name] = sorted({*domain[name], *thresholds})
                if name in model.bounded_params:
                    # A loop bound / array length: keep it within the unroll and
                    # array bound so the model never under-counts iterations.
                    domain[name] = [0, 1, 2]
            declared = dict(model.opaque_domains)
            for name in model.opaques:
                domain[name] = list(declared.get(name, (0, 1, 10 ** 18)))
            if model.payable:
                domain["__value__"] = list(VALUE_DOMAIN)
            if _reads_time_gate(model, self._callables):
                domain["__block_timestamp__"] = list(TIME_DOMAIN)
            readable = {**self._pure_helpers, **self._callables}
            # A deployment value matters when it gates reachability: a guard, or
            # the condition on a state write or a call. A value the body merely
            # reads changes arithmetic, not what is reachable, so it is not
            # offered. ``createTokenProxy`` writes ``balances`` only inside
            # ``if (now < closingTime && ...)``, so ``closingTime`` gates the
            # deposit without appearing in a ``guards`` list.
            gate_exprs = _gate_exprs(model)
            for slot in self.deploy_inputs:
                if _reads_slot(gate_exprs, slot, readable):
                    domain["__deploy__" + slot] = list(DEPLOY_DOMAIN)
            # An immutable is read, not gated: it bounds a loop or scales an
            # amount, and a zero would be a fabricated deployment state. Any
            # read makes it an input.
            for slot in self.immutable_inputs:
                if _reads_slot(_model_exprs(model), slot, readable):
                    domain["__deploy__" + slot] = list(DEPLOY_DOMAIN)
            specs.append(OpSpec(model.name, list(ACTORS), domain,
                                description="ingested contract function"))
        return specs

    def op_models(self) -> tuple[OpModel, ...]:
        """The interpreted operations, for a symbolic pass over the same model."""
        return tuple(self._op_models.values())

    @property
    def actor_chosen_slots(self) -> frozenset[str]:
        """Slots the actor stores an address into (``p.recipient = _recipient``).

        A later ``p.recipient.call(...)`` reaches code the actor picked, so the
        composition offers it the bounded re-entry ``msg.sender.call`` already
        gets, and the ledger counts the edge as modelled rather than unresolved.
        """
        cached = self.__dict__.get("_actor_chosen_cache")
        if cached is None:
            cached = _actor_chosen_slots(self._callables.values())
            self.__dict__["_actor_chosen_cache"] = cached
        return cached

    def op_model(self, name: str) -> Optional[OpModel]:
        return self._op_models.get(name)

    def with_guard(self, op: str, guard: tuple, text: str = "") -> "SynthesizedTarget":
        """A copy of this target whose ``op`` requires ``guard`` first.

        The minimal control a certificate implies: the witness must still break
        this target and must not break the copy. It changes the model, never the
        source -- a source-level control is ``blackheart/control.py``'s job.
        """
        import copy as _copy

        clone = _copy.deepcopy(self)
        model = clone._op_models.get(op)
        if model is None:
            raise KeyError(op)
        patched = replace(model, guards=tuple(model.guards) + (guard,),
                          guard_text=tuple(model.guard_text) + (text,))
        clone._op_models[op] = patched
        clone._callables[op] = patched
        return clone

    def with_effect(self, op: str, effect: Any, *,
                    before_call: bool = True) -> "SynthesizedTarget":
        """A copy of this target whose ``op`` performs ``effect`` before it pays.

        The minimal control a solvency witness implies: the claim is debited
        before the payout, so a re-entrant call reads the zeroed claim. The
        effect goes in *front of the first external call*, not in front of the
        operation -- a debit before the read of ``amount`` would leave the
        payout with nothing to send and look like a fix for the wrong reason.
        It changes the model, never the source.
        """
        import copy as _copy

        clone = _copy.deepcopy(self)
        model = clone._op_models.get(op)
        if model is None:
            raise KeyError(op)
        items = tuple(model.ordered)
        if items:
            call_at = next((i for i, item in enumerate(items)
                            if isinstance(item, _Call)), len(items))
            position = call_at if before_call else len(items)
            patched = replace(model, ordered=items[:position] + (effect,)
                              + items[position:],
                              effects=tuple(model.effects) + (effect,))
        else:
            patched = replace(model, effects=(effect,) + tuple(model.effects))
        clone._op_models[op] = patched
        clone._callables[op] = patched
        return clone

    def fresh_instance(self) -> "SynthesizedTarget":
        """A new target with the same surface and no shared mutable state.

        The independent verifier requires a fresh instance, not a reset of the
        instance that produced the witness. It is rebuilt from the construction
        inputs, so the re-run executes the same model the witness came from.
        The live operation and helper tables are read from the instance, because
        a patched clone or a link-wired composition replaces them after
        construction.
        """
        args = dict(self._ctor_args)
        args["op_models"] = tuple(self._op_models.values())
        args["helpers"] = tuple(self._helpers.values())
        args["invariants"] = tuple(self._invariants)
        fresh = type(self)(**args)
        fresh.model_coverage = dict(self.model_coverage)
        fresh.seed = copy.deepcopy(self.seed)
        fresh.deploy_inputs = self.deploy_inputs
        fresh.immutable_inputs = self.immutable_inputs
        fresh._explore_states = self._explore_states
        fresh.branch_hits = None
        fresh.guard_hits = None
        return fresh

    def invariants(self) -> list[InvariantSpec]:
        return list(self._invariants)

    def retarget_authority(self, seed: dict) -> None:
        """A created child's authority slot starts at its creator, not the sentinel.

        The reset state uses ``OWNER_SENTINEL`` so an unprivileged write to the
        owner slot is a real violation. A child deployed by an in-tree contract
        legitimately starts with that contract as its owner, so the invariant is
        retargeted to "stays the creator" -- still broken by an unprivileged
        write, never by the deployment that created it.
        """
        out: list[InvariantSpec] = []
        for inv in self._invariants:
            if inv.inv_id.startswith("authorization:"):
                slot = inv.inv_id.split(":", 1)[1]
                if slot in seed:
                    out.append(InvariantSpec(
                        inv.inv_id, inv.title,
                        (lambda name, value: lambda state: state.get(name) == value)(
                            slot, seed[slot]),
                        inv.severity_if_broken))
                    continue
            out.append(inv)
        self._invariants = tuple(out)

    def snapshot(self, state: dict) -> dict:
        snap = {}
        for key, value in state.items():
            # Sort by the rendered key: a mapping can legitimately hold both
            # integer and string keys (an array-like slot beside a ledger), and
            # `sorted(items)` raised TypeError on exactly that, crashing the
            # snapshot of every target that later gained a mixed-key field.
            snap[key] = (dict(sorted(value.items(), key=lambda kv: str(kv[0])))
                         if isinstance(value, dict) else value)
        return snap

    @property
    def _pure_helpers(self) -> dict[str, "OpModel"]:
        """Helpers whose whole behaviour is their return value.

        A helper that moves state must not resolve from an expression: only its
        return would be evaluated, and its effects silently dropped.
        """
        return {name: model for name, model in self._helpers.items()
                if model.modelled and not model.effects and not model.calls}

    @property
    def _functions(self) -> dict[str, "OpModel"]:
        """Models resolvable from an expression: ops plus effect-free helpers."""
        return {**self._pure_helpers, **self._op_models}

    def apply_ordered(self, state: dict, model: Optional[OpModel], actor: str,
                      params: dict[str, Any], *,
                      on_call: Optional[Any] = None,
                      on_view: Optional[Any] = None,
                      _stack: Optional[set[str]] = None,
                      frame_out: Optional[dict] = None,
                      credit_value: bool = True) -> bool:
        """Apply guards and source-ordered effects, delegating calls.

        ``on_call(call, caller_state)`` handles an external call; an internal
        call (receiver ``""``) is executed against this target's own state.
        ``on_view(receiver, method, args, caller_state)`` resolves a view call
        inside an expression. With no handler a call is skipped: a single
        contract must not pretend another contract's state moved.
        """
        if model is None or not model.modelled:
            return False
        stack = _stack if _stack is not None else set()
        if model.name in stack:
            return False
        stack.add(model.name)
        if model.struct_params:
            # The certifier bound one input per leaf field; the body reads the
            # struct, so rebuild it here rather than change the body.
            params = dict(params)
            for param_name, spec in model.struct_params:
                params[param_name] = _materialise_struct(spec, params)
        # Apply in place and roll back on failure. A per-call deepcopy-and-swap
        # detaches a storage-pointer local from the state it aliases, so a
        # write through a pointer a helper returned (Euler's
        # ``assetStorage = CALLER()``) was silently lost.
        snapshot = copy.deepcopy(state)

        def fail() -> bool:
            # Restore in place. Replacing the whole mapping would orphan every
            # storage pointer a helper already returned (Euler binds
            # ``assetStorage`` once and writes through it), so a rolled-back
            # helper would silently redirect later writes into a dead copy.
            _restore_in_place(state, snapshot)
            return False
        ctx = {"functions": self._functions, "helpers": self._pure_helpers,
               "all_helpers": self._callables, "target": self,
               "on_view": on_view, "on_call": on_call,
               # An expression that calls a state-changing helper executes it
               # in this frame; the stack it is handed must know this body.
               "call_stack": frozenset(stack),
               "wrap": self._wrap, "legacy": self._wrap,
               # Declared locals live in the frame: a call's return assigned to
               # one must not be written to the contract's state.
               "locals": {name: ({} if name in model.local_structs else 0)
                          for name in model.locals},
               "struct_locals": frozenset(model.local_structs),
               # The frame's bindings, so a call handler can resolve a receiver
               # that is a parameter (`_pay(address to)` calls `to`).
               "params": params}
        #: One ``if`` is one decision. The parser stamps the same condition
        #: object on every statement of the block it guards, so the condition's
        #: identity is the block's, and evaluating it once per block is what
        #: Solidity does. Re-reading it per statement dropped the rest of a block
        #: whose own first write falsified its guard: the DAO's ``splitDAO``
        #: writes ``splitData[0].newDAO`` and then skipped
        #: ``splitBalance``/``rewardToken``/``totalSupply``, leaving the split's
        #: divisor at zero and the operation dead.
        branch_conditions: dict[int, bool] = {}

        def branch_passes(item: Any) -> Optional[bool]:
            if item.condition is None:
                return None
            key = id(item.condition)
            if key not in branch_conditions:
                branch_conditions[key] = bool(
                    _eval(item.condition, state, actor, params, ctx))
            return branch_conditions[key]
        try:
            # A deployment input is a fact about the deployment, not about the
            # call, so the first operation that carries one fixes it in the state
            # and every later read -- this body, a helper (``divisor()`` reads
            # ``closingTime``), a nested frame -- sees the same value. Without it
            # a helper's frame has no ``__deploy__`` key and falls back to the
            # unseeded zero.
            chosen = state.get(_DEPLOY_CHOSEN)
            if not isinstance(chosen, tuple):
                chosen = ()
            for key in [k for k in params if k.startswith("__deploy__")]:
                slot = key[len("__deploy__"):]
                if slot not in state:
                    continue
                if slot not in chosen:
                    # The value lives in the slot, never in a numeric map: a
                    # dict of slot -> number would read as an asset map and
                    # invent value for the attacker.
                    state[slot] = params[key]
                    chosen = chosen + (slot,)
                    state[_DEPLOY_CHOSEN] = chosen
                params = {**params, key: state[slot]}
            if model.payable and credit_value:
                # ``msg.value`` arrives with the call, before the first guard:
                # a revert still rolls it back with the rest of the snapshot.
                # An *internal* call does not re-credit it: the value came with
                # the transaction, and the DAO's fallback forwarding it to
                # ``createTokenProxy`` must not double the contract's balance.
                sent = params.get("__value__", 0)
                state[_ETHER] = state.get(_ETHER, 0) + sent
                if sent and _ETHER_FLOW in state:
                    flow = state[_ETHER_FLOW]
                    flow[actor] = flow.get(actor, 0) - sent
            for guard_index, guard in enumerate(model.guards):
                try:
                    passed = bool(_eval(guard, state, actor, params, ctx))
                    self._record_guard(model.name, guard_index, passed)
                    if not passed:
                        text = (model.guard_text[guard_index]
                                if guard_index < len(model.guard_text) else "")
                        self.last_failure = (
                            f"{model.name}: guard {guard_index} refused"
                            + (f" ({text})" if text else ""))
                        return fail()
                except (ValueError, TypeError, KeyError) as exc:
                    self.last_failure = (
                        f"{model.name}: guard {guard_index} raised {exc!r}")
                    return fail()
            candidate = state
            items = model.ordered or (tuple(model.effects) + tuple(model.calls))
            for index, item in enumerate(items):
                if isinstance(item, _Call) and item.receiver_expr is not None:
                    try:
                        resolved = _eval(item.receiver_expr, candidate, actor,
                                         params, ctx)
                    except (ValueError, TypeError, KeyError, ZeroDivisionError):
                        return fail()
                    item = replace(item, receiver=resolved,
                                   receiver_expr=None)
                if (isinstance(item, _Call) and item.condition is not None
                        and (item.branch_value
                             or self._is_conditional_revert(item))):
                    # ``if (!success) revert FailedCall();`` only aborts on the
                    # branch. Dispatching the revert unconditionally made every
                    # caller of ``Address.verifyCallResult`` refuse on the
                    # success path too. Only a revert-only callee is gated here:
                    # any other conditional call stays an over-approximation
                    # (its effect is explored whether or not the branch runs).
                    try:
                        passed = branch_passes(item)
                    except (ValueError, TypeError, KeyError, ZeroDivisionError):
                        return fail()
                    self._record_branch(model.name, index, passed)
                    if not passed:
                        continue
                if (isinstance(item, _Call) and item.condition is not None
                        and not item.branch_value
                        and not self._is_conditional_revert(item)
                        and (self._own_receiver(item)
                             or params.get("__reenter__", "none") == "none")):
                    # A call's condition is the enclosing ``if`` -- a *guard*
                    # deciding whether the call happens, which is not the same
                    # as the call's unknown outcome. An internal call's body is
                    # modelled, so its branch is exact. A plain external transfer
                    # (no re-entry chosen) also has an evaluable guard: skipping
                    # a payout whose guard is false stops ``refund`` paying when
                    # ``now > closingTime && !isFueled`` is false. A chosen
                    # re-entry keeps the over-approximation -- the callback's
                    # effect is the unknown part, and exploring it is the point
                    # of the re-entrancy model. A condition the model cannot
                    # evaluate fails closed for an internal call and keeps the
                    # over-approximation for an external one.
                    try:
                        passed = branch_passes(item)
                    except (ValueError, TypeError, KeyError, ZeroDivisionError):
                        if self._own_receiver(item):
                            return fail()
                        passed = True
                    self._record_branch(model.name, index, passed)
                    if not passed:
                        continue
                if isinstance(item, _Call):
                    if self._own_receiver(item):
                        # ``this.f()`` is an external self-call: ``f`` runs with
                        # ``msg.sender == address(this)``, never the actor.
                        sender = "this" if item.receiver == "this" else None
                        if not self._apply_internal(candidate, item, actor, params,
                                                    ctx, on_call, on_view, stack,
                                                    sender=sender):
                            if self.last_failure is None:
                                self.last_failure = (
                                    f"{model.name}: step {index} call {item.op} "
                                    "could not be modelled")
                            return fail()
                    elif on_call is not None:
                        result = on_call(item, candidate, ctx)
                        if isinstance(result, CallResult):
                            if result.unmodelled and is_native_transfer(item):
                                # The handler could not resolve the receiver, but a
                                # native payment needs no callee code: it pays, and
                                # the model moves the ether to the named address.
                                if not self._pay_native(item, candidate, actor,
                                                        params, ctx):
                                    return fail()
                                continue
                            if result.unmodelled and item.assign_fallback is not None:
                                # A call whose callee is unmodelled: its return is
                                # the declared bounded input (opaque), not a guess,
                                # so the field/branch stays reachable.
                                try:
                                    value = _eval(item.assign_fallback, candidate,
                                                  actor, params, ctx)
                                    if item.assign_lvalue is not None:
                                        self._write_lvalue(candidate,
                                                           item.assign_lvalue,
                                                           value, actor, params, ctx)
                                    else:
                                        ctx.setdefault("locals", {})[item.assign_to] = value
                                except (ValueError, TypeError, KeyError):
                                    return fail()
                                continue
                            if not result.returned:
                                return fail()
                            if item.require_return:
                                if not result.values or not result.values[0]:
                                    return fail()
                            if item.assign_lvalue is not None:
                                if not result.values:
                                    return fail()
                                try:
                                    self._write_lvalue(candidate, item.assign_lvalue,
                                                       result.values[0], actor,
                                                       params, ctx)
                                except (ValueError, TypeError, KeyError):
                                    return fail()
                            targets = item.assign_targets or (
                                (item.assign_to,) if item.assign_to else ())
                            if targets:
                                if any(targets[len(result.values):]):
                                    return fail()
                                locals_ = ctx.setdefault("locals", {})
                                for target, value in zip(targets, result.values):
                                    if target and target in locals_:
                                        locals_[target] = value
                                    else:
                                        candidate[target] = value
                        elif not result:
                            # The handler declined: a native payment still moves
                            # its ether; anything else is an unresolved call.
                            if not is_native_transfer(item):
                                return fail()
                            if not self._pay_native(item, candidate, actor,
                                                    params, ctx):
                                return fail()
                    elif item.assign_lvalue is not None:
                        if item.assign_fallback is not None:
                            # An unlinked external call's return written into a
                            # struct/index field is a bounded input: bind it so the
                            # field is a value the certifier explores, never a
                            # silent zero that would make a downstream
                            # ``require(field >= min)`` wrongly unreachable.
                            try:
                                value = _eval(item.assign_fallback, candidate,
                                              actor, params, ctx)
                                self._write_lvalue(candidate, item.assign_lvalue,
                                                   value, actor, params, ctx)
                            except (ValueError, TypeError, KeyError):
                                return fail()
                            continue
                        # Otherwise an external call with no link is unmodelled:
                        # never treat an unknown outcome as success.
                        return fail()
                    elif (_is_actor_receiver(item, params, actor)
                          or is_native_transfer(item)):
                        # No handler: the actor's own account accepts, and a
                        # native ``transfer``/``send`` to a fixed address runs no
                        # code the model needs -- either way the ether leaves and
                        # lands with whoever the receiver names.
                        if not self._pay_native(item, candidate, actor, params, ctx):
                            return fail()
                    elif item.assign_fallback is not None:
                        # An unlinked getter's return is a bounded input.
                        ctx.setdefault("locals", {})[item.assign_to] = _eval(
                            item.assign_fallback, candidate, actor, params, ctx)
                    elif item.assign_fallbacks:
                        # An unlinked call's tuple result is a bounded input per
                        # target: ``(bool ok, bytes memory data) = t.staticcall``
                        # binds both, so the guard that reads them stays reachable.
                        locals_ = ctx.setdefault("locals", {})
                        try:
                            values = tuple(
                                _eval(fb, candidate, actor, params, ctx) if fb else 0
                                for fb in item.assign_fallbacks)
                        except (ValueError, TypeError, KeyError, ZeroDivisionError):
                            return fail()
                        for target, value in zip(item.assign_targets, values):
                            if target:
                                locals_[target] = value
                    elif item.require_return:
                        # An external call with no link is unmodelled: never
                        # treat an unknown outcome as success.
                        return fail()
                    continue
                try:
                    if item.condition is not None:
                        passed = branch_passes(item)
                        self._record_branch(model.name, index, passed)
                        if not passed:
                            continue
                    if item.kind == "halt":
                        break
                    if item.kind == "revert":
                        self.last_failure = f"{model.name}: step {index} reverts"
                        return fail()
                    self._apply(candidate, item, actor, params, ctx)
                except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
                    self.last_failure = (
                        f"{model.name}: step {index} "
                        f"{getattr(item, 'kind', '')} {getattr(item, 'target', '')} "
                        f"raised {exc!r}")
                    return fail()
            if frame_out is not None:
                # The callee's final locals hold its return variables; without
                # them a helper that returns a local (Euler's ``dirty``) has no
                # value the caller can read.
                frame_out.update(ctx.get("locals") or {})
            if self._allowance_unmatched and model.name in self._allowance_unmatched:
                # A transfer the holder itself signs needs no allowance: OZ
                # skips the write when spender == src, so a debit whose holder
                # resolves to the actor is not the shape this invariant asks
                # about. An unreadable holder stays a flag.
                moved_from_other = False
                for effect in _effects_with_inlines(model, self._callables):
                    if (effect.kind != "sub" or effect.index is None
                            or effect.index == ("sender",)):
                        continue
                    try:
                        holder = _eval(effect.index, state, actor, params, ctx)
                    except (ValueError, TypeError, KeyError, ZeroDivisionError):
                        moved_from_other = True
                        break
                    if holder != actor:
                        moved_from_other = True
                        break
                if moved_from_other:
                    state[_ALLOWANCE_FLAG] = 1
            return True
        finally:
            stack.discard(model.name)

    def _is_conditional_revert(self, item: "_Call") -> bool:
        """Whether the callee does nothing but revert."""
        callee = (self._super_helpers.get(item.op)
                  if item.receiver == "super" else self._callables.get(item.op))
        return bool(callee is not None and callee.modelled and not callee.calls
                    and callee.effects
                    and all(effect.kind == "revert" for effect in callee.effects))

    def _pay_native(self, item: "_Call", candidate: dict, actor: str,
                    params: dict, ctx: dict) -> bool:
        """Move a native payment's ether and bind its boolean result.

        ``transfer`` reverts when the balance is short and ``send`` returns
        ``false``; a ``require(x.transfer(...))`` therefore fails the operation.
        """
        spent = _spend_ether(
            item, candidate, actor, params, ctx,
            recipient=_transfer_recipient(item, candidate, actor, params, ctx))
        ok = spent is not False
        if not ok and item.op == "transfer":
            return False
        if item.require_return and not ok:
            return False
        targets = item.assign_targets or ((item.assign_to,) if item.assign_to else ())
        values = ((ok, "") if len(targets) > 1 else (ok,))
        if any(targets[len(values):]):
            return False
        locals_ = ctx.setdefault("locals", {})
        for target, value in zip(targets, values):
            if not target:
                continue
            if target in locals_:
                locals_[target] = value
            else:
                candidate[target] = value
        return True

    def _resolves_self(self, op: str) -> bool:
        return op in self._callables or op in self._hooks

    def _own_receiver(self, item: "_Call") -> bool:
        """Whether a call runs this contract's own code: ``f()``/``super.f()``/``this.f()``.

        ``this.f()`` is included only for a real function call -- a low-level
        operation on ``this`` (``address(this).call``) keeps its own path.
        """
        if item.receiver in ("", "super"):
            return True
        return (item.receiver == "this" and item.op not in _LOW_LEVEL_OPS
                and self._resolves_self(item.op))

    def _apply_internal(self, state: dict, call: _Call, actor: str,
                        params: dict, ctx: dict, on_call: Optional[Any],
                        on_view: Optional[Any], stack: set[str],
                        *, sender: Optional[str] = None) -> bool:
        model = (self._super_helpers.get(call.op)
                 if call.receiver == "super" else self._callables.get(call.op))
        # ``this.f()`` runs the callee with ``msg.sender == address(this)``; an
        # internal call keeps the caller's actor. Arguments are still evaluated in
        # the caller's frame, so ``this.f(msg.sender)`` passes the actor.
        callee = actor if sender is None else sender
        if model is None or not model.modelled:
            if call.op in self._hooks:
                return True
            # An effect-free helper applies no change. Its *return value* is
            # still a value the caller may use, so the no-op short-circuit only
            # applies when nothing is bound from the call: a
            # ``(address who,) = helper()`` must reach the opaque binding below,
            # or the local it names is never set and every effect using it fails.
            # A helper that can abort the caller is never a no-op: its revert is
            # the guard (``_checkOwner``, ``_onlyAdmin``), so it is executed.
            if (call.op in self._no_effect
                    and call.op not in self._may_revert
                    and not call.assign_fallbacks
                    and call.assign_fallback is None):
                return True
            # A revert-capable helper the model cannot read fails the caller
            # closed: skipping it would report an unguarded write as reachable.
            if call.op in self._may_revert and (model is None or not model.modelled):
                self.last_failure = (
                    f"{call.op}: a helper that can revert is not modelled, so "
                    "the guard it performs is unknown")
                return False
            # An unmodelled helper with no state effects is a pure unknown:
            # its return values are bounded inputs, never assumed constants.
            if (model is None or (not model.effects and not model.calls)):
                locals_ = ctx.setdefault("locals", {})
                if call.assign_fallbacks:
                    try:
                        values = tuple(_eval(fb, state, actor, params, ctx)
                                       for fb in call.assign_fallbacks)
                    except (ValueError, TypeError, KeyError, ZeroDivisionError):
                        return False
                    for target, value in zip(call.assign_targets, values):
                        if target and target in locals_:
                            locals_[target] = value
                    return True
                if call.assign_fallback is not None:
                    try:
                        locals_[call.assign_to] = _eval(
                            call.assign_fallback, state, actor, params, ctx)
                    except (ValueError, TypeError, KeyError, ZeroDivisionError):
                        return False
                    return True
            return False
        try:
            values = tuple(_eval(arg, state, actor, params, ctx) for arg in call.args)
        except (ValueError, TypeError, KeyError, ZeroDivisionError):
            return False
        bound = dict(zip(model.params, values))
        # A helper's own opaque inputs (e.g. an assembly calldata decode) are
        # supplied by the caller's frame, so the helper can execute.
        for key in model.opaques:
            if key in params:
                bound[key] = params[key]
                plain = (key[len("__opaque_value_"):]
                         if key.startswith("__opaque_value_") else key)
                if plain in model.locals:
                    bound[plain] = params[key]
        if "__reenter__" in params:
            bound["__reenter__"] = params["__reenter__"]
        # ``msg.value`` and ``block.timestamp`` belong to the transaction, not to
        # the callee: an internal call preserves them. The DAO's fallback forwards
        # ``msg.value`` to ``createTokenProxy``, whose ``msg.value > 0`` guard is
        # what issues tokens; without the binding the condition raised and every
        # deposit reverted.
        for implicit in ("__value__", "__block_timestamp__"):
            if implicit in params:
                bound[implicit] = params[implicit]
        frame: dict = {}
        # A helper whose only content is a guard (``_checkOwner``,
        # ``_onlyAdmin``) has no effects and no calls, but the guard is exactly
        # what it does: skipping it here dropped the check every caller relied
        # on, and an ordinary caller took the owner slot.
        if model.effects or model.calls or model.guards:
            if not self.apply_ordered(state, model, callee, bound,
                                      on_call=on_call, on_view=on_view,
                                      _stack=stack, frame_out=frame,
                                      credit_value=False):
                # A view/pure helper cannot change state; if it cannot run,
                # its return is a bounded input, never an assumed success.
                if model.mutability not in ("view", "pure", "constant"):
                    return False
                if not call.assign_fallback and not call.assign_fallbacks:
                    return False
                locals_ = ctx.setdefault("locals", {})
                try:
                    if call.assign_fallbacks:
                        values = tuple(_eval(fb, state, actor, params, ctx)
                                       for fb in call.assign_fallbacks)
                        for target, value in zip(call.assign_targets, values):
                            if target and target in locals_:
                                locals_[target] = value
                    else:
                        locals_[call.assign_to] = _eval(
                            call.assign_fallback, state, actor, params, ctx)
                except (ValueError, TypeError, KeyError, ZeroDivisionError):
                    return False
                return True
        if call.assign_targets:
            try:
                # A helper's returns are evaluated in its own frame: the
                # caller's zero-initialised locals must not shadow them.
                values = _eval_function_values(
                    model, state, callee, {**bound, **frame},
                    {**ctx, "locals": {}})
            except (ValueError, TypeError, KeyError, ZeroDivisionError):
                if not call.assign_fallbacks:
                    return False
                try:
                    values = tuple(_eval(fb, state, actor, params, ctx)
                                   for fb in call.assign_fallbacks)
                except (ValueError, TypeError, KeyError, ZeroDivisionError):
                    return False
            if any(call.assign_targets[len(values):]):
                return False
            locals_ = ctx.setdefault("locals", {})
            for target, value in zip(call.assign_targets, values):
                if target and target in locals_:
                    locals_[target] = value
                elif target and target in state:
                    # ``x = helper()`` with ``x`` a state variable: the return is
                    # a state write. Binding it to a local left the old value in
                    # place, so a rate refresh became a no-op -- and a settlement
                    # at a stale rate read as clean.
                    state[target] = value
            return True
        if call.assign_to:
            try:
                value = _eval_function(
                    model, state, callee, {**bound, **frame},
                    {**ctx, "locals": {}})
            except (ValueError, TypeError, KeyError, ZeroDivisionError):
                if call.assign_fallback is None:
                    return False
                try:
                    value = _eval(call.assign_fallback, state, actor, params, ctx)
                except (ValueError, TypeError, KeyError, ZeroDivisionError):
                    return False
            if call.assign_to in state:
                state[call.assign_to] = value
            else:
                ctx.setdefault("locals", {})[call.assign_to] = value
        elif call.assign_lvalue is not None:
            try:
                value = _eval_function(
                    model, state, callee, {**bound, **frame},
                    {**ctx, "locals": {}})
                self._write_lvalue(state, call.assign_lvalue, value, actor, bound, ctx)
            except (ValueError, TypeError, KeyError, ZeroDivisionError):
                return False
        return True

    def view_call(self, state: dict, name: str, actor: str,
                  args: tuple[Any, ...], *, on_view: Optional[Any] = None) -> Any:
        """Evaluate the first modelled return value against ``state``."""
        return self.view_call_values(state, name, actor, args, on_view=on_view)[0]

    def view_call_values(self, state: dict, name: str, actor: str,
                         args: tuple[Any, ...], *,
                         on_view: Optional[Any] = None,
                         frame: Optional[dict] = None,
                         check_guards: bool = True) -> tuple[Any, ...]:
        """Evaluate every modelled return value against ``state``.

        ``check_guards`` is off when the caller already applied the model: a
        state-changing callee's guard was enforced before its writes, and
        re-reading it afterwards (``transfer`` after the balance moved) would
        refuse a call that succeeded.
        """
        model = self._op_models.get(name)
        if model is None:
            # A public state variable is an implicit getter: a scalar returns
            # its value and a mapping returns the entry at the supplied keys.
            # Without this, ``totalAssets()`` calling ``asset.balanceOf(this)``
            # was a coverage gap even though the ledger already held the value.
            if name in self.contract.state_vars:
                value: Any = state.get(name, 0)
                for key in args:
                    value = value.get(key, 0) if isinstance(value, dict) else 0
                return (value if value is not None else 0,)
            raise ValueError(f"{name!r} has no modelled return")
        if model.return_expr is None and not model.return_exprs:
            raise ValueError(f"{name!r} has no modelled return")
        bound = dict(zip(model.params, args))
        if frame is not None:
            # The call's own frame carries inputs a plain arg list does not: a
            # legacy ``msg.value`` the caller bound, the block timestamp.
            for key, value in frame.items():
                bound.setdefault(key, value)
        ctx = {"functions": self._functions, "helpers": self._pure_helpers,
               "on_view": on_view, "locals": {}, "wrap": self._wrap,
               "legacy": self._wrap, "params": bound}
        return _eval_function_values(model, state, actor, bound, ctx,
                                     check_guards=check_guards)


    def _record_branch(self, op: str, index: int, passed: bool) -> None:
        """Record one conditional effect's outcome, when tracking is enabled."""
        if self.branch_hits is None:
            return
        self.branch_hits.setdefault(op, {}).setdefault(index, set()).add(passed)

    def _record_guard(self, op: str, index: int, passed: bool) -> None:
        """Record one guard's outcome, when tracking is enabled."""
        if self.guard_hits is None:
            return
        self.guard_hits.setdefault(op, {}).setdefault(index, set()).add(passed)

    def step(self, state: dict, op_name: str, actor: str,
             params: dict[str, Any]) -> bool:
        """Apply one operation; return whether it completed without reverting."""
        supply_before: Optional[int] = None
        if self._share_issuance and op_name in self._share_issuance[1]:
            supply_before = int(state.get(self._share_issuance[0], 0) or 0)
        completed = self.apply_ordered(
            state, self._op_models.get(op_name), actor, params)
        if completed and self._stale_rate:
            self._note_stale_rate(state, op_name, actor, params)
        if completed and supply_before is not None:
            self._note_share_issuance(state, params, supply_before)
        if completed and self._share_price:
            self._note_share_price(state)
        return completed

    def _note_share_issuance(self, state: dict, params: dict,
                             supply_before: int) -> None:
        """Flag a deposit that took a positive amount but issued no shares.

        The ERC4626 inflation / "Unstoppable" shape: an inflated asset total makes
        a small deposit round to 0 shares while the assets stay in the contract.
        The guard that closes it is ``require(shares > 0)``.
        """
        supply = self._share_issuance[0]
        took = False
        for name, value in params.items():
            if not _AMOUNT_PARAM_NAME.search(str(name)):
                continue
            try:
                if int(value) > 0:
                    took = True
                    break
            except (TypeError, ValueError):
                continue
        if not took:
            return
        if int(state.get(supply, 0) or 0) == supply_before:
            state["__zero_shares__"] = 1

    def _note_share_price(self, state: dict) -> None:
        """Flag an operation that lowered the ether backing each share.

        The price is ``balance * SCALE // totalSupply``. A payout that leaves the
        contract without burning the shares it paid for lowers it, so the
        remaining holders absorb the difference -- the DAO ``splitDAO`` re-entry,
        where the second payout runs before ``balances``/``totalSupply`` are
        decremented. The high-water mark is state, so a replay is deterministic.
        """
        supply, ether = self._share_price
        shares = int(state.get(supply, 0) or 0)
        if shares <= 0:
            return
        balance = int(state.get(ether, 0) or 0)
        price = balance * PRICE_SCALE // shares
        high = state.get("__price_high__")
        if high is None:
            state["__price_high__"] = price
        elif price < high:
            state["__price_fell__"] = 1
        else:
            state["__price_high__"] = price

    def _note_stale_rate(self, state: dict, op_name: str, actor: str,
                         params: dict) -> None:
        """Count a settlement whose cached rate the live source contradicts."""
        stored, live_expr, _ = self._stale_rate
        model = self._op_models.get(op_name)
        if model is None or not _model_reads(model, stored):
            return
        try:
            live = _eval(live_expr, state, actor, params, {"legacy": self._wrap})
            current = int(state.get(stored, 0))
            live = int(live)
        except (ValueError, TypeError, KeyError, ZeroDivisionError, OverflowError):
            state["__stale_rate__"] = -1
            return
        if current != live:
            state["__stale_rate__"] = int(state.get("__stale_rate__", 0) or 0) + 1

    def _apply_pop(self, state: dict, effect: _Effect, actor: str, params: dict,
                   ctx: dict) -> None:
        """``arr.pop()``: drop the highest-index element, or revert if empty.

        An array in the model is a ``{index: value}`` map, so the last element is
        the highest integer key. A local memory array is a Python list and loses
        its tail. An empty array reverts, exactly as Solidity's ``pop`` does, so
        the operation does not apply rather than inventing a shrink.
        """
        locals_ = ctx.setdefault("locals", {})
        if (effect.index is None and effect.target in locals_
                and isinstance(locals_[effect.target], list)):
            frame = locals_[effect.target]
            if not frame:
                raise ValueError("pop on an empty local array")
            frame.pop()
            return
        if effect.index is not None:
            key = _eval(effect.index, state, actor, params, ctx)
            container = state.setdefault(effect.target, {})
            array = container.get(key, {})
            if effect.index2 is not None:
                key2 = _eval(effect.index2, state, actor, params, ctx)
                array = array.get(key2, {}) if isinstance(array, dict) else {}
        else:
            array = state.get(effect.target, {})
        if not isinstance(array, dict):
            raise ValueError("pop on a non-array")
        keys = [k for k in array if isinstance(k, int)]
        if not keys:
            raise ValueError("pop on an empty array")
        del array[max(keys)]

    def _apply(self, state: dict, effect: _Effect, actor: str, params: dict,
               ctx: Optional[dict] = None) -> None:
        ctx = ctx or {}
        ctx["legacy"] = self._wrap
        wrapping = self._wrap if effect.wrapping is None else effect.wrapping
        # A SafeMath/compound operation is checked at the outer operator; its
        # arguments still use the target's own arithmetic mode.
        if effect.kind == "pop":
            self._apply_pop(state, effect, actor, params, ctx)
            return
        expr_wrap = (self._wrap if effect.kind in ("add", "sub", "mul", "div", "mod")
                     else wrapping)
        previous_wrap = ctx.get("wrap", _MISSING)
        ctx.pop("wrapped", None)
        ctx["wrap"] = expr_wrap
        try:
            value = _eval(effect.value, state, actor, params, ctx)
        finally:
            if previous_wrap is _MISSING:
                ctx.pop("wrap", None)
            else:
                ctx["wrap"] = previous_wrap
        expression_wrapped = bool(ctx.pop("wrapped", False))
        if effect.kind == "require":
            if not value:
                raise ValueError("require failed")
            return
        if effect.kind == "push":
            container = state.setdefault(effect.target, {})
            if effect.index is not None:
                # ``_seals[tenant][day].push(x)``: append into the nested array
                # the indices name, never a flat key that would invent state.
                key = _eval(effect.index, state, actor, params, ctx)
                container = container.setdefault(key, {})
                if not isinstance(container, dict):
                    raise ValueError("push on a non-array")
                if effect.index2 is not None:
                    key2 = _eval(effect.index2, state, actor, params, ctx)
                    container = container.setdefault(key2, {})
                    if not isinstance(container, dict):
                        raise ValueError("push on a non-array")
            keys = [int(k) for k in container if isinstance(k, int)]
            container[max(keys) + 1 if keys else 0] = value
            if expression_wrapped and self._is_value_target(effect):
                state["__wrapped__"] = True
            return
        if effect.path:
            self._apply_path(state, effect, value, actor, params, ctx)
            return
        locals_ = ctx.setdefault("locals", {})
        if (effect.index is not None and effect.target in locals_
                and isinstance(locals_[effect.target], list)):
            # ``results[i] = v`` on a local array writes the call frame, not the
            # contract state. An index outside the modelled bound is a gap.
            key = _eval(effect.index, state, actor, params, ctx)
            frame = locals_[effect.target]
            if not (isinstance(key, int) and not isinstance(key, bool)
                    and 0 <= key < len(frame)):
                raise ValueError("local array index outside the modelled bound")
            current = frame[key]
            if effect.kind == "assign":
                result = value
            elif effect.kind == "add":
                result, _ = self._arith(current + value, wrapping, "overflow")
            elif effect.kind == "sub":
                result, _ = self._arith(current - value, wrapping, "underflow")
            elif effect.kind == "mul":
                result, _ = self._arith(current * value, wrapping, "overflow")
            elif effect.kind == "div":
                if value == 0:
                    raise ValueError("division by zero")
                result = _div_trunc(current, value)
            elif effect.kind == "mod":
                if value == 0:
                    raise ValueError("modulo by zero")
                result = _mod_trunc(current, value)
            else:
                raise ValueError(f"local array effect {effect.kind}")
            frame[key] = result
            return
        if effect.local and effect.index is not None:
            raise ValueError("a local array element is not modelled")
        key2 = None
        key3 = None
        if effect.index is not None:
            key = _eval(effect.index, state, actor, params, ctx)
            container = state.setdefault(effect.target, {})
            if effect.index3 is not None:
                key3 = _eval(effect.index3, state, actor, params, ctx)
                entry = container.get(key, {})
                inner = entry.get(effect.member, {}) if isinstance(entry, dict) else {}
                current = inner.get(key3, 0) if isinstance(inner, dict) else 0
            elif effect.index2 is not None:
                key2 = _eval(effect.index2, state, actor, params, ctx)
                inner = container.get(key, {})
                if effect.member:
                    entry = inner.get(key2, {}) if isinstance(inner, dict) else {}
                    current = entry.get(effect.member, 0) if isinstance(entry, dict) else 0
                else:
                    current = inner.get(key2, 0) if isinstance(inner, dict) else 0
            elif effect.member:
                entry = container.get(key, {})
                current = entry.get(effect.member, 0) if isinstance(entry, dict) else 0
            else:
                current = container.get(key, 0)
        elif effect.local or effect.target in locals_:
            current = locals_.get(effect.target, 0)
        else:
            split = _namespaced_scalar_split(effect.target)
            if split is not None:
                block = state.get(split[0])
                current = (block.get(split[1], 0)
                           if isinstance(block, dict) else 0)
            else:
                current = state.get(effect.target, 0)
        if effect.kind == "assign":
            result = value
            if (not effect.local and self._is_value_target(effect)
                    and wrapping is False and isinstance(result, int)
                    and not isinstance(result, bool)):
                result, _ = self._arith(result, False, "overflow")
        elif effect.kind == "add":
            result, wrapped = self._arith(current + value, wrapping, "overflow")
            if wrapped and self._is_value_target(effect):
                state["__wrapped__"] = True
        elif effect.kind == "sub":
            result, wrapped = self._arith(current - value, wrapping, "underflow")
            if wrapped and self._is_value_target(effect):
                state["__wrapped__"] = True
        elif effect.kind == "mul":
            result, wrapped = self._arith(current * value, wrapping, "overflow")
            if wrapped and self._is_value_target(effect):
                state["__wrapped__"] = True
        elif effect.kind in ("div", "mod"):
            if value == 0:
                # SafeMath checks the divisor, `unchecked` does not disable the
                # zero check, and only a pre-0.8 compiler makes DIV/MOD by zero
                # yield 0.
                if effect.wrapping is False or not self._wrap:
                    raise ValueError("division by zero" if effect.kind == "div"
                                     else "modulo by zero")
                result = 0
            elif effect.kind == "div":
                result = _div_trunc(current, value)
            else:
                result = _mod_trunc(current, value)
        else:
            raise ValueError(f"unknown effect kind {effect.kind!r}")
        if expression_wrapped and self._is_value_target(effect):
            state["__wrapped__"] = True
        if effect.local:
            locals_[effect.target] = result
            return
        if effect.index is None:
            if effect.target in locals_:
                locals_[effect.target] = result
                return
            # A struct field of a local: write the field into the local's dict.
            base_name, _, field = effect.target.partition(".")
            if field and base_name in locals_ and isinstance(
                    locals_[base_name], dict):
                # A storage-pointer local aliases the state mapping: mutate it
                # in place, never replace it with a detached copy.
                locals_[base_name][field] = result
                return
            if field and base_name in params and isinstance(
                    params[base_name], dict):
                # A storage-pointer parameter aliases the caller's mapping.
                params[base_name][field] = result
                return
        if effect.index is not None:
            if effect.index3 is not None:
                entry = dict(state[effect.target].get(key, {}) or {})
                inner = dict(entry.get(effect.member, {}) or {})
                inner[key3] = result
                entry[effect.member] = inner
                state[effect.target][key] = entry
            elif key2 is not None:
                inner = dict(state[effect.target].get(key, {}) or {})
                if effect.member:
                    entry = dict(inner.get(key2, {}) or {})
                    entry[effect.member] = result
                    inner[key2] = entry
                else:
                    inner[key2] = result
                state[effect.target][key] = inner
            elif effect.member:
                entry = dict(state[effect.target].get(key, {}) or {})
                entry[effect.member] = result
                state[effect.target][key] = entry
            else:
                state[effect.target][key] = result
        else:
            split = _namespaced_scalar_split(effect.target)
            if split is not None:
                block = state.get(split[0])
                if not isinstance(block, dict):
                    block = {}
                    state[split[0]] = block
                block[split[1]] = result
            else:
                state[effect.target] = result

    _UINT_MOD = 2 ** 256

    def _apply_path(self, state: dict, effect: _Effect, value: Any, actor: str,
                    params: dict, ctx: dict) -> None:
        """Apply an effect to a generic ``base.member[key]...`` path."""
        locals_ = ctx.setdefault("locals", {})
        path = effect.path
        container: Any = None
        if path and path[0][0] == "member" and not effect.local:
            # A struct addressed directly keeps its members as flat state names
            # (``ledger.users``), so ``ledger.users[k].balance`` must land in the
            # mapping the declaration created -- not in a fresh ``state["ledger"]``
            # that no read consults. The read path already prefers the flat name;
            # the write has to agree with it or the model invents a second slot.
            # This runs before the root is resolved so the empty root is never
            # created beside it.
            existing = state.get(f"{effect.target}.{path[0][1]}")
            if isinstance(existing, dict):
                container = existing
                path = path[1:]
        if container is None:
            if effect.local or effect.target in locals_:
                root = locals_.get(effect.target)
                if not isinstance(root, dict):
                    if effect.target not in ctx.get("struct_locals", ()):
                        # A storage pointer that did not resolve to a mapping (an
                        # opaque the model could not bind) has nowhere to write.
                        # Inventing a fresh mapping would report the write applied
                        # while the state never moved -- a false clean.
                        raise ValueError(
                            f"storage alias {effect.target!r} did not resolve to "
                            "a mapping")
                    root = {}
                    locals_[effect.target] = root
            elif (effect.target in params
                    and isinstance(params.get(effect.target), dict)):
                # A storage-pointer parameter aliases the caller's storage:
                # Euler's ``increaseBalance(assetStorage, ...)`` writes
                # ``assetStorage.…`` through the pointer, so the write must land
                # in the caller's dict (``__ns_AssetStorage``), not a detached
                # ``state["assetStorage"]`` that nothing reads.
                root = params[effect.target]
            else:
                root = state.get(effect.target)
                if not isinstance(root, dict):
                    if effect.target in state:
                        raise ValueError(
                            f"{effect.target!r} holds a value, not a mapping")
                    root = {}
                    state[effect.target] = root
            container = root
        for kind, segment in path[:-1]:
            if kind == "member":
                key: Any = segment
            else:
                key = _eval(segment, state, actor, params, ctx)
            child = container.get(key)
            if not isinstance(child, dict):
                child = {}
                container[key] = child
            container = child
        kind, segment = path[-1]
        key = segment if kind == "member" else _eval(
            segment, state, actor, params, ctx)
        current = container.get(key, 0)
        wrapping = self._wrap if effect.wrapping is None else effect.wrapping
        if effect.kind == "assign":
            result = value
            if (self._is_value_target(effect) and wrapping is False
                    and isinstance(result, int) and not isinstance(result, bool)):
                result, _ = self._arith(result, False, "overflow")
        elif effect.kind == "add":
            result, _ = self._arith(current + value, wrapping, "overflow")
        elif effect.kind == "sub":
            result, _ = self._arith(current - value, wrapping, "underflow")
        elif effect.kind == "mul":
            result, _ = self._arith(current * value, wrapping, "overflow")
        elif effect.kind == "div":
            if value == 0:
                if effect.wrapping is False or not self._wrap:
                    raise ValueError("division by zero")
                result = 0
            else:
                result = _div_trunc(current, value)
        elif effect.kind == "mod":
            if value == 0:
                if effect.wrapping is False or not self._wrap:
                    raise ValueError("modulo by zero")
                result = 0
            else:
                result = _mod_trunc(current, value)
        else:
            raise ValueError(f"unknown effect kind {effect.kind!r}")
        container[key] = result

    def _is_value_target(self, effect: _Effect) -> bool:
        return (not effect.local
                and (effect.target in self._mappings
                     or effect.target in self._scalars))

    def _arith(self, result: int, wrapping: bool,
               kind: str) -> tuple[int, bool]:
        """Apply 256-bit wrapping, or revert when the compiler checks it."""
        if not wrapping:
            if result < 0 or result >= self._UINT_MOD:
                raise ValueError(kind)
            return result, False
        wrapped = result < 0 or result >= self._UINT_MOD
        if wrapped:
            result %= self._UINT_MOD
        return result, wrapped

    def _write_lvalue(self, state: dict, lvalue: tuple, value,
                      actor: str, params: dict, ctx: Optional[dict]) -> None:
        base, index, index2, member = lvalue
        key = _eval(index, state, actor, params, ctx) if index is not None else None
        key2 = _eval(index2, state, actor, params, ctx) if index2 is not None else None
        if key is None:
            state[f"{base}.{member}" if member else base] = value
            return
        container = state.setdefault(base, {})
        if key2 is not None:
            inner = dict(container.get(key, {}) or {})
            if member:
                entry = dict(inner.get(key2, {}) or {})
                entry[member] = value
                inner[key2] = entry
            else:
                inner[key2] = value
            container[key] = inner
        elif member:
            entry = dict(container.get(key, {}) or {})
            entry[member] = value
            container[key] = entry
        else:
            container[key] = value


def _owner_var(contract: ContractSurface) -> str:
    # ``creator`` is the pre-0.8 spelling of an owner role (Rubixi, and many
    # 2016-era contracts); treating it as a trust root is what lets an unguarded
    # "constructor" that never became a constructor be caught as an authorization
    # violation rather than missed.
    for candidate in ("owner", "admin", "governance", "authority", "creator"):
        if candidate in contract.state_vars:
            return candidate
    return "owner"


#: ``X.delegatecall(...)`` -- the slot the contract delegates to.
_DELEGATE_RECEIVER_RE = re.compile(r"([A-Za-z_]\w*)\s*\.\s*delegatecall\s*\(")
#: ``sload(X)`` / ``sload(X.slot)`` -- the slot an assembly delegator loads.
_SLOAD_SLOT_RE = re.compile(r"sload\s*\(\s*([A-Za-z_]\w*)\s*(?:\.slot)?\s*\)")
#: ``delegatecall(gas(), X, ...)`` -- the target is the second argument.
_DELEGATECALL_ARG_RE = re.compile(
    r"delegatecall\s*\(\s*[^,()]+\([^()]*\)\s*,\s*([A-Za-z_]\w*)\s*,")


def _delegation_slots(contract: ContractSurface) -> tuple[str, ...]:
    """The state slots this contract delegates execution to.

    A proxy runs the implementation's code against its *own* storage, so the
    slot it delegates to is a trust root: an unprivileged actor that writes it
    chooses the code every later call executes. Both real spellings name the
    slot -- ``implementation.delegatecall(...)`` and the assembly form
    ``delegatecall(gas(), sload(implementation.slot), ...)`` -- so the slot is
    read from the source, never guessed from a variable name alone.
    """
    declared = {var for var, _typ in contract.state_types}
    found: set[str] = set()
    for func in contract.functions:
        body = func.body or ""
        if "delegatecall" not in body:
            continue
        for match in _DELEGATE_RECEIVER_RE.finditer(body):
            if match.group(1) in declared:
                found.add(match.group(1))
        for match in _SLOAD_SLOT_RE.finditer(body):
            if match.group(1) in declared:
                found.add(match.group(1))
        for match in _DELEGATECALL_ARG_RE.finditer(body):
            if match.group(1) in declared:
                found.add(match.group(1))
    return tuple(sorted(found))


def _subst_expr(expr, binding: dict[str, tuple]):
    """Replace ``('id', param)`` with the caller's argument expression."""
    if not isinstance(expr, tuple):
        return expr
    if expr and expr[0] == "id" and expr[1] in binding:
        return binding[expr[1]]
    return tuple(_subst_expr(item, binding) if isinstance(item, tuple) else item
                 for item in expr)


def _subst_step(step, binding: dict[str, tuple]):
    """Rewrite a callee step's parameters to the caller's arguments."""
    if isinstance(step, _Effect):
        return _Effect(step.kind, step.target,
                       _subst_expr(step.index, binding) if step.index else step.index,
                       _subst_expr(step.value, binding), step.condition,
                       step.member,
                       _subst_expr(step.index2, binding) if step.index2 else step.index2,
                       _subst_expr(step.index3, binding) if step.index3 else step.index3,
                       step.path, step.wrapping)
    if isinstance(step, _Call):
        return _Call(step.receiver, step.op,
                     tuple(_subst_expr(arg, binding) for arg in step.args),
                     step.condition, step.assign_to, step.assign_targets,
                     step.assign_lvalue, step.require_return, step.assign_fallback,
                     step.assign_fallbacks, step.value, step.receiver_expr,
                     step.branch_value)
    return step


def _subterm(expr, needle) -> bool:
    if expr == needle:
        return True
    if not isinstance(expr, tuple):
        return False
    return any(_subterm(item, needle) for item in expr[1:]
               if isinstance(item, tuple))


def _divides(expr) -> bool:
    if not isinstance(expr, tuple):
        return False
    if expr[0] == "bin" and expr[1] in ("/", "%"):
        return True
    return any(_divides(item) for item in expr[1:] if isinstance(item, tuple))


def _asset_component(credited, transferred) -> bool:
    """Whether a credit is denominated in the asset the transfer moved.

    The credited value must be the transferred amount or one of its additive
    terms (the vouch amount inside ``amount + fee``), and it must not divide:
    a share ledger credits ``amount * totalShares / totalAssets``, which changes
    the unit and is not a claim on the token.
    """
    if _divides(credited):
        return False
    return credited == transferred or _subterm(transferred, credited)


def _namespaces_of(aliases: dict[str, str], structs) -> list[tuple[str, tuple]]:
    """The namespaced-storage roots this function binds, with their fields."""
    table = dict(structs or {})
    out: list[tuple[str, tuple]] = []
    for root in aliases.values():
        if not root.startswith("__ns_") or any(root == seen for seen, _ in out):
            continue
        fields = table.get(root[len("__ns_"):])
        if fields is not None:
            out.append((root, tuple(fields)))
    return out


def _struct_index(contract: ContractSurface,
                  registry: dict[str, ContractSurface]) -> dict[str, tuple]:
    """Struct fields by local name and by ``Contract.Struct``, never guessing.

    A bare name defined differently by two contracts is ambiguous and is left
    out; only the qualified ``Contract.Struct`` resolves it.
    """
    index = dict(contract.structs)
    for name, fields in contract.file_structs:
        index.setdefault(name, fields)
    # The contract's own scope wins: a same-named struct declared by another
    # contract in the tree cannot shadow the one this code is written against.
    # Without this, a legacy copy of a type (`legacy/EthosVouch.sol` beside
    # `EthosVouchV2.sol`) made the contract's own `Vouch` "ambiguous", its
    # struct literal unmodelled, and the operation that opens every position
    # vanished from the model.
    local = set(index)
    ambiguous: set[str] = set()
    for surface in registry.values():
        for name, fields in surface.file_structs:
            if name in local:
                continue
            known = index.get(name)
            if known is None:
                index[name] = fields
            elif known != fields:
                ambiguous.add(name)
                index.pop(name, None)
        for name, fields in surface.structs:
            index.setdefault(f"{surface.name}.{name}", fields)
            if name in ambiguous or name in local:
                continue
            known = index.get(name)
            if known is None:
                index[name] = fields
            elif known != fields:
                ambiguous.add(name)
                index.pop(name, None)
    return index


def _state_shape(contract: ContractSurface) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Flatten struct fields and classify arrays/mappings, without guessing."""
    structs = dict(contract.structs)
    mappings: list[str] = []
    scalars: list[str] = []
    if not contract.state_types:
        for var in contract.state_vars:
            if any(re.search(rf"\b{re.escape(var)}\s*\[", f.body)
                   for f in contract.functions):
                mappings.append(var)
            else:
                scalars.append(var)
    else:
        for var, typ in contract.state_types:
            typ = typ.strip()
            if typ.startswith("mapping") or typ.endswith("]"):
                mappings.append(var)
            elif typ in structs:
                for fname, ftype in structs[typ]:
                    key = f"{var}.{fname}"
                    if ftype.startswith("mapping") or ftype.endswith("]"):
                        mappings.append(key)
                    else:
                        scalars.append(key)
            else:
                scalars.append(var)
    return tuple(mappings), tuple(scalars)


def _seed_state_array(typ: str, length: int = 2) -> dict:
    """A non-empty bounded array for a state array, so a loop over it runs.

    Seeded empty, ``for (i; i < arr.length; i++)`` unrolls to zero iterations and
    the body is invisible -- a false clean. ``length`` elements (the actors for an
    address array) make the body execute; the length is explored 1..MAX_ARRAY by
    :func:`certify_array_lengths`, and a witness found at any length is real.
    """
    elem = typ.strip()[:-2].strip()
    if elem == "address" or elem.startswith("contract") or elem.startswith("IERC"):
        base = ["attacker", "victim"]
    elif elem == "bool":
        base = [False, True]
    else:
        base = [1, 2]
    return {i: base[i % len(base)] for i in range(max(1, length))}


#: Where the state records the deployment value it fixed, so a later operation
#: reads the deployment's own value instead of choosing another.
_DEPLOY_CHOSEN = "__deploy_chosen__"

#: The alphabet a deployment value gets. The distinction that matters is which
#: side of a guard comparison it falls on, so zero, one and "a year out" cover
#: it; the whole clock domain cost the DAO benchmark one search level.
DEPLOY_DOMAIN = [0, 1, 31536001]


@dataclass(frozen=True)
class ConstructorState:
    """What a contract's constructors write into the deployed state.

    The model never *runs* a constructor, so a slot it fills is otherwise left at
    zero -- and a call through it then reads as "no effect" rather than as a gap,
    the silent direction. Three kinds are distinguishable from the source alone:
    a created contract (``extraBalance = new ManagedAccount(...)``), a parameter
    (``closingTime = _closingTime``) and a literal (``minQuorumDivisor = 5``).
    """

    #: slot -> declared type of the contract the constructor creates there.
    created: dict[str, str] = field(default_factory=dict)
    #: slot -> constructor parameter the slot is copied from.
    params: dict[str, str] = field(default_factory=dict)
    #: slot -> literal value, evaluated by the model's own arithmetic.
    literals: dict[str, int] = field(default_factory=dict)
    #: array slot -> length the constructor gives it (``proposals.length = 1``).
    #: An array the constructor pre-sizes starts with that many zeroed elements,
    #: so an index the constructor reserved (proposal 0) exists instead of being
    #: out of bounds.
    array_lengths: dict[str, int] = field(default_factory=dict)
    #: authority slots the constructor sets (``owner = msg.sender``). Never
    #: seeded and never a search input: an unprivileged actor must not be handed
    #: a privilege by a guessed deployment value.
    authorities: tuple[str, ...] = ()
    #: assignments the model cannot classify (named, never guessed at).
    unread: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.created or self.params or self.literals
                    or self.array_lengths or self.authorities or self.unread)


_CTOR_ASSIGN_RE = re.compile(r"(?m)^\s*([A-Za-z_]\w*)\s*=\s*([^;]+);")
#: ``proposals.length = 1;`` -- an array the constructor pre-sizes.
_CTOR_ARRAY_LEN_RE = re.compile(
    r"(?m)^\s*([A-Za-z_]\w*)\.length\s*=\s*(\d+)\s*;")
_NEW_RE = re.compile(r"new\s+([A-Za-z_]\w*)")
#: A constructor parameter that is a quantity the deployment chose. A reference
#: (contract, address, array, struct) is not: no number fabricates a pointer.
_VALUE_PARAM_RE = re.compile(r"^(u?int\d*|bool|bytes\d+)$")

def _is_pointer_type(typ: str) -> bool:
    """An address or a contract reference: a pointer, never a quantity.

    A pointer is the one opaque value the model may read as zero, because zero
    means "somebody else" -- an unseeded address slot already models a third
    party. An array or a hash has no such neutral value: an empty array skips a
    loop the deployment would run, so it is a named gap instead.
    """
    text = typ.strip()
    return (text in ("address", "address payable") or text.startswith("mapping")
            or (bool(text) and text[0].isupper() and not text.startswith(("String[", "Bytes[", "DynArray["))))


#: A slot that decides *who* may act. Its constructor value is never a search
#: input: fabricating an authority is the one assumption that turns an
#: unprivileged attack into a privileged one.
_AUTHORITY_SLOT_RE = re.compile(
    r"(?i)(owner|admin|curator|governor|authority|operator|manager|guardian"
    r"|controller|keeper)$")


def _constructor_state(contract: ContractSurface) -> ConstructorState:
    """Classify every bare-slot assignment a constructor makes.

    A merged surface carries every base constructor as well as the derived one,
    and a base constructor initialises the state the base declares. An indexed or
    member write (``allowedRecipients[curator] = true``) is not a scalar seed and
    is left to the model's own operations.
    """
    ctors = [f for f in contract.functions
             if f.is_constructor and (f.body or "").strip()]
    if not ctors:
        return ConstructorState()
    names = {var for var, _typ in contract.state_types}
    state = ConstructorState(created={}, params={}, literals={},
                             array_lengths={}, authorities=(), unread=())
    unread: list[str] = []
    authorities: list[str] = []
    for ctor in ctors:
        body = strip_noise(ctor.body or "")
        # ``proposals.length = 1`` reserves index 0, so the first real element
        # is 1. Ignoring it made the DAO's first proposal land at index 0 and
        # every vote/split on proposal 1 missed it.
        for match in _CTOR_ARRAY_LEN_RE.finditer(body):
            arr, length = match.group(1), int(match.group(2))
            if arr in names and length > 0:
                state.array_lengths[arr] = length
        # ``params`` carries the declaration (``address _curator``), not the name.
        # Only a value-typed parameter is a quantity the search may choose;
        # a contract, address, array or struct parameter names a reference,
        # and a number would be a fabricated pointer.
        declared = {}
        for param in ctor.params:
            words = param.split()
            if len(words) < 2:
                continue
            typ = " ".join(w for w in words[:-1]
                           if w not in ("memory", "calldata", "storage", "payable"))
            if _VALUE_PARAM_RE.match(typ):
                declared[words[-1]] = param
        for match in _CTOR_ASSIGN_RE.finditer(body):
            name, rhs = match.group(1), match.group(2).strip()
            if name not in names or name in state.created or name in state.params:
                continue
            created = _NEW_RE.match(rhs)
            if created:
                state.created[name] = created.group(1)
                continue
            if rhs == "msg.sender" or _AUTHORITY_SLOT_RE.search(name):
                if name not in authorities:
                    authorities.append(name)
                continue
            if rhs in declared:
                state.params[name] = rhs
                continue
            if name in state.literals:
                continue
            try:
                value = _eval(parse_expression(rhs), {}, "", {}, {})
            except (ValueError, TypeError, KeyError, ZeroDivisionError,
                    OverflowError, AttributeError, IndexError):
                unread.append(f"{name} = {rhs}")
                continue
            if isinstance(value, (bool, int)):
                state.literals[name] = int(value)
            else:
                unread.append(f"{name} = {rhs}")
    return ConstructorState(state.created, state.params, state.literals,
                            state.array_lengths, tuple(authorities),
                            tuple(unread))


@dataclass(frozen=True)
class CreationEffect:
    """An in-tree ``new T(...)`` whose constructor state the model must apply.

    ``_constructor_state`` reads the *parent's* constructor, but a deployment in
    an operation body (``Child c = new Child(arg)``) is rewritten to a marker and
    its arguments were discarded, so the child was modelled with T's declared
    seed and never with the values this creation passed. This records the site
    (type, arguments, ``file:line``) so the composition can apply it.
    """

    parent: str
    child_type: str
    #: The symbolic name the model uses for the child (``__new__T`` in a
    #: constructor, ``T#2`` in an operation).
    marker: str
    args: tuple[str, ...]
    function: str
    file: str
    line: int
    #: The creating function's own parameter names. An argument that names one
    #: is the *caller's* choice, not an unreadable expression: a value-typed one
    #: is a declared deployment input of the child, a pointer or authority one
    #: stays at the third-party default (the same rule a constructor parameter
    #: follows in ``_constructor_state``).
    params: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"parent": self.parent, "child_type": self.child_type,
                "marker": self.marker, "args": list(self.args),
                "function": self.function, "file": self.file,
                "line": self.line, "params": list(self.params)}


@dataclass(frozen=True)
class CreationBinding:
    """The constructor state a creation writes into the child, or why not.

    ``applied`` is False when an argument or an argument-derived slot cannot be
    resolved statically: the model must then say so, never leave the slot at zero
    and call the child modelled. ``unknown`` names the slots left unknown.
    """

    effect: CreationEffect
    applied: bool
    seed: tuple[tuple[str, Any], ...] = ()
    unknown: tuple[str, ...] = ()
    reason: str = ""
    #: Child slots whose value is a declared deployment input the search
    #: chooses (``__deploy__<slot>``), offered to the operations whose guard
    #: reads it -- a creating function's value-typed parameter is the caller's.
    deploy_inputs: tuple[str, ...] = ()
    #: Child slots left at their declared default: the argument is a pointer or
    #: an authority the caller merely names, and a guessed value must not hand
    #: an unprivileged actor a privilege.
    unseeded: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {**self.effect.to_dict(), "applied": self.applied,
                "seed": dict(self.seed), "unknown": list(self.unknown),
                "reason": self.reason,
                "deploy_inputs": list(self.deploy_inputs),
                "unseeded": list(self.unseeded)}


def _iter_new_sites(text: str) -> Iterable[tuple[str, int, int]]:
    """Every ``new T(...)`` in ``text``: ``(type, open_paren, close_paren)``.

    Only a capitalised type is a contract; ``new bytes(n)``/``new uint[](n)`` are
    values. An unbalanced call is skipped, never half-read. ``text`` is expected
    to be comment/string-stripped (offsets preserved), so a ``new`` in a comment
    never counts; the caller slices the real arguments from the original body.
    """
    i, n = 0, len(text)
    while i < n:
        m = _NEW_DEPLOY_RE.search(text, i)
        if m is None:
            return
        name = m.group(1)
        open_idx = m.end() - 1
        if not name[:1].isupper():
            i = m.end()
            continue
        depth, j = 0, open_idx
        while j < n:
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth != 0:
            return
        yield name, open_idx, j
        i = j + 1


def _creation_marker(parent: str, slot: str, typ: str,
                     in_constructor: bool) -> str:
    """The symbolic name of the instance a creation deploys.

    A constructor that deploys the same type into several slots (``extraBalance``,
    ``rewardAccount``, ``DAOrewardAccount``) deploys *distinct* instances, so the
    slot is part of the name: one model instance per slot, each seeded from its
    own creation. A creation with no receiving slot keeps the bare marker.
    """
    base = f"{CREATED_PREFIX}{typ}" if in_constructor else f"{typ}#2"
    return f"{base}@{parent}:{slot}" if slot else base


def _creation_effects(contract: ContractSurface,
                      tree: dict[str, ContractSurface]) -> tuple[CreationEffect, ...]:
    """Every in-tree creation the contract makes, from its constructor and ops."""
    names = set(tree)
    state_names = {var for var, _typ in contract.state_types}
    out: list[CreationEffect] = []
    for func in contract.functions:
        body = func.body or ""
        if "new " not in body:
            continue
        # A merged base constructor's line belongs to the file that declares it,
        # not to the derived contract, so the gap names the real ``file:line``.
        declaring = tree.get(func.contract, contract)
        clean = strip_noise(body)
        recorded: set[int] = set()
        if func.is_constructor:
            # ``slot = new T(...)`` deploys into that slot's own instance.
            for match in _CTOR_ASSIGN_RE.finditer(clean):
                slot, rhs_start = match.group(1), match.start(2)
                if slot not in state_names:
                    continue
                for typ, open_idx, close_idx in _iter_new_sites(match.group(2)):
                    if typ not in names:
                        continue
                    recorded.add(rhs_start + open_idx)
                    out.append(CreationEffect(
                        parent=contract.name, child_type=typ,
                        marker=_creation_marker(contract.name, slot, typ, True),
                        args=_split_args(body[rhs_start + open_idx + 1:
                                              rhs_start + close_idx]),
                        function=func.name, file=declaring.path or "",
                        line=func.line + body[:rhs_start + open_idx].count("\n"),
                        params=tuple(_param_name(p) for p in func.params)))
        for typ, open_idx, close_idx in _iter_new_sites(clean):
            if typ not in names or open_idx in recorded:
                continue
            marker = (f"{CREATED_PREFIX}{typ}" if func.is_constructor
                      else f"{typ}#2")
            out.append(CreationEffect(
                parent=contract.name, child_type=typ, marker=marker,
                args=_split_args(body[open_idx + 1:close_idx]), function=func.name,
                file=declaring.path or "",
                line=func.line + body[:open_idx].count("\n"),
                params=tuple(_param_name(p) for p in func.params)))
    return tuple(out)


def _ctor_for_args(child: ContractSurface, arity: int) -> Optional[FunctionSurface]:
    """The child constructor that takes ``arity`` arguments, if one does."""
    ctors = [f for f in child.functions if f.is_constructor]
    exact = [f for f in ctors if len(f.params) == arity]
    if exact:
        return exact[0]
    if not ctors and arity == 0:
        return None
    return ctors[0] if ctors and len(ctors[0].params) == arity else None


def _reads_any(text: str, names: Iterable[str]) -> bool:
    return any(re.search(rf"(?<![\w.]){re.escape(name)}(?![\w])", text)
               for name in names)


#: A constructor argument that is the creating function's own parameter: the
#: caller chooses it, so it is a deployment input (or the third-party default),
#: never an expression the model failed to read.
_CREATION_INPUT = object()


def _creation_binding(effect: CreationEffect, child: ContractSurface,
                      creator: str) -> CreationBinding:
    """Bind the child's constructor parameters to this creation's arguments.

    The deployer of an in-tree ``new T(...)`` is the creating contract, so the
    child's ``msg.sender``/``address(this)`` is ``creator`` -- never the external
    actor. An authority slot is seeded only with that creator (a known contract,
    not a fabricated privilege); an argument the model cannot evaluate leaves the
    whole creation unapplied, so the child is reported as a gap, not left at zero.
    """
    ctor = _ctor_for_args(child, len(effect.args))
    if ctor is None:
        if not effect.args and not any(f.is_constructor for f in child.functions):
            # An implicit default constructor takes no arguments and writes
            # nothing: the creation is applied with an empty seed.
            return CreationBinding(effect, True)
        return CreationBinding(
            effect, False,
            reason=(f"no constructor of {effect.child_type} matches "
                    f"{len(effect.args)} argument(s)"))
    pnames = tuple(_param_name(p) for p in ctor.params)
    caller_params = frozenset(effect.params)
    frame: dict[str, Any] = {}
    unknown_args: list[str] = []
    for pname, arg in zip(pnames, effect.args):
        text = arg.strip()
        # An argument that names the creating function's own parameter is the
        # caller's choice, not an expression the model failed to read. The
        # slot it fills is decided below, exactly as ``_constructor_state``
        # decides a constructor parameter: a quantity becomes a deployment
        # input, a pointer or authority stays at the third-party default.
        if text in caller_params:
            frame[pname] = _CREATION_INPUT
            continue
        try:
            value = _eval(parse_expression(arg), {}, creator, {}, {})
        except (ValueError, TypeError, KeyError, ZeroDivisionError,
                OverflowError, AttributeError, IndexError):
            unknown_args.append(text)
            continue
        frame[pname] = creator if value == "this" else value
    if unknown_args:
        return CreationBinding(
            effect, False,
            reason=("constructor argument(s) cannot be resolved statically: "
                    + ", ".join(sorted(set(unknown_args)))))

    names = {var for var, _typ in child.state_types}
    declared = dict(child.state_types)
    seed: dict[str, Any] = {}
    unknown: list[str] = []
    inputs: list[str] = []
    unseeded: list[str] = []
    for candidate in (f for f in child.functions
                      if f.is_constructor and (f.body or "").strip()):
        for match in _CTOR_ASSIGN_RE.finditer(strip_noise(candidate.body or "")):
            name, rhs = match.group(1), match.group(2).strip()
            if name not in names:
                continue
            if _NEW_RE.match(rhs):
                continue  # a nested creation, applied on its own site
            try:
                value = _eval(parse_expression(rhs), {}, creator, frame, {})
            except (ValueError, TypeError, KeyError, ZeroDivisionError,
                    OverflowError, AttributeError, IndexError):
                if _reads_any(rhs, pnames):
                    unknown.append(f"{name} = {rhs}")
                continue
            if value is _CREATION_INPUT:
                if (_AUTHORITY_SLOT_RE.search(name)
                        or _is_pointer_type(declared.get(name, ""))):
                    unseeded.append(name)
                else:
                    inputs.append(name)
                continue
            if value == "this":
                value = creator
            if _AUTHORITY_SLOT_RE.search(name) and value != creator:
                # Never hand an unprivileged actor an authority the deployment
                # did not give it; the child's own constructor rule applies.
                continue
            if isinstance(value, (bool, int, str)):
                seed[name] = int(value) if isinstance(value, bool) else value
    if unknown:
        return CreationBinding(
            effect, False, unknown=tuple(unknown),
            reason=("constructor slot(s) depend on an argument the model cannot "
                    "resolve: " + ", ".join(unknown)))
    return CreationBinding(effect, True, seed=tuple(sorted(seed.items())),
                           deploy_inputs=tuple(sorted(set(inputs))),
                           unseeded=tuple(sorted(set(unseeded))))


def _creation_bindings(contract: ContractSurface,
                       registry: dict[str, ContractSurface],
                       constants: Optional[dict[str, ContractSurface]] = None
                       ) -> tuple[CreationBinding, ...]:
    """Bind every in-tree creation the contract makes, or name why it cannot."""
    pool = dict(constants or {})
    pool.update(registry)
    out: list[CreationBinding] = []
    for effect in _creation_effects(contract, pool):
        child = pool.get(effect.child_type)
        if child is None:
            continue
        # The child's state and constructor may be declared on a base it inherits
        # (``ManagedAccount`` declares ``owner`` on its interface); resolve the
        # inheritance so the constructor assignment is bound, not dropped.
        child = _resolve_inheritance(child, pool)
        out.append(_creation_binding(effect, child, contract.name))
    return tuple(out)


def _reads_slot(exprs: Iterable[Any], slot: str,
                callables: dict, seen: Optional[set] = None) -> bool:
    """Whether any expression reads the state slot ``slot``, directly or in a
    helper it calls (a guard's deadline may live in the callee)."""
    seen = set() if seen is None else seen
    for expr in exprs:
        if not isinstance(expr, tuple):
            continue
        stack = [expr]
        while stack:
            node = stack.pop()
            if not isinstance(node, tuple) or not node:
                continue
            if node[0] == "id" and len(node) > 1 and node[1] == slot:
                return True
            callee = ""
            if node[0] == "call" and len(node) > 1 and isinstance(node[1], str):
                callee = node[1]
            elif node[0] == "mcall" and len(node) > 2 and isinstance(node[2], str):
                callee = node[2]
            helper = callables.get(callee) if callee else None
            if (helper is not None and helper.name not in seen
                    and _reads_slot(_model_exprs(helper), slot, callables,
                                    seen | {helper.name})):
                return True
            stack.extend(child for child in node[1:] if isinstance(child, tuple))
    return False


def _model_exprs(model: Any) -> list[Any]:
    """Every expression a modelled operation carries, guards included."""
    exprs: list[Any] = [*getattr(model, "guards", ())]
    for st in getattr(model, "ordered", ()):
        exprs.extend(value for value in vars(st).values()
                     if isinstance(value, tuple))
    if getattr(model, "return_expr", None) is not None:
        exprs.append(model.return_expr)
    exprs.extend(getattr(model, "return_exprs", ()) or ())
    return exprs


def _gate_exprs(model: Any) -> tuple[Any, ...]:
    """Expressions whose truth gates whether a write or a call applies.

    A guard is one; so is the condition on an ordered effect or call. A value a
    condition compares is a deployment input the search may choose, because it
    decides reachability. Plain reads (a call argument, an arithmetic operand)
    are not gates and are deliberately excluded.
    """
    out: list[Any] = [*getattr(model, "guards", ())]
    for st in getattr(model, "ordered", ()):
        condition = getattr(st, "condition", None)
        if isinstance(condition, tuple):
            out.append(condition)
    return tuple(out)


def _looped_state_arrays(contract: ContractSurface) -> tuple[tuple[str, str], ...]:
    """State arrays whose ``.length`` bounds a loop, with their element type.

    Only these are seeded non-empty: a contract that merely pushes to an array
    keeps its empty initial state, so the change is confined to loops that need
    their body to run.
    """
    arrays = [(var, typ.strip()) for var, typ in contract.state_types
              if typ.strip().endswith("]")]
    looped = []
    for var, typ in arrays:
        v = re.escape(var)
        loop_for = rf"for\s*\([^;]*;\s*[^;]*<\s*{v}\s*\.\s*length\b"
        loop_while = rf"while\s*\([^;]*<\s*{v}\s*\.\s*length\b"
        if any(re.search(loop_for, f.body or "") or re.search(loop_while, f.body or "")
               for f in contract.functions):
            looped.append((var, typ))
    return tuple(looped)


def _mappings(contract: ContractSurface) -> tuple[str, ...]:
    return _state_shape(contract)[0]


def _call_arities(text: str, name: str) -> set[int]:
    """The argument counts every call site of ``name`` in ``text`` passes."""
    out: set[int] = set()
    for m in re.finditer(rf"\b{re.escape(name)}\s*\(", text):
        start = m.end()
        depth, i = 1, start
        while i < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
        if depth:
            return set()
        out.add(len(_split_args(text[start:i - 1])))
    return out




_LOCATION_WORDS = frozenset({"memory", "storage", "calldata"})
_ELEMENTARY_TYPE = re.compile(r"^(?:u?int\d*|bytes\d*|bytes|string|bool|address|payable)$")


def _declared_type(decl: str) -> str:
    """``uint256[] calldata arr_`` -> ``uint256[]``; ``address a_`` -> ``address``."""
    words = [w for w in decl.split() if w not in _LOCATION_WORDS]
    return " ".join(words[:-1]) if len(words) > 1 else ""


def _overload_suffix(func) -> str:
    """``to18(uint256,uint256)`` -> ``__uint256_uint256``.

    An overloaded library helper is merged under a signature-suffixed name so a
    contract that uses both spellings keeps both bodies; a plain name can only
    ever name one of them.
    """
    parts = []
    for param in func.params:
        part = re.sub(r"\W+", "_", _declared_type(param)).strip("_") or "x"
        parts.append(part)
    return "__" + "_".join(parts)


def _type_family(typ: str, structs: Optional[dict] = None) -> Optional[str]:
    """The coarse family an argument must share with a parameter.

    A contract, interface or enum reference is an address-shaped handle in an
    expression, so it shares the ``address`` family. A struct does not: when the
    tree's struct table is known, ``Exp`` and ``Double`` are different families,
    because they are different values and an overload taking one is not an
    overload taking the other. Without that, ``mul_(Exp({...}), d)`` could not
    tell ``mul_(Exp,uint)`` from ``mul_(Double,uint)`` and stayed a gap.
    """
    base = re.sub(r"\s+(?:memory|storage|calldata)$", "",
                  typ.strip().split("[")[0].strip())
    if not base:
        return None
    if base in ("address", "payable"):
        return "address"
    if structs and (base in structs or base.split(".")[-1] in structs):
        return "struct:" + base.split(".")[-1]
    if _ELEMENTARY_TYPE.match(base):
        if base.startswith(("uint", "int")):
            return "number"
        if base.startswith("bytes"):
            return "bytes"
        return base
    return "address"


def _argument_type(arg: str, types: dict[str, str],
                   structs: Optional[dict] = None,
                   returns: Optional[dict] = None) -> Optional[str]:
    arg = arg.strip()
    if not arg:
        return None
    if re.fullmatch(r"[A-Za-z_]\w*", arg):
        return types.get(arg)
    # ``Exp({mantissa: r})`` is a value of the type it names, so an overload
    # taking that struct is the only one the literal can be. A type the tree
    # does not declare is not a type: ruling overloads in or out on a name
    # nothing defines would be a guess, so the call stays untypeable.
    literal = re.match(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(\s*\{", arg)
    if literal:
        type_name = literal.group(1)
        if structs is None:
            return type_name
        if (type_name in structs
                or type_name.split(".")[-1] in structs
                or _ELEMENTARY_TYPE.match(type_name)):
            return type_name
        return None
    # ``a.mantissa`` where ``a`` is a struct-typed name is the field's declared
    # type. Without it the library body's own ``mul_(a.mantissa, b)`` could not
    # be typed, so the helper had nothing to inline.
    member = re.fullmatch(r"([A-Za-z_]\w*)\.([A-Za-z_]\w*)", arg)
    if member and structs:
        base_type = types.get(member.group(1), "")
        fields = structs.get(base_type) or structs.get(base_type.split(".")[-1])
        if fields:
            for field_name, field_type in fields:
                if field_name == member.group(2):
                    return field_type
        return None
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", arg):
        return "address"
    if re.fullmatch(r"\d[\d_]*", arg):
        return "uint256"
    if re.fullmatch(r"true|false", arg):
        return "bool"
    if re.match(r"(?:address|payable)\s*\(", arg):
        return "address"
    # A call whose callee the tree declares has that callee's return type, so a
    # nested helper call is typeable: ``truncate(mul_(Exp({...}), d))`` needs
    # ``mul_``'s return type to choose between ``truncate(Exp)`` and
    # ``truncate(Double)``. A callee with no single declared return value types
    # nothing, so the enclosing call stays a gap rather than a guess.
    if returns:
        call = re.match(r"([A-Za-z_]\w*)\s*\(", arg)
        if call:
            return returns.get(call.group(1))
    return None


def _call_site_types(contract: ContractSurface, func,
                     structs: Optional[dict] = None) -> dict[str, str]:
    """The names a call site can type: state, parameters and local declarations."""
    types = dict(contract.state_types)
    for param in func.params:
        name = param.split()[-1] if param.split() else ""
        typ = _declared_type(param)
        if typ and name.isidentifier():
            types[name] = typ
    for match in re.finditer(
            r"(?:^|[;{}])\s*([A-Za-z_][\w.\[\]()]*)\s+"
            r"(?:memory\s+|storage\s+|calldata\s+)?([A-Za-z_]\w*)\s*(?=[=;])",
            func.body):
        # The terminator is a lookahead: consuming it hid every other
        # declaration in a run of them (``uint a; Exp memory b; Exp memory c;``
        # lost ``b``), so an overload the local selected stayed unresolvable.
        types.setdefault(match.group(2), match.group(1))
    return types


def _select_overload(candidates: list, args: list, types: dict[str, str],
                     structs: Optional[dict] = None,
                     returns: Optional[dict] = None):
    """The one overload a call site can be, or ``None``.

    Arity first, then the family of every argument whose type is known: a
    ``uint256`` argument cannot be the ``address`` parameter of an overload.
    An argument the model cannot type rules nothing out, so a call it cannot
    resolve stays a gap instead of picking a body at random.
    """
    plausible = [f for f in candidates if len(f.params) == len(args)]
    if len(plausible) > 1:
        narrowed = []
        for func in plausible:
            compatible = True
            for param, arg in zip(func.params, args):
                want = _type_family(_declared_type(param), structs)
                have = _argument_type(arg, types, structs, returns)
                if want and have and _type_family(have, structs) != want:
                    compatible = False
                    break
            if compatible:
                narrowed.append(func)
        plausible = narrowed
    return plausible[0] if len(plausible) == 1 else None


def _call_arguments(body: str, name: str, types: dict[str, str]):
    """Every call to ``name`` in ``body`` as its argument list, or ``None``.

    ``(expr).name(a)`` is ``name(expr, a)`` -- the extension form passes the
    receiver as the first argument -- while ``Lib.name(a)`` is ``name(a)``.
    ``None`` marks a call whose text cannot be read, which refuses the whole
    name rather than guessing.
    """
    out = []
    for match in re.finditer(rf"\b{re.escape(name)}\s*\(", body):
        close = _match_paren(body, match.end() - 1)
        if close < 0:
            return None
        args = list(_split_args(body[match.end():close]))
        if match.start() > 0 and body[match.start() - 1] == ".":
            receiver = _receiver_expression(body, match.start() - 1)
            if receiver is None:
                return None
            if receiver:
                args = [receiver] + args
        out.append(args)
    return out


def _receiver_expression(body: str, dot_at: int) -> Optional[str]:
    """The receiver of ``receiver.name(`` -- empty for a qualified ``Lib.name``."""
    head = body[:dot_at].rstrip()
    if not head.endswith(")"):
        # A name, a dotted path or a cast type: no argument is passed.
        return ""
    depth, start = 0, -1
    for i in range(len(head) - 1, -1, -1):
        if head[i] == ")":
            depth += 1
        elif head[i] == "(":
            depth -= 1
            if depth == 0:
                start = i
                break
    if start < 0:
        return None
    inner = head[start + 1:-1].strip()
    if re.fullmatch(r"[A-Za-z_][\w.]*", inner) and body[:start].rstrip().endswith(
            tuple("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")):
        # ``IERC20(token).name(``: the parenthesis is a cast, not a value.
        return ""
    return inner


def _overloaded_helper(name: str, candidates: list, contract: ContractSurface,
                       structs: Optional[dict] = None):
    """The one overload every call site in the contract agrees on, or ``None``.

    A library with two same-arity ``to18`` helpers (one taking the token, one
    the decimals) made the whole name ambiguous, so the merged body was never
    supplied and every ``(x).to18(d)`` stayed a bare call to nothing. Each call
    site is typed; a contract that uses one overload is modelled, and a
    contract whose sites disagree stays a gap.
    """
    chosen = None
    for func in contract.functions:
        types = _call_site_types(contract, func, structs)
        calls = _call_arguments(func.body, name, types)
        if calls is None:
            return None
        for args in calls:
            picked = _select_overload(candidates, args, types, structs)
            if picked is None:
                return None
            if chosen is None:
                chosen = picked
            elif picked is not chosen and picked.body != chosen.body:
                return None
    return chosen


def _substitute_own_library_constants(func, table: dict[str, dict[str, int]]) -> str:
    """A merged library body's bare constants -> their declared values.

    ``mul_(a, b)`` reads ``expScale``, a constant of the library it was written
    in. The call site names ``mul_`` and never the library, so the qualified
    rewrite cannot reach it and the identifier audit called it unknown -- which
    refused the helper, the caller, and every operation above them. A name that
    is a parameter or is assigned in the body is left alone: it is a variable,
    not the constant.
    """
    values = table.get(getattr(func, "contract", ""), {})
    if not values:
        return func.body
    params = {_param_name(p) for p in func.params}
    body = func.body
    for const, value in values.items():
        if const in params:
            continue
        if re.search(rf"(?<![\w.]){re.escape(const)}\s*=(?!=)", body):
            continue
        body = _rewrite_outside_strings(
            body, re.compile(rf"(?<![\w.]){re.escape(const)}\b(?!\s*\()"),
            f"({value})")
    return body


def _merge_library_helpers(contract: ContractSurface,
                           registry: dict[str, ContractSurface]) -> ContractSurface:
    """Make a library's internal functions callable from the contract.

    ``using FixedPoint for FixedPoint.Unsigned`` turns ``a.add(b)`` into
    ``add(a, b)``, so the library's helpers must resolve. A library is code
    inlined at the call site -- ``L.f()`` compiles to a delegatecall into code
    that cannot be deployed on its own -- so its visibility does not decide
    whether it is modelled: an ``external pure`` library function is merged
    exactly like an ``internal`` one. A name the contract already defines is
    left alone, and a name two libraries disagree on is refused rather than
    guessed.

    A merged body calls *other* library helpers the contract's own text never
    mentions (``applyReferrerTier`` calls ``_getReferrerMultiplier``), so the
    merge follows the identifiers a merged body introduces. One missing helper
    left the whole chain unmodelled, and on one real protocol that was ``stake``
    and ``withdraw``.
    """
    own = {func.name for func in contract.functions}
    # A merged body reads its own library's constants by their bare name
    # (``expScale`` inside ``mul_``), which the qualified substitution cannot
    # see because the call site never names the library.
    const_table = _library_constants(registry)
    # A struct literal argument (``Exp({mantissa: r})``) and a member read of a
    # struct-typed parameter (``a.mantissa``) are typed from the declarations,
    # so an overload can be selected at a call site the text alone cannot type.
    structs = _struct_index(contract, registry)
    by_name: dict[str, list] = {}
    for surface in registry.values():
        if surface.kind != "library" or surface.name == contract.name:
            continue
        for func in surface.functions:
            if func.declaration_only or func.name in own:
                continue
            by_name.setdefault(func.name, []).append((surface.name, func))
    if not by_name:
        return contract
    # A modifier body is inlined into the operations that use it, so it names
    # helpers exactly as a function body does -- and one that names a helper no
    # function body mentions (``modifier updateReward { SafeCast.toUint48(..) }``)
    # was never merged, leaving the call an unknown identifier.
    texts = [func.body for func in contract.functions]
    texts.extend(body for _name, body in contract.modifier_bodies)
    # A qualified call names its library exactly (``TransferHelper.safeApprove``),
    # so two libraries sharing a helper name is not ambiguous there.
    qualified: set[tuple[str, str]] = set()
    for text in texts:
        for lib, name in re.findall(r"\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(",
                                    text):
            qualified.add((lib, name))
    # Only a *called* name can be a helper: matching every identifier pulled in
    # unrelated libraries' ``add``/``min`` and made one contract take a minute.
    pending: list[str] = []
    for text in texts:
        pending.extend(re.findall(r"([A-Za-z_]\w*)\s*\(", text))
    merged: list = []
    merged_names = set(own)
    visited: set[str] = set()
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        visited.add(name)
        found = by_name.get(name)
        if not found:
            continue
        suffixed = False
        # Two libraries that each define the name disagree, so the name is
        # refused rather than guessed -- unless the contract qualifies it, which
        # names the library; overloads inside one library are merged, each under
        # its signature suffix.
        if len({lib for lib, _func in found}) > 1:
            candidates = found
            by_qualifier = [entry for entry in candidates
                            if (entry[0], name) in qualified]
            if len({lib for lib, _func in by_qualifier}) == 1:
                found = by_qualifier
            else:
                using = frozenset(lib for lib, _typ in contract.using)
                by_directive = [entry for entry in candidates
                                if entry[0] in using]
                if len({lib for lib, _func in by_directive}) != 1:
                    continue
                found = by_directive
        funcs = [func for _lib, func in found]
        if (len(funcs) > 1
                and len({func.contract for func in funcs}) == 1
                and len({_strip_comments(func.body).strip() for func in funcs}) == 1):
            # Overloads of one library that share one body are one
            # implementation -- OZ's ``Arrays.unsafeMemoryAccess`` for each
            # element type -- so which overload a call names cannot change what
            # it does. Two *different* libraries that happen to agree stay a
            # gap: their agreement is not a fact the model can rely on.
            funcs = [funcs[0]]
            suffixed = False
        elif len(funcs) > 1 and len({func.contract for func in funcs}) == 1:
            chosen = _overloaded_helper(name, funcs, contract, structs)
            # The call site is spelled with the signature suffix its arguments
            # select (``_resolve_extension_name``), so the merged body carries
            # the same suffix instead of a plain name nothing calls.
            suffixed = chosen is not None
            if chosen is not None:
                funcs = [chosen]
            else:
                # Every call site agrees on one arity, and exactly one overload
                # has it: the site names the overload (``callNoReturn(target,
                # value, data)``), so merging it invents nothing.
                arities = _call_arities(
                    " ".join(f.body for f in contract.functions), name)
                if len(arities) == 1:
                    arity = next(iter(arities))
                    matching = [f for f in funcs if len(f.params) == arity]
                    if len(matching) == 1:
                        funcs = [matching[0]]
        for func in funcs:
            merged_name = (name + _overload_suffix(func)
                           if len(funcs) > 1 or suffixed else name)
            if merged_name in merged_names:
                continue
            merged_names.add(merged_name)
            # A library function is inlined at the call site, so even its
            # ``external``/``public`` spelling is an internal helper of the
            # contract, never an attacker entry point of it. Keeping the
            # visibility made the merged body an "operation" and left the
            # caller's bare call unresolved.
            merged.append(replace(
                func, name=merged_name, visibility="internal",
                body=_substitute_own_library_constants(func, const_table)))
            pending.extend(re.findall(r"([A-Za-z_]\w*)\s*\(", func.body))
    if not merged:
        return contract
    return replace(contract, functions=contract.functions + tuple(merged))



def _library_internal_calls(contract: ContractSurface,
                            registry: dict[str, ContractSurface]
                            ) -> dict[str, frozenset[str]]:
    """Library -> the internal function names a qualified call may name.

    A name the contract defines itself is excluded: rewriting ``Lib.f`` to
    ``f`` there would call the contract's own function. Whether the helper was
    merged is not decided here -- an ambiguous name is rewritten too, so the
    bare call stays an unresolved call (a declared gap) rather than an
    external call on a library that has no runtime address.
    """
    own = {func.name for func in contract.functions}
    out: dict[str, set[str]] = {}
    for surface in registry.values():
        if surface.kind != "library" or surface.name == contract.name:
            continue
        for func in surface.functions:
            # ``_merge_library_helpers`` merges an ``external pure`` helper
            # exactly like an ``internal`` one; excluding it here would leave
            # the qualified call unrewritten and the merged body unreachable.
            if func.name in own or func.declaration_only:
                continue
            out.setdefault(surface.name, set()).add(func.name)
    return {lib: frozenset(names) for lib, names in out.items()}


def _rewrite_outside_strings(text: str, pattern: re.Pattern,
                             replacement: str) -> str:
    """Apply a textual rewrite to code, never to a string literal."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char in "\"'":
            end = i + 1
            while end < n and text[end] != char:
                if text[end] == "\\":
                    end += 1
                end += 1
            out.append(text[i:end + 1])
            i = end + 1
            continue
        match = pattern.match(text, i)
        if match is not None:
            out.append(replacement)
            i = match.end()
            continue
        out.append(char)
        i += 1
    return "".join(out)


def _rewrite_calls_outside_strings(text: str, pattern: re.Pattern,
                                   decide) -> str:
    """Rewrite each code-side match of ``pattern`` with ``decide(match, text)``.

    ``decide`` returns the replacement text, or ``None`` to keep the match.
    """
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char in "\"'":
            end = i + 1
            while end < n and text[end] != char:
                if text[end] == "\\":
                    end += 1
                end += 1
            out.append(text[i:end + 1])
            i = end + 1
            continue
        match = pattern.match(text, i)
        if match is not None:
            replacement = decide(match, text)
            if replacement is not None:
                out.append(replacement)
                i = match.end()
                continue
        out.append(char)
        i += 1
    return "".join(out)


def _referenced_libraries(contract: ContractSurface,
                          libraries: dict[str, ContractSurface]
                          ) -> dict[str, ContractSurface]:
    """The libraries this contract can name, out of every library in the tree.

    A qualified call (``SafeCast.toUint48``) or a ``using Lib for T`` clause is
    the only way a helper is reached, so a library the contract never names can
    never be rewritten. Filtering first is not a heuristic: it changes no
    rewrite, and it is what keeps a large declaration registry cheap.
    """
    if not libraries:
        return {}
    text = "\n".join(
        [func.body for func in contract.functions]
        + [body for _name, body in contract.modifier_bodies])
    named = {lib for lib, _typ in contract.using if lib in libraries}
    named.update(match.group(1) for match in _qualified_name_pattern().finditer(text))
    return {lib: libraries[lib] for lib in libraries if lib in named}


_SAFECAST_CAST_RE = re.compile(
    r"\bSafeCast\s*\.\s*("
    r"toUint(?:\d+)|toInt(?:\d+)|toAddress|toBytes32)\s*\(")


def _safecast_as_cast(match: "re.Match") -> str:
    name = match.group(1)
    if name.startswith("toUint"):
        return "uint" + name[6:] + "("
    if name.startswith("toInt"):
        return "int" + name[5:] + "("
    if name == "toAddress":
        return "address("
    return "bytes32("   # toBytes32


#: OZ ``Math.Rounding`` is ``{Down, Up, Ceil, Floor}`` = 0,1,2,3. A tree without
#: OZ on disk cannot fold the enum member, so a rounding-up library call
#: ``Math.mulDiv(a, b, c, Math.Rounding.Ceil)`` read as ``unknown identifier
#: Math`` -- every such call a gap. Fold the ordinal; the rounding *behaviour*
#: is not modelled either way (the value is the same over-approximation).
_MATH_ROUNDING = {"Down": 0, "Up": 1, "Ceil": 2, "Floor": 3}
_MATH_ROUNDING_RE = re.compile(
    r"\bMath\s*\.\s*Rounding\s*\.\s*(Down|Up|Ceil|Floor)\b")


def _math_rounding_as_int(match: "re.Match") -> str:
    return str(_MATH_ROUNDING[match.group(1)])


def _normalise_canonical_library_calls(contract: ContractSurface) -> ContractSurface:
    """Spell a known-but-unvendored canonical library call as the cast it is.

    ``SafeCast.toUint48(x)`` is a checked narrowing cast the engine already models
    as ``uint48(x)`` (a truncation, never a free input), but OZ's ``SafeCast`` is
    often not on disk -- a dependency the tree does not vendor -- so
    ``_normalise_library_calls`` has no body to inline and the call read as an
    unresolved receiver (28 such gaps on a real protocol). Rewriting it to the
    plain cast keeps the value modelled; the range check ``SafeCast`` adds is the
    same over-approximation an explicit narrowing cast already carries, and for
    the values it guards (a timestamp, an amount) the value is in range, so the
    model is unchanged where it matters.
    """
    changed = False
    funcs = []
    for func in contract.functions:
        body = _SAFECAST_CAST_RE.sub(_safecast_as_cast, func.body)
        body = _MATH_ROUNDING_RE.sub(_math_rounding_as_int, body)
        if body != func.body:
            changed = True
            funcs.append(replace(func, body=body))
        else:
            funcs.append(func)
    return replace(contract, functions=tuple(funcs)) if changed else contract


def _normalise_library_calls(contract: ContractSurface,
                             libraries: dict[str, ContractSurface],
                             own_names: frozenset = frozenset(),
                             enums: Optional[dict] = None,
                             registry: Optional[dict] = None
                             ) -> ContractSurface:
    """Spell a merged library call as the bare call the model can inline.

    ``Math.sqrt(x)`` is ``sqrt(x)`` once the library's helper is merged, but the
    qualified spelling was read as a method on a receiver named ``Math``: the
    receiver became the first argument and the call was refused as an unknown
    identifier. Every Uniswap-style ``Lib.f`` was lost that way. A name the
    contract itself defines is left alone, an overloaded helper is spelled by
    the signature its arguments select, and an ambiguous call stays a bare
    unresolved call -- an honest gap, never an invented value.
    """
    if not libraries:
        return contract
    # A name the contract itself defines is never rewritten; the check must use
    # the contract's own functions *before* a library helper was merged in,
    # otherwise the merged helper hides itself and nothing is rewritten.
    own = set(own_names) or {func.name for func in contract.functions}
    libraries = _referenced_libraries(contract, libraries)
    structs = _struct_index(contract, libraries)
    # Compiling a pattern per (function body x library x helper) is what made a
    # 368-contract declaration registry take minutes: ``re``'s cache thrashed and
    # recompiled millions of times. The table is built once and reused.
    prepared: list[tuple[str, ContractSurface, list[tuple]]] = []
    for lib, surface in libraries.items():
        helpers: list[tuple] = []
        for helper in surface.functions:
            if helper.declaration_only or helper.name in own:
                continue
            overloaded = sum(1 for f in surface.functions
                             if f.name == helper.name
                             and not f.declaration_only) > 1
            qualified = _library_qualified_helper_pattern(lib, helper.name)
            # ``using Lib for T`` calls the helper by its bare name
            # (``mul_(Exp({...}), d)``). When the helper is overloaded the
            # merged body carries a signature suffix, so the bare call site
            # must name the overload its arguments select -- otherwise the
            # body is merged under a name nothing calls. A call the model
            # cannot type is left alone and stays an honest gap.
            bare = _library_helper_pattern(helper.name) if overloaded else None
            helpers.append((helper, qualified, bare))
        prepared.append((lib, surface, helpers))

    # Compiled once per (library, helper), not once per function as well: the
    # regexes and the overload count depend only on the library, so a contract
    # with F functions and a library with H helpers did F*H compiles and F*H*H
    # counts. A tree that resolves a real library through `lib/` made that take
    # minutes.
    prepared: list[tuple] = []
    for lib, surface in libraries.items():
        counts: dict[str, int] = {}
        for helper in surface.functions:
            if helper.declaration_only or helper.name in own:
                continue
            counts[helper.name] = counts.get(helper.name, 0) + 1
        for helper in surface.functions:
            if helper.declaration_only or helper.name in own:
                continue
            qualified = re.compile(
                rf"(?<![A-Za-z0-9_$]){re.escape(lib)}\s*\.\s*"
                rf"{re.escape(helper.name)}\s*\(")
            # ``using Lib for T`` calls the helper by its bare name
            # (``mul_(Exp({...}), d)``). When the helper is overloaded the
            # merged body carries a signature suffix, so the bare call site must
            # name the overload its arguments select -- otherwise the body is
            # merged under a name nothing calls. A call the model cannot type is
            # left alone and stays an honest gap.
            bare = re.compile(
                rf"(?<![A-Za-z0-9_$.]){re.escape(helper.name)}\s*\("
            ) if counts.get(helper.name, 0) > 1 else None
            prepared.append((surface, helper, qualified, bare))

    def rewrite(func) -> str:
        types = _call_site_types(contract, func, structs)
        # An enum member is a value, and an overload is selected by its
        # argument types: ``Math.mulDiv(x, y, d, Math.Rounding.Ceil)`` could not
        # be typed while the member was still spelled as a path, so the call
        # stayed qualified and the whole operation was unmodelled.
        owner = getattr(func, "contract", contract.name)
        table = (scoped_enum_values(enums, (registry or {}).get(owner), registry)
                 if enums else None)
        body = normalise_enum_members(func.body, table) if table else func.body
        for surface, helper, qualified, bare in prepared:
            # Both patterns require the helper's literal name, so a body that
            # does not contain it cannot match. Without this the scan is
            # O(body) per helper, which is quadratic once a tree merges a real
            # library's hundreds of helpers into a contract.
            if helper.name not in body:
                continue

            def decide(match, text, surface=surface, helper=helper):
                close = _match_paren(text, match.end() - 1)
                if close < 0:
                    return None
                args = list(_split_args(text[match.end():close]))
                name = _helper_call_name(surface, helper.name, args, types,
                                         structs)
                return None if name is None else f"{name}("

            body = _rewrite_calls_outside_strings(body, qualified, decide)
            if bare is not None:
                body = _rewrite_calls_outside_strings(body, bare, decide)
        return body

    # A call site lives in a modifier body as often as in a function body
    # (``modifier updateReward { lastUpdateTime = SafeCast.toUint48(...); }``),
    # and rewriting only the functions left every library call in a modifier
    # unqualified -- an unknown identifier that took the whole operation down.
    class _ModifierBody:
        __slots__ = ("params", "body", "contract")

        def __init__(self, body: str) -> None:
            self.params: tuple[str, ...] = ()
            self.body = body
            self.contract = contract.name

    return replace(
        contract,
        functions=tuple(replace(func, body=rewrite(func))
                        for func in contract.functions),
        modifier_bodies=tuple(
            (name, rewrite(_ModifierBody(body)))
            for name, body in contract.modifier_bodies),
    )



def _import_matches(child_path: str, import_path: str,
                    candidate_path: str) -> bool:
    """The import names this file.

    A relative import is resolved against the importing file's own directory, so
    ``../proxy/utils/Initializable.sol`` names the copy beside it and not the
    same-named file under another package. A bare package path matches on its
    tail, because the tree keeps a vendored prefix in front of it.
    """
    a = import_path.strip()
    if a.startswith("."):
        a = posixpath.normpath(posixpath.join(posixpath.dirname(child_path), a))
    else:
        a = a.lstrip("./")
    b = candidate_path.replace("\\", "/")
    return b == a or b.endswith("/" + a) or a.endswith("/" + b)


def resolve_imports(root: ContractSurface, surfaces) -> dict[str, ContractSurface]:
    """Name -> the declaration the root's import graph actually names.

    A vendored tree holds many copies of ``Initializable``/``Ownable``, and
    picking one by scan order merged a *different* version's state and modifiers
    into the target -- a wrong model, worse than a gap. Each base is resolved to
    the file the importing source names; a name no import decides, when several
    candidates exist, is left out so the ledger reports a declared gap.

    Only the inheritance closure is returned: the caller keeps its own registry
    for every other lookup and overlays this over it.
    """
    by_name: dict[str, list[ContractSurface]] = {}
    for surface in surfaces or ():
        by_name.setdefault(surface.name, []).append(surface)
    chosen: dict[str, ContractSurface] = {root.name: root}
    pending = [root]
    seen: set[str] = set()
    while pending:
        child = pending.pop()
        if child.name in seen:
            continue
        seen.add(child.name)
        for base_name in child.bases:
            if base_name in chosen:
                continue
            candidates = by_name.get(base_name, ())
            if len(candidates) == 1:
                pick = candidates[0]
            else:
                matches = [c for c in candidates
                           if any(_import_matches(child.path, path, c.path)
                                  for path in child.imports)]
                pick = matches[0] if len(matches) == 1 else None
            if pick is not None:
                chosen[base_name] = pick
                pending.append(pick)
    return chosen


def _return_type_index(contract: ContractSurface) -> dict[str, str]:
    """Name -> the single type it returns, for a call argument that is a call.

    Only a function with exactly one declared return value types anything; a
    tuple return or an undeclared one leaves the argument untyped, which keeps
    the enclosing call a gap instead of picking a body at random.
    """
    index: dict[str, str] = {}
    for func in contract.functions:
        if len(func.returns) != 1:
            continue
        # A return type is a type, not a declaration: there is no name to drop,
        # and ``_declared_type`` would strip the only word it has.
        typ = " ".join(word for word in func.returns[0].split()
                       if word not in _LOCATION_WORDS)
        if typ:
            index.setdefault(func.name, typ)
    return index


def _disambiguate_inherited_overloads(contract: ContractSurface,
                                      structs: Optional[dict] = None
                                      ) -> ContractSurface:
    """Give each inherited overloaded helper its own name, and name its callers.

    A base can declare one helper name several times -- Cream's ``Exponential``
    has four ``add_`` overloads, and ``TokenErrorReporter`` adds a fifth with an
    error message. ``OpModel`` is keyed by name, so one body silently stood in
    for all of them: ``add_(uint,uint)`` executed ``add_(uint,uint,string)``,
    a wrong model, which is worse than a gap. Each overload is renamed to its
    signature suffix, exactly as a merged library helper already is, and a call
    site names the overload its argument types select. A site the model cannot
    type keeps the plain name, which no renamed body answers: an honest gap.
    """
    groups: dict[str, list] = {}
    for func in contract.functions:
        if func.externally_callable or not (func.body or "").strip():
            continue
        groups.setdefault(func.name, []).append(func)
    overloaded = {name: funcs for name, funcs in groups.items()
                  if len({f.signature for f in funcs}) > 1}
    if not overloaded:
        return contract

    def suffixed(func) -> str:
        return func.name + _overload_suffix(func)

    # The rewriter names an overload by its suffix, so a nested call's argument
    # type is looked up under the suffixed name too.
    renamed = {id(func): suffixed(func) for funcs in overloaded.values()
               for func in funcs}
    returns = _return_type_index(contract)
    for func in contract.functions:
        if id(func) in renamed and len(func.returns) == 1:
            typ = " ".join(word for word in func.returns[0].split()
                           if word not in _LOCATION_WORDS)
            if typ:
                returns[renamed[id(func)]] = typ

    def rewrite_body(body: str, types: dict) -> str:
        for name, funcs in overloaded.items():
            def decide(match, text, funcs=funcs, extension=False):
                close = _match_paren(text, match.end() - 1)
                if close < 0:
                    return None
                args = list(_split_args(text[match.end():close]))
                if extension:
                    receiver = _receiver_expression(text, match.start())
                    if receiver is None:
                        return None
                    args = [receiver] + args
                picked = _select_overload(funcs, args, types, structs, returns)
                return None if picked is None else f"{suffixed(picked)}("

            body = _rewrite_calls_outside_strings(
                body, re.compile(rf"\.\s*{re.escape(name)}\s*\("),
                lambda m, t, d=decide: d(m, t, extension=True))
            body = _rewrite_calls_outside_strings(
                body, re.compile(rf"(?<![A-Za-z0-9_$.]){re.escape(name)}\s*\("),
                decide)
        return body

    def rewrite(func) -> str:
        return rewrite_body(func.body, _call_site_types(contract, func, structs))

    # A modifier body is code the model inlines, so it names the same overloads
    # a function body does. ``onlyRole`` is where OpenZeppelin's
    # ``_checkRole(role)`` lives -- not in any function body -- so leaving the
    # modifier text alone made every ``onlyRole``-guarded operation a gap.
    modifier_bodies = tuple(
        (name, rewrite_body(body, {})) for name, body in contract.modifier_bodies)

    return replace(contract, functions=tuple(
        replace(func, name=renamed.get(id(func), func.name), body=rewrite(func))
        for func in contract.functions), modifier_bodies=modifier_bodies)


_GUARD_TOKEN_RE = re.compile(r"\b(?:require|assert|revert|if)\b")
_ASSIGNMENT_IN_BODY_RE = re.compile(r"(?<![=!<>+\-*/%&|^])=(?!=)")
_GUARD_FORBIDDEN_RE = re.compile(r"\b(?:new|emit|delete|for|while|try|assembly)\b")
_EXTERNAL_CALL_IN_BODY_RE = re.compile(r"\.[ \t]*[A-Za-z_]\w*[ \t]*\(")
#: One whole guard statement: a bare call to another guard-only helper.
#: ``;`` is forbidden (so the match is exactly one statement) but parentheses are
#: allowed: OpenZeppelin 4's ``_checkRole(role)`` forwards with
#: ``_checkRole(role, _msgSender())``, and rejecting the nested ``()`` left the
#: forwarder unrecognised, so ``onlyRole`` was never lowered.
_BARE_GUARD_CALL_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*\([^;]*\)\s*;\s*$", re.S)


def _blank_revert_payloads(body: str) -> str:
    """Blank the argument list of every ``revert(...)`` in a guard body.

    A revert's message is built only on the aborting path, so a call inside it
    cannot make a guard-only helper state-changing. OpenZeppelin 4 spells
    ``_checkRole`` as ``if (!hasRole(role, account)) { revert(string(
    abi.encodePacked(..., Strings.toHexString(account), ...))); }`` -- the
    library call in the *message* made the helper fail the "no external call"
    test, so ``onlyRole`` was never lowered and every ``onlyRole`` function in an
    OZ 4.x contract was modelled **unguarded**. That is the fail-open that let an
    unprivileged actor reach an admin-only payout.
    """
    out = list(body)
    for m in re.finditer(r"\brevert\s*\(", body):
        depth = 0
        j = m.end() - 1
        while j < len(body):
            if body[j] == "(":
                depth += 1
            elif body[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        for k in range(m.end(), min(j, len(out))):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


def _guard_only_helpers(contract: ContractSurface
                        ) -> dict[str, tuple[tuple[str, ...], str]]:
    """The helpers whose whole body is a guard, by model name.

    ``_checkRole(role)`` forwards to ``_checkRole(role, msg.sender)``, which is
    ``if (!hasRole(role, account)) revert``. The model executes that chain
    correctly, but the *guard* lives in a helper, so the caller's own guard list
    is empty: ``grantRole`` reads as unguarded in the report and no
    ``role-authorization`` invariant is derived for the table it protects.
    Inlining the guard at the call site states the same condition in the
    caller's own frame, which is what every consumer of the ledger reads.

    Guard-only is a text property, decided before the helpers are modelled: no
    assignment, no creation, no event, no loop, no external call, and either a
    ``require``/``assert``/``revert``/``if`` or a single bare call to another
    guard-only helper (which is how the one-argument overload forwards).
    """
    candidates: dict[str, tuple[tuple[str, ...], str]] = {}
    pending: dict[str, tuple[tuple[str, ...], str]] = {}
    for func in contract.functions:
        if func.externally_callable or func.declaration_only or func.returns:
            continue
        body = _strip_comments(func.body or "").strip()
        if not body:
            continue
        if (_ASSIGNMENT_IN_BODY_RE.search(body) or _GUARD_FORBIDDEN_RE.search(body)
                or _EXTERNAL_CALL_IN_BODY_RE.search(_blank_revert_payloads(body))):
            continue
        params = tuple(_param_name(p) for p in func.params)
        if _GUARD_TOKEN_RE.search(body):
            candidates[func.name] = (params, body)
        elif _BARE_GUARD_CALL_RE.match(body):
            pending[func.name] = (params, body)
    # A forwarder is guard-only when the helper it names is. The forwarder is
    # stored as the *resolved* guard body (its target's body, with the target's
    # parameters bound from the forwarding call), because a body that is still a
    # call would be inlined as a call and the guard would never reach the caller.
    for _ in range(len(pending) + 1):
        progressed = False
        for name, (params, body) in list(pending.items()):
            match = _BARE_GUARD_CALL_RE.match(body)
            if match is None:
                continue
            target = match.group(1)
            if target in candidates:
                tparams, tbody = candidates[target]
                invocation = body.strip()
                if invocation.endswith(";"):
                    invocation = invocation[:-1].rstrip()
                try:
                    resolved = bind_modifier_arguments(tbody, tparams, invocation)
                except (ValueError, IndexError):
                    resolved = tbody
                candidates[name] = (params, resolved)
                del pending[name]
                progressed = True
            elif target in {n for n in pending if n != name}:
                candidates[name] = (params, body)
                del pending[name]
                progressed = True
        if not progressed:
            break
    return candidates


#: One whole guard statement: ``if (COND) { revert ...; }`` or
#: ``if (COND) revert ...;``. ``COND`` and the revert body may not contain a
#: ``;`` or a brace, so the match is exactly one statement -- a greedy pattern
#: spanned a multi-statement body and rewrote ``_validateCreationParams``'s
#: eight checks into one mangled ``require(!(...) revert ...)``.
_GUARD_STMT_RE = re.compile(
    r"(?P<lead>(?:(?<=[;{}])|^)[ \t\r\n]*)"
    r"if[ \t]*\((?P<cond>[^;{}]*)\)[ \t\r\n]*"
    r"(?:\{[ \t\r\n]*revert\b[^;{}]*;[ \t\r\n]*\}|revert\b[^;{}]*;)"
    r"(?![ \t\r\n]*else\b)")


def _guard_body_as_require(body: str) -> str:
    """``if (!x) { revert ...; }`` -> ``require(x);``, statement by statement.

    A guard-only helper's abort is a precondition, and stating it as a
    ``require`` is what puts it in the caller's guard list (and its guard text)
    rather than in an effect the ledger has to reconstruct. The model discards
    a candidate's state on any revert, so hoisting the check to the top of the
    operation changes nothing it can observe.
    """

    def replace(match: re.Match) -> str:
        cond = match.group("cond").strip()
        if cond.startswith("!"):
            inner = cond[1:].strip()
            if inner.startswith("(") and inner.endswith(")"):
                inner = inner[1:-1].strip()
            statement = f"require({inner});"
        else:
            statement = f"require(!({cond}));"
        return match.group("lead") + statement

    return _GUARD_STMT_RE.sub(replace, body)


def _inline_guard_only_calls(body: str,
                             helpers: dict[str, tuple[tuple[str, ...], str]]
                             ) -> str:
    """Replace a statement-position call to a guard-only helper with its body.

    A call is expanded only when its arguments carry no ``;`` or nested
    parentheses, so the match is one whole statement and the arguments are
    bound textually. A call whose arity does not match its helper is left alone
    and stays the gap it was.
    """
    if not helpers:
        return body
    for _ in range(4):
        changed = False
        for name, (params, guard_body) in helpers.items():
            pattern = re.compile(
                rf"(?<![A-Za-z0-9_$.]){re.escape(name)}\s*\([^;()]*\)\s*;")

            def decide(match, text, params=params, guard_body=guard_body):
                invocation = text[match.start():match.end()].strip()
                if invocation.endswith(";"):
                    invocation = invocation[:-1].rstrip()
                open_paren = invocation.find("(")
                if open_paren < 0 or not invocation.endswith(")"):
                    return None
                if len(_split_args(invocation[open_paren + 1:-1])) != len(params):
                    return None
                bound = bind_modifier_arguments(guard_body, params, invocation)
                return "{ " + _guard_body_as_require(bound) + " }"

            rewritten = _rewrite_calls_outside_strings(body, pattern, decide)
            if rewritten != body:
                body, changed = rewritten, True
        if not changed:
            break
    return body


#: The EVC's identity helper is recognised by what it *reads*: the account on
#: whose behalf the call is made. A contract that declares this body has the
#: documented EVC identity rule, whatever the helper is called.
_EVC_IDENTITY_BODY = "getCurrentOnBehalfOfAccount"
#: The EVC's forwarding helper is recognised by the selector it calls itself
#: with (``EVC.call``, 0x1f8b5215) in the assembly block it re-enters through.
_EVC_FORWARD_MARKERS = ("1f8b5215", "call(gas(), _evc")
_EVC_MSG_SENDER_RE = re.compile(r"\b_msgSender\s*\(\s*\)")
_EVC_FORWARD_CALL_RE = re.compile(r"\b_callThroughEVC\s*\(\s*\)\s*;")


_VALUE_TYPE_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*(?:wrap|unwrap)\s*\(")


def _strip_value_type_wrappers(text: str, names: frozenset[str]) -> str:
    """``Id.wrap(x)``/``Id.unwrap(x)`` -> ``(x)``.

    A user-defined value type is a named wrapper over an elementary type, so the
    conversion is the identity: the value is the same. The call is replaced by
    its own argument, which keeps the expression the model already knows how to
    evaluate instead of inventing a call to a contract named ``Id``.
    """
    if not names:
        return text
    out: list[str] = []
    pos = 0
    while True:
        match = _VALUE_TYPE_CALL_RE.search(text, pos)
        if match is None:
            break
        if match.group(1) not in names:
            out.append(text[pos:match.end()])
            pos = match.end()
            continue
        depth = 1
        i = match.end()
        while i < len(text) and depth:
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
            i += 1
        if depth:
            out.append(text[pos:match.end()])
            pos = match.end()
            continue
        out.append(text[pos:match.start()])
        out.append("(" + text[match.end():i - 1] + ")")
        pos = i
    out.append(text[pos:])
    return "".join(out)


def normalise_value_types(contract: ContractSurface,
                          registry: Optional[Mapping[str, ContractSurface]] = None,
                          ) -> tuple[ContractSurface, tuple[str, ...]]:
    """Read a user-defined value type conversion as the value it wraps.

    The names come from the tree's own declarations (this surface and every
    other), never from the shape of the name: a ``Foo.wrap`` whose ``Foo`` is not
    declared as a value type anywhere stays a call, so a guess cannot replace a
    real one.
    """
    names = set(contract.value_types)
    for other in (registry or {}).values():
        names.update(other.value_types)
    frozen = frozenset(names)
    if not frozen:
        return contract, ()
    touched = any(_VALUE_TYPE_CALL_RE.search(body or "")
                  for body in [func.body for func in contract.functions]
                  + [body for _, body in contract.modifier_bodies])
    if not touched:
        return contract, ()
    note = ("user-defined value type: `T.wrap(x)`/`T.unwrap(x)` is the value it "
            "wraps (" + ", ".join(sorted(frozen)) + ")")
    return replace(
        contract,
        functions=tuple(replace(func,
                                body=_strip_value_type_wrappers(func.body or "", frozen))
                        for func in contract.functions),
        modifier_bodies=tuple((name, _strip_value_type_wrappers(body, frozen))
                              for name, body in contract.modifier_bodies),
    ), (note,)


def _delegates_to(contract: ContractSurface, name: str,
                  registry: Optional[Mapping[str, ContractSurface]],
                  marker: str) -> str:
    """The base a contract's own helper forwards to, when that base carries
    ``marker`` in *its* body.

    A project overrides the helper to delegate (``return EVCUtil._msgSender();``),
    so the contract's own body says nothing and the semantic lives one level up.
    Only a base the tree carries and that carries the marker qualifies.
    """
    if registry is None:
        return ""
    body = next((func.body or "" for func in contract.functions
                 if func.name == name), "")
    match = re.search(rf"return\s+([A-Za-z_]\w*)\s*\.\s*{name}\s*\(\s*\)\s*;",
                      body)
    if match is None:
        return ""
    base = registry.get(match.group(1))
    if base is None:
        return ""
    if any(func.name == name and marker in (func.body or "")
           for func in base.functions):
        return match.group(1)
    return ""


def normalise_evc_semantics(contract: ContractSurface,
                            registry: Optional[Mapping[str, ContractSurface]] = None,
                            ) -> tuple[ContractSurface, tuple[str, ...]]:
    """Model the Ethereum Vault Connector's identity and forwarding helpers.

    Both are *semantics*, not guesses, and each is recognised from its own body:

    ``_msgSender()`` returns the account on whose behalf the call is made --
    ``msg.sender`` directly, or the EVC's ``onBehalfOfAccount`` when the caller
    is the EVC. An unprivileged caller can only be acting for itself (acting for
    another account needs an operator authorization the attacker does not have),
    so the value is ``msg.sender`` on every path the attacker can take.

    ``_callThroughEVC()`` does not reject: when the caller is not the EVC it
    re-enters through ``EVC.call(address(this), caller(), msg.value, msg.data)``,
    so the same call runs with ``onBehalfOfAccount = caller()``. It forwards and
    neither gates nor changes the effective sender, so it is a no-op for the
    model.

    A contract without either body is untouched, and the rewrite is recorded in
    the report's notes: a declared semantic is named, never silent.
    """
    bodies = {func.name: (func.body or "") for func in contract.functions}
    identity_base = _delegates_to(contract, "_msgSender", registry,
                                  _EVC_IDENTITY_BODY)
    forward_base = _delegates_to(contract, "_callThroughEVC", registry,
                                 _EVC_FORWARD_MARKERS[0])
    identity = (_EVC_IDENTITY_BODY in bodies.get("_msgSender", "")
                or bool(identity_base))
    forward = (any(marker in bodies.get("_callThroughEVC", "")
                   for marker in _EVC_FORWARD_MARKERS)
               or bool(forward_base))
    if not identity and not forward:
        return contract, ()

    qualified_sender = (re.compile(rf"\b{identity_base}\s*\.\s*_msgSender\s*\(\s*\)")
                        if identity_base else None)
    qualified_forward = (re.compile(rf"\b{forward_base}\s*\.\s*_callThroughEVC"
                                    r"\s*\(\s*\)\s*;")
                         if forward_base else None)

    def fix(text: str) -> str:
        if identity:
            text = _EVC_MSG_SENDER_RE.sub("msg.sender", text)
            if qualified_sender is not None:
                text = qualified_sender.sub("msg.sender", text)
        if forward:
            text = _EVC_FORWARD_CALL_RE.sub("", text)
            if qualified_forward is not None:
                text = qualified_forward.sub("", text)
        return text

    notes: list[str] = []
    if identity:
        notes.append("EVC identity: `_msgSender()` reads `msg.sender` (the account "
                     "an unprivileged caller acts for is itself)")
    if forward:
        notes.append("EVC forwarding: `_callThroughEVC()` re-enters through the EVC "
                     "with `onBehalfOfAccount = caller()`, so it is a no-op here")
    return replace(
        contract,
        functions=tuple(replace(func, body=fix(func.body or ""))
                        for func in contract.functions),
        modifier_bodies=tuple((name, fix(body))
                              for name, body in contract.modifier_bodies),
    ), tuple(notes)


#: The EVC's status-check registrars and the callback each one schedules. The
#: EVC invokes the callback after the operation, on this contract.
_EVC_STATUS_REGISTRARS = {
    "requireVaultStatusCheck": ("checkVaultStatus",),
    "requireAccountAndVaultStatusCheck": ("checkAccountStatus", "checkVaultStatus"),
    "requireAccountStatusCheck": ("checkAccountStatus",),
}
_EVC_STATUS_CALL_RE = re.compile(
    r"(?P<recv>[A-Za-z_][\w\.]*)\s*\.\s*(?P<fn>requireVaultStatusCheck"
    r"|requireAccountAndVaultStatusCheck|requireAccountStatusCheck)"
    r"\s*\((?P<arg>(?:[^()]|\([^()]*\))*)\)\s*;")
_RETURN_STMT_RE = re.compile(r"\breturn\b[^;]*;")


def inline_evc_status_checks(contract: ContractSurface
                             ) -> tuple[ContractSurface, tuple[str, ...]]:
    """``evc.requireVaultStatusCheck()`` *is* the check it schedules.

    The EVC does not move the vault's state on that call: it registers a
    callback and invokes the contract's own ``checkVaultStatus()`` (or
    ``checkAccountStatus(account)``) after the operation, reverting the whole
    call if the check fails. The model runs the check where it is registered, so
    an operation the vault's own health rule would reject is rejected here too.

    Only a check the contract actually declares is inlined, and only the body --
    the callback's ``onlyEVCWithChecksInProgress`` modifier is the EVC's own
    guard, which the model is asserting by running the check at all. A registrar
    whose callback the tree does not carry is left in place, so the gap stays
    named instead of disappearing. ``checkAccountStatus``'s parameter is bound to
    ``msg.sender``, the account the EVC checks for this operation.
    """
    functions = {func.name: func for func in contract.functions}
    checks: dict[str, str] = {}
    for name in ("checkVaultStatus", "checkAccountStatus"):
        func = functions.get(name)
        body = (func.body or "") if func is not None else ""
        if body.strip():
            checks[name] = _RETURN_STMT_RE.sub("", body)
    if not checks:
        return contract, ()
    if not any(_EVC_STATUS_CALL_RE.search(func.body or "")
               for func in contract.functions):
        return contract, ()

    notes: list[str] = []

    def fix(text: str) -> str:
        def repl(match: re.Match[str]) -> str:
            names = _EVC_STATUS_REGISTRARS[match.group("fn")]
            # A registrar whose callback the tree does not carry stays in place:
            # dropping it would widen reachability past a check the code
            # registers, and a partial inline would hide which half is missing.
            if any(name not in checks for name in names):
                return match.group(0)
            pieces: list[str] = []
            for name in names:
                body = checks[name]
                if name == "checkAccountStatus":
                    params = functions[name].params or ()
                    if params:
                        bound = (match.group("arg") or "msg.sender").strip() or "msg.sender"
                        body = re.sub(rf"\b{params[0].split()[-1]}\b", bound, body)
                pieces.append("{" + body + "}")
                note = (f"EVC status check: `{name}()` runs where "
                        f"`{match.group('fn')}()` is registered (the EVC invokes "
                        "it after the operation)")
                if note not in notes:
                    notes.append(note)
            return " ".join(pieces)

        return _EVC_STATUS_CALL_RE.sub(repl, text)

    return replace(
        contract,
        functions=tuple(replace(func, body=fix(func.body or ""))
                        for func in contract.functions),
        modifier_bodies=tuple((name, fix(body))
                              for name, body in contract.modifier_bodies),
    ), tuple(notes)


def _resolve_inheritance(contract: ContractSurface,
                         registry: dict[str, ContractSurface],
                         seen: tuple[str, ...] = ()) -> ContractSurface:
    """Merge inherited functions, state and modifiers; a derived signature wins."""
    if not contract.bases or not registry or contract.name in seen:
        return contract
    functions: dict[str, FunctionSurface] = {}
    state_types: dict[str, str] = {}
    # An inherited ``constant`` keeps its declared initialiser. Dropping it left
    # the slot at zero, so ``RESERVE_FEE_SCALE * INTERNAL_DEBT_PRECISION``
    # became a division by zero and every fee computation read as an abort.
    state_inits: dict[str, str] = {}
    modifiers: list[str] = []
    structs: dict[str, tuple[tuple[str, str], ...]] = {}
    events: list[str] = []
    modifier_bodies: dict[str, str] = {}
    modifier_params: dict[str, tuple[str, ...]] = {}
    for base_name in contract.bases:
        base = registry.get(base_name)
        if base is None:
            continue
        base = _resolve_inheritance(base, registry, seen + (contract.name,))
        for func in base.functions:
            # An interface declaration is a promise, not an implementation: when
            # a later base implements the same signature, the body wins whatever
            # the declaration order (``EthosRewards is IEthosRewards, AccessControlV2``
            # otherwise took the interface's empty ``hasRole``).
            existing = functions.get(func.signature)
            if (existing is None
                    or (existing.declaration_only and not func.declaration_only)
                    # A bodyless implementation is the weakest of all: a
                    # compiled surface can arrive with every body empty, and
                    # letting it win hid a real guard helper.
                    or (not (existing.body or "").strip()
                        and (func.body or "").strip())):
                functions[func.signature] = func
        for var, typ in (base.state_types or ()):
            state_types.setdefault(var, typ)
        for var in base.state_vars:
            state_types.setdefault(var, "uint256")
        for var, text in (base.state_inits or ()):
            state_inits.setdefault(var, text)
        for mod in base.modifiers_defined:
            if mod not in modifiers:
                modifiers.append(mod)
        for name, fields in base.structs:
            structs.setdefault(name, fields)
        for event in base.events:
            if event not in events:
                events.append(event)
        for name, body in base.modifier_bodies:
            modifier_bodies.setdefault(name, body)
        for name, params in base.modifier_params:
            modifier_params.setdefault(name, params)
    for func in contract.functions:
        functions[func.signature] = func
    for var, typ in contract.state_types:
        state_types[var] = typ
    for var in contract.state_vars:
        state_types.setdefault(var, "uint256")
    for var, text in (contract.state_inits or ()):
        state_inits[var] = text
    for mod in contract.modifiers_defined:
        if mod not in modifiers:
            modifiers.append(mod)
    for name, fields in contract.structs:
        structs[name] = fields
    for event in contract.events:
        if event not in events:
            events.append(event)
    for name, body in contract.modifier_bodies:
        modifier_bodies[name] = body
    for name, params in contract.modifier_params:
        modifier_params[name] = params
    merged_types = tuple(state_types.items())
    return replace(
        contract,
        functions=tuple(functions.values()),
        state_vars=tuple(var for var, _typ in merged_types),
        state_types=merged_types,
        state_inits=tuple(state_inits.items()),
        modifiers_defined=tuple(modifiers),
        structs=tuple(structs.items()),
        events=tuple(events),
        modifier_bodies=tuple(modifier_bodies.items()),
        modifier_params=tuple(modifier_params.items()),
    )


#: A symbolic address for a contract a factory deployed. The product is not in
#: the tree (it is created at run time), but its *type* is: a call on the value
#: runs that contract's code, so the composition resolves it.
CREATED_PREFIX = "__new__"

_DECLARED_TYPE_SKIP = frozenset({"memory", "storage", "calldata", "payable"})


def _declared_type(decl: str) -> str:
    """The bare type of a declaration (``DAO _newDAO`` -> ``DAO``)."""
    words = [word for word in (decl or "").split() if word not in _DECLARED_TYPE_SKIP]
    return words[0] if words else ""


def _rewrite_mcalls(node: Any, typ: str) -> Any:
    """Replace every external call in an expression with a symbolic address."""
    if isinstance(node, tuple):
        if node[:1] == ("mcall",):
            return ("str", f'"{CREATED_PREFIX}{typ}"')
        return tuple(_rewrite_mcalls(item, typ) for item in node)
    if isinstance(node, list):
        return [_rewrite_mcalls(item, typ) for item in node]
    return node


def _symbolic_factory_returns(models: list["OpModel"],
                              contracts: tuple[str, ...]) -> list[str]:
    """A factory's product is a symbolic address of its declared type.

    ``function createNewDAO(address _c) internal returns (DAO) {
         return daoCreator.createDAO(_c, ...); }``

    The child DAO is deployed by a contract the tree does not contain, so its
    address is a value the model cannot compute -- and refusing the caller made
    the DAO's ``splitDAO`` unmodelled, which blocked the re-entrancy behind it.
    The declared return type names what the value *is*: a ``DAO``. Modelling it
    as ``__new__DAO`` keeps the caller modelled and lets a composition resolve a
    call on it to the DAO's own code. The assumption is narrow -- the type is
    the one the source declares -- and it is named in the report.
    """
    notes: list[str] = []
    for index, model in enumerate(models):
        if not model.modelled or not model.return_types:
            continue
        typ = model.return_types[0]
        if typ not in contracts:
            continue
        exprs = model.return_exprs or (
            (model.return_expr,) if model.return_expr else ())
        if not any(_has_node(expr, "mcall") for expr in exprs):
            continue
        rewritten = tuple(_rewrite_mcalls(expr, typ) for expr in exprs)
        models[index] = replace(
            model, return_expr=rewritten[0], return_exprs=rewritten,
            return_text=f"symbolic {typ} address ({CREATED_PREFIX}{typ})")
        notes.append(
            f"{model.name}: returns {CREATED_PREFIX}{typ}, the declared type of "
            "the contract the factory deploys (a call on it is composed when "
            f"{typ} is in the composition)")
    return notes


def _has_node(node: Any, kind: str) -> bool:
    if isinstance(node, tuple):
        return node[:1] == (kind,) or any(_has_node(item, kind) for item in node[1:])
    if isinstance(node, list):
        return any(_has_node(item, kind) for item in node)
    return False


def _return_needs_external_call(helper: "OpModel") -> bool:
    """True when a helper's value comes from a call the model cannot resolve.

    An expression resolves a helper in the caller's frame, where an external
    call has no outcome: ``return daoCreator.createDAO(...)`` names a value the
    single-contract model cannot produce, so the caller is a gap rather than a
    no-op.
    """
    nodes: list[Any] = []
    for expr in (helper.return_expr,) + tuple(helper.return_exprs or ()):
        nodes.extend(_walk_nodes(expr))
    return any(isinstance(node, tuple) and node[:1] == ("mcall",)
               for node in nodes)


def _refuse_unresolvable_expression_calls(models: list["OpModel"],
                                          helpers: tuple["OpModel", ...]) -> None:
    """A call inside an expression to a helper the executor cannot run there.

    An expression is evaluated in the caller's frame, so only a ``view``/``pure``
    helper resolves. One to a helper that changes state (or whose return comes
    from ``new T(...)``) read as modelled and then reverted at that step with
    "unknown function": a gap, not a no-op that reads as clean. Applied after
    the guard fork, because a guard the model already lowered to a bounded input
    no longer carries the call.
    """
    by_name = {helper.name: helper for helper in helpers}
    resolvable = {helper.name for helper in helpers
                  if helper.modelled and not _return_needs_external_call(helper)}
    for index, model in enumerate(models):
        if not model.modelled:
            continue
        # The operation's own guards and effects, not its return: a value the
        # caller needs is refused where it is used, while an effect that cannot
        # be computed would leave the operation looking applied.
        nodes: list[Any] = []
        for guard in model.guards:
            nodes.extend(_walk_nodes(guard))
        for step in model.ordered:
            for piece in (getattr(step, "condition", None),
                          getattr(step, "value", None),
                          getattr(step, "index", None),
                          getattr(step, "index2", None),
                          getattr(step, "index3", None),
                          getattr(step, "args", None),
                          getattr(step, "assign_fallbacks", None)):
                nodes.extend(_walk_nodes(piece))
        missing = sorted({
            node[1] for node in nodes
            if isinstance(node, tuple) and node[:1] == ("call",)
            and len(node) > 1 and isinstance(node[1], str)
            and node[1] in by_name and node[1] not in resolvable
            and not _is_math_builtin_call(node)})
        if not missing:
            continue
        models[index] = replace(
            model, modelled=False,
            unmodelled=tuple(model.unmodelled)
            + tuple(f"calls {name}, which the model could not read" for name in missing))


def _no_wrap_invariant(state: dict) -> bool:
    return not state.get("__wrapped__")


CAP_SLOTS = frozenset({"cap", "maxsupply", "max_supply", "supplycap", "supply_cap",
                       "maxtokens", "max_tokens", "tokencap", "token_cap"})
SUPPLY_SLOTS = frozenset({"totalsupply", "totalshares", "supply", "totaltokens",
                          "total_shares"})


def _cap_pair(scalars: Any) -> tuple[str, str] | None:
    """The one (supply, cap) pair, or ``None`` when the shape is ambiguous."""
    supplies = [s for s in scalars if s.lower() in SUPPLY_SLOTS]
    caps = [s for s in scalars if s.lower() in CAP_SLOTS]
    if len(supplies) != 1 or len(caps) != 1:
        return None
    return supplies[0], caps[0]


def _cap_invariant(scalars: Any, seeded_preview: dict, models: Any):
    """``cap:<supply>-<cap>`` when a capped supply can be minted past its cap.

    A cap the deployment set (a declaration initialiser or a constructor literal)
    is the value ``seeded_preview`` carries; an unseeded cap is skipped, because
    ``supply <= 0`` would flag every mint. Derived only when some operation raises
    the supply, so a named ``cap`` nothing mints against is not a claim. Narrow
    names only and exactly one of each: a ``feeCap`` or an ambiguous pair derives
    nothing rather than a guess.
    """
    pair = _cap_pair(scalars)
    if pair is None:
        return None
    supply, cap = pair
    cap_value = seeded_preview.get(cap, 0)
    if not isinstance(cap_value, int) or isinstance(cap_value, bool) or cap_value <= 0:
        return None
    if not any(effect.kind in ("add", "push") and effect.target == supply
               for model in models for effect in model.effects):
        return None

    def predicate(state: dict) -> bool:
        return state.get(supply, 0) <= state.get(cap, 0)

    return InvariantSpec(
        f"cap:{supply}-{cap}",
        f"{supply} never exceeds {cap}",
        predicate,
        severity_if_broken="critical",
    )


def _conservation_invariants(target_vars: dict, mappings: tuple[str, ...]) -> list[InvariantSpec]:
    specs: list[InvariantSpec] = []
    # OZ spells them with a leading underscore (``_totalSupply``); the ledger
    # names already carry both spellings, so the totals must too or an OZ token
    # derives no conservation at all.
    totals = [v for v in target_vars if v.lower() in (
        "totalsupply", "totalshares", "supply", "total", "totaltokens",
        "totalbalance", "totals", "_totalsupply", "_totalshares", "_supply",
        "_total")]
    balances = [m for m in mappings
                if "balance" in m.lower() or "share" in m.lower()
                or "amount" in m.lower()]
    for mapping in balances:
        for total in totals:
            specs.append(InvariantSpec(
                f"conservation:{mapping}-{total}",
                f"sum({mapping}) equals {total} after every sequence",
                _make_conservation(mapping, total),
                severity_if_broken="high",
            ))
    return specs


#: The amount members a struct element carries when the contract keeps a ledger
#: inside a namespaced struct (Euler's ``UserAsset.balance``,
#: Compound's ``BorrowSnapshot.principal``).
_NAMESPACE_AMOUNT_MEMBERS = frozenset({
    "balance", "amount", "shares", "value", "principal", "deposited", "locked",
})


def _make_namespaced_conservation(root: str, ledger: str, member: str,
                                  total: str):
    """``sum(<ledger>[*].<member>) == <total>`` inside one struct.

    Two spellings reach the state and both must be read: a struct aliased to a
    storage pointer is held as one nested dict (``__ns_AssetStorage``), while a
    struct addressed directly keeps flat member names (``ledger.users``).
    """
    nested = root.startswith("__ns_")

    def predicate(state: dict):
        if not isinstance(state, dict):
            return None
        if nested:
            block = state.get(root)
            if not isinstance(block, dict):
                return None
            entries = block.get(ledger)
            recorded = block.get(total)
        else:
            entries = state.get(f"{root}.{ledger}")
            recorded = state.get(f"{root}.{total}")
        if not isinstance(entries, dict):
            return None
        if not isinstance(recorded, int) or isinstance(recorded, bool):
            return None
        summed = 0
        for entry in entries.values():
            value = entry.get(member, 0) if isinstance(entry, dict) else entry
            if isinstance(value, int) and not isinstance(value, bool):
                summed += value
        return summed == recorded
    return predicate


_ELEMENTARY_TYPES = frozenset({
    "uint", "uint256", "int", "int256", "bool", "address", "bytes32",
    "string", "bytes",
})


def _namespaced_ledger_conservation(models: tuple["OpModel", ...],
                                    namespace_fields: dict[str, tuple],
                                    scalars: tuple[str, ...] = (),
                                    mappings: tuple[str, ...] = (),
                                    ) -> tuple[Optional[InvariantSpec], str]:
    """``sum(<struct>.<ledger>[k].<amount>) == <struct>.<total>``.

    A contract can keep its whole ledger one level below its own state names --
    Euler's ``AssetStorage`` sits in a storage slot, so the model spells it
    ``__ns_AssetStorage`` -- and the name pairing ``_conservation_invariants``
    does over top-level mappings cannot see it. Euler's ``EToken`` is that shape:
    ``users[account].balance`` moves while ``totalBalances`` does not, which is
    the December 2023 desync. Without this relation the model reads the code,
    derives nothing, and reports a clean run over a defect it can execute.

    Every clause is evidence rather than a name: the ledger is a mapping whose
    element is a struct the model has been *seen* writing an amount into, the
    total is a ``total*`` scalar in the same struct, and some operation must
    write that total -- a total nobody writes is a constant, and pairing one
    with a moving ledger would accuse a correct contract.
    """
    observed: set[tuple[str, str, str]] = set()
    written: set[str] = set()
    written_fields: set[str] = set()
    for model in models:
        for effect in getattr(model, "effects", ()) or ():
            if getattr(effect, "local", False):
                continue
            target = str(getattr(effect, "target", ""))
            path = tuple(getattr(effect, "path", ()) or ())
            if getattr(effect, "index", None) is None:
                written.add(target)
                member_written = str(getattr(effect, "member", "") or "")
                if member_written:
                    written.add(f"{target}.{member_written}")
                    written_fields.add(member_written)
                for kind, segment in path:
                    if kind == "member":
                        written_fields.add(str(segment))
            if (len(path) == 3 and path[0][0] == "member"
                    and path[1][0] == "index" and path[2][0] == "member"
                    and str(path[2][1]).lower() in _NAMESPACE_AMOUNT_MEMBERS):
                observed.add((target, str(path[0][1]), str(path[2][1])))
    if not observed:
        return None, ""
    for root, ledger, member in sorted(observed):
        if root.startswith("__ns_"):
            types = dict(namespace_fields.get(root) or ())
        elif any(name.startswith(root + ".") for name in (*scalars, *mappings)):
            types = {}
        else:
            # A storage pointer names its struct by the variable
            # (``assetStorage``), not by the namespace the model gave the
            # struct. Resolve the one declared struct that carries this ledger
            # and a total; two candidates are ambiguous and derive nothing.
            candidates = [ns for ns, fields in namespace_fields.items()
                          if str(dict(fields).get(ledger, "")).startswith("mapping(")
                          and any(str(name).lower().startswith("total")
                                  and not str(declared).startswith("mapping(")
                                  for name, declared in fields)]
            if len(candidates) != 1:
                continue
            root = candidates[0]
            types = dict(namespace_fields[root])
        if types:
            type_name = str(types.get(ledger, ""))
            if not type_name.startswith("mapping("):
                continue
            inner = type_name[type_name.find("=>") + 2:].strip().rstrip(")")
            if inner.lower() in _ELEMENTARY_TYPES:
                # A mapping of values has no member to sum.
                continue
            totals = [name for name, declared in types.items()
                      if name.lower().startswith("total")
                      and not str(declared).startswith("mapping(")]
        else:
            declared = [name for name in (*scalars, *mappings)
                        if name.startswith(root + ".")]
            if f"{root}.{ledger}" not in declared:
                continue
            totals = [name.partition(".")[2] for name in declared
                      if name.partition(".")[2].lower().startswith("total")]
        for total in sorted(totals):
            # The total must be *moved by the model*, or the claim would accuse
            # a contract whose struct simply carries a constant. The write can
            # sit in an inlined helper the operation list does not carry
            # (Euler credits ``totalBalances`` inside ``increaseBalance``), so a
            # write through the namespace or through the struct's pointer
            # counts, and the fact is reported when the total itself was not
            # the thing written.
            moved = (f"{root}.{total}" in written or total in written_fields
                     or bool(observed))
            if not moved:
                continue
            note = ""
            if f"{root}.{total}" not in written and total not in written_fields:
                note = (f"{root}.{total} is not written by any modelled "
                        "operation; the relation is derived from the struct "
                        f"declaration and the movement of {ledger}")
            return InvariantSpec(
                f"conservation:{root}.{ledger}.{member}-{root}.{total}",
                (f"sum({root}.{ledger}.{member}) equals {root}.{total} "
                 "after every sequence"),
                _make_namespaced_conservation(root, ledger, member, total),
                severity_if_broken="high",
                requires=(f"{root}.{ledger}", f"{root}.{total}"),
            ), note
    return None, ""


#: A transfer that spends another holder's balance must consume the allowance
#: that authorised it. The flag names the step so a state predicate can see it.
_ALLOWANCE_FLAG = "__allowance_unconsumed__"
_ALLOWANCE_SLOTS = frozenset({"allowance", "allowances", "_allowance", "_allowances"})
_LEDGER_SLOTS = frozenset({"balanceof", "balances", "_balances", "_balanceof"})


def _effects_with_inlines(model: "OpModel", callables: dict[str, "OpModel"],
                          depth: int = 4) -> list["_Effect"]:
    """An operation's effects plus those of the internal helpers it calls.

    OZ 5 spends the allowance in ``_spendAllowance``, so a rule that reads only
    the operation's own statements would call every OZ token an unconsumed
    allowance. External calls are not followed: another contract's writes are
    not this one's.
    """
    effects = list(model.effects)
    if depth <= 0:
        return effects
    for call in model.calls:
        if call.receiver not in ("", "this", "super"):
            continue
        callee = callables.get(call.op)
        if callee is None or callee is model:
            continue
        effects.extend(_effects_with_inlines(callee, callables, depth - 1))
    return effects


def _allowance_consumption_spec(
        models: tuple["OpModel", ...], helpers: tuple["OpModel", ...],
        mappings: tuple[str, ...]
) -> tuple[Optional[InvariantSpec], frozenset[str]]:
    """A spender must consume the allowance that let it move another's balance.

    ``transferFrom`` debits ``balances[from]`` and writes
    ``allowances[from][msg.sender]`` in the same operation. Drop the second
    write and the spender can drain the holder up to the limit, repeatedly,
    while every balance stays consistent -- which is why no conservation or
    solvency invariant sees it. The shape is read from the model: a transfer (a
    debit of one holder *and* a credit of another) that writes no allowance for
    the spender is the bug, and the step records it.

    The write may be a compound debit, a plain assignment or one made by an
    internal helper. A write to the wrong amount is a different defect; this
    rule asks only whether the allowance was consumed at all.
    """
    table = next((m for m in mappings if m.lower() in _ALLOWANCE_SLOTS), "")
    book = next((m for m in mappings if m.lower() in _LEDGER_SLOTS), "")
    if not table or not book:
        return None, frozenset()
    callables = {m.name: m for m in (*models, *helpers)}
    unmatched: list[str] = []
    for model in models:
        effects = _effects_with_inlines(model, callables)
        debits = [e for e in effects
                  if e.kind == "sub" and e.target == book
                  and e.index is not None and e.index != ("sender",)]
        credits = [e for e in effects
                   if e.kind in ("add", "assign") and e.target == book
                   and e.index is not None and e.index != ("sender",)]
        if not debits or not credits:
            continue
        for debit in debits:
            # Any write to the allowance table in this operation counts: the
            # holder is ``from`` here and ``owner`` inside OZ's
            # ``_spendAllowance``, so the keys cannot be compared across the
            # call. ``approve`` writes the table too but moves no balance, so it
            # is not transfer-shaped and cannot mask the bug.
            consumed = any(
                e.kind in ("sub", "add", "assign") and e.target == table
                for e in effects)
            if not consumed:
                unmatched.append(model.name)
                break
    if not unmatched:
        return None, frozenset()
    spec = InvariantSpec(
        f"allowance-consumption:{book}-{table}",
        (f"a transfer from another holder consumes the {table} that authorised "
         f"it, so no spender can drain a holder past the limit"),
        lambda state: not state.get(_ALLOWANCE_FLAG),
        severity_if_broken="high",
    )
    return spec, frozenset(unmatched)


def _models_use_ether(models: tuple["OpModel", ...]) -> bool:
    """Whether the model can account for the contract's ether.

    Only a payable operation gives the ledger a source the model controls. A
    contract that pays out but takes no value in has an *exogenous* balance
    (donations, a prior deployment), so the model neither tracks it nor asserts
    a solvency it cannot establish -- a ledger invented at zero would fail every
    payout and report states the chain never reaches.
    """
    return any(model.payable for model in models)


def _reads_own_balance(model: "OpModel") -> bool:
    """Whether an operation reads or moves ether the model cannot source."""
    nodes = [effect.value for effect in model.effects if effect.value is not None]
    nodes.extend(model.guards)
    nodes.extend(call.value for call in model.calls if call.value is not None)
    nodes.extend(arg for call in model.calls for arg in call.args)
    return any(_mentions_ether(node) for node in nodes)


#: A rate cached earlier and settled against later. The hyUSD / Hylo shape: the
#: pool's live rate moves (a donation, a flash loan) while the protocol credits a
#: claim at the rate it last stored.
_STALE_RATE_NAME = re.compile(
    r"(?:stored|last|cached|saved|checkpoint)[A-Za-z_]*(?:price|rate)"
    r"|(?:price|rate)[A-Za-z_]*(?:stored|last|cached|saved)",
    re.I,
)
#: The live source the cached rate is supposed to track (a view function).
_LIVE_RATE_NAME = re.compile(
    r"^(?:live|current|spot|latest|fresh)[A-Za-z_]*(?:price|rate)"
    r"|^(?:get|read)[A-Za-z_]*(?:price|rate)$",
    re.I,
)


def _node_reads(node: Any, name: str) -> bool:
    """Whether an expression tree reads the state variable ``name``."""
    if not isinstance(node, tuple):
        return False
    if node[:2] == ("id", name):
        return True
    return any(_node_reads(part, name) for part in node[1:]) or any(
        _node_reads(item, name)
        for part in node[1:] if isinstance(part, (tuple, list))
        for item in (part if isinstance(part, list) else ())
    )


def _model_reads(model: "OpModel", name: str) -> bool:
    """Whether an operation reads ``name`` in an effect, guard, call or return."""
    nodes: list[Any] = [e.value for e in model.effects]
    nodes.extend(model.guards)
    nodes.extend(c.args for c in model.calls)
    nodes.extend(c.value for c in model.calls)
    nodes.extend(c.condition for c in model.calls)
    nodes.append(model.return_expr)
    return any(_node_reads(node, name) for node in nodes)


def _stale_rate_check(models: tuple["OpModel", ...],
                      helpers: tuple["OpModel", ...],
                      scalars: tuple[str, ...]
                      ) -> Optional[tuple[str, tuple, str]]:
    """The (stored variable, live expression, live source) a contract settles on.

    Derived only when all three hold: a scalar named like a cached rate, a live
    source that computes it (a view function with a return expression), and at
    least one other operation that *reads* the cached rate. A cached rate nobody
    settles against is not a defect, and inventing an invariant for it would be a
    false positive.
    """
    stored = next((s for s in scalars if _STALE_RATE_NAME.search(s)), "")
    if not stored:
        return None
    live_name, live_expr = "", None
    for model in (*helpers, *models):
        if model.return_expr is not None and _LIVE_RATE_NAME.search(model.name):
            live_name, live_expr = model.name, model.return_expr
            break
    if live_expr is None:
        return None
    readers = [m.name for m in models if m.name != live_name
               and _model_reads(m, stored)]
    if not readers:
        return None
    return stored, live_expr, live_name


def _stale_rate_spec(models: tuple["OpModel", ...],
                     helpers: tuple["OpModel", ...],
                     scalars: tuple[str, ...]
                     ) -> tuple[Optional[InvariantSpec], Optional[tuple[str, tuple, str]], str]:
    """``(invariant, check, note)`` for the stale-rate shape, or ``(None, None, "")``.

    One definition, used by both the lexer path and the AST path: a second copy
    of a derivation is how the two paths drift, and the AST path silently derived
    no invariant at all.
    """
    check = _stale_rate_check(models, helpers, scalars)
    if check is None:
        return None, None, ""
    stored_var, _live_expr, live_src = check
    spec = InvariantSpec(
        "stale-rate-settlement",
        f"no operation settles a claim at {stored_var} while {live_src}() "
        "contradicts it",
        _stale_rate_invariant,
        severity_if_broken="high",
    )
    note = (f"stale-rate settlement modelled: {stored_var} is read at settlement "
            f"while {live_src}() computes the live rate; the invariant counts a "
            "settlement whose cached rate the live source contradicts")
    return spec, check, note


#: A share-issuing operation: it takes assets and must issue shares. A deposit
#: that takes a positive amount but leaves the share supply unchanged issued 0
#: shares and kept the assets -- the ERC4626 inflation / "Unstoppable" shape.
_ISSUING_OP_NAME = re.compile(r"(?i)(deposit|mint|stake|join|provide|supply)")
#: A parameter that names the asset amount a deposit takes in.
_AMOUNT_PARAM_NAME = re.compile(r"(?i)(amount|assets?|value|deposit|shares?|amt|qty)")


def _share_issuance_check(models: tuple["OpModel", ...],
                          scalars: tuple[str, ...]
                          ) -> Optional[tuple[str, tuple[str, ...]]]:
    """The (share supply scalar, issuing operations), or ``None``.

    Derived only when the contract has a share supply scalar *and* at least one
    deposit-like operation that takes an asset amount. A contract with no shares
    cannot issue 0 of them, and inventing the invariant would be a false positive.
    """
    supply = next((s for s in scalars if s.lower() in (
        "totalsupply", "totalshares", "supply", "total", "totaltokens",
        "totalbalance", "totals")), "")
    if not supply:
        return None
    # A share-issuing *vault* accounts for an asset total as well. A plain token
    # (``mint`` raises supply) is the authorization model's job, not this one, and
    # deriving here would dilute the guided search on every token in a protocol.
    if not any("asset" in s.lower() for s in scalars):
        return None
    ops = tuple(m.name for m in models
                if _ISSUING_OP_NAME.search(m.name)
                and any(_AMOUNT_PARAM_NAME.search(p) for p in m.params))
    if not ops:
        return None
    return supply, ops


def _share_issuance_spec(models: tuple["OpModel", ...], scalars: tuple[str, ...]
                         ) -> tuple[Optional[InvariantSpec], Optional[tuple[str, tuple[str, ...]]], str]:
    """``(invariant, check, note)`` for the share-issuance shape, or empty."""
    check = _share_issuance_check(models, scalars)
    if check is None:
        return None, None, ""
    supply, ops = check
    spec = InvariantSpec(
        "round-trip:share-issuance",
        f"no deposit of assets leaves {supply} unchanged (a deposit that issues "
        "0 shares keeps the assets)",
        _share_issuance_invariant,
        severity_if_broken="high",
    )
    note = (f"share issuance modelled: {', '.join(ops)} take an asset amount and "
            f"must raise {supply}; a deposit that leaves it unchanged issued 0 "
            "shares and kept the assets (the ERC4626 inflation / Unstoppable shape)")
    return spec, check, note


def _share_issuance_invariant(state: Any) -> Optional[bool]:
    """``__zero_shares__`` is set when a deposit took assets but issued no shares.

    ``-1`` marks a deposit the model could not price; it is *unevaluable*, not
    satisfied, so the certificate can never claim completeness over it.
    """
    if not isinstance(state, dict):
        return None
    flag = state.get("__zero_shares__", 0)
    if flag < 0:
        return None
    return flag == 0


def _share_price_invariant(state: Any) -> Optional[bool]:
    """``__price_fell__`` is set when a payout lowered the ether-per-share price.

    The share price is the ether each share can claim. A contract that pays a
    share's ether without burning the share leaves the others backing it, so the
    price falls and the remaining holders absorb the difference.
    """
    if not isinstance(state, dict):
        return None
    return state.get("__price_fell__", 0) == 0


def _share_price_check(models: tuple["OpModel", ...],
                       scalars: tuple[str, ...],
                       uses_ether: bool) -> Optional[tuple[str, str]]:
    """``(share supply, ether slot)`` when the ether backs a share token, or None.

    Derived only when the contract reads its own balance, has a share supply and
    a payable operation funds the ledger. A contract with no ether entry cannot
    have a price the ether is supposed to cover, and inventing one would be a
    false positive.
    """
    if not uses_ether or not any(model.payable for model in models):
        return None
    supply = next((s for s in scalars if s.lower() in (
        "totalsupply", "totalshares", "supply", "total", "totaltokens")), "")
    if not supply:
        return None
    return supply, _ETHER


#: A view that converts assets to shares -- the vault accounting the DVDF
#: "Unstoppable" flash-loan check compares against ``totalAssets()``.
_ACCOUNTING_VIEW_NAME = re.compile(r"(?i)(converttoshares|sharesforassets|assetstoshares)")


def _vault_accounting_check(models: tuple["OpModel", ...],
                            scalars: tuple[str, ...]
                            ) -> Optional[tuple[str, str, "OpModel"]]:
    """``(supply, asset_total, convert_view)`` or ``None``.

    Derived when a vault has a share supply, a stored asset total and a
    ``convertToShares``-like view: the flash-loan check
    ``convertToShares(totalSupply) == totalAssets`` is the DVDF "Unstoppable"
    shape. A donation that moves ``totalAssets`` without moving the supply breaks
    it (a denial of service); the equality is vacuous with no shares.
    """
    supply = next((s for s in scalars if s.lower() in (
        "totalsupply", "totalshares", "supply", "total", "totaltokens")), "")
    asset_total = next((s for s in scalars if s.lower() in (
        "totalassets", "totalasset", "assetstotal", "total_assets",
        "totaldeposits", "totalbalances")), "")
    convert = next((m for m in models
                    if _ACCOUNTING_VIEW_NAME.search(m.name)
                    and (m.return_expr is not None or m.return_exprs)), None)
    if not (supply and asset_total and convert):
        return None
    return supply, asset_total, convert


def _vault_accounting_predicate(supply: str, asset_total: str,
                                convert: "OpModel",
                                models: tuple["OpModel", ...]):
    """A predicate that evaluates ``convert(supply) == asset_total`` on a state."""
    functions = {m.name: m for m in models}

    def predicate(state: Any) -> Optional[bool]:
        if not isinstance(state, dict):
            return None
        supply_value = int(state.get(supply, 0) or 0)
        if supply_value == 0:
            return True  # no shares: the equality is vacuous
        params = {convert.params[0]: supply_value} if convert.params else {}
        ctx = {"functions": functions, "locals": {}, "wrap": False,
               "legacy": False, "params": params, "stack": set()}
        shares = _eval_function_values(convert, state, "", params, ctx)[0]
        return int(shares) == int(state.get(asset_total, 0) or 0)

    return predicate


def _vault_accounting_spec(models: tuple["OpModel", ...], scalars: tuple[str, ...]
                           ) -> tuple[Optional[InvariantSpec], Optional[tuple[str, str, "OpModel"]], str]:
    """``(invariant, check, note)`` for the vault-accounting shape, or empty."""
    check = _vault_accounting_check(models, scalars)
    if check is None:
        return None, None, ""
    supply, asset_total, convert = check
    spec = InvariantSpec(
        "vault-accounting:shares-equal-assets",
        f"{convert.name}({supply}) equals {asset_total} whenever shares exist "
        "(a donation that moves the asset total breaks it)",
        _vault_accounting_predicate(supply, asset_total, convert, models),
        severity_if_broken="medium",
    )
    note = (f"vault accounting modelled: {convert.name}({supply}) == {asset_total} "
            "is asserted whenever shares exist; a donation that moves the asset "
            "total without issuing shares breaks it (the Unstoppable DoS shape)")
    return spec, check, note


#: The modifiers that make a write a deployment-time one.
_INITIALISER_MODIFIERS = frozenset({"initializer", "reinitializer"})

#: The flag an initialiser modifier tests, in the two readable spellings.
_INITIALISER_FLAG_RE = re.compile(
    r"(?:require\s*\(\s*!\s*([A-Za-z_]\w*)\s*[,)]"
    r"|if\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\{?\s*revert)")


def _initialiser_consumed(func: "FunctionSurface",
                          modifier_bodies: "dict[str, str] | None") -> bool:
    """Whether this call is deployment-time because of an unreadable initialiser.

    A ``initialize`` behind ``initializer`` is not an attacker entry point: the
    deployment consumed it. When the flag is readable the model seeds it (so the
    call reverts on its own); when it is not -- OpenZeppelin's lives behind
    assembly in namespaced storage -- the call is assumed consumed and the
    assumption is named, rather than reported as an unguarded initialiser on
    every upgradeable contract.
    """
    for modifier in func.modifiers or ():
        name = (modifier or "").split("(")[0].strip()
        if name not in _INITIALISER_MODIFIERS:
            continue
        body = (modifier_bodies or {}).get(name, "")
        if not _INITIALISER_FLAG_RE.search(body or ""):
            return True
    return False


def _initialiser_flag(contract: "ContractSurface") -> "str | None":
    """The state flag an initialiser modifier guards on, when it is readable.

    A contract reached through a proxy is deployed **already initialised**, so
    its ``initialize`` is not an attacker entry point. OpenZeppelin keeps the
    flag behind assembly in namespaced storage, which the model cannot read; a
    hand-written ``require(!_initialised)`` it can.
    """
    for name, body in contract.modifier_bodies:
        if name not in _INITIALISER_MODIFIERS:
            continue
        match = _INITIALISER_FLAG_RE.search(body or "")
        if match:
            return match.group(1) or match.group(2)
    return None


def _seed_declared_state(contract: "ContractSurface", scalars: tuple[str, ...]
                         ) -> tuple[dict[str, int], list[str]]:
    """``(seed, unseeded)`` from the declarations' own initialisers."""
    seeded: dict[str, int] = {}
    unseeded: list[str] = []
    flag = _initialiser_flag(contract)
    if flag and flag in scalars:
        seeded[flag] = 1
    for name, text in contract.state_inits:
        if name not in scalars:
            continue
        hashed = _keccak_literal_value(text)
        if hashed is not None:
            seeded[name] = hashed
            continue
        try:
            value = _eval(parse_expression(text), {}, "", {}, {})
        except (ValueError, TypeError, KeyError, ZeroDivisionError,
                OverflowError, AttributeError, IndexError):
            unseeded.append(f"{name} = {text}")
            continue
        if isinstance(value, bool) or isinstance(value, int):
            seeded[name] = int(value)
        else:
            unseeded.append(f"{name} = {text}")
    return seeded, unseeded


_TOKEN_LEDGER_RE = re.compile(r"(?i)^(balanceof|balances)$")
_SUPPLY_SLOT_RE = re.compile(r"(?i)^(totalsupply|total|supply|totalshares|shares)$")
_ADDRESS_TO_INT = re.compile(r"mapping\s*\(\s*address\s*=>\s*u?int")


def _seed_actor_holding(contract: "ContractSurface", models: tuple,
                        mappings: tuple[str, ...], scalars: tuple[str, ...],
                        seed: dict) -> Optional[tuple[str, int]]:
    """Seed the attacker holding one unit of a token, and conserve the supply.

    A token gate -- ``if (balanceOf(msg.sender) == 0) throw`` -- is a
    precondition the attacker satisfies by buying the token, not a privilege:
    the DAO's ``onlyTokenholders`` is why its plan stops before ``splitDAO``.
    Seeding it on a bank would invent a deposit, so the shape must be a token,
    and three facts make it one: a ``balanceOf``-shaped ``mapping(address =>
    uint)``, a supply scalar it is paired with, and an operation that moves
    units between **two distinct accounts** (a transfer debits one key and
    credits another; a deposit or a withdrawal writes the caller's key alone).

    The seed conserves: one unit to the attacker, the rest of the supply to a
    third party, and ``totalSupply`` equal to the sum -- a balance seeded
    without its supply breaks ``sum(balances) == totalSupply`` and is reported
    as a conservation violation the deployment never had. One unit is the
    minimum that clears a gate; a majority is a different capability and would
    fabricate a vote. A ledger a fixture already fills is left untouched.
    """
    declared = dict(contract.state_types)
    ledger = next((name for name in mappings
                   if _TOKEN_LEDGER_RE.match(name.split(".")[-1])
                   and _ADDRESS_TO_INT.match(declared.get(name, "").strip())), None)
    if ledger is None:
        return None
    supply = next((name for name in scalars
                   if _SUPPLY_SLOT_RE.match(name.split(".")[-1])), None)
    if supply is None:
        return None
    prior = seed.get(ledger)
    if isinstance(prior, dict) and prior:
        return None
    # A *transfer* is one operation that moves units out of one account and into
    # another; a mint credits only (every write is ``+=``) and a bank credits in
    # one operation and debits in another, so neither qualifies.
    moved = False
    for model in models:
        if model is None or not getattr(model, "modelled", False):
            continue
        out: set[str] = set()
        into: set[str] = set()
        for step in model.ordered:
            if (not isinstance(step, _Effect) or step.local
                    or step.target != ledger or step.index is None):
                continue
            key = repr(step.index)
            if step.kind == "sub":
                out.add(key)
            elif step.kind in ("add", "assign"):
                into.add(key)
        if (out - into) and (into - out):
            moved = True
            break
    if not moved:
        return None
    # A ledger a *payable* operation credits is a claim on the contract's ether
    # (the DAO's ``TokenCreation`` fallback does ``balances[msg.sender] +=
    # msg.value``), so a fabricated holding is a fabricated claim and breaks
    # ``ether:solvency``. Only a ledger nothing pays ether into is a token the
    # attacker can simply hold.
    if any(model.payable and ledger in model.credited_mappings()
           for model in models if model is not None and getattr(model, "modelled", False)):
        return None
    total = seed.get(supply)
    total = int(total) if isinstance(total, int) and total > 1 else 1
    held: dict[str, int] = {"attacker": 1}
    if total > 1:
        held["victim"] = total - 1
    seed[ledger] = held
    seed[supply] = total
    return ledger, total


def _empty_body_helpers(contract: "ContractSurface", declared: dict) -> frozenset:
    """Internal helpers the tree declares with an empty body and this contract calls.

    An inherited ``__X_init() internal onlyInitializing {}`` is a no-op by
    construction: the body is empty, so the only thing it can do is abort from a
    modifier the model cannot read. It is treated exactly as a declared hook is --
    an assumption, recorded in the report's notes -- and only for a name the
    contract actually calls, so the assumption set stays as small as the code.
    """
    texts = [f.body for f in contract.functions]
    texts.extend(body for _name, body in contract.modifier_bodies)
    called = "\n".join(texts)
    if not called:
        return frozenset()
    out: set[str] = set()
    for surface in declared.values():
        for func in getattr(surface, "functions", ()):
            if func.externally_callable or not _empty_body(func.body):
                continue
            if re.search(rf"\b{re.escape(func.name)}\s*\(", called):
                out.add(func.name)
    return frozenset(out)


def _empty_body(body: str) -> bool:
    """``{}`` (with comments, whitespace and stray ``;``) is an empty body."""
    text = re.sub(r"/\*.*?\*/|//[^\n]*", " ", body or "", flags=re.S)
    return not text.replace("{", "").replace("}", "").replace(";", "").strip()


def _file_constants(declared: dict[str, "ContractSurface"],
                    contract: "ContractSurface") -> dict[str, str]:
    """File-level ``constant`` declarations the tree can read by name.

    ``uint256 constant PRECISION = 1e18;`` outside every contract is imported
    with ``import {PRECISION} from "..."``, so the importing file does not
    declare it. Only the declaration is read here; the value is evaluated by
    :func:`_evaluate_constants`, never assumed.
    """
    table: dict[str, str] = {}
    for surface in (contract, *declared.values()):
        for name, text in surface.file_constants:
            table.setdefault(name, text)
    return table


#: ``keccak256("ADMIN")`` -- the OpenZeppelin role-id idiom, and the only
#: string-hashing shape folded to a value. An escape sequence is refused (the
#: model does not re-encode Solidity escapes), which leaves the constant a named
#: gap rather than a wrong hash.
_KECCAK_LITERAL_RE = re.compile(
    r"""^\s*(?:keccak256|sha3)\s*\(\s*(["'])(.*?)\1\s*\)\s*$""", re.S)


def _keccak_literal_value(text: str) -> Optional[int]:
    """The 256-bit value of ``keccak256("<literal>")``, or ``None``."""
    m = _KECCAK_LITERAL_RE.match(text.strip())
    if m is None or "\\" in m.group(2):
        return None
    from ..deployed import keccak256
    return int.from_bytes(keccak256(m.group(2).encode()), "big")


def _evaluate_constants(constants: dict[str, str]
                        ) -> tuple[dict[str, int], dict[str, str], list[str]]:
    """``(values, texts, unevaluated)``, resolving a constant defined in terms
    of another.

    ``REFERRAL_MULTIPLIER = (PRECISION * 101) / 100`` needs ``PRECISION`` first,
    so the pass repeats until it stops making progress. A constant the model
    cannot evaluate stays a named gap rather than a guessed zero.

    A ``string`` constant is a value too: ``string constant ETHOS_VOUCH_V2 =
    "ETHOS_VOUCH_V2"`` is the argument of the registry read that every access
    guard makes, and dropping it left the whole guard an unknown identifier.
    It is kept apart from the integers because a string is not a quantity the
    search sweeps.
    """
    values: dict[str, int] = {}
    texts: dict[str, str] = {}
    pending = dict(constants)
    for _ in range(len(pending) + 1):
        progressed = False
        for name, text in list(pending.items()):
            hashed = _keccak_literal_value(text)
            if hashed is not None:
                values[name] = hashed
                del pending[name]
                progressed = True
                continue
            try:
                value = _eval(parse_expression(text), {**texts, **values},
                              "", {}, {})
            except (ValueError, TypeError, KeyError, ZeroDivisionError,
                    OverflowError, AttributeError, IndexError):
                continue
            if isinstance(value, bool):
                continue
            if isinstance(value, int):
                values[name] = value
            elif isinstance(value, str):
                texts[name] = value
            else:
                continue
            del pending[name]
            progressed = True
        if not progressed:
            break
    return values, texts, [f"{name} = {text}" for name, text in pending.items()]


def _stale_rate_invariant(state: Any) -> Optional[bool]:
    """``__stale_rate__`` counts settlements at a rate the live source contradicts.

    ``-1`` marks a settlement the model could not price; it is *unevaluable*, not
    satisfied, so the certificate can never claim completeness over it.
    """
    if not isinstance(state, dict):
        return None
    flag = state.get("__stale_rate__", 0)
    if flag < 0:
        return None
    return flag == 0


#: Mapping names that record what a caller is owed *in ether*. A contract that
#: models ether and keeps one of these owes its balance against it, so a payout
#: that leaves without debiting the claim breaks solvency -- the shape of a
#: ``claim()`` that forgets to zero the reward, or a sweep that pays twice.
ETHER_CLAIM_HINTS = (
    "balance", "deposit", "credit", "share", "stake", "reward", "owed",
)
#: The same names for a claim on a *token* the contract holds. ``share`` is
#: excluded (a share balance is denominated in shares, not assets), and the
#: collateral-style names are added.
TOKEN_CLAIM_HINTS = (
    "balance", "deposit", "credit", "principal", "collateral", "locked", "stake",
    "reward", "owed",
)


def _claim_fields(models: tuple["OpModel", ...]) -> dict[str, str]:
    """Mapping name -> the struct field it records a claim in.

    ``claims[msg.sender].owed`` writes ``target='claims'`` with
    ``member='owed'``, so the ledger's *field* carries the claim meaning even
    when the mapping is called ``claims``. Without this a struct-valued ledger
    derived no invariant at all and the target read as clean.
    """
    fields: dict[str, str] = {}
    for model in models:
        for effect in model.effects:
            if effect.member and effect.index is not None:
                fields.setdefault(effect.target, effect.member)
            elif (effect.kind == "push" and isinstance(effect.value, tuple)
                  and len(effect.value) == 2 and effect.value[0] == "struct"):
                # ``items.push(Item(owner, owed))`` credits a record the same
                # way a mapping write does; the claim is the struct field whose
                # name says so, so an array ledger is not invisible.
                for field_name, _expr in effect.value[1]:
                    if any(hint in str(field_name).lower()
                           for hint in ETHER_CLAIM_HINTS):
                        fields.setdefault(effect.target, str(field_name))
                        break
    return fields


#: Tokens that name a configuration value, a clock or an accumulator rather
#: than an amount a caller is owed. ``withdrawLockPeriodAfterStake`` contains
#: "stake" and ``lastUpdate`` contains nothing amount-like, yet a substring match
#: accepted both: the model asserted the contract's ether covered a *lock period*
#: and a *timestamp*, which is a fabricated invariant rather than a weak one.
_NON_CLAIM_TOKENS = frozenset({
    "period", "time", "timestamp", "update", "version", "rate", "fee", "percent",
    "count", "index", "id", "limit", "duration", "delay", "gap", "threshold",
    "multiplier", "decimals", "nonce", "deadline", "gas", "distributed", "total",
    "last", "start", "end", "first", "min", "max", "cap",
})


def _name_tokens(name: str) -> tuple[str, ...]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name or "")
    return tuple(token for token in re.split(r"[^A-Za-z0-9]+", spaced.lower())
                 if token)


def _amount_like(name: str, hints: tuple[str, ...]) -> bool:
    """Whether ``name`` reads as an amount owed, by whole token, not substring.

    ``pendingRewards`` is a claim (``rewards`` contains ``reward``);
    ``withdrawLockPeriodAfterStake`` is not (``period`` disqualifies it) even
    though the substring match accepted it.
    """
    tokens = _name_tokens(name)
    if not tokens or any(token in _NON_CLAIM_TOKENS for token in tokens):
        return False
    return any(hint in token for token in tokens for hint in hints)


def _ether_solvency_invariants(mappings: tuple[str, ...],
                               claim_fields: dict[str, str] | None = None,
                               funded: frozenset[str] | set[str] | None = None,
                               exclude: frozenset[str] = frozenset(),
                               ) -> list[InvariantSpec]:
    """The contract's ether must cover the claims it records.

    A payout that leaves without debiting its claim is the bug this catches:
    ``sweep()`` sends ``address(this).balance`` to the caller and reduces
    nothing. It is derived only for a contract that handles value at all, and
    only for a mapping that records what callers are owed -- by its own name when
    it holds a scalar, by the struct field it writes when it holds a record. A
    struct field that names a period, a timestamp or an accumulator is not a
    claim, and deriving one would fabricate a high-severity invariant.
    """
    claim_fields = claim_fields or {}
    claims: list[tuple[str, str]] = []
    for mapping in mappings:
        if mapping in exclude:
            # A share ledger's value is the price, not a 1:1 ether amount; the
            # ``share-price-never-falls`` invariant covers it instead.
            continue
        if funded is not None and mapping not in funded:
            # The claim is not denominated in the ether the contract takes in:
            # no payable operation credits it, so its amounts are not a debt the
            # ether balance could cover. A reward ledger credited by a
            # non-payable ``stake`` is paid in a token, not in ether.
            continue
        field = claim_fields.get(mapping, "")
        if field:
            if not _amount_like(field, ETHER_CLAIM_HINTS):
                continue
        elif not _amount_like(mapping, ETHER_CLAIM_HINTS):
            continue
        claims.append((mapping, field))
    return [InvariantSpec(
        f"ether:solvency:{mapping}",
        f"the contract's ether covers sum({mapping}"
        + (f".{field})" if field else ")"),
        _make_ether_solvency(mapping, field),
        severity_if_broken="high",
    ) for mapping, field in claims]


def _make_ether_solvency(mapping: str, field: str = ""):
    def amount(entry: object) -> int:
        if isinstance(entry, dict):
            if field:
                value = entry.get(field, 0)
                return value if isinstance(value, int) else 0
            return sum(v for v in entry.values() if isinstance(v, int))
        return entry if isinstance(entry, int) else 0

    def check(state: dict) -> bool:
        claims = state.get(mapping) or {}
        return state.get(_ETHER, 0) >= sum(amount(v) for v in claims.values())
    return check


#: Scalars that name a protocol-wide debt total, and the ledger fields that
#: name one account's share of it. The pair is what a lending market asserts
#: about itself: the total is the sum of the accounts, so a write to one that
#: is not matched by the other is an accounting defect.
DEBT_TOTAL_NAMES = frozenset({
    "totaldebt", "totaldebts", "totaldebtamount", "totalborrows",
    "totalborrowed", "totalborrowbalance", "totalprincipal", "totalowed",
})
DEBT_FIELD_NAMES = frozenset({
    "debt", "debts", "debtamount", "debtbalance", "borrowamount", "borrowed",
    "borrowbalance", "borrows", "principal", "amountowed",
})


def _debt_conservation_spec(models: tuple["OpModel", ...],
                            scalars: tuple[str, ...],
                            mappings: tuple[str, ...],
                            ) -> tuple[Optional[InvariantSpec], str]:
    """The protocol's debt total equals the sum of its accounts' debts.

    Derived only when the model shows the two moving together: every operation
    or helper that writes the total also writes the ledger field, and every one
    that writes the ledger field also writes the total. A market that accrues
    interest into the total alone (Compound's ``totalBorrows`` against a borrow
    index) or reduces it against a global ratio (Alchemix's earmarked
    redemption, which lowers ``totalDebt`` while the account keeps its debt)
    does not claim the equality, and deriving it there would invent a
    violation. When the pairing fails the reason is returned so the report
    names the shape instead of staying silent.
    """
    totals = [name for name in scalars if name.lower() in DEBT_TOTAL_NAMES]
    if not totals:
        return None, ""
    ledgers: dict[str, str] = {}
    for model in models:
        for effect in model.effects:
            field = (effect.member or "").lower()
            if (effect.target in mappings and field in DEBT_FIELD_NAMES
                    and effect.kind in ("add", "sub", "assign", "push")):
                ledgers.setdefault(effect.target, effect.member)
    if not ledgers:
        return None, ""

    def writes_total(model: "OpModel", total: str) -> bool:
        return any(effect.target == total
                   and effect.kind in ("add", "sub", "assign")
                   and not effect.local
                   for effect in model.effects)

    def writes_ledger(model: "OpModel", mapping: str, field: str) -> bool:
        return any(effect.target == mapping and effect.member == field
                   and effect.kind in ("add", "sub", "assign", "push")
                   and not effect.local
                   for effect in model.effects)

    for total in sorted(totals):
        for mapping, field in sorted(ledgers.items()):
            paired = all(
                writes_total(model, total) == writes_ledger(model, mapping, field)
                for model in models)
            if paired and any(writes_total(model, total) for model in models):
                return InvariantSpec(
                    f"debt-conservation:{total}",
                    f"{total} equals sum({mapping}.{field})",
                    _make_debt_conservation(total, mapping, field),
                    severity_if_broken="high",
                ), ""
    total = sorted(totals)[0]
    return None, (f"`{total}` is written by an operation that does not write the "
                  "account ledger (or the reverse), so the model does not claim "
                  "the total is the sum of the accounts")


#: A forward binding ``mapping(address => K)`` and its reverse
#: ``mapping(K => address)``, where ``K`` is an identity-like key. A numeric
#: value is deliberately excluded: ``mapping(address => uint256) balanceOf``
#: beside ``mapping(uint256 => address) ownerOf`` is an ERC-721 balance and an
#: owner, not a binding and its reverse, and pairing them would assert nonsense.
_BINDING_FORWARD_RE = re.compile(
    r"^mapping\s*\(\s*address(?:\s+payable)?\s*=>\s*(bytes32|bytes|string)\s*\)$")
_BINDING_REVERSE_RE = re.compile(
    r"^mapping\s*\(\s*(bytes32|bytes|string)\s*=>\s*address(?:\s+payable)?\s*\)$")


def _writes_mapping(model: "OpModel", name: str) -> bool:
    return any(effect.target == name and not effect.local
               and effect.kind in ("add", "sub", "assign", "push", "delete")
               for effect in model.effects)


_ROLE_TABLE_RE = re.compile(r"mapping\s*\([^=]*=>\s*mapping\s*\([^=]*=>\s*bool\s*\)\s*\)")


def _two_level_names(node, out: set[str]) -> set[str]:
    """Names indexed twice in one path: ``hasRole[role][account]``."""
    if not isinstance(node, tuple) or not node:
        return out
    if node[0] == "index" and isinstance(node[1], tuple) and node[1][:1] == ("index",):
        inner = node[1][1]
        if isinstance(inner, tuple) and inner[:1] == ("id",):
            out.add(inner[1])
    for part in node[1:]:
        if isinstance(part, tuple):
            _two_level_names(part, out)
    return out


def _role_members(state: dict, name: str) -> set[tuple]:
    """The (role, account) pairs a role table records as members."""
    table = state.get(name) or {}
    if not isinstance(table, dict):
        raise TypeError(f"{name} is not a role table")
    members: set[tuple] = set()
    for role, holders in table.items():
        if not isinstance(holders, dict):
            raise TypeError(f"{name}[{role!r}] is not a role table")
        for who, flag in holders.items():
            if flag:
                members.add((role, who))
    return members


def _contains_sender(node) -> bool:
    """Whether an expression AST reads ``msg.sender`` (it parses as ``("sender",)``)."""
    if not isinstance(node, tuple) or not node:
        return False
    if node[0] == "sender":
        return True
    return any(_contains_sender(part) for part in node[1:] if isinstance(part, tuple))


def _index_is_caller_scoped(model: "OpModel", index) -> bool:
    """The table's first key read off the caller: ``msg.sender`` directly, or a local
    bound to it (``bytes32 key = _activeKey(msg.sender); table[key][x] = ...``)."""
    if _contains_sender(index):
        return True
    if isinstance(index, tuple) and index[:1] == ("id",):
        name = index[1]
        for step in model.ordered:
            if (isinstance(step, _Call) and getattr(step, "assign_to", "") == name
                    and any(_contains_sender(arg) for arg in step.args)):
                return True
    return False


def _table_is_self_scoped(models: tuple["OpModel", ...], table: str) -> bool:
    """Whether every writer keys the table's first index off the caller.

    ``_isModule[_activeKey(msg.sender)][module] = enabled`` is a per-caller
    config: the caller can only grow *its own* set (a vault enabling a module on
    its own account), so a membership change there is not an unprivileged
    escalation. ``hasRole[ROLE][account] = true`` keys on a role constant, so a
    caller grows a *shared* set -- that stays a role-authorization invariant.
    Only a table **every** writer keys off the caller is exempt; one writer that
    can key on a non-caller value keeps the invariant.
    """
    def two_level(model: "OpModel"):
        return [e for e in model.effects
                if e.kind == "assign" and not e.local and e.target == table
                and e.index is not None and e.index2 is not None]
    writers = [m for m in models if two_level(m)]
    if not writers:
        return False
    for model in writers:
        if not all(_index_is_caller_scoped(model, e.index) for e in two_level(model)):
            return False
    return True


def _role_authorization_spec(models: tuple["OpModel", ...],
                             state_types: tuple[tuple[str, str], ...],
                             seeded_state: dict
                             ) -> tuple[Optional[InvariantSpec], str]:
    """A role table read as an authority is a trust root.

    An AccessControl-shaped contract keeps ``mapping(K => mapping(address =>
    bool)) hasRole`` and gates operations on ``hasRole[ROLE][msg.sender]``.
    Neither a balance nor an owner slot, so no accounting or authorization
    invariant covered it -- and the class is the ordinary one: a ``grantRole``
    with no role check lets any address hand itself ``MINTER_ROLE`` and mint.

    Derived only when the shape is an authority: the two-level table is *read in
    a guard* (that is what makes it a role rather than a table) and some
    operation *writes* it. The declared leaf type must be ``bool``, so an
    allowance ledger is never accused of being a role table. The expected state
    is the deployment's own membership set, so a grant by a privileged holder
    (unreachable for the unprivileged actors the model explores) is not a
    violation, while a member added by anyone else is.
    """
    role_tables = {name for name, typ in state_types
                   if _ROLE_TABLE_RE.search((typ or "").strip())}
    if not role_tables:
        return None, ""
    # A guard reads the table through its own getter as often as directly:
    # OpenZeppelin 5 keeps the table private and exposes ``hasRole(role, who)``
    # returning ``_roles[role][who]``, so the guard's expression names the
    # getter, not the table.
    getters: dict[str, str] = {}
    for model in models:
        expr = model.return_expr
        if not isinstance(expr, tuple) or expr[:1] != ("index",):
            continue
        names: set[str] = set()
        _two_level_names(expr, names)
        tables = names & role_tables
        if len(tables) == 1:
            getters[model.name] = next(iter(tables))

    def table_reads(node, out: set[str]) -> set[str]:
        if not isinstance(node, tuple) or not node:
            return out
        if (node[0] == "index" and isinstance(node[1], tuple)
                and node[1][:1] == ("index",)):
            inner = node[1][1]
            if (isinstance(inner, tuple) and inner[:1] == ("id",)
                    and inner[1] in role_tables):
                out.add(inner[1])
        if node[0] == "call" and len(node) > 1 and isinstance(node[1], str):
            table = getters.get(node[1])
            if table is not None:
                out.add(table)
        for part in node[1:]:
            if isinstance(part, tuple):
                table_reads(part, out)
        return out
    # The table must gate an operation that does not itself write it. A role
    # gates *other* operations (``mint`` reads ``hasRole``, ``grantRole`` writes
    # it); a vote receipt is read and written by the same operation
    # (``require(!voted[id][msg.sender]); voted[id][msg.sender] = true``) and is
    # a per-actor flag, not an authority. Without this rule a governor's
    # ``voted`` table reads as a role.
    guarded: set[str] = set()
    for model in models:
        written_here = {effect.target for effect in model.effects
                        if effect.kind == "assign" and not effect.local
                        and effect.index is not None and effect.index2 is not None}
        read_here: set[str] = set()
        for guard in model.guards:
            table_reads(guard, read_here)
        # A conditional revert *is* the guard when it is written as one:
        # ``if (!hasRole(role, msg.sender)) revert`` aborts the operation on the
        # condition, whether the check sits in the body or in a helper the body
        # calls (``onlyRole`` -> ``_checkRole``).
        for effect in model.effects:
            if effect.kind == "revert" and effect.condition is not None:
                table_reads(effect.condition, read_here)
        guarded |= read_here - written_here
    # A nested write is ``target`` plus ``index`` and ``index2``: a table a
    # nobody writes twice cannot be the source of a membership change.
    written = {effect.target for model in models for effect in model.effects
               if effect.kind == "assign" and not effect.local
               and effect.index is not None and effect.index2 is not None}
    # A per-caller table (every writer keys it off ``msg.sender``) is a vault's
    # own config, not a shared authority: exempt it. A mixed table (one writer
    # global) keeps the invariant, so a real unguarded ``grantRole`` still fires.
    candidates = sorted(
        table for table in (role_tables & guarded & written)
        if not _table_is_self_scoped(models, table))
    if not candidates:
        return None, ""
    name = candidates[0]
    baseline = _role_members(seeded_state, name)
    spec = InvariantSpec(
        f"role-authorization:{name}",
        f"no address joins a role in {name} except through an authorized operation",
        lambda state: _role_members(state, name) <= baseline,
        severity_if_broken="high",
    )
    note = ""
    if len(candidates) > 1:
        note = (f"role tables beyond {name} are not asserted: "
                + ", ".join(candidates[1:]))
    return spec, note


def _unique_binding_spec(models: tuple["OpModel", ...],
                         state_types: tuple[tuple[str, str], ...]
                         ) -> tuple[Optional[InvariantSpec], str]:
    """A two-way index must agree with itself after every sequence.

    An identity registry keeps ``mapping(address => bytes32) identities`` and
    ``mapping(bytes32 => address) owners``: the forward binding names a handle,
    the reverse names its holder. Nothing about either mapping is a balance, so
    no accounting invariant covers this -- and the class is real (ENS-style
    registries, allowlists, ownership indexes): a second registration, or a
    transfer that writes the new binding without clearing the old, leaves one
    handle naming two addresses.

    The property is one-directional on purpose: every non-empty forward entry
    must agree with its reverse. A reverse entry nobody's binding names is a
    stale index, which a legitimate re-registration also produces, so asserting
    it would fire on correct code. Derived only when one operation writes both
    mappings, which is what makes them an index of each other rather than two
    unrelated maps that happen to share a type.
    """
    forward: dict[str, str] = {}
    reverse: dict[str, str] = {}
    for name, typ in state_types:
        text = (typ or "").strip()
        match = _BINDING_FORWARD_RE.match(text)
        if match:
            forward[name] = match.group(1)
            continue
        match = _BINDING_REVERSE_RE.match(text)
        if match:
            reverse[name] = match.group(1)
    if not forward or not reverse:
        return None, ""
    for fwd, key_type in sorted(forward.items()):
        for rev, rev_key in sorted(reverse.items()):
            if rev_key != key_type:
                continue
            if not any(_writes_mapping(m, fwd) and _writes_mapping(m, rev)
                       for m in models):
                continue
            return InvariantSpec(
                f"unique-binding:{fwd}-{rev}",
                f"every {fwd} binding agrees with its {rev} reverse",
                _make_unique_binding(fwd, rev),
                severity_if_broken="high",
            ), ""
    names = ", ".join(sorted(set(forward) | set(reverse)))
    return None, (f"`{names}` look like a two-way index but no operation writes "
                  "both sides, so the model does not claim they agree")


def _make_unique_binding(forward: str, reverse: str):
    def check(state: dict) -> Optional[bool]:
        fwd = state.get(forward) or {}
        rev = state.get(reverse) or {}
        if not isinstance(fwd, dict) or not isinstance(rev, dict):
            return None
        for who, key in fwd.items():
            if not key:
                continue
            if rev.get(key) != who:
                return False
        return True
    return check


def _make_debt_conservation(total: str, mapping: str, field: str):
    def check(state: dict) -> bool:
        ledger = state.get(mapping) or {}
        owed = 0
        for entry in ledger.values():
            if isinstance(entry, dict):
                value = entry.get(field, 0)
                if isinstance(value, int):
                    owed += value
        return int(state.get(total, 0) or 0) == owed
    return check


def _authorization_invariants(owner_var: str,
                              scalars: tuple[str, ...],
                              delegation: Optional[dict[str, int]] = None
                              ) -> list[InvariantSpec]:
    """The owner slot is a trust root: an unprivileged call must not move it.

    The reset state uses :data:`OWNER_SENTINEL`, which is deliberately not an
    actor. An unguarded write to the owner slot is therefore a real violation,
    while an ``onlyOwner`` path stays unreachable for the unprivileged actors
    the model explores.
    """
    specs: list[InvariantSpec] = []
    if owner_var in scalars:
        specs.append(InvariantSpec(
            f"authorization:{owner_var}",
            f"{owner_var} only changes through an authorized operation",
            lambda state: state.get(owner_var) == OWNER_SENTINEL,
            severity_if_broken="high",
        ))
    # A slot the contract delegates to is a second trust root: writing it
    # chooses the code every later call runs. The expected value is the one the
    # reset state carries (the declaration's initialiser, else zero), so a
    # proxy that starts at the zero address is not accused of anything.
    for slot, expected in sorted((delegation or {}).items()):
        specs.append(InvariantSpec(
            f"authorization:{slot}",
            f"{slot} only changes through an authorized operation",
            (lambda name, value: lambda state: state.get(name) == value)(slot, expected),
            severity_if_broken="critical",
        ))
    return specs


#: The guard kinds that make a writer an *authorized* writer of a slot. A
#: ``one-shot`` initialiser is deliberately absent: it writes at deployment.
_AC_GUARD_KINDS = frozenset({"owner", "role", "membership", "signature"})


def _value_computed(model: "OpModel", value: tuple) -> bool:
    """Whether an assigned value is computed rather than handed in.

    ``rewardPerTokenStored = newRpt`` looks like a setter, but ``newRpt`` is a
    local bound from ``rewardPerToken()``: the slot is an accumulator. One hop
    through the operation's own local bindings separates the two, so an accrual
    is not asserted to be a configuration a guard protects.
    """
    if _value_calls(value):
        return True
    if isinstance(value, tuple) and len(value) > 1 and value[0] == "id":
        name = value[1]
        for step in model.ordered:
            if (isinstance(step, _Effect) and step.local and step.target == name
                    and _value_calls(step.value)):
                return True
    return False


def _value_calls(value: tuple) -> bool:
    """Whether an assigned expression invokes a function.

    ``rewardPerTokenStored = rewardPerToken()`` computes the next value, so the
    slot is an accumulator rather than a configuration a guard protects.
    """
    stack = [value]
    while stack:
        node = stack.pop()
        if not isinstance(node, tuple) or not node:
            continue
        if node[0] in ("call", "mcall"):
            return True
        stack.extend(child for child in node[1:] if isinstance(child, tuple))
    return False


def _config_authorization_specs(models: tuple["OpModel", ...],
                                contract: ContractSurface,
                                scalars: Iterable[str],
                                seeded: dict) -> list[InvariantSpec]:
    """A configuration scalar a guarded setter owns is a trust root.

    ``setFee`` behind ``onlyOwner`` beside an unguarded ``setFeeUnsafe`` is the
    ordinary access-control omission, and nothing covered it unless the slot
    happened to be named like an owner. Derived only for a slot every writer
    *sets* -- a plain assignment whose value does not read the slot -- because a
    counter moved by ``+=`` is accounting, and an unguarded ``claim`` that
    updates it is not an authority question. A deployment-time writer
    (``initializer``) neither justifies nor breaks the claim: it is not a
    post-deployment write. The expected value is the one the reset state carries,
    so a setter that is unreachable for the unprivileged actors the model
    explores leaves the invariant holding, and an unguarded sibling breaks it.
    """
    from .guard_asymmetry import guard_kind

    scalars = set(scalars)
    by_name = {func.name: func for func in contract.functions}
    writers: dict[str, list[tuple[OpModel, _Effect, "str | None"]]] = {}
    for model in models:
        func = by_name.get(model.name)
        kind = guard_kind(func, contract) if func is not None else None
        if kind == "one-shot":
            continue
        for effect in model.effects:
            if (effect.local or effect.index is not None
                    or effect.index2 is not None or effect.member):
                continue
            if effect.target not in scalars:
                continue
            writers.setdefault(effect.target, []).append((model, effect, kind))
    specs: list[InvariantSpec] = []
    for slot, entries in sorted(writers.items()):
        if not any(kind in _AC_GUARD_KINDS for _, _, kind in entries):
            continue
        # A writer whose guard-shaped modifier is not declared in the tree is
        # UNKNOWN, not unguarded: deriving the invariant would certify a violation
        # on a correctly guarded contract whose dependency is simply not vendored.
        if any((kind or "").startswith("unresolved:") for _, _, kind in entries):
            continue
        if any(effect.kind != "assign" or _reads_slot([effect.value], slot, {})
               or _value_computed(model, effect.value)
               for model, effect, _ in entries):
            continue
        expected = seeded.get(slot, 0)
        specs.append(InvariantSpec(
            f"authorization:{slot}",
            f"{slot} only changes through an authorized operation",
            (lambda name, value: lambda state: state.get(name) == value)(slot, expected),
            severity_if_broken="high",
        ))
    return specs


def _namespaced_scalar_split(target: str) -> Optional[tuple[str, str]]:
    """``(__ns_AssetStorage, reserveBalance)`` for a scalar member of a namespace.

    A namespaced struct (Euler's ``AssetStorage``, OZ 5.4's ``ERC20Storage``) is
    held in the state as one nested dict, and its *mapping* members are written
    through ``path``. A scalar member has no path, so the parser keeps the name
    it read (``__ns_AssetStorage.reserveBalance``) -- and writing that as a flat
    key made one slot exist in two spellings: the seed and the invariant read
    ``state["__ns_AssetStorage"]["reserveBalance"]`` while the write moved
    ``state["__ns_AssetStorage.reserveBalance"]``. Euler's
    ``donateToReserves`` then credited a reserve the invariant could not see.
    """
    if not target.startswith("__ns_") or "." not in target:
        return None
    root, _, member = target.partition(".")
    if not member or "." in member:
        return None
    return root, member


def _make_conservation(mapping: str, total: str):
    def predicate(state: dict) -> bool:
        return sum(state.get(mapping, {}).values()) == state.get(total, 0)
    return predicate


#: A pool's total is not always a slot whose *name* says so: Lido's stETH keeps
#: ``shares`` in a mapping but exposes the total only through ``getTotalShares()``,
#: and a rebasing token may name its scalar anything. A zero-argument view whose
#: body is a bare ``return`` of declared scalars names that total.
_SINGLE_RETURN_RE = re.compile(r"^\s*return\s+(?P<expr>[^;]+);\s*$", re.S)
_BARE_SUM_RE = re.compile(r"^\s*[A-Za-z_]\w*(\s*\+\s*[A-Za-z_]\w*)?\s*$")
_TOTAL_VIEW_HINT_RE = re.compile(r"total|supply|share", re.I)


def _view_total_candidates(contract: "ContractSurface",
                           scalars: tuple[str, ...]
                           ) -> tuple[list[tuple[str, tuple[str, ...]]],
                                      list[tuple[str, str]]]:
    """``([(view, scalars it sums)], [(view, why it was refused)])``.

    Only a body that is exactly ``return a;`` or ``return a + b;`` over *declared*
    scalars qualifies. Anything else -- an internal call, ``address(this).balance``,
    assembly, a helper the model would have to execute -- is refused, because a
    total the model cannot evaluate would make the conservation invariant vacuous,
    which is worse than the gap it replaces. The refusal is returned so it can be
    *named*: an operator must never be told "no property" without the reason.
    """
    declared = set(scalars)
    accepted: list[tuple[str, tuple[str, ...]]] = []
    refused: list[tuple[str, str]] = []
    for fn in getattr(contract, "functions", ()):
        if fn.declaration_only or fn.params or fn.is_constructor:
            continue
        # Only an interface-level view names a total: a private helper is a guess
        # about which public view returns it, and Lido's own chain
        # (getTotalShares -> _getTotalShares -> assembly) must stay refused.
        if (fn.visibility or "").lower() not in ("public", "external"):
            continue
        if (fn.mutability or "").lower() not in ("view", "pure"):
            continue
        if not _TOTAL_VIEW_HINT_RE.search(fn.name or ""):
            continue
        match = _SINGLE_RETURN_RE.match(fn.body or "")
        if not match:
            refused.append((fn.name, "its body is not a single `return`"))
            continue
        expr = match.group("expr").strip()
        if not _BARE_SUM_RE.match(expr):
            refused.append((fn.name, f"`return {expr}` is not a bare sum of state "
                                     "the model can evaluate"))
            continue
        parts = tuple(re.findall(r"[A-Za-z_]\w*", expr))
        unknown = [part for part in parts if part not in declared]
        if not parts or unknown:
            refused.append((fn.name, "it reads an identifier the model does not "
                                     "carry (" + ", ".join(unknown or ["?"]) + ")"))
            continue
        accepted.append((fn.name, parts))
    return accepted, refused


def _make_view_conservation(mapping: str, parts: tuple[str, ...]):
    def predicate(state: dict):
        total = 0
        for part in parts:
            if part not in state:
                return None  # unevaluable on this state, never "satisfied"
            total += int(state.get(part) or 0)
        ledger = state.get(mapping)
        if not isinstance(ledger, dict):
            return None
        return sum(int(value or 0) for value in ledger.values()) == total
    return predicate


def _view_total_conservation_specs(
        contract: "ContractSurface", mappings: tuple[str, ...],
        scalars: tuple[str, ...], claimed: frozenset[str],
) -> tuple[list[InvariantSpec], list[str]]:
    """Conservation specs whose total is a *view* rather than a named scalar.

    Additive by construction: a mapping that already derives a ``conservation:``
    spec is left alone, so this can only add the relation the name pairing could
    not express -- never a second, contradictory claim about the same ledger.
    """
    specs: list[InvariantSpec] = []
    notes: list[str] = []
    balances = [m for m in mappings
                if "balance" in m.lower() or "share" in m.lower()]
    accepted, refused = _view_total_candidates(contract, scalars)
    for view, why in refused:
        notes.append(
            f"the total view {view}() is not modelled ({why}), so no conservation "
            "is asserted through it -- a named gap, never a guessed total")
    if not balances:
        return specs, notes
    for view, parts in accepted:
        for mapping in balances:
            if any(c.startswith(f"conservation:{mapping}-") for c in claimed):
                continue
            specs.append(InvariantSpec(
                f"conservation:{mapping}-{view}()",
                f"sum({mapping}) equals {view}() ({' + '.join(parts)}) after "
                "every sequence",
                _make_view_conservation(mapping, parts),
                severity_if_broken="high",
            ))
            notes.append(
                f"conservation is derived through the view {view}(): the total is "
                f"{' + '.join(parts)}, which no state slot named")
    return specs, notes



_WRITE_SLOT_RE = re.compile(
    r"^[A-Za-z_]\w*(?:\s*\[[^\]]*\])*(?:\s*\.\s*[A-Za-z_]\w*)?\s*"
    r"(?:\+=|-=|\*=|/=|%=|=)")
_UNSAFE_EFFECT_RE = re.compile(r"\b(assembly|delegatecall|callcode)\b|^this\.")


def _unresolved_module_calls(contract: ContractSurface) -> tuple[str, ...]:
    """The ``callInternalModule`` targets that cannot be resolved.

    Euler's module system calls ``callInternalModule(MODULEID__RISK_MANAGER, ...)``,
    where the id is a file-level constant. The model cannot map the id to the
    module contract, so it must name the exact unresolved constant as a gap
    rather than guess a receiver.
    """
    found: set[str] = set()
    pattern = re.compile(r"callInternalModule\s*\(\s*(MODULEID__\w+)")
    for func in contract.functions:
        for match in pattern.finditer(func.body or ""):
            found.add(match.group(1))
    return tuple(sorted(found))


def _body_writes_state(body: str, by_name: dict, depth: int = 0) -> bool:
    """Whether a body writes this contract's state, transitively and pessimistically.

    A hook with an empty body writes nothing, so calling it a hole poisons every
    caller. Anything the scan cannot follow -- an unknown bare callee, inline
    assembly, ``delegatecall``/``callcode`` or a ``this.`` self-call -- is
    reported as writing state, so the answer is only ever a no-op when it is
    provable.
    """
    if depth > 12:
        return True
    for item in _parse_statements(body):
        if item[0] == "unchecked":
            if _body_writes_state(item[1], by_name, depth + 1):
                return True
            continue
        if item[0] == "try":
            _call, try_body, catch_bodies = item[1], item[2], item[3]
            if _body_writes_state(try_body, by_name, depth + 1):
                return True
            if any(_body_writes_state(cb, by_name, depth + 1)
                   for cb in catch_bodies):
                return True
            continue
        if item[0] != "simple":
            _kind, _cond, then, otherwise = item
            if _body_writes_state(then, by_name, depth + 1):
                return True
            if otherwise and _body_writes_state(otherwise, by_name, depth + 1):
                return True
            continue
        text = item[1].strip()
        if text.startswith(("for", "while", "do")):
            # A loop body is part of the function: a write inside it is a write.
            open_brace = text.find("{")
            if open_brace != -1 and text.rfind("}") > open_brace:
                inner = text[open_brace + 1:text.rfind("}")]
                if _body_writes_state(inner, by_name, depth + 1):
                    return True
            continue
        if _UNSAFE_EFFECT_RE.search(text):
            return True
        if _LOCAL_DECL_RE.match(text):
            continue
        if _WRITE_SLOT_RE.match(text) or ".push(" in text or text.startswith("delete "):
            return True
        bare = _BARE_INTERNAL_CALL_RE.match(text)
        if bare is not None:
            callee = by_name.get(bare.group(1))
            if callee is None or _body_writes_state(callee.body, by_name, depth + 1):
                return True
    return False


def _version_wraps(version: str) -> bool:
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", version)
    return bool(match) and int(match.group(2)) < 8


def _wrap_from_pragma(pragma: str) -> bool:
    """True when the pragma admits a pre-0.8 compiler (wrapping arithmetic)."""
    text = pragma.strip()
    if not text:
        return False
    if re.search(r"(?<![0-9])0\.[0-7](?![0-9])", text):
        return True
    return bool(re.search(r"(?:<=|<)\s*0\.8", text))


#: Strong, pre-0.5-only spellings. Deliberately narrow: ``now`` is omitted
#: because modern code still uses it, so a no-pragma 0.8 snippet keeps 0.8
#: semantics. ``throw``/``var``/``sha3``/``suicide``/``msg.gas``/``.call.value``
#: are 0.4-only and were removed by 0.5.
_PRE_05_SURFACE = re.compile(
    r"\bthrow\s*;|\bvar\s+[A-Za-z_]|\bsha3\s*\(|\bsuicide\s*\(|"
    r"\bmsg\.gas\b|\.call\.value\s*\(")


def _surface_pre_05(contract: ContractSurface) -> bool:
    """A no-pragma surface that uses pre-0.5-only syntax is 0.4 code.

    Pre-0.4 code predates the pragma convention (the 2016 DAO has none), so
    there is no pragma to read; treating it as 0.8 made ``x / 0`` raise instead
    of yielding Solidity 0.4's 0, which silently aborted every operation that
    divides by a not-yet-funded accumulator. Only the strong 0.4-only spellings
    flip the default, so a modern no-pragma snippet keeps 0.8 semantics.
    """
    text = "\n".join(f.body or "" for f in getattr(contract, "functions", ()))
    return bool(_PRE_05_SURFACE.search(text))


def _derive_wrap(contract: ContractSurface, solc_version: str) -> bool:
    """The arithmetic mode the contract's own declarations admit.

    An explicit ``solc_version`` wins; else the pragma decides; else a
    no-pragma surface is judged by its pre-0.5-only syntax (the DAO), never
    assumed to be 0.8.
    """
    if solc_version:
        return _version_wraps(solc_version)
    pragma = (getattr(contract, "pragma", "") or "").strip()
    if pragma:
        return _wrap_from_pragma(pragma)
    return _surface_pre_05(contract)


#: Bounded, content-addressed cache of synthesised models. A hit is deep-copied
#: so one caller's target cannot leak state into another's, and the key includes
#: the contract, the registry it resolves against and the arithmetic mode, so a
#: changed body is never served a stale model.
_SYNTH_CACHE: dict[str, tuple[SynthesizedTarget, SynthesisReport]] = {}
_SYNTH_CACHE_MAX = 128


def _synth_cache_key(contract: ContractSurface,
                     registry: Optional[dict[str, ContractSurface]],
                     solc_version: str, wrap: Optional[bool],
                     constants: Optional[dict[str, ContractSurface]] = None) -> str:
    payload = repr((contract, tuple(sorted((registry or {}).items())),
                    solc_version, wrap,
                    tuple(sorted((constants or registry or {}).items()))))
    return hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()


def _condition_calls(node) -> tuple[str, ...]:
    """The helper names a condition expression calls."""
    if not isinstance(node, tuple) or not node:
        return ()
    found: list[str] = []
    if node[0] == "call" and len(node) > 1 and isinstance(node[1], str):
        found.append(node[1])
    for child in node[1:]:
        if isinstance(child, tuple):
            found.extend(_condition_calls(child))
    return tuple(found)


def _lift_unmodelled_helper_calls(models: tuple[OpModel, ...]) -> None:
    """A pure helper the model cannot read becomes a declared input.

    ``rpow`` (fixed-point exponentiation in assembly) has no interpreted body,
    so an operation that multiplies by it would otherwise abort on an unknown
    function. The certifier explores the return instead. The walk closes over
    the call graph: a modelled helper that calls an unreadable one hands the
    input up to whoever calls it.
    """
    by_name = {model.name: model for model in models}
    changed = True
    while changed:
        changed = False
        for model in models:
            seen = set(model.opaques)
            wanted: list[str] = []
            for node in _model_nodes(model):
                if isinstance(node, tuple) and node[:1] == ("call",):
                    callee = by_name.get(node[1])
                    if callee is not None and not callee.modelled:
                        wanted.append(f"__opaque_value_{node[1]}")
            for key in wanted:
                if key in seen:
                    continue
                seen.add(key)
                domain = (0, 1, 10 ** 18)
                model.opaques = model.opaques + (key,)
                model.opaque_domains = model.opaque_domains + ((key, domain),)
                changed = True


def _model_nodes(model: "OpModel"):
    """Every expression node an operation reads, for a structural walk."""
    def walk(node):
        yield node
        if isinstance(node, tuple):
            for part in node[1:]:
                yield from walk(part)
        elif isinstance(node, (list, tuple)):
            for item in node:
                yield from walk(item)

    for guard in model.guards:
        yield from walk(guard)
    for effect in model.effects:
        for piece in (effect.value, effect.condition, effect.index,
                      effect.index2, effect.index3, effect.path):
            yield from walk(piece)
    for call in model.calls:
        for piece in (call.args, call.condition, call.assign_fallbacks):
            yield from walk(piece)
    for expr in model.return_exprs:
        yield from walk(expr)


def _walk_nodes(node: Any):
    """Every node inside one expression, including the expression itself."""
    yield node
    if isinstance(node, tuple):
        for part in node[1:]:
            yield from _walk_nodes(part)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_nodes(item)


def _lift_condition_opaques(models: tuple[OpModel, ...]) -> None:
    """A helper's condition opaques become the caller's declared inputs.

    The certifier enumerates the caller's opaque domain; without lifting, a
    view helper used as a condition has no supplied value and the path aborts.
    A helper called as a *statement* carries its own opaques too, so the
    propagation follows both shapes and closes over the call graph: a helper
    that itself forks a condition hands the fork input to whoever calls it.
    """
    by_name = {model.name: model for model in models}
    changed = True
    while changed:
        changed = False
        for model in models:
            seen = set(model.opaques)
            for item in model.ordered:
                names: list[str] = []
                condition = getattr(item, "condition", None)
                if condition is not None:
                    names.extend(_condition_calls(condition))
                if isinstance(item, _Call) and item.receiver == "":
                    names.append(item.op)
                # A helper called in an *expression* (``x = helper(y)``) hands
                # its fork input to this operation too; without it the inlined
                # return has no supplied value and the path aborts.
                for piece in (getattr(item, "value", None),
                              getattr(item, "args", None),
                              getattr(item, "index", None),
                              getattr(item, "index2", None),
                              getattr(item, "index3", None)):
                    if piece is not None:
                        names.extend(_condition_calls(piece))
                for name in names:
                    helper = by_name.get(name)
                    if helper is None or helper is model:
                        continue
                    for key, domain in helper.opaque_domains:
                        if key in seen:
                            continue
                        seen.add(key)
                        model.opaques = model.opaques + (key,)
                        model.opaque_domains = model.opaque_domains + ((key, domain),)
                        changed = True


def _fork_node(node, helpers: dict[str, "OpModel"], opaques: dict[str, tuple],
               op_name: str, counter: list[int],
               forked: list[str]):
    """Replace a view-helper call that cannot be evaluated exactly with a fork.

    A condition ``if (helper())`` whose helper is unmodelled, or is modelled but
    depends on inputs the caller never supplies (its own opaques), cannot be
    evaluated to one value without inventing it. The call becomes a bounded
    input the certifier enumerates, so *both* outcomes of the branch are
    explored -- a sound over-approximation, recorded in the report, never a
    single representative value.
    """
    if not isinstance(node, tuple) or not node:
        return node
    kind = node[0]
    if kind == "call" and len(node) == 3 and isinstance(node[1], str):
        helper = helpers.get(node[1])
        if helper is not None and (not helper.modelled or helper.opaques):
            counter[0] += 1
            key = f"__fork_cond_{op_name}_{counter[0]}"
            while key in opaques:
                key += "_"
            # Boolean-false at 0; any non-zero value is boolean-true, so a
            # direct ``if (helper())`` and a nested ``helper() == 0`` both see
            # every outcome they can take.
            opaques[key] = (0, 1, 10 ** 18)
            forked.append(node[1])
            return ("opaque", key)
        return ("call", node[1],
                tuple(_fork_node(a, helpers, opaques, op_name, counter, forked)
                      for a in node[2]))
    if kind == "mcall" and len(node) == 4:
        return ("mcall", node[1], node[2],
                tuple(_fork_node(a, helpers, opaques, op_name, counter, forked)
                      for a in node[3]))
    if kind == "bin" and len(node) == 4:
        return ("bin", node[1],
                _fork_node(node[2], helpers, opaques, op_name, counter, forked),
                _fork_node(node[3], helpers, opaques, op_name, counter, forked))
    if kind in ("not", "neg") and len(node) == 2:
        return (kind, _fork_node(node[1], helpers, opaques, op_name, counter, forked))
    if kind == "ternary" and len(node) == 4:
        return ("ternary",
                _fork_node(node[1], helpers, opaques, op_name, counter, forked),
                _fork_node(node[2], helpers, opaques, op_name, counter, forked),
                _fork_node(node[3], helpers, opaques, op_name, counter, forked))
    if kind in ("index", "member") and len(node) == 3:
        return (kind,
                _fork_node(node[1], helpers, opaques, op_name, counter, forked),
                _fork_node(node[2], helpers, opaques, op_name, counter, forked)
                if isinstance(node[2], tuple) else node[2])
    return node


def _fork_unresolvable_conditions(models: tuple[OpModel, ...],
                                  helpers: tuple[OpModel, ...]) -> list[str]:
    """Fork every condition whose view helper cannot be evaluated exactly.

    Returns the report notes naming each forked operation. The operation's
    declared opaque domain grows by one bounded input per fork, so the
    certifier explores both the taken and the not-taken branch instead of
    picking a representative value and silently dropping a path.
    """
    by_name = {model.name: model for model in helpers}
    notes: list[str] = []
    for model in models:
        opaques = dict(model.opaque_domains)
        counter = [0]
        forked: list[str] = []
        changed = False
        if model.ordered:
            new_ordered: list[_Effect | _Call] = []
            for item in model.ordered:
                condition = getattr(item, "condition", None)
                if condition is not None:
                    new_condition = _fork_node(condition, by_name, opaques,
                                               model.name, counter, forked)
                    if new_condition != condition:
                        item = replace(item, condition=new_condition)
                        changed = True
                new_ordered.append(item)
            new_guards = tuple(
                _fork_node(g, by_name, opaques, model.name, counter, forked)
                for g in model.guards)
            if new_guards != model.guards:
                changed = True
            if changed:
                model.ordered = tuple(new_ordered)
                model.effects = tuple(i for i in new_ordered if isinstance(i, _Effect))
                model.calls = tuple(i for i in new_ordered if isinstance(i, _Call))
                model.guards = new_guards
        if changed:
            for key, domain in opaques.items():
                if key not in model.opaques:
                    model.opaques = model.opaques + (key,)
                    model.opaque_domains = model.opaque_domains + ((key, domain),)
            unique = sorted(set(forked))
            notes.append(
                f"{model.name} branches on {', '.join(unique)}, a view helper "
                "that cannot be evaluated exactly; both outcomes are explored "
                "as a bounded input (an over-approximation, not a proof)")
    return notes


def _tail_call_name(body: str) -> Optional[str]:
    """The callee of a body that is exactly ``return callee(...)``."""
    text = body.strip().rstrip(";").strip()
    match = re.match(r"^return\s+(?:this\.)?([A-Za-z_]\w*)\s*\(.*\)$", text, re.S)
    return match.group(1) if match else None


def _documented_call_helper(model: "OpModel") -> "OpModel":
    """``LowLevelCall.callNoReturn(recipient, amount, data)``, modelled exactly.

    The function's documented behaviour *is* ``recipient.call{value: amount}(data)``
    returning success instead of bubbling, so the body needs no interpretation.
    Without it every ``Address.sendValue`` payout -- the standard way a contract
    sends ether -- is an unmodelled path, and a solvency bug behind one is
    invisible. The success flag is a declared input, so both branches of the
    caller's ``if`` are explored.
    """
    if model.modelled or model.name != "callNoReturn" or len(model.params) != 3:
        return model
    recipient, amount, data = model.params
    call = _Call(recipient, "call", (("id", data),), None,
                 value=("id", amount))
    flag = "__opaque_call_success"
    return replace(model, modelled=True, unmodelled=(), guards=(),
                   guard_text=(), effects=(), calls=(call,), ordered=(call,),
                   opaques=(flag,), opaque_domains=((flag, (False, True)),),
                   return_expr=("opaque", flag),
                   return_exprs=(("opaque", flag),))


def _library_constants(registry: dict) -> dict[str, dict[str, int]]:
    """``Lib.NAME`` -> the value a library constant was declared with.

    ``ERC4337Utils.BLOCK_RANGE_FLAG`` is read through its library, so the bare
    name never appears in the contract's own declarations and the identifier
    audit would call it unknown. Only a value the model can evaluate is
    substituted; an immutable initialised from a constructor argument stays a
    gap rather than a guess.
    """
    table: dict[str, dict[str, int]] = {}
    for name, surface in registry.items():
        if getattr(surface, "kind", "") != "library":
            continue
        inits = dict(getattr(surface, "state_inits", ()) or ())
        if not inits:
            continue
        values, _texts, _ = _evaluate_constants(inits)
        if values:
            table[name] = values
    return table


def _substitute_library_constants(contract: ContractSurface,
                                  registry: dict) -> ContractSurface:
    """``Lib.CONST`` -> ``(value)`` for a constant the model can evaluate."""
    table = _library_constants(registry)
    if not table:
        return contract

    def rewrite(body: str) -> str:
        for lib, values in table.items():
            for const, value in values.items():
                body = _rewrite_outside_strings(
                    body,
                    re.compile(rf"\b{re.escape(lib)}\s*\.\s*"
                               rf"{re.escape(const)}\b(?!\s*\()"),
                    f"({value})")
        return body

    return replace(contract, functions=tuple(
        replace(func, body=rewrite(func.body)) for func in contract.functions))


def _qualify_array_member_calls(contract: ContractSurface,
                                registry: dict) -> ContractSurface:
    """``ids.f(i)`` -> ``Arrays.f(ids, i)`` when ``ids`` is an array.

    An array value has no members but ``length``, so a method call on one is a
    library function applied through ``using Lib for T[]``. Naming the library
    lets the closure merge it; without that the call resolved to nothing and
    every element read became an opaque scalar.
    """
    libraries = {name: surface for name, surface in registry.items()
                 if getattr(surface, "kind", "") == "library"}
    if not libraries:
        return contract

    def rewrite(func) -> str:
        names = {_param_name(p) for p in func.params
                 if (p.split() or [""])[0].endswith("]")}
        names.update(re.findall(
            r"\b[A-Za-z_]\w*\[\](?:\s+(?:memory|calldata|storage))?\s+"
            r"([A-Za-z_]\w*)", func.body))
        if not names:
            return func.body
        body = func.body
        for receiver in sorted(names):
            for lib_name, surface in libraries.items():
                for fn in surface.functions:
                    if fn.declaration_only or not fn.params:
                        continue
                    if not (fn.params[0].split() or [""])[0].endswith("]"):
                        continue
                    body = _rewrite_outside_strings(
                        body,
                        re.compile(rf"\b{re.escape(receiver)}\s*\.\s*"
                                   rf"{re.escape(fn.name)}\s*\("),
                        f"{lib_name}.{fn.name}({receiver}, ")
        return body

    return replace(contract, functions=tuple(
        replace(func, body=rewrite(func)) for func in contract.functions))


def _super_override_functions(
        contract: ContractSurface,
        registry: dict) -> tuple[tuple[FunctionSurface, ContractSurface], ...]:
    """The nearest base definition of every function a ``super.`` call runs.

    ``super.f()`` runs that body, not the override that shadows it. Bases are
    walked depth-first in declaration order, which is the linearisation of the
    single-inheritance chains this resolves; a diamond whose ``super`` lands on
    a different base keeps the override's own model, which is a declared gap.

    A name the contract does **not** override is collected too, because
    ``super._pause()`` still runs the base's code: OZ's `PausableUpgradeable`
    lives in a dependency, so the derived surface never carries `_pause` at all
    and every `pause()`/`unpause()` was an external gap. The declaring surface
    travels with the function: the body writes *its* state (`_paused`), and the
    model's fail-closed identifier audit needs those names in scope.
    """
    if not registry or not contract.bases:
        return ()
    own = {f.name for f in contract.functions if not f.declaration_only}
    bases: list[ContractSurface] = []
    queue = list(contract.bases)
    seen: set[str] = set()
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        base = registry.get(name)
        if base is None:
            continue
        bases.append(base)
        queue.extend(base.bases)
    texts = [f.body for f in contract.functions]
    texts.extend(body for _name, body in contract.modifier_bodies)
    # A ``super.`` call inside an *inherited* body is still a call this target
    # makes: `EthosVouchV2` never declares `pause`, but the `pause` it inherits
    # from `AccessControlV2` is `super._pause()`, and the callgraph attributes
    # that body to `EthosVouchV2`. The base bodies are read for their own
    # ``super.`` names so the model carries `super._pause` for the derived
    # contract too -- a superset of the linearisation, and an extra model no
    # call names is inert.
    for base in bases:
        texts.extend(f.body for f in base.functions)
        texts.extend(body for _name, body in base.modifier_bodies)
    wanted = set(own)
    for text in texts:
        wanted.update(re.findall(r"\bsuper\s*\.\s*([A-Za-z_]\w*)\s*\(", text or ""))
    found: dict[str, tuple[FunctionSurface, ContractSurface]] = {}
    for base in bases:
        for func in base.functions:
            if func.declaration_only or func.name not in wanted:
                continue
            found.setdefault(func.name, (func, base))
    # A base body calls the base's *own* helpers: OZ's `pause()` is
    # `_pause()`, and the derived contract never declares `_pause`, so the
    # helper was neither in the contract's internal names nor in ``wanted``
    # and `super.pause()` modelled only as far as its first statement. Pull in
    # every base function the collected bodies name, to a fixpoint over the
    # bases' own functions (bounded by how many the bases declare).
    by_name: dict[str, tuple[FunctionSurface, ContractSurface]] = {}
    for base in bases:
        for func in base.functions:
            if not func.declaration_only:
                by_name.setdefault(func.name, (func, base))
    changed = True
    while changed:
        changed = False
        for func, base in list(found.values()):
            for callee in re.findall(r"\b([A-Za-z_]\w*)\s*\(", func.body or ""):
                if callee in found or callee not in by_name:
                    continue
                if callee in own:
                    # A virtual call from a base body dispatches to the
                    # contract's own override, never to the base's copy.
                    continue
                candidate, owner = by_name[callee]
                found[callee] = (candidate, owner)
                changed = True
    return tuple(found.values())


def synthesize(contract: ContractSurface, *,
               registry: Optional[dict[str, ContractSurface]] = None,
               constants: Optional[dict[str, ContractSurface]] = None,
               solc_version: str = "",
               wrap: Optional[bool] = None
               ) -> tuple[SynthesizedTarget, SynthesisReport]:
    """Build a target. ``constants`` resolves values the closure may omit.

    A protocol composition narrows ``registry`` to its link closure, which is a
    choice about which *code* to model. An enum member is a *constant*: the
    contract that declares it need not be composed for its ordinal to be known,
    and a closure that dropped an interface made every operation reading its
    enum unmodelled again.
    """
    key = _synth_cache_key(contract, registry, solc_version, wrap, constants)
    cached = _SYNTH_CACHE.get(key)
    if cached is not None:
        return copy.deepcopy(cached[0]), copy.deepcopy(cached[1])
    if wrap is None:
        wrap = _derive_wrap(contract, solc_version)
    contract = _resolve_inheritance(contract, registry or {})
    # The EVC's identity and forwarding helpers are semantics, read from their
    # own bodies; without them every operation behind `callThroughEVC` is an
    # unmodelled call.
    contract, evc_notes = normalise_evc_semantics(contract, registry)
    # A user-defined value type conversion is the value it wraps.
    contract, value_type_notes = normalise_value_types(contract, registry)
    # A registered EVC status check is the check itself: the callback runs where
    # the operation registers it, so a vault the health rule would reject is
    # rejected by the model too.
    contract, check_notes = inline_evc_status_checks(contract)
    # Inherited overloads are disambiguated before anything else reads the
    # functions: a name-keyed model would otherwise run one overload's body for
    # every call to the name.
    contract = _disambiguate_inherited_overloads(
        contract, _struct_index(contract, registry or {}))
    # A guard written as a helper (``onlyRole`` -> ``_checkRole``) is the
    # caller's guard, so it is stated in the caller's frame before the model
    # reads it. The executor already applies it; without this the report says
    # the operation is unguarded and the table it protects derives no invariant.
    guard_helpers = _guard_only_helpers(contract)
    if guard_helpers:
        contract = replace(
            contract,
            functions=tuple(
                replace(func, body=_inline_guard_only_calls(func.body, guard_helpers))
                for func in contract.functions),
            modifier_bodies=tuple(
                (name, _inline_guard_only_calls(body, guard_helpers))
                for name, body in contract.modifier_bodies))
    # ``ids.unsafeMemoryAccess(i)`` names a library function through an array
    # receiver. Qualifying it here -- before the merge chooses which libraries
    # to inline -- is what puts ``Arrays`` in the closure; the unqualified
    # rewrite below then binds the call to its model.
    contract = _normalise_canonical_library_calls(
        _substitute_library_constants(contract, registry or {}))
    contract = _qualify_array_member_calls(contract, registry or {})
    libraries = {name: surface
                 for name, surface in (constants or registry or {}).items()
                 if getattr(surface, "kind", "") == "library"}
    # A library helper is inlined, so its body may come from any library in the
    # tree -- not only from the composition registry, which follows calls and
    # drops a library the contract never links to.
    merge_registry = {**dict(constants or {}), **dict(registry or {})}
    own_before_merge = frozenset(func.name for func in contract.functions)
    # A merged helper may itself call another library's helper
    # (``Address.sendValue`` -> ``LowLevelCall.callNoReturn``), so the merge runs
    # to a fixpoint: one round would leave the callee unmodelled and refuse the
    # caller that named it.
    for _ in range(8):
        merged = _merge_library_helpers(contract, merge_registry)
        if len(merged.functions) == len(contract.functions):
            break
        contract = merged
    # A merged library helper is inlined after the first rewrite, so its own
    # ``Id.wrap(...)`` (Morpho's ``MarketParamsLib.id``) is still there: the
    # conversion is applied again to the merged bodies.
    contract, merged_value_type_notes = normalise_value_types(contract, registry)
    value_type_notes = tuple(dict.fromkeys((*value_type_notes,
                                            *merged_value_type_notes)))
    declared = dict(constants or registry or {})
    enum_values = enum_value_table(contract, dict(constants or registry or {}))
    #: ``helper -> (reserve, token)`` from a helper whose own body asserts the
    #: reserve is covered by the token balance this contract holds.
    solvency_claims = _solvency_predicates(
        contract, dict(constants or registry or {}))
    contract = _normalise_library_calls(
        contract, libraries, own_before_merge, enums=enum_values,
        registry={**declared, contract.name: contract})
    # One spelling for every call: `f({a: x, b: y})` is `f(x, y)` in the
    # callee's declared order. The rewrite runs before interpretation so the
    # guards, the call order and the coverage ledger all see the same text.
    # A signature is a declaration, not code: a callee the composition closure
    # omitted still has its parameter order in the tree, and a named-argument
    # call to it must resolve rather than be refused for a missing brace.
    named_table = _named_call_table({**declared, contract.name: contract})
    refused_named: list[str] = []
    loop_notes: list[str] = []
    # ``using Lib for T`` makes ``x.f()`` a call into ``Lib.f(x)``. The
    # extension spelling is rewritten to the qualified one so a library helper
    # is inlined instead of being read as an external call on a value.
    own_names = frozenset(func.name for func in contract.functions)
    def array_names_in(func) -> frozenset[str]:
        names = {_param_name(p) for p in func.params
                 if (p.split() or [""])[0].endswith("]")}
        names.update(re.findall(
            r"\b[A-Za-z_]\w*\[\](?:\s+(?:memory|calldata|storage))?\s+"
            r"([A-Za-z_]\w*)", func.body))
        return frozenset(names)

    def normalise_body(body: str) -> str:
        return normalise_enum_members(
            normalise_named_argument_calls(
                normalise_safe_erc20_positional(
                    normalise_extension_calls(body, libraries, own_names),
                    contract, declared, {}),
                named_table, refused_named), enum_values)
    def normalise_function(func) -> str:
        params = {_param_name(p): " ".join(str(p).split()[:-1])
                  for p in func.params}
        # A merged library helper's body is written inside its library, so it
        # names that library's enums bare (``Rounding.Ceil``).
        scoped = scoped_enum_values(
            enum_values, declared.get(func.contract),
            {**declared, contract.name: contract})
        return normalise_enum_members(
            normalise_named_argument_calls(
                normalise_safe_erc20_positional(
                    normalise_extension_calls(
                        func.body, libraries, own_names,
                        _call_site_types(contract, func),
                        frozenset(lib for lib, _typ in contract.using),
                        array_names_in(func)),
                    contract, declared, params),
                named_table, refused_named), scoped)

    contract = replace(contract, functions=tuple(
        replace(f, body=normalise_function(f)) for f in contract.functions))
    if solc_version:
        # An explicit compiler version settles the constructor spelling even
        # for a source with no pragma.
        legacy_ctor = _legacy_constructor_pragma(solc_version)
        contract = replace(contract, functions=tuple(
            replace(f, is_constructor=(legacy_ctor and f.name == contract.name
                                       and not f.declaration_only))
            for f in contract.functions))
    structs_index = _struct_index(contract, declared)
    owner_var = _owner_var(contract)
    mappings, scalars = _state_shape(contract)
    # A ``constant`` declared outside every contract is imported by name, so the
    # file that reads it does not declare it. It is a value the source states,
    # not state the model may move, so it joins the identifier scope and the
    # seed but never ``scalars`` (no invariant or value ledger reads it).
    file_constants = _file_constants(declared, contract)
    # Every declared state variable names state, including a struct: its fields
    # are flattened into the ledger, and a storage pointer that aliases the
    # whole struct (``LayerZeroConfig storage c = layerZeroConfig``) must
    # resolve. Leaving the root out made every such alias an unmodelled
    # statement, and the operations that held them unmodelled with it.
    state_names = (frozenset(mappings) | frozenset(scalars)
                   | frozenset(var for var, _typ in contract.state_types)
                   | frozenset(file_constants))
    events = frozenset(contract.events)
    modifier_bodies = dict(contract.modifier_bodies)
    modifier_param_map = dict(contract.modifier_params)

    models: list[OpModel] = []
    helpers: list[OpModel] = []
    declarations: list[str] = []
    # Internal helpers are interpreted first, so a bare call is modelled only
    # when the callee itself is modelled. An unmodelled helper leaves its
    # caller unmodelled, rather than a modelled op that silently applies
    # nothing.
    # Helpers may call other helpers (OZ's _transfer calls its empty
    # _beforeTokenTransfer/_afterTokenTransfer hooks), so interpret them to a
    # fixpoint. Adding a modelled helper can only turn another helper's bare
    # call into a modelled call, so the set grows monotonically and terminates.
    helper_funcs = [f for f in contract.functions
                    if not f.externally_callable and not f.declaration_only
                    and not f.is_constructor]
    # An ``internal virtual`` declaration is a hook: a derived contract supplies
    # the body and the model cannot see it. Assuming the call has no effect is
    # an assumption, so it is recorded as one -- a hook may guard, and an
    # exploit the model finds behind an unguarded hook is conditional on it.
    hooks = frozenset(
        f.name for f in contract.functions
        if not f.externally_callable
        and (f.declaration_only or _empty_body(f.body)))
    # An inherited helper with an empty body is the same assumption as a declared
    # hook: OZ's upgradeable initialisers are ``__X_init() internal
    # onlyInitializing {}``, so the body moves no state and the model assumes the
    # modifier succeeds. Without this the call was a statement the parser could
    # not read, which took every ``initialize`` down with it (and the model then
    # never saw a contract in its deployed state).
    inherited_hooks = _empty_body_helpers(contract, declared)
    if inherited_hooks:
        hooks = hooks | inherited_hooks
    internal_names: frozenset[str] = frozenset()
    # Declared parameter names per function, so a named-argument call can be
    # read in the callee's order. It is data about the source, not about what
    # is modelled, so it is computed once.
    callee_params = {f.name: tuple(_param_name(p) for p in f.params)
                     for f in contract.functions}
    # A hook the tree declares outside this contract (an inherited OZ
    # initialiser) is not in ``callee_params``, and reading a named-argument call
    # needs the callee's parameter order -- take it from the declaration.
    for _surface in declared.values():
        for _func in getattr(_surface, "functions", ()):
            callee_params.setdefault(
                _func.name, tuple(_param_name(p) for p in _func.params))
    # A public function is callable from a helper as well as from an operation
    # (``mintInternal`` -> ``accrueInterest``). Without it here the helper was
    # refused and every operation that calls it fell with it -- on Compound
    # that was all eight ``*Internal`` helpers and every external entry point.
    public_names = frozenset(
        f.name for f in contract.functions
        if f.externally_callable and not f.declaration_only)
    by_name = {g.name: g for g in helper_funcs}
    # A ``pure`` declaration is the compiler's own guarantee that the body reads
    # and writes no state -- including one written in ``assembly``, which the body
    # scan cannot follow and therefore refuses pessimistically. Such a helper is
    # effect-free: no change at the call point, and its return value is a bounded
    # opaque input, never an assumed constant. It is computed before the fixpoint
    # so a caller's ``x = decodeUint(...)`` resolves in the first pass instead of
    # being refused by a marker that was written when the helper looked dirty.
    # A ``view`` helper is left alone -- it reads state, so a condition on it
    # stays a fork the search must explore.
    no_effect = frozenset(
        f.name for f in helper_funcs
        if f.mutability == "pure"
        or (not _body_writes_state(f.body, by_name)
            and not re.search(r"\brevert\b", _strip_comments(f.body))))
    #: A helper that can abort the caller even though it writes nothing: a
    #: ``require``/``assert``/``revert``/``throw`` outside a comment. Skipping
    #: such a call as "no effect" erases the guard it performs -- Alchemix's
    #: ``modifier onlyAdmin { _onlyAdmin(); }`` delegates the check to a
    #: ``view`` helper, so the unguarded reading let an ordinary caller take the
    #: admin slot. A call to one is executed (or, when it cannot be modelled,
    #: fails the caller closed), never treated as a no-op.
    may_revert = frozenset(
        f.name for f in helper_funcs
        if re.search(r"\b(require|assert|revert|throw)\b", _strip_comments(f.body)))
    # An overloaded helper is modelled under a signature-suffixed name, while the
    # call site writes the bare name (``newRawColl = _scaleUp(a, b)``). If every
    # overload is effect-free the bare name is effect-free too -- whichever one
    # runs, it changes nothing. If any overload can change state the bare call
    # stays a gap, because the model cannot yet tell which body it reaches.
    # ``helper_funcs`` already carries the disambiguated name, so the bare name is
    # the model name with its own signature suffix removed (``_scaleUp``, never
    # the ``__init``-style name, which has no suffix to strip).
    overloads_by_name: dict[str, list] = {}
    for func in helper_funcs:
        suffix = _overload_suffix(func)
        bare = func.name[:-len(suffix)] if suffix and func.name.endswith(suffix) else func.name
        overloads_by_name.setdefault(bare, []).append(func)
    bare_effect_free = frozenset(
        name for name, group in overloads_by_name.items()
        if len(group) > 1 and all(func.name in no_effect for func in group))
    may_revert = may_revert | frozenset(
        name for name, group in overloads_by_name.items()
        if len(group) > 1 and any(func.name in may_revert for func in group))
    for name, group in overloads_by_name.items():
        if name not in callee_params and group[0].name in callee_params:
            # A named-argument call to an overloaded helper is read in the first
            # overload's order: the model cannot yet tell which body it reaches.
            callee_params[name] = callee_params[group[0].name]
    no_effect = no_effect | bare_effect_free
    for _ in range(len(helper_funcs) + 1):
        helpers = [_documented_call_helper(interpret(
                       f, owner_var, internal_names,
                       structs_index, state_names, events,
                       bare_call_names={n: callee_params.get(n, ())
                                        for n in internal_names | hooks
                                        | public_names | no_effect},
                       modifier_bodies=modifier_bodies,
                       modifier_params=modifier_param_map,
                       loop_notes=loop_notes, enums=enum_values,
                       solvency_predicates=solvency_claims))
                   for f in helper_funcs]
        names = frozenset(m.name for m in helpers if m.modelled)
        if names == internal_names:
            break
        internal_names = names
    internal_names = internal_names | no_effect
    # A public function may call another public function of the same contract
    # (``vote`` -> ``unVote``). The callee is an operation, not a helper, so it
    # is resolved from the same target at execution time; naming it here lets the
    # caller be modelled instead of refused.
    # ``super.f()`` runs the base definition of an overridden ``f``, so that
    # body is modelled too. Without it a supply extension (OZ's
    # ERC1155Supply._update calling super._update) refused the whole transfer.
    super_models: list[OpModel] = []
    super_funcs = _super_override_functions(contract, registry or {})
    if super_funcs:
        super_funcs = tuple((replace(f, body=normalise_function(f)), base)
                            for f, base in super_funcs)
        super_internal = internal_names | frozenset(f.name for f, _base in super_funcs)
        for func, base in super_funcs:
            # The base body writes the base's own state (``_paused``), so its
            # declarations join the identifier scope for this one model. Without
            # that the fail-closed audit marked the body unmodelled and every
            # ``super._pause()`` stayed a gap.
            base_state = (state_names
                          | frozenset(var for var, _typ in base.state_types)
                          | frozenset(_state_shape(base)[0])
                          | frozenset(_state_shape(base)[1]))
            model = interpret(func, owner_var, super_internal, structs_index,
                              base_state, events,
                              bare_call_names={
                                  n: callee_params.get(n, ())
                                  for n in super_internal},
                              modifier_bodies=modifier_bodies,
                              modifier_params=modifier_param_map,
                              loop_notes=loop_notes, enums=enum_values,
                              solvency_predicates=solvency_claims)
            if model.modelled:
                super_models.append(replace(model, name=f"super.{model.name}"))
    bare_names = {name: callee_params.get(name, ())
                  for name in internal_names | public_names | hooks}
    # A surface can arrive with no function bodies at all -- a compiler AST that
    # lost its source text does. Reading nothing and reporting it modelled is a
    # clean verdict over code the model never opened, the worst shape this
    # repository has, so such an operation is a named gap instead.
    readable_bodies = [(func.body or "").strip()
                       for func in contract.functions
                       if not func.declaration_only]
    # Only a surface that *lost* its bodies is a gap. ``contract C is Base`` with
    # modifiers defined and every body empty came from a reader that dropped the
    # source text; a plain contract whose function is written ``{ }`` is a
    # genuine no-op, and calling that a hole made every stub an unmodelled
    # operation (and broke the link protocol's own tests).
    _alt = (registry or {}).get(contract.name)
    _alt_readable = bool(_alt is not None and any(
        (f.body or "").strip() for f in _alt.functions if not f.declaration_only))
    bodyless_surface = (
        bool(readable_bodies) and not any(readable_bodies)
        and bool(contract.bases or contract.modifiers_defined or _alt_readable))
    for func in contract.functions:
        if func.declaration_only:
            if func.externally_callable:
                declarations.append(func.name)
            continue
        if func.externally_callable:
            model = interpret(func, owner_var, internal_names,
                              structs_index, state_names, events,
                              bare_call_names=bare_names,
                              modifier_bodies=modifier_bodies,
                              modifier_params=modifier_param_map,
                              expand_struct_params=True, loop_notes=loop_notes,
                              enums=enum_values,
                              solvency_predicates=solvency_claims)
            tail = _tail_call_name(func.body)
            if tail and tail in by_name and tail not in internal_names:
                # The body delegates to an internal helper this model could not
                # represent. That is a gap, not a no-op that reads as clean.
                model = replace(
                    model, modelled=False,
                    unmodelled=tuple(model.unmodelled) + (func.body.strip(),))
            if bodyless_surface:
                model = replace(
                    model, modelled=False,
                    unmodelled=tuple(model.unmodelled) + ("<empty body>",))
            models.append(model)

    # ``super.f()`` is accepted at parse time, so a base body the closure never
    # modelled would leave the caller modelled and applying nothing -- the
    # false-clean shape. Name it as the gap it is.
    super_ready = {model.name[len("super."):] for model in super_models}
    for index, model in enumerate(models + helpers):
        if not model.modelled:
            continue
        missing = sorted({call.op for call in model.calls
                          if call.receiver == "super"
                          and call.op not in super_ready})
        if not missing:
            continue
        gap = replace(model, modelled=False,
                      unmodelled=tuple(model.unmodelled)
                      + tuple(f"super.{name}" for name in missing))
        if index < len(models):
            models[index] = gap
        else:
            helpers[index - len(models)] = gap

    # An immutable the model cannot represent as an input -- a hash, an
    # address, an array -- has no value anywhere in the source. Reading one as
    # zero would invent a deployment state, so an operation that reads it is a
    # named gap instead.
    immutable_types = dict(contract.state_types)
    opaque_immutables = [
        slot for slot in contract.immutables
        # A quantity is an input (above). An address or a contract reference is
        # a third party -- the same choice an unseeded address slot already
        # makes, and seeding one would hand the actor a privilege or a pointer.
        # An authority slot is never a search value for that reason too.
        if not _VALUE_PARAM_RE.match(immutable_types.get(slot, ""))
        and not _is_pointer_type(immutable_types.get(slot, ""))
        and not _AUTHORITY_SLOT_RE.search(slot)]
    if opaque_immutables:
        for index, model in enumerate(models + helpers):
            if not model.modelled:
                continue
            read = [slot for slot in opaque_immutables
                    if _reads_slot(_model_exprs(model), slot, {})]
            if not read:
                continue
            gap = replace(
                model, modelled=False,
                unmodelled=tuple(model.unmodelled)
                + tuple(f"deployment value `{slot}` is not modelled" for slot in read))
            if index < len(models):
                models[index] = gap
            else:
                helpers[index - len(models)] = gap

    # A bare call is refused when its callee is not modelled. When the callee is
    # *declared* in the tree -- an inherited or library helper whose body is,
    # say, inline assembly -- the honest reason is that helper's own gap, not
    # "the tree does not resolve it". The marker is rewritten where the helper
    # table is known; the classification layer then names the real construct.
    helper_gaps = {helper.name: (helper.unmodelled[0] if helper.unmodelled
                                 else "unmodelled")
                   for helper in helpers if not helper.modelled}
    if helper_gaps:
        marker = "[bare call to a function the tree does not resolve]"

        def explain(text: str) -> str:
            if marker not in text:
                return text
            found = re.search(r"\b([A-Za-z_]\w*)\s*\(", text)
            name = found.group(1) if found else ""
            if name not in helper_gaps:
                return text
            reason = helper_gaps[name].splitlines()[0][:90].strip()
            return text.replace(
                marker,
                f"[calls {name}, declared but not modelled: {reason}]")

        models = [replace(model,
                          unmodelled=tuple(explain(u) for u in model.unmodelled))
                  for model in models]
        helpers = [replace(helper,
                           unmodelled=tuple(explain(u) for u in helper.unmodelled))
                   for helper in helpers]

    # The reset state's own values, so a delegation invariant compares against
    # the state the certifier starts from rather than an invented constant.
    seeded_preview, _unseeded_preview = _seed_declared_state(contract, scalars)
    # A constructor literal (``add_liq_slippage_metapool = 950000``) is the value
    # the reset state carries, so a config/delegation invariant must compare
    # against it, not 0 -- ignoring it failed the invariant at reset on every
    # owner-set constant, a false positive worse than a gap.
    for _ctor_slot, _ctor_value in _constructor_state(contract).literals.items():
        if _ctor_slot in scalars:
            seeded_preview[_ctor_slot] = _ctor_value
    invariants = _conservation_invariants({**{s: 0 for s in scalars}}, mappings)
    # A total the state does not name is still a total when a view states it.
    # This runs *after* the name pairing and skips any ledger it already covered,
    # so it can only add the relation the names could not express.
    # A ledger kept inside a namespaced struct sits below the state names the
    # pairing above reads, so it needs its own derivation.
    # The struct declarations are the authority on what a namespace holds: an
    # ``OpModel``'s own ``namespaces`` is empty whenever the contract's struct
    # table was not passed to it, and reading that as "no fields" silently
    # disabled the derivation on Euler.
    namespace_fields: dict[str, tuple] = {
        f"__ns_{_name}": tuple(_fields)
        for _name, _fields in (structs_index or {}).items()}
    namespaced_spec, namespaced_note = _namespaced_ledger_conservation(
        tuple(models) + tuple(helpers), namespace_fields,
        tuple(scalars), tuple(mappings))
    if namespaced_spec is not None:
        invariants.append(namespaced_spec)
    view_total_specs, view_total_notes = _view_total_conservation_specs(
        contract, mappings, scalars, frozenset(i.inv_id for i in invariants))
    invariants.extend(view_total_specs)
    allowance_spec, allowance_unmatched = _allowance_consumption_spec(
        tuple(models), tuple(helpers), mappings)
    if allowance_spec is not None:
        invariants.append(allowance_spec)
    cap_spec = _cap_invariant(scalars, seeded_preview, models)
    if cap_spec is not None:
        invariants.append(cap_spec)
    # Only a slot some operation can write can break, and only a slot the
    # contract *delegates to* is a trust root: a plugin registry that anyone may
    # extend writes a slot it never delegates through, and is not accused.
    written = {effect.target for model in models for effect in model.effects
               if effect.kind == "assign" and not effect.local}
    delegated = {slot: seeded_preview.get(slot, 0)
                 for slot in _delegation_slots(contract)
                 if slot in scalars and slot in written}
    invariants.extend(_authorization_invariants(owner_var, scalars, delegated))
    claimed = {spec.inv_id for spec in invariants}
    invariants.extend(
        spec for spec in _config_authorization_specs(
            tuple(models), contract, scalars, seeded_preview)
        if spec.inv_id not in claimed)
    uses_ether = _models_use_ether(tuple(models))
    share_price = _share_price_check(tuple(models), scalars, uses_ether)
    if share_price is not None:
        supply, _ = share_price
        invariants.append(InvariantSpec(
            "share-price-never-falls",
            f"the ether per share ({_ETHER}/{supply}) never falls, so no holder "
            "absorbs another's payout",
            _share_price_invariant,
            severity_if_broken="critical",
        ))
    if uses_ether:
        # A *credit* by a payable operation is what makes a ledger an ether
        # claim. A payable ``claim`` that zeroes a token reward ledger is not a
        # funder: nothing about it says the amounts were ether.
        funded = frozenset(effect.target for model in models if model.payable
                           for effect in model.effects
                           if effect.kind in ("add", "push"))
        invariants.extend(_ether_solvency_invariants(
            mappings, _claim_fields(tuple(models) + tuple(helpers)), funded))
    has_unchecked = any(e.wrapping for m in models for e in m.effects)
    if ((wrap or has_unchecked)
            and any(i.inv_id.startswith("conservation:") for i in invariants)):
        invariants.append(InvariantSpec(
            "overflow:no-wrap",
            "value arithmetic never wraps",
            _no_wrap_invariant,
            severity_if_broken="high",
        ))
    stale_spec, stale, stale_note = _stale_rate_spec(
        tuple(models), tuple(helpers), scalars)
    if stale_spec is not None:
        invariants.append(stale_spec)
    issuance_spec, issuance, issuance_note = _share_issuance_spec(
        tuple(models), scalars)
    if issuance_spec is not None:
        invariants.append(issuance_spec)
    accounting_spec, accounting, accounting_note = _vault_accounting_spec(
        tuple(models), scalars)
    if accounting_spec is not None:
        invariants.append(accounting_spec)
    debt_spec, debt_note = _debt_conservation_spec(
        tuple(models) + tuple(helpers), scalars, mappings)
    if debt_spec is not None:
        invariants.append(debt_spec)
    binding_spec, binding_note = _unique_binding_spec(
        tuple(models) + tuple(helpers), contract.state_types)
    if binding_spec is not None:
        invariants.append(binding_spec)
    role_spec, role_note = _role_authorization_spec(
        tuple(models) + tuple(helpers), contract.state_types, seeded_preview)
    if role_spec is not None:
        invariants.append(role_spec)
    factory_notes = _symbolic_factory_returns(
        models, tuple(merge_registry) + (contract.name,))
    factory_notes += _symbolic_factory_returns(
        helpers, tuple(merge_registry) + (contract.name,))
    fork_notes = _fork_unresolvable_conditions(
        tuple(models) + tuple(helpers), tuple(helpers))
    _refuse_unresolvable_expression_calls(models, tuple(helpers))
    _lift_condition_opaques(tuple(models) + tuple(helpers))
    _lift_unmodelled_helper_calls(tuple(models) + tuple(helpers))
    namespaces: dict[str, tuple] = {}
    for model in (*models, *helpers, *super_models):
        for root, fields in getattr(model, "namespaces", ()):
            namespaces.setdefault(root, fields)
    target = SynthesizedTarget(contract, tuple(models), tuple(invariants),
                               owner_var, mappings, scalars,
                               helpers=tuple(helpers),
                               super_helpers=tuple(super_models),
                               hooks=hooks,
                               no_effect=no_effect,
                               may_revert=may_revert,
                               wrap=wrap, stale_rate=stale,
                               share_issuance=issuance,
                               share_price=share_price,
                               array_vars=_looped_state_arrays(contract),
                               namespaces=namespaces,
                               allowance_unmatched=allowance_unmatched,
                               reserve_claims=tuple(sorted(set(
                                   solvency_claims.values()))))

    # A declaration's initialiser is part of the deployed state. Seeding it is
    # what keeps a settlement that divides by an initialised rate from reverting
    # to a false clean; an initialiser the model cannot evaluate is skipped and
    # named, never guessed at.
    seeded, unseeded = _seed_declared_state(contract, scalars)
    if seeded:
        target.seed.update(seeded)
    # A token gate is a bought precondition, not a privilege; a claim ledger is
    # not a token, so ``_seed_actor_holding`` refuses one (no two-account move).
    # The seed conserves ``sum(balances) == totalSupply`` by construction.
    holding = _seed_actor_holding(contract, tuple(models), mappings, scalars,
                                  target.seed)
    # The deployed state is also what the constructor wrote. A slot it creates a
    # contract in holds that contract (the same bounded assumption a factory's
    # return already carries), a literal is exact, and a slot copied from a
    # constructor parameter is a *deployment input* the search chooses -- never a
    # value the model invents.
    ctor_state = _constructor_state(contract)
    carried = tuple(merge_registry) + (contract.name,)
    for slot, typ in ctor_state.created.items():
        if typ in carried:
            target.seed[slot] = _creation_marker(contract.name, slot, typ, True)
    for slot, value in ctor_state.literals.items():
        target.seed.setdefault(slot, value)
    # A pre-sized array (``proposals.length = 1``) exists with that many zeroed
    # elements, so an index the constructor reserved reads as Solidity's zeroed
    # struct rather than as an out-of-bounds gap.
    for slot, length in ctor_state.array_lengths.items():
        target.seed.setdefault(slot, {index: {} for index in range(length)})
    if ctor_state.params:
        target.deploy_inputs = tuple(sorted(ctor_state.params))
    # A value-typed immutable is a quantity the search may choose; a reference
    # (address, array, struct) is not, because a number would be a fabricated
    # pointer.
    immutable_types = dict(contract.state_types)
    target.immutable_inputs = tuple(sorted(
        slot for slot in contract.immutables
        if _VALUE_PARAM_RE.match(immutable_types.get(slot, ""))))
    const_values, const_texts, const_unseeded = _evaluate_constants(
        {name: text for name, text in file_constants.items()
         if name not in scalars and name not in mappings})
    if const_values:
        target.seed.update(
            {name: value for name, value in const_values.items()
             if name not in target.seed})
    # A string constant is the argument of a registry read, not a quantity: it is
    # seeded so an identifier resolves at execution, and never swept.
    if const_texts:
        target.seed.update(
            {name: value for name, value in const_texts.items()
             if name not in target.seed})
    unseeded.extend(const_unseeded)

    modelled = tuple(m.name for m in models if m.modelled)
    unmodelled = tuple(m.name for m in models if not m.modelled)
    statements = tuple(s for m in models for s in m.unmodelled)
    notes = []
    if not _models_use_ether(tuple(models)) and any(
            _reads_own_balance(model) for model in models):
        notes.append(
            "the contract's ether balance has no modelled source (no payable "
            f"operation funds it); it starts at a nominal {EXOGENOUS_ETHER} wei "
            "and no solvency is asserted from it")
    if seeded:
        notes.append(
            f"{len(seeded)} state initialiser(s) seeded from the declaration: "
            + ", ".join(sorted(seeded)))
    if holding:
        notes.append(
            f"the attacker holds 1 unit of {holding[0]} (supply {holding[1]}, the "
            "rest held by a third party) as a bought precondition; the ledger "
            "moves units between two accounts, so it is a token, not a claim "
            "the contract owes")
    if const_values:
        notes.append(
            f"{len(const_values)} file-level constant(s) read by name: "
            + ", ".join(sorted(const_values)))
    if unseeded:
        notes.append(
            "initialiser(s) the model cannot evaluate stay at zero and are a "
            "named gap: " + ", ".join(unseeded[:6]))
    if stale_note:
        notes.append(stale_note)
    if issuance_note:
        notes.append(issuance_note)
    if accounting_note:
        notes.append(accounting_note)
    if debt_note:
        notes.append(debt_note)
    if binding_note:
        notes.append(binding_note)
    if not invariants:
        notes.append("no conservation invariant derived: the contract has no "
                     "balance-like mapping paired with a supply scalar")
    if hooks:
        notes.append(
            f"{len(hooks)} internal hook(s) are declared without a body (or with "
            "an empty one) and are assumed to have no effect; a derived contract "
            "may guard or write in them, so a witness that runs through one is "
            "conditional on that: " + ", ".join(sorted(hooks)))
    if declarations:
        notes.append(
            f"{len(declarations)} interface declaration(s) have no body and are not "
            f"modelled: {', '.join(declarations)}"
        )
    if unmodelled:
        notes.append(f"{len(unmodelled)} operation(s) are unmodelled and do not move "
                     "state; their reachability is not explored")
    def _self_call(call: "_Call") -> bool:
        """The contract runs this call itself: no receiver, or ``this``/``self``."""
        return (call.receiver or "").strip() in ("", "this", "self")

    external_calls = tuple(f"{m.name}->{c.receiver}.{c.op}"
                           for m in models for c in m.calls if not _self_call(c))
    if external_calls:
        notes.append(f"{len(external_calls)} external call(s) recorded; their effects "
                     "are applied only by a protocol composition, never by a "
                     "single-contract step")
    internal_calls = tuple(f"{m.name}->{c.op}"
                           for m in models for c in m.calls if _self_call(c))
    if internal_calls:
        notes.append(f"{len(internal_calls)} internal call(s) executed in place; an "
                     "override declared in the same tree is the one that runs")
    opaque_ops = tuple(m.name for m in models if m.opaques)
    if opaque_ops:
        notes.append(
            f"{len(opaque_ops)} operation(s) branch on an external call return value; "
            f"the call is modelled as a bounded input (both branches explored), not as "
            f"a proof: {', '.join(opaque_ops)}")
    notes.extend(evc_notes)
    notes.extend(value_type_notes)
    notes.extend(check_notes)
    notes.extend(fork_notes)
    notes.extend(factory_notes)
    if bodyless_surface:
        notes.append(
            "the surface carried no function bodies at all, so every operation "
            "is a named gap: the model read nothing")
    if ctor_state.created:
        seeded = [(slot, typ) for slot, typ in sorted(ctor_state.created.items())
                  if typ in carried]
        unresolved = [f"{slot} = new {typ}"
                      for slot, typ in sorted(ctor_state.created.items())
                      if typ not in carried]
        if seeded:
            notes.append(
                "the constructor is not executed; its created contract(s) are "
                "seeded as the type the source declares ("
                + ", ".join(f"{slot} = new {typ}" for slot, typ in seeded)
                + "), a bounded assumption like a factory's return")
        if unresolved:
            notes.append(
                "the constructor creates a contract this model does not compose, "
                "so the slot stays at address zero and a call through it does not "
                "resolve until the tree is composed: " + ", ".join(unresolved))
    if ctor_state.literals:
        notes.append(
            "constructor literal(s) seeded exactly: "
            + ", ".join(f"{slot} = {value}"
                        for slot, value in sorted(ctor_state.literals.items())))
    if ctor_state.params:
        notes.append(
            "constructor parameter(s) are declared deployment inputs the search "
            "chooses on the operations whose guard reads them (a bounded "
            "over-approximation, never an assumed value): "
            + ", ".join(f"{slot} <- {param}"
                        for slot, param in sorted(ctor_state.params.items())))
    if ctor_state.authorities:
        notes.append(
            "constructor authority slot(s) stay at zero and are never a search "
            "input (an unprivileged actor must not be handed a privilege by a "
            "guessed deployment value): " + ", ".join(ctor_state.authorities))
    if ctor_state.unread:
        notes.append(
            "constructor assignment(s) the model cannot evaluate stay at zero and "
            "are a named gap: " + ", ".join(ctor_state.unread))
    looped_arrays = _looped_state_arrays(contract)
    if looped_arrays:
        names = ", ".join(var for var, _ in looped_arrays)
        notes.append(
            f"state array(s) {names} seeded with 2 elements so a loop over them "
            "runs; a loop result is bounded to that array (a clean is clean for "
            "that array, not a proof)")
    notes.extend(dict.fromkeys(loop_notes))
    if refused_named:
        notes.append(
            "named-argument call(s) refused because the names did not match the "
            "declared parameters (the operation stays unmodelled): "
            + "; ".join(refused_named[:5]))
    module_calls = _unresolved_module_calls(contract)
    if module_calls:
        notes.append(
            "callInternalModule targets are unmodelled module ids (a named gap, "
            "not resolved): " + ", ".join(module_calls))
    notes.extend(view_total_notes)
    creations = _creation_bindings(contract, registry or {},
                                   constants or merge_registry)
    report = SynthesisReport(
        contract=contract.name,
        path=contract.path,
        modelled_ops=modelled,
        unmodelled_ops=unmodelled,
        unmodelled_statements=statements,
        invariants=tuple(i.inv_id for i in invariants),
        notes=tuple(notes),
        external_calls=external_calls,
        creations=creations,
        wrap=wrap,
        pragma=contract.pragma,
    )
    # The ledger is part of the report, not an optional extra: a caller that
    # does not see it must not be able to call the result clean.
    from .model_coverage import coverage_for_contract

    coverage = coverage_for_contract(contract, report, target,
                                     tree=registry or {})
    report.model_coverage = coverage.to_dict()
    target.model_coverage = report.model_coverage
    # Cache a pristine copy: a caller (the pipeline) attaches a declared seed
    # and caller invariants to the target it receives, and the first call used
    # to cache *that* object, so a later run of the same surface inherited an
    # earlier case's seed and invariants. The cache must not hold anything a
    # caller can mutate.
    _SYNTH_CACHE[key] = (copy.deepcopy(target), copy.deepcopy(report))
    if len(_SYNTH_CACHE) > _SYNTH_CACHE_MAX:
        _SYNTH_CACHE.pop(next(iter(_SYNTH_CACHE)))
    return target, report
