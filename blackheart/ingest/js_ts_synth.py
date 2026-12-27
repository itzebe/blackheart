"""A narrow JavaScript/TypeScript token synthesiser.

It models one shape: a class that keeps a ``balances`` map and a ``total``, and
whose methods move value between accounts. That shape carries the most common
JS/TS accounting bug -- a credit with no matching debit -- so the certifier can
break it.

Everything outside the shape is ``UNMODELLED`` and named: the synthesiser never
guesses a statement it cannot read. It is a **reference model of the accounting
shape**, not the program: the initial balances are declared, not read from
storage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

from ..invariants.engine import InvariantSpec, OpSpec, PureState
from ..source_tree import relative_skipped

ACCOUNTS = ("alice", "bob")
INITIAL_BALANCE = 100
AMOUNT_DOMAIN = (1, 2, 5, 10, 100)
_SOURCE_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")

_SKIP_DIRS = {"node_modules", "test", "tests", "__tests__", "dist", "build", ".git"}


class Revert(Exception):
    """A guard or a checked operation failed; the call rolls back."""


# --------------------------------------------------------------------------- #
# Text helpers
# --------------------------------------------------------------------------- #

def _split_top(text: str, sep: str) -> list[str]:
    parts, start, depth, i = [], 0, 0, 0
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(sep, i):
            parts.append(text[start:i])
            i += len(sep)
            start = i
            continue
        i += 1
    parts.append(text[start:])
    return parts


def _match_brace(text: str, start: int) -> int:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _normalise(stmt: str) -> str:
    stmt = re.sub(r"\bthis\.", "", stmt).strip()
    stmt = re.sub(r"\btotal_?[Ss]upply\b(\s*[-+]?=)", r"total\1", stmt)
    while stmt.endswith(";"):
        stmt = stmt[:-1].rstrip()
    return " ".join(stmt.split())


# --------------------------------------------------------------------------- #
# Expressions
# --------------------------------------------------------------------------- #

_ACCT = re.compile(r"^balances(?:\.get\((?P<m>\w+)\)|\[(?P<o>\w+)\])$")
_LITERAL = re.compile(r"^(?P<lit>\d+)$")
_IDENT = re.compile(r"^[A-Za-z_]\w*$")


def _parse_acct(text: str, env: dict[str, Any]) -> str:
    m = _ACCT.match(text.strip())
    if not m:
        raise ValueError(f"unsupported account expression: {text}")
    name = m.group("m") or m.group("o")
    if name in ("sender", "msg.sender"):
        return "who"
    env.setdefault("accounts", set()).add(name)
    return name


def _parse_value(text: str, env: dict[str, Any]) -> tuple:
    text = text.strip()
    m = _LITERAL.match(text)
    if m:
        return ("num", int(m.group("lit")))
    if _ACCT.match(text):
        return ("read_balance", _parse_acct(text, env))
    if _IDENT.match(text):
        if text in ("sender", "msg.sender"):
            return ("var", "who")
        env.setdefault("values", set()).add(text)
        return ("var", text)
    raise ValueError(f"unsupported value expression: {text}")


def _eval(expr: tuple, env: dict[str, Any], state: dict[str, Any]) -> int:
    kind = expr[0]
    if kind == "num":
        return expr[1]
    if kind == "var":
        value = env.get(expr[1])
        if not isinstance(value, int):
            raise ValueError(f"parameter {expr[1]} is not a number")
        return value
    if kind == "read_balance":
        return state["balances"].get(_resolve_acct(expr[1], env), 0)
    raise ValueError(f"unsupported expression: {kind}")


def _resolve_acct(name: str, env: dict[str, Any]) -> str:
    if name == "who":
        return env["who"]
    value = env.get(name)
    if isinstance(value, str):
        return value
    raise ValueError(f"account {name} is not bound")


# --------------------------------------------------------------------------- #
# Statements
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Program:
    actions: tuple
    params: tuple[str, ...]          # every declared parameter, in order
    used: frozenset[str]             # the parameters the model reads or writes
    accounts: frozenset[str]


def _parse_condition(text: str, env: dict[str, Any]) -> tuple:
    for op in (">=", "<=", "==", "!=", ">", "<"):
        parts = _split_top(text, op)
        if len(parts) == 2:
            return (op, _parse_value(parts[0], env), _parse_value(parts[1], env))
    raise ValueError(f"unsupported guard: {text}")


_NEGATE = {"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "=="}


def _negate(condition: tuple) -> tuple:
    op, left, right = condition
    return (_NEGATE[op], left, right)


def _parse_statement(stmt: str, env: dict[str, Any]) -> Optional[tuple]:
    stmt = _normalise(stmt)
    if not stmt or stmt.startswith("return"):
        return None
    m = re.match(r"^if\s*\((?P<cond>.*)\)\s*throw\b", stmt)
    if m:
        # `if (cond) throw` reverts when cond holds, so the guard is its negation.
        return ("guard", _negate(_parse_condition(m.group("cond"), env)))
    m = re.match(r"^(?:require|assert)\s*\((?P<cond>[^,]+)(?:,.*)?\)$", stmt)
    if m:
        return ("guard", _parse_condition(m.group("cond"), env))
    m = re.match(r"^balances\[(?P<a>\w+)\]\s*([-+])\s*=\s*(?P<v>.+)$", stmt)
    if m:
        op = "sub" if m.group(2) == "-" else "add"
        return (op + "_balance", _parse_acct(f"balances[{m.group('a')}]", env),
                _parse_value(m.group("v"), env))
    m = re.match(r"^balances\[(?P<a>\w+)\]\s*=\s*balances\[(?P=a)\]\s*([-+])\s*(?P<v>.+)$", stmt)
    if m:
        op = "sub" if m.group(2) == "-" else "add"
        return (op + "_balance", _parse_acct(f"balances[{m.group('a')}]", env),
                _parse_value(m.group("v"), env))
    m = re.match(r"^balances\.set\((?P<a>\w+), balances\.get\((?P=a)\)\s*([-+])\s*(?P<v>.+)\)$", stmt)
    if m:
        op = "sub" if m.group(2) == "-" else "add"
        return (op + "_balance", _parse_acct(f"balances.get({m.group('a')})", env),
                _parse_value(m.group("v"), env))
    m = re.match(r"^balances\.set\((?P<a>\w+), (?P<v>.+)\)$", stmt)
    if m:
        return ("set_balance", _parse_acct(f"balances.get({m.group('a')})", env),
                _parse_value(m.group("v"), env))
    m = re.match(r"^total\s*([-+])\s*=\s*(?P<v>.+)$", stmt)
    if m:
        op = "sub" if m.group(1) == "-" else "add"
        return (op + "_total", _parse_value(m.group("v"), env))
    m = re.match(r"^total\s*=\s*total\s*([-+])\s*(?P<v>.+)$", stmt)
    if m:
        op = "sub" if m.group(1) == "-" else "add"
        return (op + "_total", _parse_value(m.group("v"), env))
    raise ValueError(f"unsupported statement: {stmt}")


def _parse_method(name: str, params: list[str], body: str) -> _Program:
    env: dict[str, Any] = {"accounts": set(), "values": set()}
    actions: list[tuple] = []
    for stmt in _split_top(body, ";"):
        action = _parse_statement(stmt, env)
        if action is not None:
            actions.append(action)
    if not actions:
        raise ValueError("no modelled statement")
    used = set(env["accounts"]) | set(env["values"])
    unknown = used - set(params) - {"who"}
    if unknown:
        raise ValueError(f"uses undeclared identifiers: {sorted(unknown)}")
    accounts = frozenset(env["accounts"] - {"who"})
    return _Program(tuple(actions), tuple(params), frozenset(used), accounts)


# --------------------------------------------------------------------------- #
# The target
# --------------------------------------------------------------------------- #

def _conservation(state: dict[str, Any]) -> bool:
    return sum(state["balances"].values()) == state["total"]


def _non_negative(state: dict[str, Any]) -> bool:
    return all(value >= 0 for value in state["balances"].values())


def _supply_authorized(state: dict[str, Any]) -> bool:
    return not state.get("supply_inflated", False)


_MINT_NAME = re.compile(r"mint|issue", re.IGNORECASE)


class TokenTarget(PureState):
    """An executable reference model of a JS/TS class's balance accounting."""

    name = "js-ts-token"

    def __init__(self, name: str, programs: dict[str, _Program],
                 ops: tuple[OpSpec, ...], *, unsigned: bool = False) -> None:
        self.name = name
        # Move and Cairo amounts are u64/u256: a subtraction below zero aborts the
        # transaction. JS/Python numbers are signed, and an overdraft there is the
        # defect a relation must see -- so this is per-language, not global.
        self._unsigned = unsigned
        self._programs = programs
        self._ops = ops
        self.source_path = ""
        self._unauth_mint = frozenset(
            op for op, program in programs.items()
            if _MINT_NAME.search(op)
            and any(a[0] == "add_total" for a in program.actions)
            and not any(a[0] == "guard" for a in program.actions)
        )

    def reset(self) -> dict[str, Any]:
        return {
            "balances": {a: INITIAL_BALANCE for a in ACCOUNTS},
            "total": INITIAL_BALANCE * len(ACCOUNTS),
            "supply_inflated": False,
        }

    def ops(self) -> list[OpSpec]:
        return list(self._ops)

    def param_order(self, op_name: str) -> tuple[str, ...]:
        program = self._programs.get(op_name)
        return program.params if program else ()

    def used_params(self, op_name: str) -> frozenset[str]:
        program = self._programs.get(op_name)
        return program.used if program else frozenset()

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec("conservation", "sum(balances) == total", _conservation),
            InvariantSpec("non-negative", "no balance is negative", _non_negative),
            InvariantSpec(
                "supply-authorization",
                "no unprivileged caller inflates total via an unguarded mint",
                _supply_authorized,
            ),
        ]

    def snapshot(self, state: Any) -> dict[str, Any]:
        return {"balances": dict(state["balances"]), "total": state["total"],
                "supply_inflated": state.get("supply_inflated", False)}

    def step(self, state: Any, op_name: str, actor: str,
             params: dict[str, Any]) -> None:
        program = self._programs.get(op_name)
        if program is None:
            return
        env: dict[str, Any] = {"who": actor}
        for name in program.params:
            if name in params:
                env[name] = params[name]
        new = {"balances": dict(state["balances"]), "total": state["total"]}
        try:
            for action in program.actions:
                self._apply(action, env, new)
        except (Revert, ValueError):
            return  # a failed guard or checked op rolls the call back
        state["balances"] = new["balances"]
        if op_name in self._unauth_mint and new["total"] > state["total"]:
            state["supply_inflated"] = True
        state["total"] = new["total"]

    def _apply(self, action: tuple, env: dict[str, Any],
               state: dict[str, Any]) -> None:
        kind = action[0]
        if kind == "guard":
            op, left, right = action[1]
            a, b = _eval(left, env, state), _eval(right, env, state)
            ok = {">": a > b, ">=": a >= b, "==": a == b,
                  "!=": a != b, "<": a < b, "<=": a <= b}[op]
            if not ok:
                raise Revert("guard")
            return
        if kind == "set_balance":
            state["balances"][_resolve_acct(action[1], env)] = _eval(
                action[2], env, state)
            return
        if kind in ("add_balance", "sub_balance"):
            acct = _resolve_acct(action[1], env)
            value = state["balances"].get(acct, 0)
            # JS/Python numbers are signed: an unguarded subtraction *can* go
            # negative, and that overdraft is exactly the defect a relation over
            # the balance must see. The source's own check (a parsed `guard`) is
            # what reverts; inventing one here would hide the class.
            delta = _eval(action[2], env, state)
            value = value + delta if kind == "add_balance" else value - delta
            if self._unsigned and value < 0:
                raise Revert("underflow")
            state["balances"][acct] = value
            return
        if kind == "add_total":
            value = state["total"] + _eval(action[1], env, state)
            if self._unsigned and value < 0:
                raise Revert("underflow")
            state["total"] = value
            return
        if kind == "sub_total":
            value = state["total"] - _eval(action[1], env, state)
            if self._unsigned and value < 0:
                raise Revert("underflow")
            state["total"] = value
            return
        raise ValueError(f"unsupported action: {kind}")


# --------------------------------------------------------------------------- #
# Synthesis
# --------------------------------------------------------------------------- #

@dataclass
class JsTsSynthesis:
    target: Optional[TokenTarget] = None
    modelled: tuple[str, ...] = ()
    unmodelled: tuple[tuple[str, str], ...] = ()
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target.name if self.target else "",
            "modelled": list(self.modelled),
            "unmodelled": [{"function": n, "reason": r}
                           for n, r in self.unmodelled],
            "notes": list(self.notes),
        }


def _iter_source_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for path in root.rglob("*"):
        if path.suffix.lower() in _SOURCE_SUFFIXES and not relative_skipped(
                root, path, _SKIP_DIRS):
            yield path


def _find_class(text: str) -> Optional[tuple[str, str]]:
    m = re.search(r"\bclass\s+(\w+)", text)
    if not m:
        return None
    brace = text.find("{", m.end())
    if brace == -1:
        return None
    end = _match_brace(text, brace)
    if end == -1:
        return None
    return m.group(1), text[brace + 1:end]


def _methods(body: str) -> Iterator[tuple[str, str, str]]:
    pattern = re.compile(
        r"(?:async\s+)?(?P<name>\w+)\s*\((?P<params>[^()]*)\)\s*\{")
    i = 0
    while True:
        m = pattern.search(body, i)
        if not m:
            return
        brace = m.end() - 1
        end = _match_brace(body, brace)
        if end == -1:
            return
        yield m.group("name"), m.group("params"), body[brace + 1:end]
        i = end + 1


_WRITES = re.compile(r"balances\s*(?:\[[^\]]+\]\s*[-+]?=|\.set\()|total\s*[-+]?=")


def synthesize_js_ts(root: str | Path) -> JsTsSynthesis:
    """Build a :class:`TokenTarget` from a JavaScript/TypeScript tree.

    The shape is a class that keeps a ``balances`` map (and, usually, a
    ``total``) and whose methods write it. A class with no value-moving method
    is not this shape, and every method that could not be read is returned as
    ``unmodelled`` with its reason.
    """
    synthesis = JsTsSynthesis()
    root_path = Path(root).expanduser()
    for path in _iter_source_files(root_path):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if "balances" not in text:
            continue
        found = _find_class(text)
        if not found:
            continue
        class_name, class_body = found
        programs: dict[str, _Program] = {}
        ops: list[OpSpec] = []
        modelled: list[str] = []
        unmodelled: list[tuple[str, str]] = []
        for name, raw_params, method_body in _methods(class_body):
            if not _WRITES.search(method_body):
                continue
            params = [p.split(":")[0].split("=")[0].strip()
                      for p in _split_top(raw_params, ",") if p.strip()]
            try:
                program = _parse_method(name, params, method_body)
            except ValueError as exc:
                unmodelled.append((name, str(exc)))
                continue
            domain: dict[str, list[Any]] = {}
            for param in program.params:
                if param not in program.used:
                    continue
                domain[param] = (list(ACCOUNTS) if param in program.accounts
                                 else list(AMOUNT_DOMAIN))
            programs[name] = program
            ops.append(OpSpec(name, ["attacker"], domain,
                              description=f"{path}:{class_name}.{name}"))
            modelled.append(name)
        if not ops:
            continue
        synthesis.target = TokenTarget(f"js-ts:{class_name}", programs, tuple(ops))
        synthesis.target.source_path = str(path)
        synthesis.modelled = tuple(modelled)
        synthesis.unmodelled = tuple(unmodelled)
        synthesis.notes.append(
            "reference model of the class's balance accounting; initial "
            "balances are declared (100 per account), not read from storage")
        return synthesis
    synthesis.notes.append(
        "no JavaScript/TypeScript class with a balances map and a value-moving "
        "method was found")
    return synthesis
