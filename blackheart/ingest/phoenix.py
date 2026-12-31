"""A request-authorization model for a Phoenix application.

The class this reaches is the one a web program actually pays for: a **mutating
route that runs without an authentication gate**. The model is a state machine,
not a static check -- an unauthenticated write is a reachable state, and the
guarded twin holds because its route is behind an auth plug.

What is derived, from the tree's own source:

* the router's ``pipeline`` blocks and the ``pipe_through`` that a ``scope``
  applies to its routes;
* each controller's ``plug`` declarations and their ``when action in [...]``
  scope;
* an **auth plug by structure**, never by name: a plug whose body halts or
  redirects while reading the session / ``current_user`` / a token;
* a **login action** by structure: a body that writes the session
  (``put_session``/``sign_in``/``assign(:current_user``);
* a **mutating action** by name (``create``/``update``/``delete``) or by a body
  that writes (``Repo.insert``/``Repo.update``/``Repo.delete``/``Ecto.Multi``).

A route whose action is not mutating is not an operation: it cannot break the
invariant, and counting it would multiply the alphabet. A tree with no login
action cannot authenticate anyone, so its guarded actions are unreachable -- that
is recorded as a note and the run is honest about the vacuity, never silent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..invariants.engine import InvariantSpec, OpSpec
from .js_ts_synth import ACCOUNTS, PureState

#: ``lib/`` is build output in a JS tree and the *source* directory of an Elixir
#: one, so the shared hygiene rule cannot be used here: it would exclude every
#: Phoenix file and report "no route" about a tree full of them.
_SKIP_PARTS = frozenset({"test", "tests", "deps", "_build", "node_modules",
                         "cover", "doc"})
from .ledger_synth import _elixir_methods, _elixir_module

_MUTATING_NAMES = frozenset({"create", "update", "delete", "destroy"})
_WRITE_BODY = re.compile(
    r"\bRepo\.(?:insert|update|delete|insert!|update!|delete!)\b|Ecto\.Multi\b"
    r"|\bRepo\.transaction\b")
_LOGIN_BODY = re.compile(
    r"\bput_session\b|\bsign_in\b|assign\(\s*:current_user|Pow\.Plug")
_AUTH_BODY = re.compile(r"\bhalt\b|\bredirect\b")
_AUTH_READ = re.compile(
    r"current_user|current_scope|:user_id|\bsession\b|\btoken\b|\bassigns\b")

_PIPELINE = re.compile(r"^\s*pipeline\s+:(?P<name>\w+)\s+do\b")
_SCOPE = re.compile(r"^\s*scope\s+[\"'](?P<path>[^\"']*)[\"']")
#: ``pipe_through [:a, :b]``, ``pipe_through(:a)`` and ``pipe_through([:a])``
#: are the same statement; Blockscout uses the parenthesised form.
_PIPE_THROUGH = re.compile(
    r"^\s*pipe_through\s*\(?\s*\[?(?P<names>[^\])\n]*)\]?\)?")
#: ``plug :x``, ``plug(:x)`` and ``plug(Mod)`` are one statement.
_PLUG_LINE = re.compile(r"^\s*plug\s*\(?\s*(?P<ref>[:\w.]+)")
#: A route is written ``get "/x", C, :a`` or ``get("/x", C, :a)`` -- Blockscout
#: uses the parenthesised form throughout, and matching only the bare form
#: reported "no route" about a router full of them.
_ROUTE = re.compile(
    r"^\s*(?P<method>get|post|put|patch|delete|options|head)\s*\(?\s*"
    r"[\"'](?P<path>[^\"']*)[\"']\s*,\s*(?P<controller>[\w.]+)\s*,\s*:(?P<action>\w+)")
_CONTROLLER_PLUG = re.compile(
    r"^\s*plug\s*\(?\s*(?P<ref>[:\w.]+)\)?\s*"
    r"(?:when\s+action\s+in\s*\[(?P<actions>[^\]]*)\])?")


def _last(name: str) -> str:
    return name.strip().lstrip(":").split(".")[-1]


@dataclass
class Route:
    method: str
    path: str
    controller: str
    action: str
    pipelines: tuple[str, ...] = ()


@dataclass
class PhoenixReport:
    """The request surface a tree declares, and every gap the reader names."""

    routes: list[Route] = field(default_factory=list)
    pipelines: dict[str, tuple[str, ...]] = field(default_factory=dict)
    controllers: dict[str, dict[str, tuple[str, ...]]] = field(default_factory=dict)
    actions: dict[str, dict[str, str]] = field(default_factory=dict)
    auth_plugs: set[str] = field(default_factory=set)
    login_actions: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)

    def mutating(self) -> list[Route]:
        out: list[Route] = []
        for route in self.routes:
            body = self.actions.get(_last(route.controller), {}).get(route.action, "")
            if f"{_last(route.controller)}.{route.action}" in self.login_actions:
                # The login action writes the session; it is the way in, not a
                # mutating action of its own.
                continue
            if route.action in _MUTATING_NAMES or _WRITE_BODY.search(body):
                out.append(route)
        return out

    def guarded(self, route: Route) -> bool:
        """Whether a route reaches its action behind an auth plug."""
        names = [p for pipeline in route.pipelines
                 for p in self.pipelines.get(pipeline, ())]
        names += self.controllers.get(_last(route.controller), {}).get(
            route.action, ())
        return any(_last(name) in self.auth_plugs for name in names)


def _blocks(text: str, opener: re.Pattern[str]) -> list[tuple[str, str]]:
    """``name -> body`` for every ``opener ... do ... end`` block in a file."""
    out: list[tuple[str, str]] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = opener.match(line)
        if not match:
            continue
        depth = 1
        collected: list[str] = []
        for nxt in lines[index + 1:]:
            stripped = nxt.strip()
            if re.match(r"^end\b", stripped) and depth == 1:
                out.append((match.group(1), "\n".join(collected)))
                break
            collected.append(nxt)
            depth += (len(re.findall(r"\bdo\b(?!\s*:)", stripped))
                      + len(re.findall(r"\bfn\b", stripped))
                      - len(re.findall(r"\bend\b", stripped)))
            if depth <= 0:
                break
    return out


def scan_phoenix(root: str | Path) -> PhoenixReport:
    """Read a tree's routers, pipelines, controllers and plugs."""
    report = PhoenixReport()
    base = Path(root).expanduser()
    if base.is_file():
        paths = [base]
    else:
        paths = [p for p in sorted(base.rglob("*.ex")) + sorted(base.rglob("*.exs"))
                 if not (_SKIP_PARTS & set(p.relative_to(base).parts))]
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "defmodule" not in text:
            continue
        for name, body in _blocks(text, _PIPELINE):
            refs = [m.group("ref") for m in
                    (_PLUG_LINE.match(line) for line in body.splitlines())
                    if m]
            report.pipelines[name] = tuple(refs)
        # Routes, with the ``pipe_through`` of the scope they sit in.
        stack: list[tuple[int, tuple[str, ...]]] = []
        depth = 0
        current: tuple[str, ...] = ()
        for line in text.splitlines():
            stripped = line.strip()
            if _SCOPE.match(line):
                stack.append((depth, current))
            through = _PIPE_THROUGH.match(line)
            if through:
                current = tuple(_last(n) for n in
                                (part for part in through.group("names").split(",")
                                 if part.strip()))
            route = _ROUTE.match(line)
            if route:
                report.routes.append(Route(
                    method=route.group("method"), path=route.group("path"),
                    controller=route.group("controller"),
                    action=route.group("action"), pipelines=current))
            depth += (len(re.findall(r"\bdo\b(?!\s*:)", stripped))
                      + len(re.findall(r"\bfn\b", stripped))
                      - len(re.findall(r"\bend\b", stripped)))
            if depth <= 0 and stack:
                depth, current = stack.pop()
                depth = max(depth, 0)
        # Controllers and plug modules.
        module = _elixir_module(text)
        if module is None:
            continue
        module_name, module_body = module
        plugs: dict[str, tuple[str, ...]] = {}
        for line in module_body.splitlines():
            plug = _CONTROLLER_PLUG.match(line)
            if not plug:
                continue
            ref = plug.group("ref")
            actions = tuple(_last(a) for a in
                            (plug.group("actions") or "").split(",") if a.strip())
            for action in (actions or ("*",)):
                plugs[action] = plugs.get(action, ()) + (ref,)
        if plugs:
            report.controllers[module_name] = plugs
        bodies: dict[str, str] = {}
        for name, _params, body in _elixir_methods(module_body):
            bodies[name] = body
            if _LOGIN_BODY.search(body):
                report.login_actions.add(f"{module_name}.{name}")
            if _AUTH_BODY.search(body) and _AUTH_READ.search(body):
                report.auth_plugs.add(name)
        if bodies:
            report.actions[module_name] = bodies
        # A module plug (``call/2``) that halts on a missing session.
        if _AUTH_BODY.search(module_body) and _AUTH_READ.search(module_body) \
                and "call(" in module_body:
            report.auth_plugs.add(module_name)
    if not report.routes:
        report.notes.append("no Phoenix route was found (no router file with a "
                            "get/post/put/patch/delete line)")
    if not report.auth_plugs:
        report.notes.append("no auth plug was recognised (a plug that halts or "
                            "redirects while reading the session)")
    return report


@dataclass(frozen=True)
class _PhoenixOp:
    name: str
    resource: str
    guarded: bool
    login: bool = False


def _authorized(state: dict[str, Any]) -> bool:
    for writes in state["writes_by"].values():
        for actor, wrote in writes.items():
            if wrote and not state["authed"].get(actor, False):
                return False
    return True


class PhoenixTarget(PureState):
    """An executable model of a Phoenix app's request authorization."""

    name = "phoenix-request-authorization"

    def __init__(self, name: str, ops: tuple[_PhoenixOp, ...],
                 resources: tuple[str, ...], notes: tuple[str, ...] = ()) -> None:
        self.name = name
        self._ops = {op.name: op for op in ops}
        self._order = tuple(op.name for op in ops)
        self._resources = resources
        self.source_path = ""
        self.notes = list(notes)

    def reset(self) -> dict[str, Any]:
        return {"authed": {a: False for a in ACCOUNTS},
                "writes_by": {r: {a: False for a in ACCOUNTS}
                              for r in self._resources}}

    def ops(self) -> list[OpSpec]:
        return [OpSpec(name, list(ACCOUNTS), {},
                       description=f"{self.name}.{name}")
                for name in self._order]

    def param_order(self, op_name: str) -> tuple[str, ...]:
        return ()

    def used_params(self, op_name: str) -> frozenset[str]:
        return frozenset()

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec(
            "request-authorization",
            "no unauthenticated actor reaches a mutating action",
            _authorized)]

    def snapshot(self, state: Any) -> dict[str, Any]:
        return {"authed": dict(state["authed"]),
                "writes_by": {r: dict(v) for r, v in state["writes_by"].items()}}

    def step(self, state: Any, op_name: str, actor: str,
             params: dict[str, Any]) -> None:
        op = self._ops.get(op_name)
        if op is None:
            return
        if op.login:
            state["authed"][actor] = True
            return
        if op.guarded and not state["authed"].get(actor):
            return  # the plug halts: no effect, no state change
        state["writes_by"][op.resource][actor] = True


def synthesize_phoenix(root: str | Path) -> tuple[Optional[PhoenixTarget],
                                                  PhoenixReport]:
    """Derive the request-authorization target, or ``None`` with the report."""
    report = scan_phoenix(root)
    if not report.routes:
        return None, report
    mutating = report.mutating()
    if not mutating:
        report.notes.append("no mutating route was found (create/update/delete "
                            "or a body that writes)")
        return None, report
    login = bool(report.login_actions)
    resources = tuple(sorted({_last(route.controller) for route in mutating}))
    ops: list[_PhoenixOp] = []
    if login:
        ops.append(_PhoenixOp("login", "", guarded=False, login=True))
    else:
        report.notes.append(
            "no login action was found: the guarded actions cannot be reached "
            "in this model, so a clean search over them is not a proof")
    for route in mutating:
        ops.append(_PhoenixOp(f"{_last(route.controller)}.{route.action}",
                              _last(route.controller), report.guarded(route)))
    unguarded = [op.name for op in ops if not op.guarded and not op.login]
    if unguarded:
        report.notes.append(
            "unguarded mutating action(s): " + ", ".join(sorted(unguarded)))
    return PhoenixTarget(f"phoenix:{Path(root).name}", tuple(ops), resources,
                         tuple(report.notes)), report
