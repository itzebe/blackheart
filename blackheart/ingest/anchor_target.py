"""An executable model of an Anchor program's account authorization.

The model answers one question: can an unprivileged caller write an account the
program did not bind to the signer? An Anchor ``#[derive(Accounts)]`` field is
authorized when it is ``Signer``, ``has_one``, ``owner`` or ``constraint``-bound;
a bare ``mut`` field is writable by anyone. The target certifies that shape.

It does **not** model the handler's lamport arithmetic -- that is ``UNMODELLED``
and named, never guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

from ..invariants.engine import InvariantSpec, OpSpec, PureState

_BOUND = ("Signer", "has_one", "owner", "constraint")
_CPI = re.compile(r"\binvoke(_signed)?\s*\(")
_CPI_CHECK = re.compile(
    r"\.key\(\)\s*[!=]=|program_id\s*\(\)\s*[!=]=|address\s*=|require_keys_eq!")


@dataclass(frozen=True)
class AnchorOp:
    """One instruction: its name, each ``mut`` field with its binding state, and
    whether it makes a CPI without a program-id check."""

    name: str
    mut_fields: tuple[tuple[str, bool], ...]
    cpi_unchecked: bool = False


def _is_bound(field: Any) -> bool:
    if "Signer" in getattr(field, "type", "") or "Signer" in getattr(field, "attrs", ""):
        return True
    # `#[account(mut, signer)]` is the lowercase form of `Signer<'info>`: the
    # account itself must sign, which is the same authorization (Squads V3's
    # `MsAuth` uses it for the multisig PDA).
    if re.search(r"\bsigner\b", getattr(field, "attrs", "")):
        return True
    return any(word in getattr(field, "attrs", "") for word in _BOUND)


def _helper_index(modules: Any) -> tuple[dict[str, list[str]], dict[str, str],
                                        dict[str, dict[str, str]]]:
    by_name: dict[str, list[str]] = {}
    by_qual: dict[str, str] = {}
    by_impl: dict[str, dict[str, str]] = {}
    for module in modules:
        for f in getattr(module, "functions", ()):
            by_name.setdefault(f.name, []).append(f.body)
            enclosing = getattr(f, "enclosing_mod", "")
            if enclosing:
                by_qual[f"{enclosing}::{f.name}"] = f.body
            impl = getattr(f, "enclosing_impl", "")
            if impl:
                by_impl.setdefault(impl, {})[f.name] = f.body
    return by_name, by_qual, by_impl


def _parse_use(raw: str) -> list[tuple[str, str]]:
    """Expand one ``use`` statement into ``(local_name, qualified_path)`` pairs."""
    text = raw.strip()
    if "{" in text:
        prefix = text[:text.index("{")].rstrip(":")
        inner = text[text.index("{") + 1:text.rindex("}")]
        out: list[tuple[str, str]] = []
        for part in inner.split(","):
            part = part.strip()
            if not part:
                continue
            if " as " in part:
                name, alias = part.rsplit(" as ", 1)
                out.append((alias.strip(), f"{prefix}::{name.strip()}"))
            else:
                out.append((part, f"{prefix}::{part}"))
        return out
    if " as " in text:
        base, alias = text.rsplit(" as ", 1)
        return [(alias.strip(), base.strip())]
    return [(text.split("::")[-1], text)]


def _file_imports(module: Any) -> dict[str, str]:
    """Local name -> imported path; a name two ``use``s disagree on is dropped."""
    out: dict[str, str] = {}
    for raw in getattr(module, "uses", ()):
        for name, target in _parse_use(raw):
            if name in out and out[name] != target:
                out.pop(name, None)  # ambiguous: never guess
            else:
                out[name] = target
    return out


def _resolve(call: str, by_name: dict[str, list[str]],
             by_qual: dict[str, str], imports: dict[str, str],
             impl_scope: str = "", by_impl: Optional[dict[str, dict[str, str]]] = None,
             is_self: bool = False) -> Optional[str]:
    """Resolve a call (``fn`` or ``path::fn``) to its body; ambiguous is ``None``.

    ``self.method()`` resolves inside the caller's own ``impl`` block, so a
    method name shared by several impls is no longer ambiguous there.
    """
    if is_self and by_impl is not None:
        body = by_impl.get(impl_scope, {}).get(call)
        if body is not None:
            return body
    parts = call.lstrip(":").split("::")
    if parts and parts[0] in imports:
        parts = imports[parts[0]].split("::") + parts[1:]
    for k in (len(parts), 2):
        if 2 <= k <= len(parts):
            body = by_qual.get("::".join(parts[-k:]))
            if body is not None:
                return body
    if len(parts) == 1:
        bodies = by_name.get(parts[0], [])
        return bodies[0] if len(bodies) == 1 else None
    return None


def _cpi_unchecked(fn: Any, modules: Any) -> bool:
    """True when the instruction reaches an ``invoke`` with no program-id check
    anywhere in the call graph it can reach across every module. A qualified
    call (``helpers::check``) is resolved by its path; an ambiguous bare name is
    unchecked, never assumed checked."""
    body = getattr(fn, "body", "")
    if not _CPI.search(body):
        return False
    by_name, by_qual, by_impl = _helper_index(modules)
    imports: dict[str, str] = {}
    for module in modules:
        if fn in getattr(module, "functions", ()):
            imports = _file_imports(module)
            break
    seen: set[str] = set()
    stack: list[tuple[str, str, str]] = [
        (fn.name, body, getattr(fn, "enclosing_impl", ""))]
    while stack:
        name, text, impl = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        if _CPI_CHECK.search(text):
            return False
        for receiver, called in re.findall(r"(?:(\w+)\.)?([\w:]+)(?=\s*\()", text):
            called = called.lstrip(":")
            if called in seen:
                continue
            resolved = _resolve(called, by_name, by_qual, imports,
                                impl_scope=impl, by_impl=by_impl,
                                is_self=(receiver == "self"))
            if resolved is not None:
                stack.append((called, resolved, impl if receiver == "self" else ""))
    return True


class SolanaTarget(PureState):
    """An executable reference model of an Anchor program's account writes.

    ``declared`` and ``skipped`` are the denominator: every instruction the tree
    declares, and the ones whose ``#[derive(Accounts)]`` struct could not be
    resolved. A target built from a subset must never read as complete, so the
    coverage ledger is carried on the target itself.
    """

    name = "anchor-program"

    def __init__(self, ops: tuple[AnchorOp, ...],
                 declared: tuple[str, ...] = (),
                 skipped: tuple[tuple[str, str], ...] = ()) -> None:
        self._ops = {op.name: op for op in ops}
        self._declared = declared or tuple(op.name for op in ops)
        self._skipped = skipped
        self.name = "anchor:" + (ops[0].name.split(".", 1)[0] if ops else "program")

    @property
    def declared_instructions(self) -> tuple[str, ...]:
        return self._declared

    @property
    def skipped_instructions(self) -> tuple[tuple[str, str], ...]:
        return self._skipped

    @property
    def model_coverage(self) -> dict:
        """Every declared instruction, with the unresolved ones as named gaps."""
        contract = self.name
        functions = []
        for name in self._declared:
            functions.append({
                "contract": contract, "name": name, "signature": name,
                "path": "", "line": 0, "visibility": "external",
                "reachable": True, "status": "MODELLED",
                "reason": "declared operation of an Anchor accounts struct",
                "modelled_statements": 0,
            })
        for name, reason in self._skipped:
            functions.append({
                "contract": contract, "name": name, "signature": name,
                "path": "", "line": 0, "visibility": "external",
                "reachable": True, "status": "UNMODELLED", "reason": reason,
                "modelled_statements": 0,
            })
        return {
            "contracts": [contract],
            "functions": functions,
            "notes": (f"anchor target: {len(self._declared)} of "
                      f"{len(self._declared) + len(self._skipped)} declared "
                      f"operation(s) modelled",),
            "available": True,
        }

    def reset(self) -> dict[str, Any]:
        return {"written": {}, "owner": {}, "signer": "", "cpi_unchecked": False}

    def ops(self) -> list[OpSpec]:
        return [OpSpec(name, ["attacker", "victim"], {}, description="instruction")
                for name in self._ops]

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec("authorization", "no unbound writable account", _authorized),
            InvariantSpec("cpi-program-id", "no unchecked CPI program id", _cpi_checked),
        ]

    def step(self, state: dict[str, Any], op_name: str, actor: str,
             params: dict[str, Any]) -> None:
        op = self._ops.get(op_name)
        if op is None:
            return
        state["signer"] = actor
        state["cpi_unchecked"] = op.cpi_unchecked
        for field, bound in op.mut_fields:
            state["written"][field] = actor
            state["owner"][field] = actor if bound else "victim"

    def snapshot(self, state: dict[str, Any]) -> dict[str, Any]:
        return {"written": dict(state["written"]), "owner": dict(state["owner"])}


def _authorized(state: Any) -> bool:
    """Every written field is owned by the actor who wrote it."""
    return all(state["owner"].get(field) == actor
               for field, actor in state["written"].items())


def _cpi_checked(state: Any) -> bool:
    """No instruction makes a CPI without a program-id check."""
    return not state["cpi_unchecked"]


def _bare_type(name: str) -> str:
    """``<'info> VaultTransactionCreate<'info>@1451`` -> ``VaultTransactionCreate``."""
    text = str(name).split("@", 1)[0].strip()
    while text.startswith("<"):
        depth = 0
        for index, char in enumerate(text):
            if char == "<":
                depth += 1
            elif char == ">":
                depth -= 1
                if depth == 0:
                    text = text[index + 1:].strip()
                    break
        else:
            return ""
    return text.split("<", 1)[0].strip()


def _accounts_registry(modules: list[Any]) -> dict[str, Any]:
    """Every ``#[derive(Accounts)]`` struct in the tree, by name.

    Anchor programs commonly declare the struct in the instruction's own module
    and the ``#[program]`` entry in ``lib.rs``; resolving only within one module
    silently dropped every handler that used ``Context<Self>`` or an imported
    struct.
    """
    registry: dict[str, Any] = {}
    for module in modules:
        for accounts in getattr(module, "accounts", ()) or ():
            name = getattr(accounts, "name", "")
            if name:
                registry.setdefault(name, accounts)
    return registry


def build_solana_target(report: Any) -> Optional[SolanaTarget]:
    """Build a :class:`SolanaTarget` from an Anchor ``RustSurfaceReport``.

    Every instruction the tree declares is accounted for. ``Self`` resolves to
    the enclosing ``impl`` type, a struct declared in another module resolves
    through the tree-wide registry, and an instruction whose struct cannot be
    resolved is carried as a named gap rather than silently dropped.
    """
    modules = list(getattr(report, "modules", ()))
    registry = _accounts_registry(modules)
    candidates: list[tuple[bool, str, str, Any, Any]] = []
    skipped: list[tuple[str, str]] = []
    for module in modules:
        if not getattr(module, "anchor", False):
            continue
        for fn in getattr(module, "functions", ()):
            struct_name = getattr(fn, "accounts_struct", "")
            if not struct_name:
                continue
            label = f"{module.name}.{fn.name}"
            if struct_name == "Self":
                struct_name = _bare_type(getattr(fn, "enclosing_impl", ""))
                if not struct_name:
                    own = list(getattr(module, "accounts", ()) or ())
                    if len(own) == 1:
                        struct_name = _bare_type(getattr(own[0], "name", ""))
            else:
                struct_name = _bare_type(struct_name)
            if not struct_name:
                skipped.append((label, "the accounts struct could not be "
                                       "resolved from `Self`"))
                continue
            accounts = module.accounts_for(struct_name)
            if accounts is None:
                accounts = registry.get(struct_name)
            if accounts is None:
                skipped.append((label, f"the accounts struct `{struct_name}` "
                                       f"was not resolved in this tree"))
                continue
            # The handler (a free function in the instruction's module) is the
            # body; the `lib.rs` wrapper only forwards to it.
            candidates.append((module.name == "lib", module.name, fn.name, fn,
                               accounts))

    ops: list[AnchorOp] = []
    declared: list[str] = []
    seen: set[tuple[str, str]] = set()
    for _is_lib, module_name, fn_name, fn, accounts in sorted(
            candidates, key=lambda c: (c[0], c[1], c[2])):
        key = (fn_name, getattr(accounts, "name", ""))
        if key in seen:
            continue
        seen.add(key)
        declared.append(f"{module_name}.{fn_name}")
        mut_fields = tuple(
            (field.name, _is_bound(field))
            for field in accounts.fields
            if "mut" in getattr(field, "attrs", "")
        )
        cpi = _cpi_unchecked(fn, modules)
        if mut_fields or cpi:
            ops.append(AnchorOp(f"{module_name}.{fn_name}", mut_fields,
                                cpi_unchecked=cpi))
    if not ops:
        return None
    return SolanaTarget(tuple(ops), declared=tuple(declared),
                        skipped=tuple(skipped))
