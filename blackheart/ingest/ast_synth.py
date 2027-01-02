"""Lower a solc AST into the same ``OpModel`` the lexer synthesiser builds.

The lexer splits a function body by brace matching and re-parses each simple
statement with a regex. The AST already knows the statement structure exactly,
so this front-end walks it -- blocks, if/else, literal-bound loops, unchecked
blocks -- and hands each simple statement's exact source slice to the same
``_parse_simple``. Expressions, invariants, the target and the certifier are the
existing ones; there is no second model.

A construct the walk cannot lower is recorded in ``OpModel.unmodelled`` and the
operation is marked unmodelled. Inline assembly, unbounded loops, try/catch and
loop-variable-dependent bounds are named, never silently treated as a no-op.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable, Optional

from .ast_surface import _signature, _slice, _source_for, _src
from .solidity import ContractSurface, FunctionSurface, strip_noise
from .synthesize import (
    MAX_UNROLL,
    InvariantSpec,
    OpModel,
    SynthesisReport,
    SynthesizedTarget,
    _audit_refs,
    _authorization_invariants,
    _cap_invariant,
    _conservation_invariants,
    _namespaced_ledger_conservation,
    _owner_var,
    _opaque_condition,
    _param_name,
    _parse_simple,
    _no_wrap_invariant,
    _resolve_inheritance,
    _return_expressions,
    _seed_declared_state,
    _stale_rate_spec,
    _share_issuance_spec,
    _vault_accounting_spec,
    _unique_binding_spec,
    _role_authorization_spec,
    _state_shape,
    _derive_wrap,
    interpret,
    parse_expression,
)


def _texts(sources: dict[str, str] | Iterable[str] | None) -> list[str]:
    if sources is None:
        return []
    if isinstance(sources, dict):
        return [sources[k] for k in sorted(sources)]
    return [str(s) for s in sources]


def _text_for(path: str, files: dict[str, str]) -> str:
    if path in files:
        return files[path]
    wanted = Path(path).name
    for key, text in files.items():
        if Path(key).name == wanted or key.endswith(path) or path.endswith(key):
            return text
    return ""


def _code(text: str, src) -> str:
    """Slice the source at solc's byte ``src`` and blank comments/literals.

    ``strip_noise`` preserves *character* length, so blanking a multi-byte
    character (an em dash in a comment) shortens the UTF-8 byte length and every
    later solc ``src`` byte offset lands short. Slice the original text first,
    then blank the one statement, and the byte offset stays exact.
    """
    return strip_noise(_slice(text, src))


def _stmt_text(text: str, node: dict) -> str:
    return _code(text, node.get("src")).strip().rstrip(";").strip()


def _index_nodes(ast: Any, texts: list[str], *,
                 text: Optional[str] = None) -> dict[tuple[str, str], tuple[dict, str]]:
    """Map ``(contract, signature)`` to its AST node and source text.

    ``text`` is the unit's own file. A unit AST's ``src`` offsets are relative to
    *that* file, and its ``src`` index is a position in the compilation's global
    source list -- so resolving the text by index against a caller's list hands a
    unit another file's text whenever the two orders differ, and every statement
    slice comes back empty.
    """
    if not isinstance(ast, dict):
        return {}
    if "AST" in ast and isinstance(ast["AST"], dict):
        ast = ast["AST"]
    index: dict[tuple[str, str], tuple[dict, str]] = {}
    for node in ast.get("nodes") or []:
        if not isinstance(node, dict) or node.get("nodeType") != "ContractDefinition":
            continue
        name = str(node.get("name") or "")
        for child in node.get("nodes") or []:
            if not isinstance(child, dict) or child.get("nodeType") != "FunctionDefinition":
                continue
            kind = str(child.get("kind") or "function")
            if kind == "constructor" or child.get("isConstructor"):
                continue
            params = (child.get("parameters") or {}).get("parameters") or []
            # An unnamed pre-0.6 fallback is kind ``function`` with no name; the
            # surface names it ``fallback``, so the index must too.
            node_name = str(child.get("name") or
                            ("fallback" if kind == "function" else kind))
            sig = _signature(node_name, params)
            source = text if text is not None else _source_for(
                texts, _src(child.get("src"))[2])
            index[(name, sig)] = (child, source)
    return index


def _walk(node: Any, condition: tuple | None, allow_guard: bool,
          allow_locals: bool, guards: list[tuple], guard_text: list[str],
          effects: list, calls: list, ordered: list, unmodelled: list[str],
          opaques: dict[str, tuple], text: str,
          wrapping: Optional[bool] = None,
          local_types: Optional[dict[str, str]] = None,
          events: frozenset[str] = frozenset(),
          extra: Optional[dict] = None) -> bool:
    """Lower one AST statement; return whether it can move state."""
    if not isinstance(node, dict):
        return False
    kind = node.get("nodeType")
    if kind in ("Block", "UncheckedBlock"):
        wrote = False
        block_wrapping = wrapping or kind == "UncheckedBlock"
        for stmt in node.get("statements") or []:
            if _walk(stmt, condition, allow_guard and not wrote, allow_locals,
                     guards, guard_text, effects, calls, ordered, unmodelled,
                     opaques, text, wrapping=block_wrapping,
                     local_types=local_types, events=events, extra=extra):
                wrote = True
        return wrote
    if kind == "ExpressionStatement":
        callee = (node.get("expression") or {}).get("expression") or {}
        # solc before 0.4.21 emits an event as a bare call, with no
        # EmitStatement node. A declared event is a log, never a state change.
        if (callee.get("nodeType") == "Identifier"
                and str(callee.get("name")) in events):
            return False
    if kind in ("ExpressionStatement", "VariableDeclarationStatement"):
        stmt = _stmt_text(text, node)
        if not stmt:
            return False
        return _parse_simple(stmt, condition, guards, guard_text, effects, calls,
                             ordered, unmodelled, allow_guard=allow_guard,
                             allow_locals=allow_locals, wrapping=wrapping,
                             local_types=local_types, **(extra or {}))
    if kind == "IfStatement":
        cond_node = node.get("condition") or {}
        cond_text = _code(text, cond_node.get("src")).strip()
        true_body = node.get("trueBody")
        false_body = node.get("falseBody")
        # ``if (c) revert();`` is a guard, exactly as the lexer treats it.
        if (false_body is None and isinstance(true_body, dict)
                and true_body.get("nodeType") == "ExpressionStatement"):
            body_text = _stmt_text(text, true_body)
            if re.match(r"revert\b", body_text):
                return _parse_simple(
                    f"if ({cond_text}) {body_text}", condition, guards, guard_text,
                    effects, calls, ordered, unmodelled,
                    allow_guard=allow_guard, allow_locals=allow_locals,
                    wrapping=wrapping, local_types=local_types, **(extra or {}))
        try:
            cond = parse_expression(cond_text)
        except ValueError:
            unmodelled.append(f"if ({cond_text})")
            return False
        cond = _opaque_condition(cond, opaques)
        combined = cond if condition is None else ("bin", "&&", condition, cond)
        wrote = _walk(true_body, combined, False, allow_locals, guards, guard_text,
                      effects, calls, ordered, unmodelled, opaques, text,
                      wrapping=wrapping, local_types=local_types, events=events, extra=extra)
        if false_body is not None:
            wrote = _walk(false_body, ("not", combined), False, allow_locals,
                          guards, guard_text, effects, calls, ordered, unmodelled,
                          opaques, text, wrapping=wrapping,
                          local_types=local_types, events=events, extra=extra) or wrote
        return wrote
    if kind == "ForStatement":
        return _walk_for(node, condition, allow_guard, allow_locals, guards,
                         guard_text, effects, calls, ordered, unmodelled, opaques,
                         text, wrapping=wrapping, local_types=local_types,
                         events=events)
    if kind == "WhileStatement":
        unmodelled.append("while loop (unbounded)")
        return False
    if kind in ("Return", "ReturnStatement"):
        # solc emits ``Return``; ``ReturnStatement`` is the spelling older tests
        # and other front-ends use. Both are the same statement.
        stmt = _stmt_text(text, node) or "return"
        return _parse_simple(stmt, condition, guards, guard_text, effects, calls,
                             ordered, unmodelled, allow_guard=allow_guard,
                             allow_locals=allow_locals, wrapping=wrapping,
                             local_types=local_types, **(extra or {}))
    if kind in ("ThrowStatement", "RevertStatement"):
        # ``revert("x")`` and a custom ``revert Error()`` are both a guard
        # failure, exactly as ``throw`` was; the error payload never moves state.
        return _parse_simple("revert()", condition, guards, guard_text, effects,
                             calls, ordered, unmodelled, allow_guard=allow_guard,
                             allow_locals=allow_locals, wrapping=wrapping,
                             local_types=local_types, **(extra or {}))
    if kind == "EmitStatement":
        return False
    if kind == "InlineAssembly":
        unmodelled.append("inline assembly")
        return False
    if kind == "TryStatement":
        return _walk_try(node, condition, allow_guard, allow_locals, guards,
                         guard_text, effects, calls, ordered, unmodelled, opaques,
                         text, wrapping=wrapping, local_types=local_types,
                         events=events)
    if kind in ("PlaceholderStatement", "Break", "Continue"):
        return False
    unmodelled.append(str(kind or "unknown statement"))
    return False


def _walk_for(node: dict, condition: tuple | None, allow_guard: bool,
              allow_locals: bool, guards: list[tuple], guard_text: list[str],
              effects: list, calls: list, ordered: list, unmodelled: list[str],
              opaques: dict[str, tuple], text: str,
              wrapping: Optional[bool] = None,
              local_types: Optional[dict[str, str]] = None,
              events: frozenset[str] = frozenset(),
              extra: Optional[dict] = None) -> bool:
    """Unroll a literal-bound, index-free ``for`` loop exactly as written."""
    cond_node = node.get("condition")
    if not isinstance(cond_node, dict) or cond_node.get("nodeType") != "BinaryOperation":
        unmodelled.append("for loop with a non-literal bound")
        return False
    operator = cond_node.get("operator")
    left = cond_node.get("left") or {}
    right = cond_node.get("right") or {}
    if operator not in ("<", "<=") or left.get("nodeType") != "Identifier" \
            or right.get("nodeType") != "Literal":
        unmodelled.append("for loop with a non-literal bound")
        return False
    variable = str(left.get("name") or "")
    try:
        bound = int(str(right.get("value") or "0"))
    except ValueError:
        unmodelled.append("for loop with a non-literal bound")
        return False
    if operator == "<=":
        bound += 1
    if bound < 0 or bound > MAX_UNROLL:
        unmodelled.append("for loop bound outside the unroll cap")
        return False
    body = node.get("body")
    body_text = _code(text, body.get("src")) if isinstance(body, dict) else ""
    if re.search(rf"\b{re.escape(variable)}\b", body_text):
        unmodelled.append("for loop body reads its index")
        return False
    statements: list[Any] = []
    if isinstance(body, dict) and body.get("nodeType") == "Block":
        found = body.get("statements")
        statements = found if isinstance(found, list) else []
    else:
        statements = [body]
    # A break/continue nested inside an if is control flow this unroll cannot
    # follow; refuse it rather than silently continuing past it. A top-level
    # break/continue is handled below and is sound.
    for stmt in statements:
        kind = stmt.get("nodeType") if isinstance(stmt, dict) else None
        if kind in ("Break", "Continue"):
            continue
        if re.search(r"\b(break|continue)\b", _code(text, stmt.get("src"))):
            unmodelled.append("for loop contains a nested break/continue")
            return False
    wrote = False
    for iteration in range(bound):
        for stmt in statements:
            kind = stmt.get("nodeType") if isinstance(stmt, dict) else None
            if kind == "Break":
                return wrote
            if kind == "Continue":
                break
            if _walk(stmt, condition, allow_guard and iteration == 0 and not wrote,
                     allow_locals, guards, guard_text, effects, calls, ordered,
                     unmodelled, opaques, text, wrapping=wrapping,
                     local_types=local_types, events=events, extra=extra):
                wrote = True
    return wrote


def _walk_try(node: dict, condition: tuple | None, allow_guard: bool,
              allow_locals: bool, guards: list[tuple], guard_text: list[str],
              effects: list, calls: list, ordered: list, unmodelled: list[str],
              opaques: dict[str, tuple], text: str,
              wrapping: Optional[bool] = None,
              local_types: Optional[dict[str, str]] = None,
              events: frozenset[str] = frozenset(),
              extra: Optional[dict] = None) -> bool:
    """Lower ``try call { ok } catch { fail }`` as a branch on the call outcome.

    The call's success is a bounded input: the try body runs under ``outcome == 1``
    and every catch body under ``outcome == 0``. Both are explored, so a violation
    reachable only through one branch is still found; this is an over-approximation
    recorded in ``opaques``, never a proof. The ``returns (...)`` form binds the
    call's values to names the model cannot produce, so it is named, not guessed.
    """
    call = node.get("externalCall") or {}
    clauses = node.get("clauses") or []
    if not clauses:
        unmodelled.append("try without clauses")
        return False
    header = _code(text, node.get("src")).split("{", 1)[0]
    if re.search(r"\breturns\s*\(", header):
        unmodelled.append("try/catch with a returns clause")
        return False
    call_text = _code(text, call.get("src")).strip().rstrip(";").strip()
    wrote = _parse_simple(call_text, condition, guards, guard_text, effects, calls,
                          ordered, unmodelled, allow_guard=False,
                          allow_locals=allow_locals, wrapping=wrapping,
                          local_types=local_types, **(extra or {}))
    key = "__opaque_try_"
    while key in opaques:
        key += "_"
    opaques[key] = (0, 1)
    success = ("bin", "==", ("opaque", key), ("num", 1))
    combined = success if condition is None else ("bin", "&&", condition, success)
    for index, clause in enumerate(clauses):
        block = clause.get("block")
        branch = combined if index == 0 else ("not", combined)
        wrote = _walk(block, branch, False, allow_locals, guards, guard_text,
                      effects, calls, ordered, unmodelled, opaques, text,
                      wrapping=wrapping, local_types=local_types,
                      events=events) or wrote
    return wrote


def interpret_ast(func: FunctionSurface, fn_node: dict, text: str,
                  owner_var: str, *,
                  state_names: Optional[frozenset] = None,
                  internal_names: frozenset = frozenset(),
                  bare_call_names: Optional[frozenset] = None,
                  events: frozenset[str] = frozenset(),
                  structs: Optional[dict] = None) -> OpModel:
    """Interpret one function from its AST node into the shared ``OpModel``."""
    guards: list[tuple] = []
    guard_text: list[str] = []
    effects: list = []
    calls: list = []
    ordered: list = []
    unmodelled: list[str] = []
    opaques: dict[str, tuple] = {}
    local_types: dict[str, str] = {}
    #: ``T storage x = _getStorage()`` names a namespace the later statements
    #: read through. The lexer path has always carried this table; without it a
    #: storage pointer fell through to the value-local branch (a wrong model) or
    #: crashed the alias branch outright on every ERC-7201 contract.
    aliases: dict[str, str] = {}

    for mod in func.modifiers:
        if mod.startswith("only"):
            guards.append(("bin", "==", ("sender",), ("id", owner_var)))
            guard_text.append(f"{mod} -> msg.sender == {owner_var}")

    body = fn_node.get("body")
    if isinstance(body, dict):
        _walk(body, None, True, not func.state_changing, guards, guard_text,
              effects, calls, ordered, unmodelled, opaques, text,
              local_types=local_types, events=events,
              extra={"state_names": state_names,
                     "internal_names": internal_names,
                     "bare_call_names": bare_call_names,
                     "structs": structs,
                     "aliases": aliases})
    else:
        # No statement nodes: the AST cannot lower the body, and the caller must
        # know. Falling back to the lexer here would hide that fact.
        unmodelled.append("function body has no statement nodes")

    if state_names is not None and not unmodelled:
        # The lexer path fails closed on an identifier it cannot resolve; the AST
        # path must run the same audit, or a modelled operation could read an
        # enum member or a file-level constant as if it were a local.
        assigned = {effect.target for effect in effects if effect.target}
        assigned.update(effect.target.split(".")[0]
                        for effect in effects if effect.target)
        assigned.update(call.assign_to for call in calls if call.assign_to)
        for call in calls:
            assigned.update(target for target in call.assign_targets if target)
        scope = frozenset(
            [*(_param_name(p) for p in func.params),
             *(_param_name(r) for r in func.returns),
             *local_types, *state_names, *internal_names,
             *assigned, *(bare_call_names or ())])
        problems = _audit_refs((effects, guards, calls), scope)
        if problems:
            unmodelled.extend(problems)

    return_exprs, return_text = _return_expressions(strip_noise(func.body))
    return OpModel(
        name=func.name,
        params=tuple(_param_name(p) for p in func.params),
        param_decls=tuple(func.params),
        guard_text=tuple(guard_text),
        guards=tuple(guards),
        effects=tuple(effects),
        calls=tuple(calls),
        ordered=tuple(ordered),
        return_expr=return_exprs[0] if return_exprs else None,
        return_exprs=return_exprs,
        return_names=tuple(_param_name(v) for v in func.returns),
        return_text=return_text,
        non_reentrant=any(mod == "nonReentrant" for mod in func.modifiers),
        modelled=not unmodelled,
        unmodelled=tuple(unmodelled),
        opaques=tuple(opaques),
        opaque_domains=tuple(opaques.items()),
    )


def _pick(surfaces: tuple[ContractSurface, ...], name: str) -> ContractSurface:
    if name:
        for contract in surfaces:
            if contract.name == name:
                return contract
        raise ValueError(f"contract {name!r} not found in the AST")
    ranked = sorted(
        surfaces,
        key=lambda c: (-len([f for f in c.functions
                              if f.externally_callable and not f.declaration_only]),
                       c.line))
    return ranked[0]


def synthesize_ast_units(
    units: Iterable[tuple[str, dict]], files: dict[str, str], *,
    contract_name: str = "",
    registry: dict[str, ContractSurface] | None = None,
    solc_version: str = "",
) -> tuple[SynthesizedTarget, SynthesisReport]:
    """Synthesise a target from AST units, using the AST statement structure.

    ``units`` is ``(source_path, ast)``. A unit with a path is sliced against its
    own file; an unnamed unit against ``files``. The surface, inheritance
    resolution, invariants and target are the existing ones; only the statement
    walk is AST-grade.
    """
    from .ast_surface import surfaces_from_ast

    units = list(units)
    surfaces: list[ContractSurface] = []
    index: dict[tuple[str, str], tuple[dict, str]] = {}
    for path, ast in units:
        if path:
            # One unit AST is one file: slice it against its own text. Resolving
            # by the ``src`` index against a positional list gave a unit another
            # file's text whenever solc's source order differed from the
            # caller's, and every statement of that unit was unmodelled.
            unit_text = _text_for(path, files)
            unit_key = str(ast.get("absolutePath") or path)
            surfaces.extend(surfaces_from_ast(
                ast, {unit_key: unit_text}, paths=[path]))
            index.update(_index_nodes(ast, [unit_text], text=unit_text))
            continue
        texts = list(files.values())
        surfaces.extend(surfaces_from_ast(ast, texts))
        index.update(_index_nodes(ast, texts))
    if not surfaces:
        raise ValueError("the AST has no contract definitions")

    contract = _pick(tuple(surfaces), contract_name)
    resolved = _resolve_inheritance(
        contract, registry or {c.name: c for c in surfaces})
    owner_var = _owner_var(resolved)
    mappings, scalars = _state_shape(resolved)
    state_names = frozenset(mappings) | frozenset(scalars)
    internal_names = frozenset(
        f.name for f in resolved.functions
        if not f.externally_callable and not f.declaration_only)
    bare_names = internal_names | frozenset(
        f.name for f in resolved.functions
        if f.externally_callable and not f.declaration_only)

    models: list[OpModel] = []
    declarations: list[str] = []
    fallback: list[str] = []
    for func in resolved.functions:
        if not func.externally_callable:
            continue
        if func.declaration_only:
            declarations.append(func.name)
            continue
        entry = (index.get((func.contract, func.signature))
                 or index.get((resolved.name, func.signature)))
        if entry is None:
            fallback.append(func.name)
            models.append(interpret(func, owner_var,
                                    bare_call_names=bare_names,
                                    events=frozenset(resolved.events)))
            continue
        fn_node, text = entry
        if not isinstance(fn_node.get("body"), dict):
            # The AST carried no statement nodes for this function; the lexer
            # body parser is the only honest option, and the note says so.
            fallback.append(func.name)
            models.append(interpret(func, owner_var,
                                    bare_call_names=bare_names,
                                    events=frozenset(resolved.events)))
            continue
        models.append(interpret_ast(func, fn_node, text, owner_var,
                                    state_names=state_names,
                                    internal_names=internal_names,
                                    events=frozenset(resolved.events),
                                    structs=dict(resolved.structs),
                                    bare_call_names=bare_names))

    wrap = _derive_wrap(resolved, solc_version)
    seeded, unseeded = _seed_declared_state(resolved, scalars)
    invariants = _conservation_invariants({**{s: 0 for s in scalars}}, mappings)
    # A ledger kept inside a struct sits below the state names the pairing above
    # reads (Euler's ``AssetStorage``), so it needs its own derivation -- and the
    # AST front end must derive the same relations the lexer does.
    # ``structs`` arrives as a name -> fields mapping from the lexer path and as
    # a ``(name, fields)`` pair sequence from a resolved surface; both spellings
    # carry the same declarations, and reading only the first crashed outright.
    _declared_structs = getattr(resolved, "structs", None) or {}
    if not isinstance(_declared_structs, dict):
        _declared_structs = {str(n): f for n, f in _declared_structs}
    namespace_fields: dict[str, tuple] = {
        f"__ns_{_name}": tuple(_fields)
        for _name, _fields in _declared_structs.items()}
    namespaced_spec, namespaced_note = _namespaced_ledger_conservation(
        tuple(models), namespace_fields, tuple(scalars), tuple(mappings))
    if namespaced_spec is not None:
        invariants.append(namespaced_spec)
    cap_spec = _cap_invariant(scalars, seeded, models)
    if cap_spec is not None:
        invariants.append(cap_spec)
    invariants.extend(_authorization_invariants(owner_var, scalars))
    stale_spec, stale, stale_note = _stale_rate_spec(
        tuple(models), (), scalars)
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
    binding_spec, binding_note = _unique_binding_spec(
        tuple(models), resolved.state_types)
    if binding_spec is not None:
        invariants.append(binding_spec)
    role_spec, role_note = _role_authorization_spec(
        tuple(models), resolved.state_types, seeded)
    if role_spec is not None:
        invariants.append(role_spec)
    has_unchecked = any(e.wrapping for m in models for e in m.effects)
    if ((wrap or has_unchecked)
            and any(i.inv_id.startswith("conservation:") for i in invariants)):
        invariants.append(InvariantSpec(
            "overflow:no-wrap", "value arithmetic never wraps",
            _no_wrap_invariant, severity_if_broken="high"))
    target = SynthesizedTarget(resolved, tuple(models), tuple(invariants),
                               owner_var, mappings, scalars, wrap=wrap,
                               stale_rate=stale, share_issuance=issuance)
    if seeded:
        target.seed.update(seeded)

    modelled = tuple(m.name for m in models if m.modelled)
    unmodelled = tuple(m.name for m in models if not m.modelled)
    statements = tuple(s for m in models for s in m.unmodelled)
    notes: list[str] = []
    if seeded:
        notes.append(
            f"{len(seeded)} state initialiser(s) seeded from the declaration: "
            + ", ".join(sorted(seeded)))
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
    if binding_note:
        notes.append(binding_note)
    if not invariants:
        notes.append("no conservation invariant derived: the contract has no "
                     "balance-like mapping paired with a supply scalar")
    if declarations:
        notes.append(
            f"{len(declarations)} interface declaration(s) have no body and are not "
            f"modelled: {', '.join(declarations)}")
    if fallback:
        notes.append(
            f"{len(fallback)} function(s) had no AST statement nodes in the supplied "
            f"units and fell back to the lexer body parser: {', '.join(fallback)}")
    if unmodelled:
        notes.append(f"{len(unmodelled)} operation(s) are unmodelled and do not move "
                     "state; their reachability is not explored")
    external_calls = tuple(f"{m.name}->{c.receiver}.{c.op}"
                           for m in models for c in m.calls)
    if external_calls:
        notes.append(f"{len(external_calls)} external call(s) recorded; their effects "
                     "are applied only by a protocol composition, never by a "
                     "single-contract step")
    # A creation's constructor is what the child's deployed state *is*, and the
    # lexer's front end binds it (``_creation_bindings``). Without the same
    # binding here the AST front end -- the CLI default -- modelled a factory's
    # child with an unseeded owner, so a relation that spans the two contracts
    # (`tests/fixtures/factory_vault`) was invisible to it while the lexer
    # reproduced it. One derivation, both fronts.
    from .synthesize import _creation_bindings

    creations = _creation_bindings(resolved, registry or {})
    report = SynthesisReport(
        contract=resolved.name,
        path=resolved.path,
        creations=creations,
        modelled_ops=modelled,
        unmodelled_ops=unmodelled,
        unmodelled_statements=statements,
        invariants=tuple(i.inv_id for i in invariants),
        notes=tuple(notes),
        external_calls=external_calls,
        wrap=wrap,
        pragma=resolved.pragma,
    )
    from .model_coverage import coverage_for_contract

    coverage = coverage_for_contract(resolved, report, target)
    report.model_coverage = coverage.to_dict()
    target.model_coverage = report.model_coverage
    return target, report


__all__ = ["interpret_ast", "synthesize_ast_units"]
