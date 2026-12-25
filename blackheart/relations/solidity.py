"""Replay a broken relation on real Solidity source, or name the field it cannot read.

The JS/TS and Python snapshot harnesses lift a relation from the model to the
real code by seeding the model's declared pre-state, replaying the witness, and
reading the snapshot fields after every step. Solidity has the same rung now:
this module renders a Foundry test that deploys the contract, writes the model's
``reset()`` seed into storage with ``vm.store`` (exactly what the Python harness
does with ``balances[a] = INITIAL``), runs each witness step with ``vm.prank``
under a ``try/catch`` (a reverted step stops the sequence, as in the model), and
writes the relation's fields to a snapshot file the caller parses.

Reading is by the contract's own declarations: a ``public`` state variable is
read through its getter (``target.totalSupply()``, ``target.balances(actor)``),
and a non-public one through ``vm.load`` at its slot, computed only when every
earlier variable is a full-slot scalar or a mapping, because a packing type or a
struct would move the slot and a wrong slot reads a different variable.

The scope is declared and narrow, and anything outside it is ``UNEXECUTABLE``
with the field named -- never a guessed read:

* a single-contract target (a composition needs one harness per contract);
* a zero-argument constructor (arguments would need the deploy plan);
* state expressible as full-slot scalars and (nested) mappings of full-slot
  types (``address``/``uint256``/``int256``/``bytes32``), no packing, no
  structs, no dynamic arrays;
* witness arguments of a scalar type (``address``/``uintN``/``intN``/``bool``);
  a payable step is funded from the model's ``__value__`` input.

``BOUND`` still requires the guarded twin to reject the same sequence, which
:func:`blackheart.relations.execute.execute_relations` checks; this module only
produces the target's snapshots.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

#: Types that occupy exactly one storage slot and read/write as one word.
_FULL_SLOT = {"uint256", "int256", "address", "bytes32", "uint", "int"}

#: Mapping keys this reader can turn into a literal.
_ADDRESS_LIKE = {"address"}
_NUMERIC_LIKE = {"uint256", "int256", "uint", "int"}

_DECL_MODS = ("public", "private", "internal", "constant", "immutable", "override")

#: Top-level ``;`` statements that are not state variables and take no slot.
_NON_STATE = {"using", "event", "error", "type", "function", "modifier",
              "constructor", "receive", "fallback"}


@dataclass(frozen=True)
class SoliditySnapshotRun:
    """The outcome of one Solidity replay: ``SNAPSHOTS`` carries the states."""

    status: str
    detail: str
    observed: dict


@dataclass(frozen=True)
class _Var:
    name: str
    type: str
    public: bool
    constant: bool


def _parse_declaration(decl: str) -> Optional[_Var]:
    """Split one ``;``-terminated declaration into its type, name and modifiers."""
    text = decl.strip()
    if not text:
        return None
    if text.startswith("mapping"):
        open_at = text.find("(")
        if open_at < 0:
            return None
        depth = 0
        end = -1
        for index in range(open_at, len(text)):
            char = text[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    end = index
                    break
        if end < 0:
            return None
        typ, rest = text[: end + 1], text[end + 1:].strip()
    else:
        match = re.match(r"[A-Za-z_]\w*(?:\s*\[[^\]]*\])?", text)
        if match is None:
            return None
        typ, rest = match.group(0), text[match.end():].strip()
    mods: list[str] = []
    while True:
        found = re.match(r"(%s)\b\s*" % "|".join(_DECL_MODS), rest)
        if found is None:
            break
        mods.append(found.group(1))
        rest = rest[found.end():].strip()
    name = re.match(r"[A-Za-z_]\w*", rest)
    if name is None:
        return None
    return _Var(name.group(0), typ.replace(" ", ""), "public" in mods,
                "constant" in mods or "immutable" in mods)


def _declarations(files: dict[str, str], contract: str) -> tuple[list[_Var], str]:
    from ..pocgen import _contract_source, _state_declarations

    text = _contract_source(files, contract)
    if not text:
        return [], f"the source does not declare a contract named {contract!r}"
    out: list[_Var] = []
    for raw in _state_declarations(text, contract):
        head = raw.split(None, 1)[0] if raw.split() else ""
        if head in _NON_STATE:
            continue
        parsed = _parse_declaration(raw)
        if parsed is None:
            return [], f"cannot read the declaration {raw!r}"
        out.append(parsed)
    return out, ""


def _bases(files: dict[str, str], contract: str) -> tuple[str, ...]:
    from ..ingest.solidity import scan_source

    text = "\n".join(files.values())
    for surface in scan_source(text, "source.sol"):
        if surface.name == contract:
            return tuple(getattr(surface, "bases", ()))
    return ()


def _mapping_parts(typ: str) -> Optional[tuple[str, str]]:
    """``mapping(K => V)`` -> ``(K, V)``; ``None`` for a non-mapping type."""
    if not typ.startswith("mapping(") or not typ.endswith(")"):
        return None
    inner = typ[len("mapping("):-1]
    depth = 0
    for index in range(len(inner) - 1):
        char = inner[index]
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        elif inner[index:index + 2] == "=>" and depth == 0:
            return inner[:index].strip(), inner[index + 2:].strip()
    return None


def _simple(typ: str) -> bool:
    if typ in _FULL_SLOT:
        return True
    parts = _mapping_parts(typ)
    if parts is None:
        return False
    key, value = parts
    return key in _FULL_SLOT and _simple(value)


def _slots(decls: list[_Var]) -> tuple[dict[str, int], str]:
    """Slot index per state variable, refusing a shape that would move one."""
    slots: dict[str, int] = {}
    index = 0
    for var in decls:
        if var.constant:
            continue
        if not _simple(var.type):
            return {}, (f"state variable {var.name!r} of type {var.type!r} is not a "
                        "full-slot scalar or mapping; its storage slot is not provable")
        slots[var.name] = index
        index += 1
    return slots, ""


def _addr_expr(name: str) -> str:
    return f'_addr("{name}")'


def _key_literal(key: str, key_type: str, contract: str) -> Optional[str]:
    """A Solidity expression for one mapping key, or ``None`` if unrepresentable."""
    if key == contract:
        return "address(target)" if key_type in _ADDRESS_LIKE else None
    if re.fullmatch(r"\d+", key):
        return key if key_type in _NUMERIC_LIKE else None
    if key_type in _ADDRESS_LIKE:
        return _addr_expr(key)
    if key_type in _NUMERIC_LIKE:
        return key if re.fullmatch(r"-?\d+", key) else None
    return None


def _slot_expr(var: _Var, keys: list[str], slot: int, contract: str) -> Optional[str]:
    """The storage-slot expression for ``var[keys...]`` (one ``keccak`` per key)."""
    expr = f"bytes32(uint256({slot}))"
    typ = var.type
    for key in keys:
        parts = _mapping_parts(typ)
        if parts is None:
            return None
        key_type, typ = parts
        literal = _key_literal(key, key_type, contract)
        if literal is None:
            return None
        expr = f"keccak256(abi.encode({literal}, {expr}))"
    return expr


def _read_expr(var: _Var, keys: list[str], slot: int, contract: str) -> Optional[str]:
    if var.public:
        literals: list[str] = []
        typ = var.type
        for key in keys:
            parts = _mapping_parts(typ)
            if parts is None:
                return None
            key_type, typ = parts
            literal = _key_literal(key, key_type, contract)
            if literal is None:
                return None
            literals.append(literal)
        return f"target.{var.name}({', '.join(literals)})"
    if not keys:
        return f"uint256(vm.load(address(target), bytes32(uint256({slot}))))"
    expr = _slot_expr(var, keys, slot, contract)
    if expr is None:
        return None
    return f"uint256(vm.load(address(target), {expr}))"


def _arg_literal(value: Any, type_name: str, contract: str) -> Optional[str]:
    typ = type_name.replace(" ", "")
    if typ in _ADDRESS_LIKE:
        if isinstance(value, str) and value == contract:
            return "address(target)"
        if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", value):
            return f"address({value})"
        if isinstance(value, str):
            return _addr_expr(value)
        return None
    if typ in _NUMERIC_LIKE or re.fullmatch(r"u?int\d+", typ):
        if isinstance(value, bool):
            return "1" if value else "0"
        if isinstance(value, int):
            return str(value)
        if isinstance(value, str) and re.fullmatch(r"-?\d+", value):
            return value
        return None
    if typ == "bool":
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, int):
            return "true" if value else "false"
        if isinstance(value, str) and value in ("true", "false"):
            return value
    return None


def _functions(files: dict[str, str], contract: str) -> dict[str, Any]:
    from ..ingest.solidity import scan_source

    text = "\n".join(files.values())
    for surface in scan_source(text, "source.sol"):
        if surface.name != contract:
            continue
        out: dict[str, Any] = {}
        for fn in getattr(surface, "functions", ()):
            if getattr(fn, "is_constructor", False):
                out["__constructor__"] = fn
            elif fn.name in out:
                # Two functions with one name: the harness cannot pick the
                # overload from the witness alone, so it must refuse, not guess.
                out[fn.name] = None
            else:
                out[fn.name] = fn
        return out
    return {}


def _params(fn: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for param in getattr(fn, "params", ()):
        parts = str(param).split()
        if len(parts) < 2:
            return []
        # ``uint256[] memory xs`` -> type ``uint256[]``, name ``xs``.
        out.append((parts[-1], parts[0]))
    return out


def render_snapshot_test(files: dict[str, str], contract: str, steps: tuple[dict, ...],
                         fields: tuple[str, ...], reset: dict[str, int],
                         *, import_path: str) -> tuple[Optional[str], str]:
    """Render the Foundry snapshot test, or return ``(None, reason)``."""
    decls, error = _declarations(files, contract)
    if error:
        return None, error
    bases = _bases(files, contract)
    if bases:
        # A base's state variables take the first slots, so a derived variable's
        # slot is not its own index; refusing beats reading the wrong word.
        return None, (f"{contract} inherits from {', '.join(bases)}; inherited state "
                      "moves the storage slots, which this harness does not resolve")
    slots, error = _slots(decls)
    if error:
        return None, error
    by_name = {var.name: var for var in decls}

    constructor = _functions(files, contract).get("__constructor__")
    if constructor is not None and _params(constructor):
        return None, "the constructor takes arguments; deploy planning is not part of this harness"

    # Resolve every relation field to a read expression first, so an unreadable
    # field fails closed before anything is rendered.
    reads: list[tuple[str, str]] = []
    for field in fields:
        parts = field.split(".")
        if not parts or parts[0] != contract:
            return None, f"field {field!r} names a contract other than {contract!r}"
        if len(parts) < 2:
            return None, f"field {field!r} names no state variable"
        var = by_name.get(parts[1])
        if var is None:
            return None, f"field {field!r} names {parts[1]!r}, which {contract} does not declare"
        if var.constant:
            return None, f"field {field!r} is an immutable/constant, which has no storage slot"
        expr = _read_expr(var, parts[2:], slots[var.name], contract)
        if expr is None:
            return None, (f"field {field!r} cannot be read: {var.name} is not public and "
                          "its slot is not provable, or a key type does not match")
        reads.append((field, expr))

    seed_lines: list[str] = []
    for key, value in reset.items():
        parts = key.split(".")
        if not parts or parts[0] != contract:
            continue
        if len(parts) < 2:
            continue
        var = by_name.get(parts[1])
        if var is None:
            return None, f"the reset seeds {key!r}, which {contract} does not declare"
        if var.constant:
            return None, f"the reset seeds {key!r}, an immutable with no storage slot"
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return None, f"the reset value for {key!r} is not a non-negative integer"
        slot_expr = _slot_expr(var, parts[2:], slots[var.name], contract)
        if slot_expr is None:
            return None, f"cannot compute the storage slot of {key!r} to seed it"
        seed_lines.append(
            f"        vm.store(address(target), {slot_expr}, bytes32(uint256({value})));")

    funcs = _functions(files, contract)
    step_blocks: list[str] = []
    for index, step in enumerate(steps):
        action = str(step.get("action", ""))
        name = action.split(".", 1)[1] if "." in action else action
        fn = funcs.get(name)
        if fn is None:
            if name in funcs:
                return None, (f"step {index} calls {name!r}, which is overloaded; the "
                              "harness cannot pick an overload from the witness alone")
            return None, f"step {index} calls {action!r}, which {contract} does not declare"
        params = _params(fn)
        if not params and getattr(fn, "params", None):
            return None, f"step {index} calls {name!r} with a parameter list this reader cannot spell"
        values = step.get("params", {}) or {}
        args: list[str] = []
        for pname, ptype in params:
            if pname not in values:
                return None, f"step {index} omits parameter {pname!r} of {name}"
            literal = _arg_literal(values[pname], ptype, contract)
            if literal is None:
                return None, (f"step {index} passes {values[pname]!r} to {pname!r} of type "
                              f"{ptype!r}, which this harness cannot render")
            args.append(literal)
        actor = _addr_expr(str(step.get("actor", "attacker")))
        value_clause = ""
        deal_line = ""
        if str(getattr(fn, "mutability", "")).lower() == "payable":
            raw_value = values.get("__value__", step.get("value", 0))
            try:
                amount = int(raw_value)
            except (TypeError, ValueError):
                return None, f"step {index} passes a non-integer value to payable {name}"
            value_clause = f"{{value: {amount}}}"
            if amount > 0:
                deal_line = f"            vm.deal({actor}, {amount});\n"
        call = (f"try target.{name}{value_clause}({', '.join(args)}) "
                f"{{ _snap({index + 1}); }} catch {{ failed = true; }}")
        step_blocks.append(
            "        if (!failed) {\n"
            f"{deal_line}"
            f"            vm.prank({actor});\n"
            f"            {call}\n"
            "        }")

    snap_lines = "\n".join(
        f'        out = string.concat(out, _u(index), "|{field}|", _u({expr}), "\\n");'
        for field, expr in reads)

    source = _TEMPLATE.format(
        import_path=import_path,
        contract=contract,
        seed_lines="\n".join(seed_lines),
        snap_lines=snap_lines,
        step_blocks="\n".join(step_blocks),
    )
    return source, ""


_TEMPLATE = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {{{contract}}} from "{import_path}";

interface Vm {{
    function store(address, bytes32, bytes32) external;
    function prank(address) external;
    function deal(address, uint256) external;
    function writeFile(string calldata, string calldata) external;
}}

contract BHRelationSnapshot {{
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    {contract} private target;
    string private out;
    bool private failed;

    function _addr(string memory name) internal pure returns (address) {{
        return address(uint160(uint256(keccak256(abi.encodePacked(name)))));
    }}

    function _u(uint256 value) internal pure returns (string memory) {{
        if (value == 0) {{
            return "0";
        }}
        uint256 temp = value;
        uint256 digits = 0;
        while (temp != 0) {{
            digits++;
            temp /= 10;
        }}
        bytes memory buffer = new bytes(digits);
        while (value != 0) {{
            digits--;
            buffer[digits] = bytes1(uint8(48 + (value % 10)));
            value /= 10;
        }}
        return string(buffer);
    }}

    function _snap(uint256 index) internal {{
{snap_lines}
    }}

    function test_snapshots() public {{
        target = new {contract}();
{seed_lines}
        _snap(0);
{step_blocks}
        vm.writeFile("./snaps.txt", out);
    }}
}}
"""


def run_solidity_snapshot(model: Any, steps: tuple[dict, ...], source: str,
                          fields: tuple[str, ...], *,
                          timeout: int = 120) -> SoliditySnapshotRun:
    """Replay ``steps`` on the real Solidity source and return per-step snapshots."""
    from ..control import load_source_tree
    from ..relations.discover import _flatten

    inner = getattr(model, "target", model)
    targets = getattr(inner, "targets", None)
    if not targets:
        return SoliditySnapshotRun("UNEXECUTABLE",
                                   "the model carries no Solidity contract", {})
    if len(targets) != 1:
        return SoliditySnapshotRun(
            "UNEXECUTABLE",
            f"the target composes {len(targets)} contracts; relation replay is one contract",
            {})
    contract = next(iter(targets))
    root = Path(source)
    if root.is_file():
        files = {root.name: root.read_text(encoding="utf-8")}
    else:
        files = load_source_tree(source)
    if not files:
        return SoliditySnapshotRun("UNAVAILABLE", f"no Solidity source under {source!r}", {})
    import_path = ""
    for path, text in files.items():
        if re.search(r"\bcontract\s+" + re.escape(contract) + r"\b", text):
            rel = str(path).replace("\\", "/").lstrip("/").removeprefix("src/")
            import_path = "../src/" + rel
            break
    if not import_path:
        return SoliditySnapshotRun(
            "UNEXECUTABLE", f"no source file declares {contract!r}", {})

    reset = _flatten(inner.snapshot(inner.reset()))
    # The control is a different contract; the relation's field keys carry the
    # target's name, so re-prefix them with this model's single contract.
    local_fields = tuple(
        contract + "." + field.split(".", 1)[1] if "." in field else contract + "." + field
        for field in fields)
    rendered, error = render_snapshot_test(files, contract, steps, local_fields, reset,
                                           import_path=import_path)
    if rendered is None:
        return SoliditySnapshotRun("UNEXECUTABLE", error, {})

    from ..engines.solidity.base import resolve_tool

    forge = resolve_tool("forge")
    if forge is None:
        return SoliditySnapshotRun(
            "UNAVAILABLE",
            "forge is not installed; install it with `blackheart engines bootstrap`", {})

    project = Path(tempfile.mkdtemp(prefix="blackheart-rel-"))
    try:
        from ..symbolic.poc_runner import write_poc_project

        write_poc_project(rendered, project, filename="Relation.t.sol",
                          sources=files,
                          foundry_extra='fs_permissions = [{ access = "read-write", path = "./" }]\n')
        try:
            proc = subprocess.run(
                [forge.binary, "test", "--match-path", "test/Relation.t.sol"],
                cwd=str(project), capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return SoliditySnapshotRun("INCOMPLETE", f"forge could not run: {exc}", {})
        snaps_path = project / "snaps.txt"
        if not snaps_path.exists():
            output = (proc.stdout or "") + (proc.stderr or "")
            first = next((line.strip() for line in output.splitlines()
                          if line.strip().startswith("Error")), output.strip()[:300])
            return SoliditySnapshotRun(
                "INCOMPLETE",
                f"the harness did not run: {first or 'no snapshot file was written'}", {})
        return _parse_snapshots(snaps_path.read_text(encoding="utf-8"), len(steps))
    finally:
        import shutil

        shutil.rmtree(project, ignore_errors=True)


def _parse_snapshots(text: str, steps: int) -> SoliditySnapshotRun:
    snapshots: list[dict[str, int]] = [{} for _ in range(steps + 1)]
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("|")
        if len(parts) != 3:
            return SoliditySnapshotRun("INCOMPLETE", f"unreadable snapshot line {line!r}", {})
        index, field, value = parts
        try:
            position = int(index)
            number = int(value)
        except ValueError:
            return SoliditySnapshotRun("INCOMPLETE", f"unreadable snapshot line {line!r}", {})
        if 0 <= position < len(snapshots):
            snapshots[position][field] = number
    if not any(snapshots[0]):
        return SoliditySnapshotRun("INCOMPLETE", "the harness wrote no initial snapshot", {})
    # A step that reverted wrote no snapshot; truncate to the states actually seen
    # so the relation is evaluated over the steps that ran, as in the model.
    kept = [snap for snap in snapshots if snap]
    return SoliditySnapshotRun("SNAPSHOTS", "snapshots captured", {"snapshots": kept})
