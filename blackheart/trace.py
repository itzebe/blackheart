"""Offline execution tracer over the local EVM (no RPC).

``blackheart debug tx`` replays a *live* transaction over JSON-RPC and asks the
node for a ``callTracer`` trace. This module is its offline twin: given runtime
bytecode and calldata it runs one message on the local multi-frame
:mod:`blackheart.evmworld` and renders the call tree, every storage write, every
log, the state diff and the value flow.

Why a separate path: a live trace needs a node with ``debug_traceTransaction``
enabled, and a node's ``callTracer`` gives call-level frames, not the storage
writes and the value flow an operator needs to *read* a closed contract. The
local machine records all of it, deterministically, from the bytecode alone --
which is what makes it usable on a decompiled or vendored component with no RPC.

A trace describes what one message did. It is not a finding, and a reverted call
is not evidence of a vulnerability.
"""

from __future__ import annotations

from typing import Any, Optional

from .evmworld import Account, World, execute_message

__all__ = [
    "DISCLAIMER",
    "build_world",
    "trace_message",
    "value_flow",
    "to_dict",
    "render_markdown",
]

DISCLAIMER = (
    "Offline execution trace over the local EVM. It describes what one message "
    "did; it is not a finding, and a reverted call is not evidence of a bug."
)

#: The default address the traced code is deployed at, and the default caller.
DEFAULT_ADDRESS = 0xC0DE
DEFAULT_CALLER = 0xA11CE


def build_world(code: bytes, *, address: int = DEFAULT_ADDRESS,
                balance: int = 0,
                extra: Optional[dict[int, Account]] = None) -> World:
    """A world with ``code`` deployed at ``address`` (plus any extra accounts).

    ``extra`` lets a caller declare the callees the code reaches (a token, a
    pair), because the machine never fetches code it was not given -- a trace
    must be reproducible from its own inputs.
    """
    world = World(dict(extra or {}))
    account = world.account(address)
    account.code = bytes(code)
    account.balance = balance
    return world


def trace_message(code: bytes, calldata: bytes = b"", *,
                  caller: int = DEFAULT_CALLER,
                  value: int = 0,
                  gas: int = 1_000_000,
                  env: Optional[dict[str, int]] = None,
                  collect_pcs: bool = False,
                  address: int = DEFAULT_ADDRESS,
                  balance: int = 0,
                  extra: Optional[dict[int, Account]] = None) -> dict[str, Any]:
    """Run one message on the local EVM and return its structured trace."""
    world = build_world(code, address=address, balance=balance, extra=extra)
    result = execute_message(world, caller=caller, to=address, calldata=calldata,
                             value=value, gas=gas, env=env, collect_pcs=collect_pcs)
    return to_dict(result)


def value_flow(frame: Any) -> list[dict[str, Any]]:
    """Every frame's ``CALLVALUE``, attributed to the frame that paid it."""
    out: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        if getattr(node, "value", 0):
            out.append({
                "depth": node.depth,
                "from": f"0x{node.caller:040x}",
                "to": f"0x{node.code_address:040x}",
                "value": node.value,
            })
        for child in getattr(node, "children", ()) or ():
            walk(child)

    walk(frame)
    return out


def to_dict(result: Any) -> dict[str, Any]:
    """The trace as JSON-friendly data (the full call tree is embedded)."""
    return {
        "halt": str(result.halt),
        "succeeded": result.succeeded,
        "gas_used": result.frame.gas_used,
        "steps": result.frame.steps,
        "return_data": "0x" + result.return_data.hex(),
        "value_flow": value_flow(result.frame),
        "state_diff": result.state_diff,
        "frame": result.frame.to_dict(),
        "disclaimer": DISCLAIMER,
    }


def _short(data: str, limit: int = 74) -> str:
    return data if len(data) <= limit else data[:limit] + f"... ({len(data)} chars)"


def _render_frame(frame: dict[str, Any], out: list[str], indent: int = 0) -> None:
    pad = "  " * indent
    status = "OK" if frame.get("succeeded") else str(frame.get("halt"))
    line = (f"{pad}[{frame.get('depth')}] {frame.get('code_address')}"
            f" (storage {frame.get('storage_address')})"
            f" value={frame.get('value')} {status}"
            f" gas={frame.get('gas_used')} steps={frame.get('steps')}")
    if frame.get("static"):
        line += " STATIC"
    if frame.get("error"):
        line += f"  error={frame['error']}"
    out.append(line)
    ret = frame.get("return_data") or ""
    if ret and ret != "0x":
        out.append(f"{pad}  return {_short(ret)}")
    for write in frame.get("writes") or ():
        out.append(f"{pad}  write {write}")
    for log in frame.get("logs") or ():
        out.append(f"{pad}  log topics={log.get('topics')} data={log.get('data')}")
    for child in frame.get("children") or ():
        _render_frame(child, out, indent + 1)


def render_markdown(result: dict[str, Any], *, code_label: str = "") -> str:
    """Render a trace as Markdown: summary, call tree, value flow, state diff."""
    lines: list[str] = ["# Execution trace", ""]
    if code_label:
        lines += [f"Code: `{code_label}`", ""]
    lines += [f"> {DISCLAIMER}", ""]
    lines += [
        "## Summary",
        "",
        f"- halt: `{result.get('halt')}` "
        f"({'succeeded' if result.get('succeeded') else 'reverted/halted'})",
        f"- gas used: `{result.get('gas_used')}`",
        f"- steps: `{result.get('steps')}`",
        f"- return: `{_short(result.get('return_data') or '0x')}`",
        "",
        "## Call tree",
        "",
        "```",
    ]
    tree: list[str] = []
    _render_frame(result.get("frame") or {}, tree)
    lines += tree
    lines += ["```", ""]
    flows = result.get("value_flow") or []
    lines += ["## Value flow", ""]
    if flows:
        lines += ["| depth | from | to | value |", "|---|---|---|---|"]
        for flow in flows:
            lines.append(
                f"| {flow['depth']} | `{flow['from']}` | `{flow['to']}` | {flow['value']} |")
    else:
        lines.append("_No value moved in this message._")
    lines += ["", "## State diff", ""]
    if result.get("state_diff"):
        for change in result["state_diff"]:
            lines.append(f"- `{change['address']}`")
            for slot in change.get("storage") or ():
                lines.append(
                    f"  - slot {slot['slot']}: {slot['from']} -> {slot['to']}")
            if change.get("balance_from") != change.get("balance_to"):
                lines.append(
                    f"  - balance: {change['balance_from']} -> {change['balance_to']}")
    else:
        lines.append("_No persistent state changed._")
    lines.append("")
    return "\n".join(lines)
