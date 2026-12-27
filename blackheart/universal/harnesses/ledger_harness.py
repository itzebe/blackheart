"""A local reference ledger, used to validate the adapter factory for real.

This is **not** a blockchain. It is a tiny, deterministic execution environment
with the two properties every chain adapter must expose -- a state you can
inspect and a message you can execute -- so the adapter factory can be validated
against real behaviour instead of a mock. It ships with a *guarded* program
(transfers check the balance and preserve the supply) and a *vulnerable* one (a
transfer credits the receiver without debiting the sender), and the factory's
reference checks assert that the two behave differently. That is what makes the
validation a test of the runtime, not of the wrapper.

Usage (argv only, no shell)::

    python3 ledger_harness.py run --program guarded \
        --state '{"a":100,"b":0}' \
        --ops '[{"op":"transfer","frm":"a","to":"b","amt":10}]'

It prints one JSON object and exits 0 on success, 1 on a rejected message, and 2
on a usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

PROGRAMS = ("guarded", "vulnerable")


def _supply(state: dict[str, int]) -> int:
    return sum(state.values())


def _transfer(state: dict[str, int], frm: str, to: str, amt: int,
              *, guarded: bool) -> tuple[bool, str]:
    amt = int(amt)
    if amt < 0:
        return False, "negative amount"
    if guarded and state.get(frm, 0) < amt:
        return False, f"insufficient balance for {frm}"
    if guarded:
        state[frm] = state.get(frm, 0) - amt
    state[to] = state.get(to, 0) + amt
    return True, ""


def _mint(state: dict[str, int], to: str, amt: int) -> tuple[bool, str]:
    state[to] = state.get(to, 0) + int(amt)
    return True, ""


def run(program: str, state: dict[str, int], ops: list[dict[str, Any]]) -> dict[str, Any]:
    if program not in PROGRAMS:
        raise SystemExit(f"unknown program '{program}' (choose {', '.join(PROGRAMS)})")
    guarded = program == "guarded"
    before = _supply(state)
    steps: list[dict[str, Any]] = []
    for op in ops:
        kind = str(op.get("op", ""))
        if kind == "transfer":
            ok, why = _transfer(state, str(op["frm"]), str(op["to"]),
                                int(op["amt"]), guarded=guarded)
        elif kind == "mint":
            ok, why = _mint(state, str(op["to"]), int(op["amt"]))
        else:
            ok, why = False, f"unknown op '{kind}'"
        steps.append({"op": kind, "ok": ok, "reason": why})
        if not ok:
            break
    after = _supply(state)
    return {
        "program": program,
        "balances": state,
        "supply_before": before,
        "supply_after": after,
        "conservation_held": before == after,
        "ok": all(s["ok"] for s in steps),
        "steps": steps,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="local reference ledger")
    sub = parser.add_subparsers(dest="command", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--program", required=True, choices=PROGRAMS)
    p_run.add_argument("--state", default='{"a":100,"b":0}')
    p_run.add_argument("--ops", required=True)
    p_inspect = sub.add_parser("inspect")
    p_inspect.add_argument("--state", default='{"a":100,"b":0}')
    args = parser.parse_args(argv)

    try:
        state = json.loads(args.state)
    except json.JSONDecodeError as exc:
        print(json.dumps({"error": f"bad --state: {exc}"}))
        return 2
    if args.command == "inspect":
        print(json.dumps({"balances": state, "supply": _supply(state)}, sort_keys=True))
        return 0
    try:
        ops = json.loads(args.ops)
    except json.JSONDecodeError as exc:
        print(json.dumps({"error": f"bad --ops: {exc}"}))
        return 2
    result = run(args.program, state, ops)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
