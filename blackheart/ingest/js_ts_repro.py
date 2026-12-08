"""Execute a certified JS/TS witness against the real source through Node.

The model-level hunt proves a conservation bug on a *reference model* of the
class's accounting shape. This adapter closes the last open gap: it replays the
same witness on the **actual** JavaScript/TypeScript class, through a generated
Node harness, and reports whether the real code reproduces the break.

It is honest about every way it can fail:

* ``UNAVAILABLE``  -- Node is not installed on this host.
* ``UNMODELLED``   -- the class has no reachable ``balances`` field, the method
                      the witness calls is missing, or the source does not export
                      the class, so the harness cannot be built.
* ``INCOMPLETE``   -- Node ran but produced no verdict (timeout, crash).
* ``REPRODUCED``   -- the real class broke ``sum(balances) == total``.
* ``FAIL``         -- the real class held the invariant, so the model witness did
                      not transfer to the source (a real, useful negative).

A ``REPRODUCED`` here is a reproduction on the source, not a priced finding.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Sequence

ACCOUNTS = ("alice", "bob")
INITIAL = 100


@dataclass
class ReproOutcome:
    status: str  # REPRODUCED | FAIL | UNAVAILABLE | UNMODELLED | INCOMPLETE
    detail: str = ""
    observed: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"status": self.status, "detail": self.detail,
                "observed": dict(self.observed)}


def _class_name(model: Any) -> str:
    name = getattr(model, "name", "") or ""
    return name.split(":", 1)[1] if ":" in name else name


def _steps(witness: Any) -> list[dict[str, Any]]:
    if isinstance(witness, dict):
        return list(witness.get("minimal_sequence")
                    or witness.get("witness") or [])
    return list(witness or [])


def _field(step: Any, name: str, default: Any = None) -> Any:
    if isinstance(step, dict):
        return step.get(name, default)
    return getattr(step, name, default)


def _ops_payload(model: Any, steps: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    target = model.target
    ops: list[dict[str, Any]] = []
    for step in steps:
        action = _field(step, "action", "") or ""
        params = _field(step, "params", {}) or {}
        order = target.param_order(action) if hasattr(target, "param_order") else ()
        if not order:
            raise ValueError(f"no modelled parameter order for {action!r}")
        used = (target.used_params(action)
                if hasattr(target, "used_params") else frozenset(order))
        missing = [p for p in order if p in used and p not in params]
        if missing:
            raise ValueError(
                f"witness for {action!r} is missing parameter(s) {missing}")
        # A parameter the model never reads still occupies a slot in the real
        # method signature; a neutral value keeps the call aligned.
        ops.append({"action": action,
                    "args": [params[p] if p in params else "alice" for p in order]})
    return ops


_HARNESS = """\
const SOURCE = {source};
const CLASS = {cls};
const ACCOUNTS = {accounts};
const INITIAL = {initial};
const OPS = {ops};

function sumBalances(inst) {{
  const b = inst.balances;
  if (b && typeof b.values === "function") {{
    let s = 0;
    for (const v of b.values()) s += v;
    return s;
  }}
  return Object.values(b || {{}}).reduce((x, y) => x + y, 0);
}}

function totalOf(inst) {{
  const t = inst.total;
  return typeof t === "number" ? t : INITIAL * ACCOUNTS.length;
}}

function init(inst) {{
  const b = inst.balances;
  if (b && typeof b.set === "function" && typeof b.get === "function") {{
    for (const a of ACCOUNTS) b.set(a, INITIAL);
  }} else {{
    try {{ inst.balances = {{}}; }} catch (e) {{}}
    for (const a of ACCOUNTS) inst.balances[a] = INITIAL;
  }}
  try {{ inst.total = INITIAL * ACCOUNTS.length; }} catch (e) {{}}
}}

import(SOURCE).then((mod) => {{
  const Cls = mod[CLASS] !== undefined ? mod[CLASS] : mod.default;
  if (typeof Cls !== "function") {{
    console.log("ERROR class " + CLASS + " is not exported");
    process.exit(3);
  }}
  const inst = new Cls();
  if (!inst.balances) {{
    console.log("ERROR no reachable balances field");
    process.exit(3);
  }}
  init(inst);
  const before = sumBalances(inst);
  for (const op of OPS) {{
    const fn = inst[op.action];
    if (typeof fn !== "function") {{
      console.log("ERROR method " + op.action + " is not defined");
      process.exit(3);
    }}
    try {{ fn.apply(inst, op.args); }} catch (e) {{ /* a revert is a step outcome */ }}
  }}
  const after = sumBalances(inst);
  const total = totalOf(inst);
  const payload = JSON.stringify({{ before: before, after: after, total: total }});
  if (after !== total) console.log("REPRODUCED " + payload);
  else console.log("FAIL " + payload);
}}).catch((e) => {{
  console.log("ERROR " + String((e && e.message) || e));
  process.exit(3);
}});
"""


def render_harness(model: Any, steps: Sequence[dict[str, Any]], *,
                   source_path: str) -> str:
    """Render the Node harness that replays ``steps`` against ``source_path``."""
    source = Path(source_path).expanduser().resolve()
    if not source.is_file():
        raise ValueError(f"source file not found: {source_path!r}")
    ops = _ops_payload(model, steps)
    return _HARNESS.format(
        source=json.dumps(source.as_uri()),
        cls=json.dumps(_class_name(model)),
        accounts=json.dumps(list(ACCOUNTS)),
        initial=INITIAL,
        ops=json.dumps(ops),
    )


def run_js_ts_repro(model: Any, witness: Any, *, source_path: str,
                    timeout: int = 30) -> ReproOutcome:
    """Replay a certified witness on the real JS/TS source through Node.

    Runs under the same source identity that authorised the hunt, so a tree the
    operator did not point at cannot be executed here.
    """
    steps = _steps(witness)
    if not steps:
        return ReproOutcome("INCOMPLETE", "no witness sequence to replay")
    node = shutil.which("node")
    if not node:
        return ReproOutcome("UNAVAILABLE", "node is not installed on this host")
    source_file = getattr(model.target, "source_path", "") or source_path
    try:
        harness = render_harness(model, steps, source_path=source_file)
    except ValueError as exc:
        return ReproOutcome("UNMODELLED", str(exc))

    from .source_model import source_authority

    with source_authority():
        with tempfile.TemporaryDirectory(prefix="blackheart-js-repro-") as tmp:
            path = Path(tmp) / "repro.mjs"
            path.write_text(harness, encoding="utf-8")
            cmd = [node]
            if Path(source_file).suffix.lower() == ".ts":
                cmd.append("--experimental-strip-types")
            cmd.append(str(path))
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True,
                                      timeout=timeout)
            except subprocess.TimeoutExpired:
                return ReproOutcome("INCOMPLETE",
                                    f"node timed out after {timeout}s")
            except OSError as exc:
                return ReproOutcome("UNAVAILABLE", f"node could not start: {exc}")

    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    first = out.splitlines()[0] if out else ""
    if first.startswith("REPRODUCED"):
        return ReproOutcome("REPRODUCED", first,
                            _observed(first, "REPRODUCED"))
    if first.startswith("FAIL"):
        return ReproOutcome("FAIL", first, _observed(first, "FAIL"))
    if first.startswith("ERROR"):
        return ReproOutcome("UNMODELLED", first)
    return ReproOutcome("INCOMPLETE",
                        f"node exited {proc.returncode}: "
                        f"{(err or out or 'no output')[:300]}")


def _observed(line: str, prefix: str) -> dict[str, Any]:
    try:
        return json.loads(line[len(prefix):].strip())
    except (ValueError, TypeError):
        return {}
