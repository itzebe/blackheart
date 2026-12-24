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
* ``REPRODUCED``   -- the real class broke the invariant that fired
                      (``sum(balances) == total``, or supply inflation for a
                      ``supply-authorization`` witness).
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
from typing import Any, Sequence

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
const SOURCE = __SOURCE__;
const CLASS = __CLASS__;
const ACCOUNTS = __ACCOUNTS__;
const INITIAL = __INITIAL__;
const INVARIANT = __INVARIANT__;
const OPS = __OPS__;

const TOTAL_FIELDS = ["total", "totalSupply", "total_supply", "supply"];

function sumBalances(inst) {
  const b = inst.balances;
  if (b && typeof b.values === "function") {
    let s = 0;
    for (const v of b.values()) s += v;
    return s;
  }
  return Object.values(b || {}).reduce((x, y) => x + y, 0);
}

function totalField(inst) {
  for (const f of TOTAL_FIELDS) {
    if (f in inst && typeof inst[f] !== "function") return f;
  }
  return null;
}

function totalOf(inst) {
  const f = totalField(inst);
  return f === null ? null : inst[f];
}

function init(inst) {
  const b = inst.balances;
  if (b && typeof b.set === "function" && typeof b.get === "function") {
    for (const a of ACCOUNTS) b.set(a, INITIAL);
  } else {
    try { inst.balances = {}; } catch (e) {}
    for (const a of ACCOUNTS) inst.balances[a] = INITIAL;
  }
  const f = totalField(inst);
  if (f !== null) { try { inst[f] = INITIAL * ACCOUNTS.length; } catch (e) {} }
}

import(SOURCE).then((mod) => {
  const Cls = mod[CLASS] !== undefined ? mod[CLASS] : mod.default;
  if (typeof Cls !== "function") {
    console.log("ERROR class " + CLASS + " is not exported");
    process.exit(3);
  }
  let inst;
  try { inst = new Cls(); }
  catch (e) { inst = new Cls("", "", 0); }
  if (!inst.balances) {
    console.log("ERROR no reachable balances field");
    process.exit(3);
  }
  init(inst);
  const before = sumBalances(inst);
  const beforeTotal = totalOf(inst);
  for (const op of OPS) {
    const fn = inst[op.action];
    if (typeof fn !== "function") {
      console.log("ERROR method " + op.action + " is not defined");
      process.exit(3);
    }
    try { fn.apply(inst, op.args); } catch (e) { /* a revert is a step outcome */ }
  }
  const after = sumBalances(inst);
  const afterTotal = totalOf(inst);
  let broke;
  if (INVARIANT.startsWith("supply")) {
    broke = afterTotal !== null && beforeTotal !== null && afterTotal !== beforeTotal;
  } else {
    broke = afterTotal !== null && after !== afterTotal;
  }
  const payload = JSON.stringify({ before: before, after: after, total: afterTotal, invariant: INVARIANT });
  if (broke) console.log("REPRODUCED " + payload);
  else console.log("FAIL " + payload);
}).catch((e) => {
  console.log("ERROR " + String((e && e.message) || e));
  process.exit(3);
});
"""


def render_harness(model: Any, steps: Sequence[dict[str, Any]], *,
                   source_path: str, invariant: str = "conservation") -> str:
    """Render the Node harness that replays ``steps`` against ``source_path``."""
    source = Path(source_path).expanduser().resolve()
    if not source.is_file():
        raise ValueError(f"source file not found: {source_path!r}")
    ops = _ops_payload(model, steps)
    harness = _HARNESS
    for key, value in {
        "SOURCE": json.dumps(source.as_uri()),
        "CLASS": json.dumps(_class_name(model)),
        "ACCOUNTS": json.dumps(list(ACCOUNTS)),
        "INITIAL": str(INITIAL),
        "INVARIANT": json.dumps(invariant),
        "OPS": json.dumps(ops),
    }.items():
        harness = harness.replace(f"__{key}__", value)
    return harness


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
    invariant = str(_field(witness, "invariant_id", "conservation"))
    try:
        harness = render_harness(model, steps, source_path=source_file,
                                 invariant=invariant)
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


_SNAPSHOT_HARNESS = """\
const SOURCE = __SOURCE__;
const CLASS = __CLASS__;
const ACCOUNTS = __ACCOUNTS__;
const INITIAL = __INITIAL__;
const OPS = __OPS__;
const TOTAL_FIELDS = ["total", "totalSupply", "total_supply", "supply"];
function totalField(inst) {
  for (const f of TOTAL_FIELDS) {
    if (f in inst && typeof inst[f] !== "function") return f;
  }
  return null;
}
function snap(inst) {
  const b = inst.balances || {};
  const out = {};
  for (const k of Object.keys(b)) out[k] = b[k];
  const tf = totalField(inst);
  return { balances: out, total: tf === null ? null : inst[tf] };
}
function init(inst) {
  const b = inst.balances;
  if (b && typeof b.set === "function" && typeof b.get === "function") {
    for (const a of ACCOUNTS) b.set(a, INITIAL);
  } else {
    try { inst.balances = {}; } catch (e) {}
    for (const a of ACCOUNTS) inst.balances[a] = INITIAL;
  }
  const f = totalField(inst);
  if (f !== null) { try { inst[f] = INITIAL * ACCOUNTS.length; } catch (e) {} }
}
import(SOURCE).then((mod) => {
  const Cls = mod[CLASS] !== undefined ? mod[CLASS] : mod.default;
  if (typeof Cls !== "function") {
    console.log("ERROR class " + CLASS + " is not exported");
    process.exit(3);
  }
  let inst;
  try { inst = new Cls(); }
  catch (e) { inst = new Cls("", "", 0); }
  if (!inst.balances) {
    console.log("ERROR no reachable balances field");
    process.exit(3);
  }
  init(inst);
  const snaps = [snap(inst)];
  for (const op of OPS) {
    const fn = inst[op.action];
    if (typeof fn !== "function") {
      console.log("ERROR method " + op.action + " is not defined");
      process.exit(3);
    }
    try { fn.apply(inst, op.args); } catch (e) { /* a revert is a step outcome */ }
    snaps.push(snap(inst));
  }
  console.log("SNAPSHOTS " + JSON.stringify({ snapshots: snaps }));
}).catch((e) => {
  console.log("ERROR " + String((e && e.message) || e));
  process.exit(3);
});
"""


def run_js_ts_snapshot(model: Any, steps: Sequence[dict[str, Any]], *,
                       source_path: str, timeout: int = 30) -> ReproOutcome:
    """Replay a witness and return the real instance's state after every step.

    The relation engine evaluates its own predicate over these snapshots, so the
    real source is judged by the model's relation rather than a re-implemented
    assertion. A missing runtime is ``UNAVAILABLE`` and an unreplayable witness
    is ``UNMODELLED`` -- never a silent pass.
    """
    steps = list(steps)
    if not steps:
        return ReproOutcome("INCOMPLETE", "no witness sequence to replay")
    node = shutil.which("node")
    if not node:
        return ReproOutcome("UNAVAILABLE", "node is not installed on this host")
    source_file = getattr(model.target, "source_path", "") or source_path
    source = Path(source_file).expanduser().resolve()
    if not source.is_file():
        return ReproOutcome("UNMODELLED", f"source file not found: {source_file!r}")
    try:
        ops = _ops_payload(model, steps)
    except ValueError as exc:
        return ReproOutcome("UNMODELLED", str(exc))
    harness = _SNAPSHOT_HARNESS
    for key, value in {
        "SOURCE": json.dumps(source.as_uri()),
        "CLASS": json.dumps(_class_name(model)),
        "ACCOUNTS": json.dumps(list(ACCOUNTS)),
        "INITIAL": str(INITIAL),
        "OPS": json.dumps(ops),
    }.items():
        harness = harness.replace(f"__{key}__", value)

    from .source_model import source_authority

    with source_authority():
        with tempfile.TemporaryDirectory(prefix="blackheart-js-snap-") as tmp:
            path = Path(tmp) / "snap.mjs"
            path.write_text(harness, encoding="utf-8")
            cmd = [node]
            if source.suffix.lower() == ".ts":
                cmd.append("--experimental-strip-types")
            cmd.append(str(path))
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True,
                                      timeout=timeout)
            except subprocess.TimeoutExpired:
                return ReproOutcome("INCOMPLETE", f"node timed out after {timeout}s")
            except OSError as exc:
                return ReproOutcome("UNAVAILABLE", f"node could not start: {exc}")
    out = (proc.stdout or "").strip()
    first = out.splitlines()[0] if out else ""
    if first.startswith("SNAPSHOTS"):
        return ReproOutcome("SNAPSHOTS", "snapshots captured",
                            _observed(first, "SNAPSHOTS"))
    if first.startswith("ERROR"):
        return ReproOutcome("UNMODELLED", first)
    return ReproOutcome("INCOMPLETE",
                        f"node exited {proc.returncode}: "
                        f"{((proc.stderr or '').strip() or out or 'no output')[:300]}")
