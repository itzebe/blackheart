"""Execute a declarative reproduction in a breadth language's own runtime.

The JS/TS path derives a model and a witness; the other breadth languages get a
*declarative* reproduction instead (the shape ``fork-repro`` already uses): the
operator supplies the source, the class and the steps, and this adapter renders
a harness in the language's own runtime, runs it, and reports whether the
conservation invariant (``sum(balances) == total``) breaks.

It is honest about every way it can fail:

* ``UNAVAILABLE``  -- the language runtime is not installed on this host.
* ``UNMODELLED``   -- the source is missing or the spec names no class.
* ``INCOMPLETE``   -- the runtime ran but produced no verdict.
* ``REPRODUCED``   -- the real class broke ``sum(balances) == total``.
* ``FAIL``         -- the real class held the invariant.

A ``REPRODUCED`` here is a reproduction on the source, not a priced finding.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

LANGUAGES = ("python", "ruby", "php")
_RUNTIMES = {"python": ("python3", "python"), "ruby": ("ruby",), "php": ("php",)}
_EXT = {"python": ".py", "ruby": ".rb", "php": ".php"}


@dataclass(frozen=True)
class LanguageReproSpec:
    language: str
    source: str
    class_name: str
    steps: tuple[dict[str, Any], ...] = ()
    accounts: tuple[str, ...] = ("alice", "bob")
    initial: int = 100
    balances_field: str = "balances"
    total_field: str = "total"
    invariant: str = "conservation"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LanguageReproSpec":
        steps = tuple({"action": str(s.get("action", "")),
                       "args": list(s.get("args", []))}
                      for s in data.get("steps", []))
        return cls(
            language=str(data.get("language", "")).lower(),
            source=str(data.get("source", "")),
            class_name=str(data.get("class_name") or data.get("class") or ""),
            steps=steps,
            accounts=tuple(data.get("accounts") or ("alice", "bob")),
            initial=int(data.get("initial", 100)),
            balances_field=str(data.get("balances_field", "balances")),
            total_field=str(data.get("total_field", "total")),
            invariant=str(data.get("invariant", "conservation")),
        )

    def to_dict(self) -> dict:
        return {"language": self.language, "source": self.source,
                "class_name": self.class_name, "steps": list(self.steps),
                "accounts": list(self.accounts), "initial": self.initial,
                "balances_field": self.balances_field,
                "total_field": self.total_field, "invariant": self.invariant}


@dataclass
class LangReproOutcome:
    status: str
    detail: str = ""
    observed: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"status": self.status, "detail": self.detail,
                "observed": dict(self.observed)}


_PY = """\
import importlib.util, json, sys
SOURCE = __SOURCE__
CLASS = __CLASS__
ACCOUNTS = __ACCOUNTS__
INITIAL = __INITIAL__
BAL = __BAL__
TOT = __TOT__
STEPS = __STEPS__
spec = importlib.util.spec_from_file_location("target", SOURCE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
Cls = getattr(mod, CLASS, None)
if Cls is None:
    print("ERROR class " + CLASS + " is not exported"); sys.exit(3)
inst = Cls()
b = getattr(inst, BAL, None)
if not isinstance(b, dict):
    try:
        setattr(inst, BAL, {})
        b = getattr(inst, BAL)
    except Exception:
        print("ERROR no reachable balances field"); sys.exit(3)
b.clear()
for a in ACCOUNTS:
    b[a] = INITIAL
try:
    setattr(inst, TOT, INITIAL * len(ACCOUNTS))
except Exception:
    pass
before = sum(getattr(inst, BAL).values())
for op in STEPS:
    fn = getattr(inst, op["action"], None)
    if fn is None:
        print("ERROR method " + op["action"] + " is not defined"); sys.exit(3)
    try:
        fn(*op["args"])
    except Exception:
        pass
after = sum(getattr(inst, BAL).values())
total = getattr(inst, TOT, INITIAL * len(ACCOUNTS))
payload = json.dumps({"before": before, "after": after, "total": total})
print(("REPRODUCED " if after != total else "FAIL ") + payload)
"""

_RB = """\
require 'json'
require __SOURCE__
Cls = Object.const_get(__CLASS__)
BAL = __BAL__
TOT = __TOT__
ACCOUNTS = __ACCOUNTS__
INITIAL = __INITIAL__
STEPS = __STEPS__
inst = Cls.new
b = inst.instance_variable_get(BAL)
if b.nil?
  puts "ERROR no reachable balances field"
  exit 3
end
ACCOUNTS.each { |a| b[a] = INITIAL }
begin
  inst.instance_variable_set(TOT, INITIAL * ACCOUNTS.length)
rescue StandardError
end
before = b.values.sum
STEPS.each do |op|
  begin
    inst.send(op["action"], *op["args"])
  rescue StandardError
  end
end
after = inst.instance_variable_get(BAL).values.sum
total = inst.instance_variable_get(TOT) || INITIAL * ACCOUNTS.length
payload = JSON.generate({"before" => before, "after" => after, "total" => total})
puts((after != total ? "REPRODUCED " : "FAIL ") + payload)
"""

_PHP = """\
<?php
require __SOURCE__;
$cls = __CLASS__;
$bal = __BAL__;
$tot = __TOT__;
$accounts = __ACCOUNTS__;
$initial = __INITIAL__;
$steps = __STEPS__;
$inst = new $cls();
if (!property_exists($inst, $bal)) {
    echo "ERROR no reachable balances field\\n";
    exit(3);
}
$inst->$bal = array();
foreach ($accounts as $a) {
    $inst->$bal[$a] = $initial;
}
if (property_exists($inst, $tot)) {
    $inst->$tot = $initial * count($accounts);
}
$before = array_sum($inst->$bal);
foreach ($steps as $op) {
    try {
        call_user_func_array(array($inst, $op["action"]), $op["args"]);
    } catch (Throwable $e) {
    }
}
$after = array_sum($inst->$bal);
$total = property_exists($inst, $tot) ? $inst->$tot : $initial * count($accounts);
$payload = json_encode(array("before" => $before, "after" => $after, "total" => $total));
echo ($after !== $total ? "REPRODUCED " : "FAIL ") . $payload . "\\n";
"""


def _render(template: str, **values: str) -> str:
    for key, value in values.items():
        template = template.replace(f"__{key}__", value)
    return template


def _ruby_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    return "nil"


def _ruby_steps(steps) -> str:
    return "[" + ", ".join(
        '{"action" => ' + json.dumps(op["action"]) + ', "args" => ['
        + ", ".join(_ruby_value(a) for a in op["args"]) + "]}"
        for op in steps) + "]"


def _php_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    return "null"


def _php_array(values) -> str:
    return "array(" + ", ".join(_php_value(v) for v in values) + ")"


def _php_steps(steps) -> str:
    return "array(" + ", ".join(
        'array("action" => ' + json.dumps(op["action"]) + ', "args" => '
        + _php_array(op["args"]) + ")"
        for op in steps) + ")"


def render_harness(spec: LanguageReproSpec) -> str:
    """Render the harness that replays ``spec.steps`` in ``spec.language``."""
    source = Path(spec.source).expanduser().resolve()
    if not source.is_file():
        raise ValueError(f"source file not found: {spec.source!r}")
    source_lit = json.dumps(str(source))
    class_lit = json.dumps(spec.class_name)
    common = dict(SOURCE=source_lit, CLASS=class_lit, INITIAL=str(spec.initial),
                  BAL=json.dumps(spec.balances_field),
                  TOT=json.dumps(spec.total_field))
    if spec.language == "python":
        return _render(_PY, ACCOUNTS=json.dumps(list(spec.accounts)),
                       STEPS=json.dumps(list(spec.steps)), **common)
    if spec.language == "ruby":
        return _render(_RB, ACCOUNTS=json.dumps(list(spec.accounts)),
                       STEPS=_ruby_steps(spec.steps), **common)
    if spec.language == "php":
        return _render(_PHP, ACCOUNTS=_php_array(spec.accounts),
                       STEPS=_php_steps(spec.steps), **common)
    raise ValueError(
        f"unsupported language {spec.language!r}; supported: {list(LANGUAGES)}")


def _runtime(language: str) -> str:
    for name in _RUNTIMES[language]:
        path = shutil.which(name)
        if path:
            return path
    return ""


def run_language_repro(spec: LanguageReproSpec, *, timeout: int = 30) -> LangReproOutcome:
    """Render and run a declarative reproduction in the language's runtime."""
    if spec.language not in LANGUAGES:
        return LangReproOutcome(
            "UNAVAILABLE",
            f"no reproduction adapter for {spec.language!r}; "
            f"supported: {list(LANGUAGES)}")
    if not spec.source or not spec.class_name:
        return LangReproOutcome("UNMODELLED", "the spec names no source or class")
    runtime = _runtime(spec.language)
    if not runtime:
        return LangReproOutcome(
            "UNAVAILABLE",
            f"the {spec.language} runtime is not installed on this host")
    try:
        harness = render_harness(spec)
    except ValueError as exc:
        return LangReproOutcome("UNMODELLED", str(exc))

    from ..ingest.source_model import source_authority

    with source_authority():
        with tempfile.TemporaryDirectory(prefix="blackheart-lang-repro-") as tmp:
            path = Path(tmp) / ("repro" + _EXT[spec.language])
            path.write_text(harness, encoding="utf-8")
            try:
                proc = subprocess.run([runtime, str(path)], capture_output=True,
                                      text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return LangReproOutcome("INCOMPLETE",
                                        f"{spec.language} timed out after {timeout}s")
            except OSError as exc:
                return LangReproOutcome("UNAVAILABLE",
                                        f"{spec.language} could not start: {exc}")

    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    first = out.splitlines()[0] if out else ""
    if first.startswith("REPRODUCED"):
        return LangReproOutcome("REPRODUCED", first, _observed(first, "REPRODUCED"))
    if first.startswith("FAIL"):
        return LangReproOutcome("FAIL", first, _observed(first, "FAIL"))
    if first.startswith("ERROR"):
        return LangReproOutcome("UNMODELLED", first)
    return LangReproOutcome(
        "INCOMPLETE",
        f"{spec.language} exited {proc.returncode}: "
        f"{(err or out or 'no output')[:300]}")


def _observed(line: str, prefix: str) -> dict[str, Any]:
    try:
        return json.loads(line[len(prefix):].strip())
    except (ValueError, TypeError):
        return {}
