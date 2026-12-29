"""Synthesize a model pair from a learned tactic, and refuse it unless proven.

A tactic describes a mechanism; a model has to execute it. This is the optional
synthetic path: a model provider proposes one Python module containing a
vulnerable ``Target`` and a guarded ``Target`` that share an invariant. Nothing it
produces is trusted.

Three gates stand between a proposal and the corpus:

1. **A restricted module.** Only the model primitives may be imported, dunder
   attributes and process/file/network builtins are refused, and the text must
   parse before it runs.
2. **A proof run in a subprocess.** The vulnerable model must break the shared
   invariant with an attacker-reachable sequence; the guarded model must share the
   invariant, break none, and close its search exhaustively at the stated depth.
   A timeout or truncation is ``INCOMPLETE``, never ``PROVEN``.
3. **Registration only after the proof.** A proven module is written to the
   generated-model store, content-addressed, with its invariant and control
   change. The core registry is not edited.

A provider is optional. With none configured the status is ``NO_PROVIDER`` -- no
rule-based text is silently treated as a model.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .generated import GeneratedModel, default_root, list_generated, register

PROVEN = "PROVEN"
NO_PROVIDER = "NO_PROVIDER"
INVALID = "INVALID"
INCOMPLETE = "INCOMPLETE"
REFUSED = "REFUSED"
ERROR = "ERROR"
PROVIDER_ERROR = "PROVIDER_ERROR"

SYSTEM = (
    "You write executable, minimal Python models for a stateful invariant engine. "
    "Return only the requested JSON object. The module must import nothing except "
    "`from dataclasses import dataclass, field`, `from typing import Any, Optional` "
    "and `from blackheart.invariants.engine import InvariantSpec, OpSpec, Target, "
    "PureState`. Define exactly two Target subclasses, `Vulnerable` and `Guarded`. "
    "Both expose the same operations and the same invariant id; the guarded class "
    "changes exactly one control. An unprivileged actor named `attacker` must be "
    "able to reach the vulnerable break with a short sequence. Do not use any "
    "dunder attribute, `open`, `eval`, `exec`, `compile`, `getattr`, `setattr`, "
    "`globals`, `locals`, `__import__`, networking, files, or process APIs."
)

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "model_name": {"type": "string"},
        "module": {"type": "string"},
        "control_change": {"type": "string"},
    },
    "required": ["model_name", "module", "control_change"],
}

_ALLOWED_IMPORTS = {
    "__future__": {"annotations"},
    "dataclasses": {"dataclass", "field"},
    "typing": {"Any", "Optional", "Callable", "Sequence", "Dict", "List",
               "Tuple", "Mapping", "Set"},
    "blackheart.invariants.engine": {"InvariantSpec", "OpSpec", "Target", "PureState"},
}
_FORBIDDEN_NAMES = frozenset({
    "__builtins__", "__import__", "eval", "exec", "compile", "open", "globals",
    "locals", "getattr", "setattr", "delattr", "input", "breakpoint", "help",
    "exit", "quit", "memoryview", "vars", "dir", "type", "object", "super",
    "print", "os", "sys", "socket", "subprocess", "pathlib",
})
_FORBIDDEN_NODES = (ast.With, ast.AsyncWith, ast.Try,
                    ast.Global, ast.Nonlocal, ast.Await, ast.Yield, ast.YieldFrom)


def _prompt(tactic: Any) -> str:
    name = str(getattr(tactic, "name", "") or getattr(tactic, "id", "tactic"))
    mechanism = str(getattr(tactic, "mechanism", "") or "")
    signals = tuple(getattr(tactic, "signals", ()) or ())
    category = str(getattr(tactic, "category", "") or "unmapped")
    family = str(getattr(tactic, "family", "") or "")
    return (
        f"Model this learned tactic: {name}\n"
        f"Family: {family or '(unknown)'}\n"
        f"Nearest modelled class: {category or '(none)'}\n"
        f"Mechanism:\n{mechanism}\n"
        f"Signals: {', '.join(signals) or '(none)'}\n\n"
        "Write one self-contained Python module following the contract exactly. "
        "The exact constructor shapes are:\n"
        "  OpSpec(name='mint', actors=['attacker'], param_domain={'amount': [1, 10]}, "
        "description='...')\n"
        "  InvariantSpec(inv_id='...', title='...', predicate=invariant)\n"
        "Use the keyword `param_domain`, never `params`; the third positional "
        "argument is the parameter-domain dict. `ops()` must explicitly return a "
        "non-empty list of OpSpec objects, and `invariants()` a non-empty list. "
        "`step(self, state, op, actor, params)` receives `op` as the operation "
        "name string, never an OpSpec: compare `if op == 'withdraw':`. Use a plain "
        "dataclass state and `snapshot(state)` returning a JSON-safe dict of "
        "integers. A minimal shape is:\n"
        "  @dataclass\n"
        "  class State:\n"
        "      balances: dict = field(default_factory=dict)\n"
        "      total: int = 0\n"
        "  def invariant(s):\n"
        "      return s.total >= sum(s.balances.values())\n"
        "  class Vulnerable(Target):\n"
        "      name = 'generated-vulnerable'\n"
        "      def reset(self): return State({'attacker': 0, 'victim': 100}, 100)\n"
        "      def ops(self): return [OpSpec('mint', ['attacker'], {'amount': [1, 10]}, description='...')]\n"
        "      def invariants(self): return [InvariantSpec('...', '...', invariant)]\n"
        "      def step(self, s, op, actor, params):\n"
        "          if op == 'mint': ...\n"
        "      def snapshot(self, s): return {'total': s.total, **s.balances}\n"
        "The vulnerable class must leave one value-changing path unguarded; the "
        "guarded class must close exactly that control. Return JSON with "
        "`model_name`, `module` and `control_change`."
    )


def _json_from_text(text: str) -> Optional[dict]:
    stripped = (text or "").strip()
    fenced = re.search(r"```(?:json)?\s*(.*?)```", stripped, re.S)
    if fenced:
        stripped = fenced.group(1).strip()
    start, end = stripped.find("{"), stripped.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        payload = json.loads(stripped[start:end + 1])
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _call_provider(prompt: str, *, router: Any = None,
                   completer: Optional[Callable[[str], Any]] = None
                   ) -> tuple[Optional[dict], str, str, str]:
    """Return ``(payload, status, provider, model)``."""
    if completer is not None:
        try:
            value = completer(prompt)
        except Exception as exc:  # noqa: BLE001 -- a provider failure is a result
            return None, PROVIDER_ERROR, "", f"{type(exc).__name__}: {exc}"
        if isinstance(value, dict):
            return value, "", "injected", ""
        return _json_from_text(str(value)), "", "injected", ""
    if router is None:
        from ..providers.router import ModelRouter

        router = ModelRouter.from_env()
    try:
        available = router.available()
    except Exception as exc:  # noqa: BLE001
        return None, PROVIDER_ERROR, "", f"{type(exc).__name__}: {exc}"
    if not available:
        return None, NO_PROVIDER, "", "no remote model provider is configured"
    try:
        result = router.complete(prompt, system=SYSTEM, json_schema=SCHEMA)
    except Exception as exc:  # noqa: BLE001
        return None, PROVIDER_ERROR, "", f"{type(exc).__name__}: {exc}"
    if not result.ok:
        return None, PROVIDER_ERROR, result.provider, result.error
    payload = result.structured if isinstance(result.structured, dict) else \
        _json_from_text(result.text)
    return payload, "", result.provider, result.model


def validate_module(source: str) -> str:
    """Reject a generated module that reaches outside the model primitives."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return f"syntax error: {exc}"
    classes: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = ", ".join(alias.name for alias in node.names)
            return f"import {names} is not allowed"
        if isinstance(node, _FORBIDDEN_NODES):
            return f"{type(node).__name__} is not allowed in a generated model"
        if isinstance(node, ast.ImportFrom):
            allowed = _ALLOWED_IMPORTS.get(node.module or "", set())
            for alias in node.names:
                if alias.name not in allowed:
                    return f"import {node.module}.{alias.name} is not allowed"
        if isinstance(node, ast.Name) and node.id in _FORBIDDEN_NAMES:
            return f"name {node.id!r} is not allowed"
        if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            return f"attribute {node.attr!r} is not allowed"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and \
                node.name.startswith("__") and node.name != "__init__":
            return f"function {node.name!r} is not allowed"
        if isinstance(node, ast.ClassDef):
            classes.append(node.name)
    for required in ("Vulnerable", "Guarded"):
        if classes.count(required) != 1:
            return f"the module must define exactly one class named {required!r}"
    return ""


def _prove(module: str, *, cwd: Path, timeout: int, depth: int,
           max_sequences: int) -> tuple[Optional[dict], str, str]:
    """Run the proposed pair in a subprocess and return the proof result."""
    repo = Path(__file__).resolve().parents[2]
    model = cwd / "generated_model.py"
    model.write_text(module, encoding="utf-8")
    runner = cwd / "prove_generated.py"
    runner.write_text(
        "import inspect, json\n"
        "try:\n"
        "    import resource\n"
        "    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))\n"
        "    resource.setrlimit(resource.RLIMIT_AS, (536870912, 536870912))\n"
        "except Exception:\n"
        "    pass\n"
        "from generated_model import Vulnerable, Guarded\n"
        "from blackheart.assurance.certify import CertifyConfig, certify\n"
        "cfg = CertifyConfig(max_depth=%(depth)d, max_sequences=%(seq)d, "
        "max_assignments=6, price_findings=False)\n"
        "def summary(target, cert):\n"
        "    return {\"target\": getattr(target, 'name', ''),\n"
        "            \"ops\": sorted(op.name for op in target.ops()),\n"
        "            \"invariants\": sorted(inv.inv_id for inv in target.invariants()),\n"
        "            \"invariant_sources\": [inspect.getsource(inv.predicate)\n"
        "                                     for inv in target.invariants()],\n"
        "            \"initial\": target.snapshot(target.reset()),\n"
        "            \"violations\": [{\"invariant_id\": v.get('invariant_id', ''),\n"
        "                             \"length\": v.get('length', 0),\n"
        "                             \"reachable_by_attacker\": bool(v.get('reachable_by_attacker'))}\n"
        "                            for v in cert.violations],\n"
        "            \"initial_violations\": [v.get('invariant_id', '')\n"
        "                                    for v in cert.initial_violations],\n"
        "            \"unevaluable\": list(cert.unevaluable),\n"
        "            \"exhaustive\": bool(cert.exhaustive),\n"
        "            \"complete_for_all_depths\": bool(cert.complete_for_all_depths),\n"
        "            \"sequences_tested\": cert.sequences_tested,\n"
        "            \"alphabet_size\": cert.alphabet_size,\n"
        "            \"truncated_reason\": cert.truncated_reason}\n"
        "v = Vulnerable()\n"
        "g = Guarded()\n"
        "print('__RESULT__' + json.dumps({'vulnerable': summary(v, certify(v, cfg)),\n"
        "                                 'guarded': summary(g, certify(g, cfg))}))\n"
        % {"depth": depth, "seq": max_sequences},
        encoding="utf-8")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo) + os.pathsep + env.get("PYTHONPATH", "")
    try:
        proc = subprocess.run([sys.executable, str(runner)], cwd=cwd, env=env,
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, f"proof timed out after {timeout}s", INCOMPLETE
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout or "proof failed")[-1200:], INVALID
    for line in proc.stdout.splitlines():
        if line.startswith("__RESULT__"):
            try:
                return json.loads(line[len("__RESULT__"):]), "", ""
            except json.JSONDecodeError:
                return None, "proof emitted unparsable JSON", INVALID
    return None, "proof emitted no result", INVALID


def _proof_status(proof: dict) -> tuple[str, str, str]:
    """``(status, invariant_id, detail)`` for a proof payload."""
    vuln = proof.get("vulnerable") or {}
    guarded = proof.get("guarded") or {}
    if not vuln.get("violations"):
        return INVALID, "", "the vulnerable model did not break its invariant"
    if not any(row.get("reachable_by_attacker") for row in vuln["violations"]):
        return INVALID, "", "the vulnerable break is not reachable by the attacker"
    if vuln.get("initial_violations"):
        return INVALID, "", "the initial state already violates the invariant"
    if guarded.get("violations"):
        return INVALID, "", "the guarded model broke the same invariant"
    if guarded.get("initial_violations"):
        return INVALID, "", "the guarded model starts broken"
    if guarded.get("unevaluable"):
        return INVALID, "", "the guarded invariant could not be evaluated"
    if vuln.get("unevaluable"):
        return INVALID, "", "the vulnerable invariant could not be evaluated"
    if vuln.get("ops") != guarded.get("ops"):
        return INVALID, "", "the pair does not expose the same operations"
    if vuln.get("invariants") != guarded.get("invariants"):
        return INVALID, "", "the pair does not share the same invariant id"
    if vuln.get("invariant_sources") != guarded.get("invariant_sources"):
        return INVALID, "", "the pair does not share the same invariant implementation"
    if vuln.get("initial") != guarded.get("initial"):
        return INVALID, "", "the pair does not start from the same state"
    if not (guarded.get("exhaustive") or guarded.get("complete_for_all_depths")):
        return INCOMPLETE, "", "the guarded search did not close within its bound"
    invariant = str(vuln["violations"][0].get("invariant_id", ""))
    if not invariant:
        return INVALID, "", "the vulnerable violation names no invariant"
    return PROVEN, invariant, ""


@dataclass
class SynthResult:
    tactic_id: str
    status: str
    model_name: str = ""
    provider: str = ""
    model: str = ""
    module: str = ""
    control_change: str = ""
    invariant_id: str = ""
    vulnerable: str = ""
    guarded: str = ""
    path: str = ""
    detail: str = ""
    proof: dict = field(default_factory=dict)

    @property
    def proven(self) -> bool:
        return self.status == PROVEN and bool(self.path)

    def to_dict(self) -> dict:
        return {
            "tactic_id": self.tactic_id, "status": self.status,
            "model_name": self.model_name, "provider": self.provider,
            "model": self.model, "control_change": self.control_change,
            "invariant_id": self.invariant_id, "vulnerable": self.vulnerable,
            "guarded": self.guarded, "path": self.path, "detail": self.detail,
            "proof": self.proof,
            "module_sha256": (hashlib.sha256(self.module.encode()).hexdigest()
                              if self.module else ""),
            "note": ("PROVEN means the generated pair broke and its guarded twin "
                     "held under the bounded certifier; it is a model claim, not "
                     "a finding about any target"),
        }


def synthesize(tactic: Any, *, out_dir: Optional[str] = None,
               router: Any = None,
               completer: Optional[Callable[[str], Any]] = None,
               depth: int = 3, max_sequences: int = 20_000,
               timeout: int = 45) -> SynthResult:
    """Ask a provider for a pair, prove it, and register only a proven pair."""
    tactic_id = str(getattr(tactic, "id", "") or "tactic")
    prompt = _prompt(tactic)
    payload, status, provider, model = _call_provider(
        prompt, router=router, completer=completer)
    if status:
        return SynthResult(tactic_id, status, provider=provider, model=model,
                           detail="a provider is required for synthetic modelling")
    if not isinstance(payload, dict):
        return SynthResult(tactic_id, INVALID, provider=provider, model=model,
                           detail="the provider reply was not a JSON object")
    module = str(payload.get("module") or "")
    model_name = str(payload.get("model_name") or "")
    control_change = str(payload.get("control_change") or "")
    missing = [name for name, value in (
        ("module", module), ("model_name", model_name),
        ("control_change", control_change)) if not value.strip()]
    if missing:
        return SynthResult(tactic_id, INVALID, provider=provider, model=model,
                           detail="missing field(s): " + ", ".join(missing))
    invalid = validate_module(module)
    if invalid:
        return SynthResult(tactic_id, INVALID, provider=provider, model=model,
                           module=module, control_change=control_change,
                           detail=invalid)
    base = Path(out_dir).expanduser() if out_dir else default_root()
    if any(entry.name == model_name for entry in list_generated(base)):
        return SynthResult(tactic_id, REFUSED, model_name=model_name,
                           provider=provider, model=model, module=module,
                           control_change=control_change,
                           detail="a generated model with this name already exists")
    with tempfile.TemporaryDirectory(prefix="blackheart-synth-") as tmp:
        proof, error, proof_status = _prove(
            module, cwd=Path(tmp), timeout=timeout, depth=depth,
            max_sequences=max_sequences)
    if proof is None:
        return SynthResult(tactic_id, proof_status or INCOMPLETE,
                           model_name=model_name, provider=provider, model=model,
                           module=module, control_change=control_change,
                           detail=error)
    state, invariant, detail = _proof_status(proof)
    result = SynthResult(
        tactic_id, state, model_name=model_name, provider=provider, model=model,
        module=module, control_change=control_change, invariant_id=invariant,
        vulnerable="Vulnerable", guarded="Guarded", detail=detail, proof=proof)
    if state != PROVEN:
        return result
    try:
        entry: GeneratedModel = register(
            base, source=module, model_name=model_name,
            vulnerable="Vulnerable", guarded="Guarded",
            invariant_id=invariant, control_change=control_change,
            tactic_id=tactic_id,
            manifest_extra={"provider": provider, "model": model,
                            "proof": proof, "created_at": time.strftime(
                                "%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    except (FileExistsError, OSError, ValueError) as exc:
        return SynthResult(tactic_id, REFUSED, model_name=model_name,
                           provider=provider, model=model, module=module,
                           control_change=control_change, invariant_id=invariant,
                           detail=str(exc), proof=proof)
    result.path = entry.path
    result.detail = f"proven and registered at {entry.path}"
    return result


def render(result: SynthResult) -> str:
    lines = [f"synthesize: {result.tactic_id} -> {result.status}"]
    if result.model_name:
        lines.append(f"  model: {result.model_name}")
    if result.provider:
        lines.append(f"  provider: {result.provider}"
                     + (f" / {result.model}" if result.model else ""))
    if result.invariant_id:
        lines.append(f"  invariant: {result.invariant_id}")
    if result.control_change:
        lines.append(f"  control: {result.control_change}")
    if result.path:
        lines.append(f"  registered: {result.path}")
    if result.detail:
        lines.append(f"  {result.detail}")
    lines.append("  a proven pair is a model claim, never a finding")
    return "\n".join(lines)


__all__ = [
    "INVALID", "INCOMPLETE", "NO_PROVIDER", "PROVEN", "REFUSED",
    "SynthResult", "render", "synthesize", "validate_module",
]
