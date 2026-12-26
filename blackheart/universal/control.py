"""The control experiment for a language model: replay the witness twice.

A declarative model can say "this sequence breaks the invariant". It cannot, by
itself, prove that the *real* code does -- and it has no way to show that a
guarded twin does not. For the compiled chains the pipeline has a Foundry PoC and
a source-level control. For the token models (JavaScript/TypeScript, Python) this
module supplies the equivalent: the same witness is executed on the target source
and on the control source through the language's own runtime, and the pair of
outcomes decides.

The replay engine is concrete execution (``dynamic-python`` /
``dynamic-node``), a *different* semantics family from the declarative model that
produced the witness, which is what makes the result an independent
verification rather than a re-run.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

__all__ = ["ControlReplay", "replay_control"]

_SUPPORTED = ("python", "javascript", "move", "cairo")


@dataclass
class ControlReplay:
    status: str = "UNAVAILABLE"     # CONTROL_DISCRIMINATED | CONTROL_ALSO_VULNERABLE |
                                    # WITNESS_DID_NOT_REPRODUCE | UNSUPPORTED | UNAVAILABLE
    language: str = ""
    target: dict = field(default_factory=dict)
    control: dict = field(default_factory=dict)
    detail: str = ""

    @property
    def discriminates(self) -> bool:
        return self.status == "CONTROL_DISCRIMINATED"

    def to_dict(self) -> dict:
        return {"status": self.status, "language": self.language,
                "target": self.target, "control": self.control,
                "detail": self.detail,
                "discriminates": self.discriminates,
                "producer_semantics": "declarative-model",
                "verifier_semantics": ("dynamic-python" if self.language == "python"
                                       else "dynamic-node")}


def _source_file(path: str) -> str:
    """The file the model was read from: a path may name a tree.

    The universal layer materializes a target into a directory, and the token
    model is derived from the one file that holds a class with a balance map.
    """
    from pathlib import Path

    candidate = Path(path).expanduser()
    if candidate.is_file():
        return str(candidate)
    if not candidate.is_dir():
        return ""
    files = sorted(p for ext in ("*.py", "*.js", "*.ts", "*.move", "*.cairo")
                   for p in candidate.rglob(ext)
                   if "node_modules" not in p.parts and "test" not in p.name.lower())
    return str(files[0]) if len(files) == 1 else ""


def _outcome(result: Any) -> dict:
    return {"status": str(getattr(result, "status", "")),
            "detail": str(getattr(result, "detail", ""))[:400]}


def replay_control(*, source: str, control: str, steps: list[dict],
                   contract: str = "") -> ControlReplay:
    """Replay ``steps`` on the target and on its guarded twin, for real."""
    from ..ingest.source_model import derive_model_target

    if not source or not control:
        return ControlReplay(detail="a control replay needs both sources")
    if not steps:
        return ControlReplay(detail="no witness steps to replay")
    source = _source_file(source)
    control = _source_file(control)
    if not source or not control:
        return ControlReplay(
            detail="the replay needs the model's own source file, and the tree "
                   "holds more than one candidate (name the file explicitly)")

    try:
        derived = derive_model_target(source, contract=contract)
    except Exception as exc:  # noqa: BLE001 -- an unmodelled tree is the answer
        return ControlReplay(detail=f"the target model could not be derived: "
                                    f"{type(exc).__name__}: {str(exc)[:200]}")
    kind = str(getattr(derived, "kind", ""))
    if kind not in _SUPPORTED:
        return ControlReplay(
            language=kind, status="UNSUPPORTED",
            detail=f"no language-replay control for model kind {kind!r}; the "
                   f"witness stays uncontrolled")
    try:
        # The twin must derive a model at all; a tree that does not is a gap,
        # never evidence that the control rejected the attack.
        derive_model_target(control, contract=contract)
    except Exception as exc:  # noqa: BLE001 -- a twin that does not model is a gap
        return ControlReplay(language=kind,
                             detail=f"the control model could not be derived: "
                                    f"{type(exc).__name__}: {str(exc)[:200]}")

    from ..ingest.js_ts_repro import _ops_payload
    from ..repro.lang import LanguageReproSpec, run_language_repro

    name = str(getattr(derived.target, "name", ""))
    class_name = name.split(":", 1)[1] if ":" in name else name
    try:
        payload = _ops_payload(derived, steps)
    except Exception as exc:  # noqa: BLE001 -- an unaligned witness is a gap
        return ControlReplay(language=kind,
                             detail=f"the witness does not align with the model's "
                                    f"parameter order: {str(exc)[:200]}")

    def _run(path: str) -> dict:
        spec = LanguageReproSpec(language=kind, source=path,
                                 class_name=class_name, steps=tuple(payload))
        return _outcome(run_language_repro(spec))

    target_outcome = _run(source)
    control_outcome = _run(control)
    replay = ControlReplay(language=kind, target=target_outcome,
                           control=control_outcome)

    if target_outcome["status"] == "UNMODELLED":
        replay.status = "UNSUPPORTED"
        replay.detail = ("the replay harness cannot express this module, so the "
                         f"witness is uncontrolled: {target_outcome['detail'][:200]}")
        return replay
    if target_outcome["status"] == "UNAVAILABLE":
        detail = target_outcome["detail"] or ""
        if "no reproduction adapter" in detail:
            replay.status = "UNSUPPORTED"
            replay.detail = (f"no runtime adapter for {kind!r}, so the witness is "
                             f"uncontrolled: {detail[:200]}")
        else:
            replay.status = "UNAVAILABLE"
            replay.detail = f"the runtime is not installed: {detail[:200]}"
        return replay

    if target_outcome["status"] == "REPRODUCED":
        if control_outcome["status"] == "REPRODUCED":
            replay.status = "CONTROL_ALSO_VULNERABLE"
            replay.detail = ("the control reproduces the witness too, so the "
                             "sequence is not a defect of the target's code")
        elif control_outcome["status"] == "FAIL":
            replay.status = "CONTROL_DISCRIMINATED"
            replay.detail = ("the witness reproduces on the target and the guarded "
                             "control rejects it")
        else:
            replay.detail = (f"the control did not run: {control_outcome['status']} "
                             f"{control_outcome['detail'][:160]}")
    else:
        replay.status = "WITNESS_DID_NOT_REPRODUCE"
        replay.detail = (f"the model's witness did not reproduce on the real code: "
                         f"{target_outcome['status']} {target_outcome['detail'][:160]}")
    return replay
