"""Lift a broken relation from the model to the real source, or say why not.

``investigate`` finds a relation the model breaks and resolves a *model-level*
oracle (a guarded twin, a peer, the corpus). This module takes the next rung:
it replays the witness on the **actual** source through the language's snapshot
harness and evaluates the relation with the engine's own predicate
(:func:`blackheart.relations.discover._holds`), against the guarded twin.

``BOUND`` is claimed only when the real target breaks the relation **and** the
guarded twin rejects the same sequence. Every other outcome names its reason:
``NOT_REPRODUCED``, ``REPRODUCED_UNCONTROLLED``, ``CONTROL_UNSOUND``,
``UNAVAILABLE`` (no runtime) and ``UNEXECUTABLE`` (no snapshot harness for the
language, or a Solidity target whose shape the harness cannot read). A relation
stays a lead about the model until it is ``BOUND``.
"""

from __future__ import annotations

from typing import Any, Optional

from .discover import _flatten, _holds
from .unnamed import UnnamedReport

#: A language whose snapshot harness exists. Others are ``UNEXECUTABLE``.
_SNAPSHOT_LANGUAGES = ("javascript", "typescript", "python", "solidity")


def _snapshots(model: Any, steps: tuple[dict, ...], source: str, language: str,
               fields: tuple[str, ...]):
    if language == "solidity":
        from .solidity import run_solidity_snapshot

        return run_solidity_snapshot(model, steps, source, fields)

    from ..ingest.js_ts_repro import _ops_payload, run_js_ts_snapshot

    if language in ("javascript", "typescript"):
        return run_js_ts_snapshot(model, steps, source_path=source)
    if language == "python":
        from ..repro.lang import LanguageReproSpec, run_python_snapshot

        payload = _ops_payload(model, steps)
        cls = getattr(model, "name", "")
        cls = cls.split(":", 1)[1] if ":" in cls else cls
        spec = LanguageReproSpec(language="python", source=source,
                                 class_name=cls, steps=tuple(payload))
        return run_python_snapshot(spec)
    raise ValueError(f"no relation snapshot replay for language {language!r}")


def _broke(relation: Any, snapshots: list[dict], steps: tuple[dict, ...]) -> tuple[bool, int]:
    """True at the first step whose state breaks ``relation`` (the model's own rule)."""
    flat = [_flatten(snap) for snap in snapshots]
    for index in range(1, len(flat)):
        actor = steps[index - 1].get("actor", "") if index - 1 < len(steps) else ""
        if not _holds(relation, flat[index - 1], flat[index], actor):
            return True, index
    return False, -1


def execute_relations(report: UnnamedReport, *, source: str = "",
                      control_source: str = "", contract: str = "",
                      timeout: int = 30) -> UnnamedReport:
    """Replay every broken relation on the real source and record its rung.

    The model is re-derived from ``source`` (so the harness knows the parameter
    order), and the guarded twin from ``control_source``. A verdict with no
    witness steps, or of the ``liveness`` family (a graph property, not a step
    sequence), is left unexecuted -- never marked clean.
    """
    from ..ingest.source_model import derive_model_target

    language = (report.language or "").lower()
    try:
        derived = derive_model_target(source, contract=contract)
        model = derived
        language = (derived.language or language).lower()
    except Exception as exc:
        for verdict in report.verdicts:
            verdict.execution = "UNAVAILABLE"
            verdict.execution_detail = f"the model could not be re-derived: {exc}"
        return report
    control: Optional[Any] = None
    if control_source:
        try:
            control = derive_model_target(control_source, contract=contract)
        except Exception as exc:
            control = None
            report.note = (report.note + "; " if report.note else "") + \
                f"the control model could not be derived: {exc}"

    for verdict in report.verdicts:
        if verdict.relation.kind == "liveness" or not verdict.steps:
            continue
        if language not in _SNAPSHOT_LANGUAGES:
            verdict.execution = "UNEXECUTABLE"
            verdict.execution_detail = (
                f"no relation snapshot replay for language {language!r}; "
                "the model-level oracle stands")
            continue
        target_run = _snapshots(model, verdict.steps, source, language,
                                verdict.relation.fields)
        if target_run.status != "SNAPSHOTS":
            verdict.execution = target_run.status
            verdict.execution_detail = target_run.detail
            continue
        broke, at = _broke(verdict.relation,
                           target_run.observed.get("snapshots", []), verdict.steps)
        if not broke:
            verdict.execution = "NOT_REPRODUCED"
            verdict.execution_detail = "the real source held the relation"
            continue
        if control is None:
            verdict.execution = "REPRODUCED_UNCONTROLLED"
            verdict.execution_detail = (
                "the real target broke the relation; no guarded twin was supplied")
            continue
        control_run = _snapshots(control, verdict.steps, control_source, language,
                                 verdict.relation.fields)
        if control_run.status != "SNAPSHOTS":
            verdict.execution = "REPRODUCED_UNCONTROLLED"
            verdict.execution_detail = (
                f"the real target broke the relation; the control could not run "
                f"({control_run.status}: {control_run.detail})")
            continue
        control_broke, _ = _broke(verdict.relation,
                                  control_run.observed.get("snapshots", []),
                                  verdict.steps)
        if control_broke:
            verdict.execution = "CONTROL_UNSOUND"
            verdict.execution_detail = "the guarded twin broke the relation too"
        else:
            verdict.execution = "BOUND"
            verdict.execution_detail = (
                f"the real target broke the relation at step {at}; "
                "the guarded twin rejected the same sequence")
    return report
