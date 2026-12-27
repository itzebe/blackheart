"""Find -> verify -> fix: a certified witness becomes a proven patch and a diff.

This is the local form of an autonomous remediation agent (CodeMender's shape).
It is composed from :mod:`blackheart.assurance.certify` (find),
:func:`blackheart.patch.control_for` (verify the patch against the same witness)
and :func:`blackheart.patch.render_control` (render the patch into the source).

The patch is a *model* patch: it proves the witness is specific to a missing
precondition, and it is never a finding. The rendered source is a proposal an
operator reviews, not a fix that was applied.
"""

from __future__ import annotations

import difflib
import re
import shutil
import tempfile

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from ..assurance.certify import CertifyConfig, certify
from ..control import load_source_tree
from ..ingest.solidity import ContractSurface, scan_source
from ..ingest.synthesize import synthesize
from ..models import AttackStep
from ..patch import _body_open, control_for, render_control, render_statement
from ..toolchain.enforce import load_record

STATUSES = ("PROVEN", "STILL_VIOLATES", "NOT_APPLICABLE", "BLOCKED", "NO_WITNESS")


@dataclass
class Remediation:
    """One find -> verify -> fix run."""

    target: str
    contract: str = ""
    status: str = "BLOCKED"
    invariant: str = ""
    operation: str = ""
    condition: str = ""
    strategy: str = ""
    target_violations: list[str] = field(default_factory=list)
    patched_violations: list[str] = field(default_factory=list)
    reason: str = ""
    diff: str = ""
    control_contract: str = ""
    source_patch: dict | None = None
    #: The execution layer over the model proof: ``VERIFIED_PATCH`` (the target
    #: reproduces and the patched control rejects, on a real Foundry run),
    #: ``PATCH_REJECTED`` (the proof did not survive execution),
    #: ``POC_UNAVAILABLE`` / ``POC_UNSUPPORTED`` / ``POC_ERROR`` (no execution
    #: evidence), or empty when the caller did not ask for a PoC.
    patch_status: str = ""
    poc: dict | None = None
    poc_control: dict | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def proven(self) -> bool:
        return self.status == "PROVEN"

    @property
    def verified(self) -> bool:
        return self.patch_status == "VERIFIED_PATCH"

    def to_dict(self) -> dict:
        return {
            "target": self.target, "contract": self.contract,
            "status": self.status, "proven": self.proven,
            "invariant": self.invariant, "operation": self.operation,
            "condition": self.condition, "strategy": self.strategy,
            "target_violations": list(self.target_violations),
            "patched_violations": list(self.patched_violations),
            "reason": self.reason, "diff": self.diff,
            "control_contract": self.control_contract,
            "source_patch": self.source_patch,
            "patch_status": self.patch_status, "verified": self.verified,
            "poc": self.poc, "poc_control": self.poc_control,
            "notes": list(self.notes),
        }

    def render(self) -> str:
        lines = [f"# Remediation — {self.contract or self.target}", ""]
        lines.append(f"status: {self.status}")
        if self.invariant:
            lines.append(f"invariant: {self.invariant}")
        if self.operation:
            lines.append(f"operation: {self.operation}")
        if self.condition:
            lines.append(f"patch: {self.strategy or 'precondition'} — `{self.condition}`")
        if self.target_violations:
            lines.append("target violations: " + ", ".join(self.target_violations))
        if self.patched_violations:
            lines.append("patched violations: " + ", ".join(self.patched_violations))
        if self.reason:
            lines.append(f"reason: {self.reason}")
        if self.diff:
            lines.append("")
            lines.append("```diff")
            lines.append(self.diff.rstrip("\n"))
            lines.append("```")
        if self.patch_status:
            lines.append(f"patch verification: {self.patch_status}")
            if self.poc:
                lines.append(
                    f"  poc: {self.poc.get('status', '')} — "
                    f"{self.poc.get('detail', '')}")
            if self.poc_control:
                lines.append(
                    f"  control: {self.poc_control.get('status', '')} — "
                    f"{self.poc_control.get('detail', '')}")
        for note in self.notes:
            lines.append(f"note: {note}")
        if self.verified:
            lines.append("")
            lines.append(
                "The patch is verified by execution: the target reproduces the "
                "witness and the patched control rejects it. It is still a "
                "proposal, not an applied fix.")
        elif self.patch_status == "PATCH_REJECTED":
            lines.append("")
            lines.append(
                "The model proof did not survive execution; this patch is not "
                "accepted. Read the PoC output before changing the source.")
        elif self.proven:
            lines.append("")
            lines.append(
                "The patch is a model patch, proven against the same witness; "
                "review it before applying it.")
        return "\n".join(lines) + "\n"


def remediate(
    source: str | Path,
    *,
    contract: str = "",
    depth: int = 4,
    max_sequences: int = 200_000,
    out_dir: str = "",
    compatibility: Any = None,
    repository: str = "",
    commit: str = "",
    protocol: bool = False,
    poc: bool = False,
    poc_timeout: int = 600,
    poc_runner: Any = None,
) -> Remediation:
    """Certify a contract, derive the patch its witness implies, and render it.

    ``compatibility`` is mandatory: the certifier refuses to touch a target
    without a validated record bound to it, so a missing record is ``BLOCKED``
    with the remedy, not a silent run.
    """
    root = Path(source)
    if root.is_file():
        # A single source file is read as its tree, the same way the pipeline
        # expands one; the control tree and the diff need the parent root.
        root = root.parent
    if compatibility is None:
        return Remediation(
            target=str(root), contract=contract, status="BLOCKED",
            reason=("no compatibility record: pass --compatibility RECORD; the "
                    "certifier refuses to touch an unbound target"))
    try:
        record = load_record(compatibility)
    except (FileNotFoundError, TypeError, ValueError) as exc:
        return Remediation(
            target=str(root), contract=contract, status="BLOCKED",
            reason=f"compatibility record could not be loaded: {exc}")
    surfaces = _surfaces(root)
    if not surfaces:
        return Remediation(
            target=str(root), contract=contract, status="BLOCKED",
            reason="no Solidity contract surface was recovered from this tree")
    if contract:
        candidates = [surface for surface in surfaces if surface.name == contract]
        if not candidates:
            return Remediation(
                target=str(root), contract=contract, status="BLOCKED",
                reason=f"contract {contract!r} is not in the tree")
        surface = candidates[0]
    else:
        surface = sorted(surfaces, key=lambda item: (item.name, item.path))[0]
        contract = surface.name
    registry = {item.name: item for item in surfaces}
    target: Any
    _report: Any
    try:
        if protocol:
            from ..ingest.protocol import build_protocol

            target, _report = build_protocol(
                registry, infer_links=True,
                roots=(contract,) if contract else ())
        else:
            target, _report = synthesize(surface, registry=registry)
    except Exception as exc:
        return Remediation(
            target=str(root), contract=contract, status="BLOCKED",
            reason=f"the model could not be derived: {type(exc).__name__}: {exc}")
    certificate = certify(target, CertifyConfig(
        max_depth=depth, max_sequences=max_sequences, price_findings=False))
    if not certificate.violations:
        return Remediation(
            target=str(root), contract=contract, status="NO_WITNESS",
            notes=[f"no witness within depth {depth} and {max_sequences} sequences; "
                   "a bounded negative is not a fix"])
    result = control_for(certificate, target, compatibility=record,
                         repository=repository, commit=commit)
    patch = result.patch
    remediation = Remediation(
        target=str(root), contract=contract, status=result.status,
        invariant=result.invariant,
        operation=patch.operation if patch else "",
        condition=patch.condition if patch else "",
        strategy=patch.strategy if patch else "",
        target_violations=list(result.target_violations),
        patched_violations=list(result.patched_violations),
        reason=result.reason,
        notes=[f"bounded to depth {depth} and {max_sequences} sequences"],
    )
    if not result.proven or patch is None:
        return remediation
    owner = patch.operation.rpartition(".")[0]
    patch_surface = next(
        (item for item in surfaces if item.name == owner), surface)
    statement = render_statement(patch)
    function_name = patch.operation.rpartition(".")[2] or patch.operation
    function_line = next(
        (item.line for item in patch_surface.functions
         if item.name == function_name), 0)
    original_path = Path(patch_surface.path)
    if not original_path.is_absolute() and not original_path.is_file():
        original_path = root / original_path
    try:
        original = original_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        remediation.notes.append(f"the original file could not be read for a diff: {exc}")
        return remediation
    if patch.strategy == "debit-before-payout":
        # The model inserts the debit before the payout. The top of the body is
        # before the guard that reads the claim, so a debit there makes every
        # withdrawal revert -- a denial of service that looks like a fix.
        try:
            patched, landed = _debit_before_payout_source(
                original, function_name, statement, function_line)
        except ValueError as exc:
            remediation.notes.append(f"the debit could not be placed: {exc}")
            return remediation
        remediation.source_patch = {
            "contract": patch_surface.name, "operation": patch.operation,
            "path": patch_surface.path, "line": landed, "statement": statement}
        remediation.diff = "".join(difflib.unified_diff(
            original.splitlines(keepends=True), patched.splitlines(keepends=True),
            fromfile=f"a/{patch_surface.path}", tofile=f"b/{patch_surface.path}"))
        if out_dir:
            from ..patch import write_control_tree

            write_control_tree(root, patch_surface.path, patched, out_dir)
            remediation.control_contract = patch_surface.name + "Control"
        if poc:
            _verify_poc(
                remediation, root, patch_surface, certificate,
                result.invariant, patched, record, repository, commit,
                protocol, poc_timeout, poc_runner, target=target)
        return remediation
    try:
        source_patch = render_control(
            patch, patch_surface, source_root=str(root), out_dir=out_dir)
    except Exception as exc:
        remediation.notes.append(
            f"the patch proved but could not be rendered into source: "
            f"{type(exc).__name__}: {exc}")
        return remediation
    remediation.source_patch = source_patch.to_dict()
    remediation.control_contract = source_patch.control_contract
    remediation.diff = source_patch.diff(original)
    if poc:
        _verify_poc(
            remediation, root, patch_surface, certificate,
            result.invariant, source_patch.source, record, repository, commit,
            protocol, poc_timeout, poc_runner, target=target)
    return remediation


def _verify_poc(
    remediation: Remediation,
    root: Path,
    patch_surface: ContractSurface,
    certificate: Any,
    invariant: str,
    patched_text: str,
    record: Any,
    repository: str,
    commit: str,
    protocol: bool,
    timeout: int,
    runner: Any,
    target: Any = None,
) -> None:
    """Run the target and the patched control as real Foundry tests.

    The model proof says the witness is specific to a missing precondition. The
    execution layer is what makes it a *verified* patch: the same witness must
    pass on the target and fail on the patched copy. A missing toolchain, a gate
    refusal or an unrenderable witness is ``POC_UNAVAILABLE`` -- the model proof
    stands, and the report says execution did not happen.
    """
    from ..patch import write_control_tree
    from ..pocgen import execute_source_poc, render_protocol_poc, render_source_poc

    control_contract = remediation.control_contract or (patch_surface.name + "Control")
    remediation.control_contract = control_contract
    temp = tempfile.mkdtemp(prefix="blackheart-forge-poc-")
    try:
        violation = next(
            (item for item in certificate.violations
             if item.get("invariant_id") == invariant),
            certificate.violations[0] if certificate.violations else None)
        if violation is None:
            remediation.patch_status = "POC_UNSUPPORTED"
            remediation.poc = {
                "status": "UNSUPPORTED",
                "detail": "the certificate has no witness to render",
            }
            return
        steps = [AttackStep(**step) for step in violation.get("minimal_sequence") or []]
        if not steps:
            remediation.patch_status = "POC_UNSUPPORTED"
            remediation.poc = {
                "status": "UNSUPPORTED",
                "detail": "the certificate's witness has no steps",
            }
            return
        write_control_tree(root, patch_surface.path, patched_text, temp)
        files = load_source_tree(root)
        merged = _merge_control_files(files, load_source_tree(temp))
        if protocol:
            surfaces = {item.name: item for item in _surfaces(root)}
            for item in _surfaces(Path(temp)):
                # The patched copy was re-keyed under control/ by the merge;
                # a surface that kept its original path would be imported from
                # the target's file, where the control's declarations do not
                # exist (a PoC that does not compile).
                key = f"control/{item.path}"
                surfaces.setdefault(
                    item.name, replace(item, path=key) if key in merged else item)
            seeds: dict[str, dict] = {}
            for _sn, _st in getattr(target, "targets", {}).items():
                _seed = getattr(_st, "seed", None)
                if not _seed or _sn not in surfaces:
                    continue
                seeds[_sn] = dict(_seed)
                _cname = f"{_sn}Control"
                if _cname in surfaces:
                    seeds[_cname] = dict(_seed)
            candidate = render_protocol_poc(
                merged, surfaces, steps, invariant, control_name=control_contract,
                seeds=seeds)
        else:
            candidate = render_source_poc(
                merged, patch_surface.name, patch_surface.path, steps, invariant,
                control_name=control_contract)
        remediation.poc = candidate.to_dict()
        if not candidate.rendered:
            remediation.patch_status = "POC_UNSUPPORTED"
            return
        component = str(getattr(record, "target_component", "") or "")
        if component in ("", "*"):
            component = patch_surface.name
        outcome = execute_source_poc(
            candidate, compatibility=record, target_component=component,
            repository=repository or str(getattr(record, "repository", "") or ""),
            commit=commit or str(getattr(record, "commit", "") or ""),
            timeout=timeout, runner=runner)
        remediation.poc = outcome.as_dict()
        if outcome.control is not None:
            remediation.poc_control = outcome.control.as_dict()
        if (outcome.status == "PASS" and outcome.control is not None
                and outcome.control.status == "FAIL"):
            remediation.patch_status = "VERIFIED_PATCH"
        elif outcome.status in ("FAIL", "CONTROL_ALSO_VULNERABLE"):
            remediation.patch_status = "PATCH_REJECTED"
        else:
            remediation.patch_status = "POC_UNAVAILABLE"
    except Exception as exc:  # noqa: BLE001 - execution is a recorded layer, not a sink
        remediation.patch_status = "POC_ERROR"
        remediation.poc = {
            "status": "ERROR", "detail": f"{type(exc).__name__}: {exc}"}
    finally:
        shutil.rmtree(temp, ignore_errors=True)


def _merge_control_files(
    files: dict[str, str], control_files: dict[str, str],
) -> dict[str, str]:
    """Merge the patched copy into the target's source map without a collision.

    A derived control is the target's own file with one statement added, so the
    two trees share a path. Re-key the copy under ``control/`` or the merge would
    replace the target with its control and the PoC would deploy the patched code
    twice.
    """
    if any(key in files for key in control_files):
        control_files = {f"control/{key}": text
                         for key, text in control_files.items()}
    return {**files, **control_files}


#: The call a debit must run in front of: value leaves, or code runs elsewhere.
_CALL = re.compile(r"\.(?:transfer|transferFrom|send|call)\s*[\({]|\.delegatecall\s*\(")


def _debit_before_payout_source(
    text: str, function: str, statement: str, line: int,
) -> tuple[str, int]:
    """Insert a debit immediately before the first external call in ``function``.

    The guard that reads the claim runs first, so the debit cannot zero it
    before the read; the payout then sends the amount it read. Returns the
    patched text and the 1-based line the statement landed on.
    """
    lines = text.splitlines(keepends=True)
    offsets, running = [], 0
    for line_text in lines:
        offsets.append(running)
        running += len(line_text)
    starts = (range(max(0, (line or 1) - 1), len(lines))
              if line else range(len(lines)))
    pattern = re.compile(r"\bfunction\s+" + re.escape(function) + r"\s*\(")
    for index in starts:
        match = pattern.search(lines[index])
        if match is None:
            continue
        opened = _body_open(text, offsets[index] + match.start())
        if opened < 0:
            continue
        call = _CALL.search(text, opened)
        if call is None:
            raise ValueError(
                f"{function!r} has no external call to debit in front of")
        line_start = text.rfind("\n", opened, call.start()) + 1
        indent_match = re.match(r"[ \t]*", text[line_start:])
        indent = indent_match.group(0) if indent_match else ""
        patched = text[:line_start] + f"{indent}{statement}\n" + text[line_start:]
        landed = text.count("\n", 0, line_start) + 1
        return patched, landed
    raise ValueError(f"no function body for {function!r} was found in the source")


def _surfaces(root: Path) -> list[ContractSurface]:
    surfaces: list[ContractSurface] = []
    for relative, text in load_source_tree(root).items():
        try:
            surfaces.extend(scan_source(text, relative))
        except Exception:
            continue
    return surfaces
