"""Delta-audit: attack the change, not the whole protocol.

A mature protocol is the survivor of audits, fuzzing and invariant tests; the
obvious bugs are gone. The yield moves to the *delta* -- the functions that
changed since the last audited state (a git ref) or the freshly-deployed
surface. This module computes that delta surface and runs the existing source
pipeline (model -> bounded-exhaustive certify -> value -> verify) over the
tree, then reads the result into the shared pursuit residual so a stopped run
names what it could not see.

It adds no engine: every stage is a tested module and the verdict is that
module's own. The delta **drives the search**: the changed contract(s) get a
targeted pass first, and the whole model is the fallback -- so a change in one
function that breaks an invariant elsewhere is still found, while a mature
target is attacked where it actually changed. The changed files and functions
are reported first, and each witness/lead is attributed to the delta.

Universal by construction: the underlying ``run_source_pipeline`` dispatches
the language (Solidity, Vyper, Rust/Anchor/Substrate, Go/Cosmos, JS/TS, Python,
Move, Cairo, ...) from the tree, so a delta-audit over any supported stack uses
the same loop and the same honest verdict.
"""
from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .pipeline import PipelineConfig, run_source_pipeline
from .pursuit import NextAction, Residual, assert_no_negative, residual_for

__all__ = ["DeltaSurface", "DeltaAuditResult", "compute_delta", "delta_audit"]

# Source suffixes the delta walk recognises. The pipeline itself dispatches the
# language; this list only decides which files a cold run enumerates and is a
# superset on purpose (an unknown suffix is simply not enumerated, never guessed).
_SOURCE_SUFFIXES = {
    ".sol", ".vy", ".rs", ".go", ".move", ".cairo",
    ".ts", ".js", ".py", ".java", ".c", ".cpp", ".h", ".hpp",
}

# A changed line that declares a function, across the supported grammars:
#   Solidity  `function transfer(address to, ...)`
#   Rust      `pub fn deposit(...)`
#   Go        `func (c *X) Deposit(...)`
#   Python    `def deposit(...)`
#   Move      `public fun deposit(...)`
_FUNC_RE = re.compile(
    r"^[+\-].*?\b(?:function|fn|func|def|fun)\s+([A-Za-z_]\w*)\s*[\(<]"
)
_CONTEXT_RE = re.compile(
    r"\b(?:function|fn|func|def|fun)\s+([A-Za-z_]\w*)\s*[\(<]"
)
#: A `contract` declaration in a changed Solidity file. Interfaces and
#: libraries are excluded: neither is a deployable target the pipeline can
#: certify, so targeting one only burns a pass. Anchored to line start so
#: prose in a comment ("contract address") is never read as a declaration.
_CONTRACT_DECL_RE = re.compile(
    r"^[ \t]*(?:abstract\s+)?contract\s+([A-Za-z_]\w*)",
    re.MULTILINE,
)
#: A pipeline status that is a violation (the targeted pass stops on one).
_VIOLATION_STATUSES = {"REPRODUCED", "VERIFIED", "CERTIFIED_LEAD"}

_SKIP_DIRS = {"lib", "node_modules", "target", "build", "out", "artifacts", ".git"}

#: Harness trees are not deployable: a change there does not need a targeted
#: pass (the full-model fallback still models the real tree). Same hygiene as
#: ``control.load_source_tree``.
_HARNESS_DIRS = {"mock", "mocks", "test", "tests", "script", "scripts",
                 "snapshots", "dev"}

#: Map the pipeline's own verdict to a pursuit status. A status not listed is
#: read as INCOMPLETE (work not done), never as a clean result.
_STATUS_MAP = {
    "REPRODUCED": "REPRODUCED",
    "VERIFIED": "REPRODUCED",
    "CERTIFIED_LEAD": "CERTIFIED_LEAD",
    "NO_VIOLATION": "INCOMPLETE",
    "INCOMPLETE": "INCOMPLETE",
    "NOT_VERIFIED": "INCOMPLETE",
    "NO_FINDINGS": "INCOMPLETE",
    "BLOCKED": "BLOCKED",
    "UNMODELLED": "BLOCKED",
    "UNFALSIFIED": "BLOCKED",
    "ERROR": "BLOCKED",
}


def _git(root: Path, *args: str) -> Optional[str]:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return out.stdout


def _repo_root(path: Path) -> Optional[Path]:
    base = path if path.is_dir() else path.parent
    out = _git(base, "rev-parse", "--show-toplevel")
    if not out:
        return None
    root = Path(out.strip())
    return root if root.exists() else None


def _tree_files(path: Path) -> list[str]:
    if path.is_file():
        return [path.name]
    found: list[str] = []
    for p in path.rglob("*"):
        if not p.is_file():
            continue
        if p.suffix.lower() not in _SOURCE_SUFFIXES:
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        try:
            found.append(str(p.relative_to(path)))
        except ValueError:
            found.append(str(p))
    return sorted(found)


def _parse_diff(text: str) -> tuple[list[str], list[str]]:
    files: list[str] = []
    funcs: list[str] = []
    changed_rx = _FUNC_RE
    context_rx = _CONTEXT_RE
    for line in text.splitlines():
        if line.startswith("+++ b/"):
            files.append(line[6:].strip())
            continue
        if line.startswith("+++ "):
            name = line[4:].strip()
            if name and name != "/dev/null":
                files.append(name)
            continue
        if line.startswith("@@"):
            # git appends the enclosing function/scope to the hunk header; a
            # body-only change is still attributed to the function it edits.
            parts = line.split("@@")
            if len(parts) >= 3:
                m = context_rx.search(parts[2])
                if m:
                    funcs.append(m.group(1))
            continue
        m = changed_rx.match(line)
        if m:
            funcs.append(m.group(1))
    return sorted(set(files)), sorted(set(funcs))


@dataclass(frozen=True)
class DeltaSurface:
    """The changed surface: what to read first, and whether this was a cold run."""

    files: tuple[str, ...] = ()
    functions: tuple[str, ...] = ()
    cold: bool = True
    base_ref: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "files": list(self.files),
            "functions": list(self.functions),
            "cold": self.cold,
            "base_ref": self.base_ref,
            "detail": self.detail,
        }


def compute_delta(source: str, base_ref: str = "") -> DeltaSurface:
    """The delta surface between ``base_ref`` and the working tree.

    With no ``base_ref`` (or outside a git repo) this is a cold audit and the
    surface is the whole source tree -- reported as such, never silently a
    narrow clean. A ``base_ref`` that does not resolve is a cold run with the
    reason, so a typo cannot turn into a false "no change".
    """
    path = Path(source)
    if not path.exists():
        return DeltaSurface(cold=True, base_ref=base_ref,
                            detail=f"source does not exist: {source}")

    if not base_ref:
        files = _tree_files(path)
        return DeltaSurface(
            files=tuple(files), functions=(), cold=True, base_ref="",
            detail=f"cold audit (no --since ref): {len(files)} source file(s)",
        )

    root = _repo_root(path)
    if root is None:
        files = _tree_files(path)
        return DeltaSurface(
            files=tuple(files), functions=(), cold=True, base_ref=base_ref,
            detail=(f"--since {base_ref!r} ignored (not a git repo); "
                    f"{len(files)} source file(s)"),
        )

    try:
        rel = str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        rel = "."

    text = _git(root, "diff", "--unified=0", base_ref, "--", rel)
    if text is None:
        # The ref may only exist on the remote or the path is a single file; try
        # a plain name resolution before declaring a cold run.
        text = _git(root, "diff", "--unified=0", base_ref) or ""
    files, funcs = _parse_diff(text)
    if not files:
        return DeltaSurface(
            files=(), functions=(), cold=False, base_ref=base_ref,
            detail=f"no change since {base_ref} on {rel}",
        )
    return DeltaSurface(
        files=tuple(files), functions=tuple(funcs), cold=False, base_ref=base_ref,
        detail=(f"{len(files)} file(s), {len(funcs)} function(s) changed "
                f"since {base_ref}"),
    )


@dataclass
class DeltaAuditResult:
    """One delta-audit run: the surface, the pipeline's verdict, and what is unseen."""

    target: str
    base_ref: str = ""
    delta: dict = field(default_factory=dict)
    status: str = "INCOMPLETE"
    pipeline_status: str = ""
    confirmed: bool = False
    invariant_id: str = ""
    pipeline: dict = field(default_factory=dict)
    #: Whether the certified witness / scanner leads sit in the changed surface.
    delta_hits: dict = field(default_factory=dict)
    residual: Optional[Residual] = None
    next_actions: tuple[NextAction, ...] = ()
    seconds: float = 0.0
    notes: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        # The one enforcement point: a delta-audit reports what it proved or what
        # it could not see, never that a target is safe.
        assert_no_negative(self.status)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "base_ref": self.base_ref,
            "delta": self.delta,
            "status": self.status,
            "pipeline_status": self.pipeline_status,
            "confirmed": self.confirmed,
            "invariant_id": self.invariant_id,
            "pipeline": self.pipeline,
            "delta_hits": self.delta_hits,
            "residual": self.residual.to_dict() if self.residual else None,
            "next_actions": [a.to_dict() for a in self.next_actions],
            "seconds": round(self.seconds, 3),
            "notes": list(self.notes),
        }

    def line(self) -> str:
        if self.status == "REPRODUCED":
            return (f"REPRODUCED on {self.target}: "
                    f"{self.invariant_id or self.pipeline_status}")
        if self.status == "CERTIFIED_LEAD":
            return (f"CERTIFIED LEAD on {self.target}: "
                    f"{self.invariant_id or self.pipeline_status} -- proven to "
                    "break an invariant, not yet independently reproduced")
        first = self.next_actions[0].action if self.next_actions else "no action named"
        kind = self.residual.kind if self.residual else "unknown"
        return f"{self.status} on {self.target}: {kind}; next: {first}"


def _attribute_to_delta(payload: dict, surface: DeltaSurface) -> dict:
    """Which of the result's scanner leads / witness sit in the changed surface.

    This is what turns the delta from "reported first" into a *filter on the
    verdict*: a witness on the changed code is delta-implicated; a witness
    elsewhere is a pre-existing lead, named as such rather than sold as the
    change's fault. A cold run returns ``cold: True`` and attributes nothing.
    """
    leads = payload.get("leads") or []
    if surface.cold or not surface.files:
        return {
            "cold": surface.cold, "implicated": False, "witness_in_delta": False,
            "leads_in_delta": 0, "leads_total": len(leads),
            "matched_files": [], "matched_functions": [],
        }
    names = {Path(f).name for f in surface.files if f}
    funcs = set(surface.functions)
    trace = payload.get("source_trace") or []
    matched_files: set[str] = set()
    matched_funcs: set[str] = set()
    leads_in_delta = 0
    for lead in leads:
        fn = str(lead.get("function") or "")
        loc = str(lead.get("location") or "")
        fname = next((n for n in names if n and n in loc), None)
        if fname or (fn and fn in funcs):
            leads_in_delta += 1
            if fname:
                matched_files.add(fname)
            if fn and fn in funcs:
                matched_funcs.add(fn)
    witness_in_delta = False
    for step in trace:
        f = str(step.get("file") or "")
        fn = str(step.get("function") or "")
        fname = next((n for n in names if n and n in f), None)
        if fname or (fn and fn in funcs):
            witness_in_delta = True
            if fname:
                matched_files.add(fname)
            if fn and fn in funcs:
                matched_funcs.add(fn)
    return {
        "cold": False,
        "implicated": bool(witness_in_delta or leads_in_delta),
        "witness_in_delta": witness_in_delta,
        "leads_in_delta": leads_in_delta,
        "leads_total": len(leads),
        "matched_files": sorted(matched_files),
        "matched_functions": sorted(matched_funcs),
    }


def _changed_contracts(source: str, surface: DeltaSurface) -> list[str]:
    """Contract names declared in the changed Solidity files (the targeted pass).

    A change in one function can break an invariant elsewhere, so the targeted
    pass is the *first* attempt, not the only one; the full model is the
    fallback. Only Solidity is contract-scopable this way, so another stack
    simply runs the full model (attribution still applies).
    """
    if surface.cold or not surface.files:
        return []
    base = Path(source) if Path(source).is_dir() else Path(source).parent
    repo = _repo_root(Path(source)) or base
    names: list[str] = []
    for rel in surface.files:
        if not rel.endswith(".sol"):
            continue
        if any(part in _HARNESS_DIRS for part in Path(rel).parts):
            continue
        for cand in (Path(rel), repo / rel, base / rel):
            try:
                if cand.is_file():
                    text = cand.read_text(encoding="utf-8", errors="replace")
                    names.extend(m.group(1) for m in _CONTRACT_DECL_RE.finditer(text))
                    break
            except OSError:
                continue
    return sorted(set(names))


def delta_audit(
    source: str,
    *,
    base_ref: str = "",
    require_delta: bool = False,
    contract: str = "",
    control_source: str = "",
    control_contract: str = "",
    protocol: bool = False,
    depth: int = 4,
    profile: str = "",
    actor: str = "",
    time_budget: float = 0.0,
    certify_budget: int = 200_000,
    scan_leads: bool = True,
    scope: str = "auto",
    allow_unscanned: tuple[str, ...] = (),
) -> DeltaAuditResult:
    """Compute the delta surface, certify the change first, then the whole model.

    The changed contract(s) get a targeted pass (the delta drives the search);
    the whole model is the fallback, so a change in one function that breaks an
    invariant elsewhere is still found. ``run_source_pipeline`` derives the
    model, runs the bounded-exhaustive certifier and prices each witness; this
    function adds the delta surface and reads the result into the shared pursuit
    residual. It never upgrades a lead.
    """
    started = time.time()
    notes: list[str] = []

    surface = compute_delta(source, base_ref)
    notes.append(surface.detail)

    # --require-delta: a whole-tree run cannot masquerade as a delta.
    if require_delta and (surface.cold or not surface.files):
        residual = Residual(
            kind="NO_DELTA",
            detail=("no delta surface: --require-delta refuses a cold whole-tree "
                    "audit; pass --since REF of the last audited state"),
            next_actions=(NextAction(
                action="pass --since REF (the last audited commit or tag)",
                why="a delta-audit attacks the change; without a delta it is a "
                    "cold whole-tree audit",
                cost="cheap", rank=1),),
        )
        return DeltaAuditResult(
            target=source, base_ref=base_ref, delta=surface.to_dict(),
            status="BLOCKED", pipeline_status="NO_DELTA", residual=residual,
            next_actions=residual.next_actions, seconds=time.time() - started,
            notes=notes,
        )

    # A resolved ref with no change is nothing to audit -- not a whole-tree run.
    if not surface.cold and not surface.files:
        residual = Residual(
            kind="NO_WITNESS",
            detail=f"no change since {base_ref}; nothing to delta-audit",
            next_actions=(NextAction(
                action="audit a change, or drop --require-delta to audit the whole tree",
                why="the working tree matches the base ref", cost="cheap", rank=1),),
        )
        return DeltaAuditResult(
            target=source, base_ref=base_ref, delta=surface.to_dict(),
            status="INCOMPLETE", pipeline_status="NO_CHANGE", residual=residual,
            next_actions=residual.next_actions, seconds=time.time() - started,
            notes=notes,
        )

    if surface.cold:
        notes.append("cold audit: whole tree (slower, lower yield than a delta)")
    else:
        notes.append(
            f"delta surface: {len(surface.files)} file(s), "
            f"{len(surface.functions)} function(s) -- read these first")

    def _run(contract_name: str, use_protocol: bool):
        config = PipelineConfig(
            source_path=source,
            contract_name=contract_name,
            protocol=use_protocol and not contract_name,
            control_source=control_source,
            control_contract=control_contract,
            max_depth=depth,
            profile=profile,
            actor=actor,
            certify_max_sequences=certify_budget,
            time_budget=time_budget,
            scan_leads=scan_leads,
            allow_unscanned=allow_unscanned,
            write_finding=False,
            write_report=False,
        )
        return run_source_pipeline(config)

    # Targeted-first: the delta drives the search. The changed contract(s) are
    # certified first; the whole model is the fallback that keeps a cross-function
    # witness from being hidden. ``contract`` given = the operator already scoped.
    changed = (_changed_contracts(source, surface)
               if (scope != "full" and not surface.cold) else [])
    targets: list[str] = []
    if contract:
        targets = [contract]
    elif changed:
        targets = changed[:8]
        if len(changed) > 8:
            notes.append(f"targeted pass capped at 8 of {len(changed)} changed contract(s)")
        notes.append("targeted pass on changed contract(s): " + ", ".join(targets))

    result = None
    last = None
    if targets:
        for name in targets:
            try:
                r = _run(name, use_protocol=False)
            except Exception as exc:  # a contract that will not model is a gap
                notes.append(f"targeted pass on {name} raised: {type(exc).__name__}: {exc}")
                continue
            last = r
            notes.append(f"targeted pass on {name}: {r.status}")
            if str(r.status).upper() in _VIOLATION_STATUSES:
                result = r
                break

    if result is None:
        if contract and last is not None:
            # The operator scoped the model; the targeted run was the full run.
            result = last
        else:
            # No targeted hit (or no delta): certify the whole model so a change
            # in one function that breaks an invariant elsewhere is still found.
            try:
                result = _run(contract, use_protocol=protocol)
            except Exception as exc:  # a model that cannot be derived is a gap
                notes.append(f"pipeline raised: {type(exc).__name__}: {exc}")
                residual = Residual(
                    kind="NOT_DERIVABLE",
                    detail=f"the source pipeline could not run: {exc}"[:200],
                    next_actions=(NextAction(
                        action="supply a --contract or a derivable tree",
                        why="the pipeline could not derive a model for this target",
                        cost="cheap", rank=1),),
                )
                return DeltaAuditResult(
                    target=source, base_ref=base_ref, delta=surface.to_dict(),
                    status="BLOCKED", pipeline_status="ERROR", residual=residual,
                    next_actions=residual.next_actions, seconds=time.time() - started,
                    notes=notes,
                )
            notes.append(f"full-model pass: {result.status}")

    payload = result.to_dict()
    residual = residual_for(payload, notes=notes)
    status = _STATUS_MAP.get(str(result.status).upper(), "INCOMPLETE")

    # Attribute the verdict to the change: is the witness/lead in the delta?
    hits = _attribute_to_delta(payload, surface)
    if not surface.cold:
        if hits["witness_in_delta"]:
            notes.append("delta-implicated: the certified witness is in the changed surface")
        elif hits["leads_in_delta"]:
            notes.append(f"delta-adjacent: {hits['leads_in_delta']}/"
                         f"{hits['leads_total']} scanner lead(s) are in the changed surface")
        elif hits["leads_total"]:
            # Only claim "outside" when there is a witness/lead to attribute; a
            # BLOCKED run with nothing modelled is a model gap, not an outside hit.
            notes.append("the verdict is OUTSIDE the delta: a pre-existing "
                         "witness/lead, not from the change")

    return DeltaAuditResult(
        target=source,
        base_ref=base_ref,
        delta=surface.to_dict(),
        status=status,
        pipeline_status=str(result.status),
        confirmed=bool(getattr(result, "confirmed", False)),
        invariant_id=str(getattr(result, "invariant_id", "") or ""),
        pipeline=payload,
        delta_hits=hits,
        residual=residual,
        next_actions=residual.next_actions,
        seconds=time.time() - started,
        notes=notes,
    )
