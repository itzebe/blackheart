"""Derive an executable target from a source tree, for the universal hunt.

Three shapes have a model: a Substrate pallet with a ``Total`` value and a
``Balances`` map, an Anchor program whose ``#[derive(Accounts)]`` structs declare
account authorization, and a Solidity tree, which is *composed* into one protocol
target so a cross-contract edge is part of the model instead of a declared blind
spot. Every model is BLACKHEART's own deterministic derivation of the source --
not a claim about a deployed program. This module is the single place that
decides which one a tree yields, so ``drive`` and ``hunt`` cannot disagree.

A local tree is identified by the tree itself (path plus a content digest), never
by a repository name it does not own, so the compatibility gate records what was
actually run and a nested engine inherits exactly that authority.
"""

from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager
from dataclasses import dataclass
import re
from pathlib import Path
from typing import Any, Callable, Iterator

__all__ = [
    "DerivedModel", "ModelNotDerivable", "derive_model_target",
    "find_control_contract", "source_authority",
]

#: Extensions whose content identifies a tree. Anything else is not source.
_SOURCE_SUFFIXES = (".sol", ".rs", ".vy", ".toml", ".lock")


class ModelNotDerivable(ValueError):
    """The source has no model BLACKHEART can certify today."""


@dataclass(frozen=True)
class DerivedModel:
    target: Any
    name: str
    kind: str  # "pallet" | "anchor" | "solidity"

    @property
    def language(self) -> str:
        if self.kind in ("pallet", "anchor"):
            return "rust"
        return self.kind


@contextmanager
def source_authority() -> Iterator[None]:
    """Hold a source-tree authority for the block when none is installed.

    A local tree has no third-party compatibility record to bind: its identity is
    the tree itself, which is exactly what the pipeline does for a source-only
    run. An authority already installed by the caller is inherited rather than
    replaced, so a nested derivation cannot widen it.
    """
    from ..toolchain.enforce import execution_authority, self_test_authority

    if execution_authority() is not None:
        yield
        return
    with self_test_authority("hunt-source"):
        yield


def derive_model_target(path: str, *, contract: str = "", rename_to: str = "") -> DerivedModel:
    """Build the one model ``path`` yields, or raise :class:`ModelNotDerivable`.

    Which languages can yield a model here is *not* decided in this module: the
    language registry (:mod:`blackheart.languages`) names the tier and the model
    families, and this function only knows how to derive the families listed in
    :data:`DERIVERS`. A language whose model lives behind another command names
    that command in the registry, so the refusal is specific instead of a shrug.

    ``rename_to`` renames the selected ``contract`` in the composed model. A
    control is a different implementation of the same interface (``SafeBank``
    beside ``VulnerableBank``), and the composition namespaces its sub-targets and
    invariants by contract name -- so a twin under its own name answers no step a
    witness names and declares no invariant the verifier looks for. Renaming the
    twin to the target's name is what lets the same witness replay on the patched
    body, exactly as the source pipeline already does. The single-target models
    ignore it on purpose: their invariant ids carry no contract prefix
    (``conservation``, not ``Bank:conservation``), so a differently-named twin is
    already replayable and must not be renamed.
    """
    from . import detect_language as _detect

    from .. import languages

    detected = _detect(str(path))
    language = languages.canonical(detected)
    if not language:
        # ``detect_language`` knows the languages ingest can model; a tree it
        # calls "unknown" may still hold a language the registry declares, so
        # the refusal names that language instead of shrugging.
        from ..intake import intake as _intake

        report = _intake(str(path))
        for identifier in report.languages:
            if languages.canonical(identifier):
                language = languages.canonical(identifier)
                detected = identifier
                break
    entry = languages.get(language)
    if entry is None:
        raise ModelNotDerivable(
            f"source language is {detected!r}, which is not in the language "
            "registry: no model is claimed, and none is guessed")
    if entry.tier != languages.TIER_EXECUTABLE:
        raise ModelNotDerivable(
            f"source language is {language!r}: tier {entry.tier}, not "
            f"{languages.TIER_EXECUTABLE}. "
            + (f"Run {entry.command!r}. " if entry.command else "")
            + entry.limitation)
    families = [family for family in entry.models if DERIVERS.get(family)]
    if len(families) == 1:
        return _identified(DERIVERS[families[0]](str(path), contract, detected,
                                                 rename_to), str(path))
    # More than one family: a tree is not refused because the first family's
    # shape is absent -- the next one is tried, and only the union is a refusal.
    errors: list[str] = []
    for family in families:
        try:
            return _identified(DERIVERS[family](str(path), contract, detected,
                                                rename_to), str(path))
        except ModelNotDerivable as exc:
            errors.append(f"{family}: {exc}")
    if errors:
        raise ModelNotDerivable("no model: " + " | ".join(errors))
    raise ModelNotDerivable(
        f"source language is {language!r}: its model ({', '.join(entry.models)}) "
        f"is derived by another command"
        + (f" -- run {entry.command!r}" if entry.command else "")
        + ". Nothing is guessed here")


def model_candidates(path: str | Path) -> tuple[str, ...]:
    """Every class under ``path`` that carries the shape a ledger model reads.

    One entry per *class*, because that is the unit the model measures: the JS/TS,
    Python and ledger models derive one class per subtree, so a tree holding two
    of them must not report "1 of 1". An entry is ``<file>:<Class>``.
    """
    from .js_ts_synth import _find_classes as js_classes
    from .js_ts_synth import _iter_source_files as js_files
    from .py_synth import _find_classes as py_classes
    from .py_synth import _iter_source_files as py_files

    root = Path(path).expanduser()
    files = [root] if root.is_file() else [*js_files(root), *py_files(root)]
    found: list[str] = []
    for candidate in files:
        try:
            text = candidate.read_text(encoding="utf-8")
        except OSError:
            continue
        if "balances" not in text:
            continue
        finder = py_classes if candidate.suffix.lower() == ".py" else js_classes
        for class_name, _body in finder(text):
            found.append(f"{candidate}:{class_name}")
    return tuple(found)


def _js_ts_model(path: str, contract: str = "", detected: str = "javascript",
                 rename_to: str = "") -> DerivedModel:
    from .js_ts_synth import compose_syntheses, synthesize_js_ts_all

    syntheses = synthesize_js_ts_all(path)
    if not syntheses:
        raise ModelNotDerivable(
            "no model: no JavaScript/TypeScript class with a balances map and a "
            f"value-moving method among {len(model_candidates(path))} class(es) read")
    if len(syntheses) == 1:
        single = syntheses[0]
        assert single.target is not None
        return DerivedModel(single.target, single.target.name, detected)
    composed = compose_syntheses(syntheses, "js-ts")
    if composed is None:
        raise ModelNotDerivable("no model: the classes found carry no operation")
    return DerivedModel(composed, composed.name, detected)


def _python_model(path: str, contract: str = "", detected: str = "python",
                  rename_to: str = "") -> DerivedModel:
    from .js_ts_synth import compose_syntheses
    from .py_synth import synthesize_python_all

    syntheses = synthesize_python_all(path)
    if not syntheses:
        raise ModelNotDerivable(
            "no model: no Python class with a balances map and a value-moving "
            f"method among {len(model_candidates(path))} class(es) read")
    if len(syntheses) == 1:
        single = syntheses[0]
        assert single.target is not None
        return DerivedModel(single.target, single.target.name, "python")
    composed = compose_syntheses(syntheses, "python")
    if composed is None:
        raise ModelNotDerivable("no model: the classes found carry no operation")
    return DerivedModel(composed, composed.name, "python")


def _ledger_model(language_name: str):
    def derive(path: str, contract: str = "", detected: str = "",
               rename_to: str = "") -> DerivedModel:
        from .js_ts_synth import compose_syntheses
        from .ledger_synth import synthesize_ledger_all

        syntheses = synthesize_ledger_all(path, language_name)
        if not syntheses:
            guidance = (" (for the Tact authorization surface, run "
                        "`blackheart ton hunt`)" if language_name == "tact" else "")
            raise ModelNotDerivable(
                f"no model: no {language_name} class with a balances map and a "
                "value-moving method was found" + guidance)
        if len(syntheses) == 1:
            single = syntheses[0]
            assert single.target is not None
            return DerivedModel(single.target, single.target.name, language_name)
        composed = compose_syntheses(syntheses, language_name)
        if composed is None:
            raise ModelNotDerivable("no model: the classes found carry no operation")
        return DerivedModel(composed, composed.name, language_name)

    return derive


def _vyper_model(path: str, contract: str = "", detected: str = "vyper",
                 rename_to: str = "") -> DerivedModel:
    """Vyper modules become the same ContractSurface the certifier consumes.

    The files are read through :func:`blackheart.source_tree.is_production_path`,
    the one hygiene rule every reader shares, so a mock or a test module under
    ``tests/`` is not part of the protocol's surface.
    """
    from .. import source_tree
    from .protocol import build_protocol
    from .vyper_synth import vyper_to_surface

    root = Path(path).expanduser()
    if root.is_file():
        files = [root]
    else:
        files = sorted(
            candidate for candidate in root.rglob("*.vy")
            if source_tree.is_production_path(candidate.relative_to(root)))
    surfaces: dict[str, Any] = {}
    for candidate in files:
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        surface = vyper_to_surface(text, name=candidate.stem, path=str(candidate))
        surfaces[surface.name] = surface
    if not surfaces:
        raise ModelNotDerivable(f"no Vyper source found at {path!r}")
    if contract and contract not in surfaces:
        raise ModelNotDerivable(
            f"contract {contract!r} is not in {path!r}; found: "
            + ", ".join(sorted(surfaces)))
    roots = (contract,) if contract else ()
    name = contract or root.stem or "vyper"
    with source_authority():
        target, _report = build_protocol(surfaces, infer_links=True, name=name,
                                         roots=roots)
    return DerivedModel(target, target.name, "vyper")


def _source_files(path: str) -> dict[str, str]:
    """Read a target's own source, through the one tree-hygiene rule.

    This used to ``rglob`` every file, so a harness pulled in ``lib/forge-std``,
    its own ``test/`` suite and any fuzzer's generated ``corpus/`` repro -- and
    composed forge-std's ``Test``/``console``/``MockERC20`` into the target's
    attack surface. ``control.load_source_tree`` is the single rule every other
    reader follows (build output, vendored trees, harness trees and generated
    tests are skipped); using it here keeps the model on the target's own code
    and keeps the digest stable. A single-file target is read directly, because
    the tree walk only walks directories.
    """
    from ..control import load_source_tree

    p = Path(path)
    if p.is_file():
        try:
            return {str(p): p.read_text(encoding="utf-8", errors="replace")}
        except OSError:
            return {}
    return load_source_tree(p, suffixes=_SOURCE_SUFFIXES)


def _identified(model: DerivedModel, path: str) -> DerivedModel:
    """Stamp the local identity on the target: path plus a content digest."""
    files = _source_files(path)
    target = model.target
    target.repository = f"local:{Path(path).expanduser().resolve()}"
    target.commit = hashlib.sha256(
        json.dumps(files, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return model


def _solidity_model(path: str, contract: str, rename_to: str = "") -> DerivedModel:
    """Compose every recovered contract into one protocol target.

    Composition is the point: a per-contract model cannot see a call edge, so a
    cross-contract invariant would be missing from the model entirely. A call the
    composition cannot resolve stays a recorded gap, never a no-op.
    """
    from .solidity import scan_source

    files = {k: v for k, v in _source_files(path).items() if k.endswith(".sol")}
    if not files:
        raise ModelNotDerivable(f"no Solidity source found at {path!r}")
    surfaces: list[Any] = []
    for file_path, text in files.items():
        surfaces.extend(scan_source(text, file_path))
    if not surfaces:
        raise ModelNotDerivable(
            f"no contract definition found in {path!r}: nothing to model")
    names = {s.name for s in surfaces}
    if contract and contract not in names:
        raise ModelNotDerivable(
            f"contract {contract!r} is not in {path!r}; found: "
            + ", ".join(sorted(names)))
    if rename_to and contract and rename_to != contract:
        # A twin under its own name (`SafeBank`) is not the target (`Bank`) to the
        # composition: the witness names `Bank.withdraw` and the invariant is
        # `Bank:...`, so nothing in a `SafeBank`-namespaced model could replay or
        # match it -- a genuinely vulnerable twin read as a clean control.
        from dataclasses import replace as _replace

        surfaces = [(_replace(s, name=rename_to) if s.name == contract else s)
                    for s in surfaces if s.name != rename_to]
        contract = rename_to

    from .import_resolve import resolve_tree
    from .protocol import build_protocol

    roots = (contract,) if contract else ()
    name = contract or Path(path).stem or "protocol"
    # The tree's own contracts are the surface; everything it imports is a
    # declaration source. A dependency that is not on disk stays a named gap.
    declarations, _dep_gaps = resolve_tree(path)
    # A declared token the tree does not implement is composed under its own name,
    # exactly as the source pipeline does -- otherwise a `usdc` declared only in a
    # dependency stays a scalar and the ledger/solvency rules (which need a real
    # token link) never fire. Measured on SaabFi: `totalPrincipal`/
    # `totalExternalLiquidity` beside a scalar `usdc` derived nothing until the
    # referenced ERC20 was composed here.
    from .token_interface import assume_referenced_erc20
    registry, _token_notes, _token_assumed = assume_referenced_erc20(
        {s.name: s for s in surfaces})
    with source_authority():
        target, report = build_protocol(
            registry, infer_links=True, name=name,
            roots=roots, declarations=declarations,
            assumed_tokens=_token_assumed)
    if _dep_gaps:
        report.notes = tuple(report.notes) + (
            f"{len(_dep_gaps)} imported declaration(s) are not on disk and stay "
            f"unresolved (first: {_dep_gaps[0].import_path} imported by "
            f"{_dep_gaps[0].imported_by})",)
    return DerivedModel(target, target.name, "solidity")


def _declared_surfaces(path: str) -> dict[str, Any]:
    """The Solidity surfaces a tree declares, through the one tree-hygiene rule."""
    from .solidity import scan_source, tree_registry

    files = {k: v for k, v in _source_files(path).items() if k.endswith(".sol")}
    return tree_registry([surface for name, text in sorted(files.items())
                          for surface in scan_source(text, name)])


def find_control_contract(target_source: str, control_source: str,
                          vulnerable: str) -> Any:
    """Identify a supplied control's twin by interface overlap, or say why not.

    ``--control-source`` usually holds only the patched twin, under its own name
    (``SafeBank`` beside ``VulnerableBank``), so asking the deriver for
    ``VulnerableBank`` in that tree fails. The target tree supplies the vulnerable
    surface and the control tree the candidates; ``find_guarded_twin`` reports an
    unlabelled sibling ``AMBIGUOUS`` and a body identical to the target's
    ``NOT_FOUND``, so an operator is never handed a guessed control.
    """
    from ..assurance.control import find_guarded_twin

    target = _declared_surfaces(target_source)
    if vulnerable not in target:
        raise ModelNotDerivable(
            f"contract {vulnerable!r} is not in {target_source!r}: a control cannot "
            "be identified by interface without the vulnerable surface")
    candidates = _declared_surfaces(control_source)
    if not candidates:
        raise ModelNotDerivable(
            f"no Solidity contract found in the control source {control_source!r}")
    return find_guarded_twin({vulnerable: target[vulnerable], **candidates},
                             vulnerable)


def _rust_model(path: str) -> DerivedModel:
    from .rust import ingest_rust
    from .rust_synth import synthesize_pallet

    report = ingest_rust(path)
    try:
        synthesis = synthesize_pallet(report)
    except Exception as exc:  # noqa: BLE001 -- reported with its cause
        raise ModelNotDerivable(f"pallet synthesis failed: {exc}") from exc
    if synthesis.target is not None:
        return DerivedModel(synthesis.target, synthesis.target.name, "pallet")

    from .anchor_target import build_solana_target

    anchor = build_solana_target(report, callees=_callee_reports(path))
    if anchor is not None:
        return DerivedModel(anchor, anchor.name, "anchor")
    raise ModelNotDerivable(
        "no model: a Substrate pallet needs a Total value and a Balances map, "
        "and an Anchor program needs a #[program] module with #[derive(Accounts)] "
        "structs")


def _callee_reports(root: str) -> list:
    """Reports of the program crates this one declares a path dependency on.

    A CPI's authorization can live in the callee, so the callee's own accounts
    structs are read -- but only the crates the manifest names, and only under
    the workspace root. A dependency that is absent or outside the workspace is
    not read, and the delegation then stays unresolved (a lead, never cleared).
    """
    from .rust import ingest_rust

    base = Path(root).expanduser().resolve()
    crate = base if (base / "Cargo.toml").is_file() else base.parent
    manifest = crate / "Cargo.toml"
    if not manifest.is_file():
        return []
    workspace = crate.parent
    reports = []
    for rel in re.findall(r'path\s*=\s*"([^"]+)"',
                          manifest.read_text(errors="replace")):
        dep = (crate / rel).resolve()
        if not dep.is_dir() or workspace not in dep.parents:
            continue
        try:
            reports.append(ingest_rust(dep))
        except Exception:  # noqa: BLE001 -- a callee that cannot be read is a gap
            continue
    return reports


def _ledger_language(path: str) -> str:
    root = Path(path).expanduser()
    if root.is_file():
        return _LEDGER_SUFFIX.get(root.suffix.lower(), "")
    for suffix, language in _LEDGER_SUFFIX.items():
        if next(root.rglob(f"*{suffix}"), None) is not None:
            return language
    return ""


def _ledger_model_for(path: str, contract: str = "", detected: str = "",
                      rename_to: str = "") -> DerivedModel:
    language = _ledger_language(path)
    if not language:
        raise ModelNotDerivable(
            "no model: no Java, C#, PHP, Ruby, Move, Cairo, Tact, Go or Elixir source "
            "found at "
            f"{path!r}")
    return _ledger_model(language)(path, contract)


def _phoenix_model(path: str, contract: str = "", detected: str = "",
                   rename_to: str = "") -> DerivedModel:
    from .phoenix import synthesize_phoenix

    target, report = synthesize_phoenix(path)
    if target is None:
        raise ModelNotDerivable("no model: " + "; ".join(report.notes))
    return DerivedModel(target, target.name, "elixir")


def _solidity_deriver(path: str, contract: str = "", detected: str = "",
                      rename_to: str = "") -> DerivedModel:
    return _solidity_model(path, contract, rename_to)


def _pallet_deriver(path: str, contract: str = "", detected: str = "",
                    rename_to: str = "") -> DerivedModel:
    return _rust_model(path)


#: Model family (from :mod:`blackheart.languages`) -> the derivation in-engine.
#: Every deriver takes the same four arguments, so the dispatch cannot drift
#: into an arity mismatch. ``rename_to`` is honoured by the Solidity composition
#: (which namespaces its sub-targets) and ignored by the single-contract models.
Deriver = Callable[[str, str, str, str], DerivedModel]
DERIVERS: dict[str, Deriver] = {
    "synthesize": _solidity_deriver,
    "vyper-synthesize": _vyper_model,
    "pallet": _pallet_deriver,
    "js-ts": _js_ts_model,
    "python": _python_model,
    "ledger": _ledger_model_for,
    "request-authorization": _phoenix_model,
}

#: Suffix -> ledger language (the same ones :mod:`ingest.ledger_synth` reads).
_LEDGER_SUFFIX = {".java": "java", ".cs": "csharp", ".php": "php", ".rb": "ruby",
                  ".move": "move", ".cairo": "cairo", ".tact": "tact", ".go": "go",
                  ".ex": "elixir", ".exs": "elixir"}
