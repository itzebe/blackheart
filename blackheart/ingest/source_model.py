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
from pathlib import Path
from typing import Any, Iterator

from . import detect_language

__all__ = [
    "DerivedModel", "ModelNotDerivable", "derive_model_target", "source_authority",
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
        if self.kind in ("javascript", "typescript", "python"):
            return self.kind
        return "rust" if self.kind in ("pallet", "anchor") else "solidity"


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


def derive_model_target(path: str, *, contract: str = "") -> DerivedModel:
    """Build the one model ``path`` yields, or raise :class:`ModelNotDerivable`.

    ``contract`` selects the root of a Solidity composition; without it every
    contract in the tree is composed. The message names what was looked for, so
    an operator can tell "the program is genuinely unmodelled" from "the model
    found nothing to constrain".
    """
    language = detect_language(str(path))
    if language == "solidity":
        return _identified(_solidity_model(str(path), contract), str(path))
    if language in ("javascript", "typescript"):
        from .js_ts_synth import synthesize_js_ts

        js_synthesis = synthesize_js_ts(str(path))
        if js_synthesis.target is not None:
            return _identified(
                DerivedModel(js_synthesis.target, js_synthesis.target.name, language),
                str(path))
        raise ModelNotDerivable(
            "no model: a JavaScript/TypeScript class needs a balances map and a "
            "value-moving method")
    if language == "python":
        from .py_synth import synthesize_python

        py_synthesis = synthesize_python(str(path))
        if py_synthesis.target is not None:
            return _identified(
                DerivedModel(py_synthesis.target, py_synthesis.target.name, "python"),
                str(path))
        raise ModelNotDerivable(
            "no model: a Python class needs a balances map and a value-moving "
            "method")
    if language != "rust":
        raise ModelNotDerivable(
            f"source language is {language!r}: a Solidity tree, an Anchor program, "
            "a Substrate pallet, a JavaScript/TypeScript token and a Python token "
            "have a model today; nothing else is derived")
    return _identified(_rust_model(str(path)), str(path))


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

    anchor = build_solana_target(report)
    if anchor is not None:
        return DerivedModel(anchor, anchor.name, "anchor")
    raise ModelNotDerivable(
        "no model: a Substrate pallet needs a Total value and a Balances map, "
        "and an Anchor program needs a #[program] module with #[derive(Accounts)] "
        "structs")


def _source_files(path: str) -> dict[str, str]:
    p = Path(path)
    candidates = [p] if p.is_file() else sorted(
        item for item in p.rglob("*") if item.is_file()
        and item.suffix in _SOURCE_SUFFIXES)
    files: dict[str, str] = {}
    for item in candidates:
        try:
            files[str(item)] = item.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return files


def _identified(model: DerivedModel, path: str) -> DerivedModel:
    """Stamp the local identity on the target: path plus a content digest."""
    files = _source_files(path)
    target = model.target
    target.repository = f"local:{Path(path).expanduser().resolve()}"
    target.commit = hashlib.sha256(
        json.dumps(files, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return model


def _solidity_model(path: str, contract: str) -> DerivedModel:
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

    from .protocol import build_protocol

    # A library or interface may share a contract's name (Fraxlend declares
    # ``library FraxlendPairCore`` in an interface file). The implementation is
    # the surface with the bodies; a name collision must never overwrite it.
    by_name: dict[str, Any] = {}
    for surface in surfaces:
        previous = by_name.get(surface.name)
        rank = (len(surface.functions),
                surface.kind in ("contract", "abstract contract"))
        if previous is None or rank > (len(previous.functions),
                                       previous.kind in ("contract", "abstract contract")):
            by_name[surface.name] = surface

    roots = (contract,) if contract else ()
    name = contract or Path(path).stem or "protocol"
    with source_authority():
        target, _report = build_protocol(
            by_name, infer_links=True, name=name, roots=roots)
    return DerivedModel(target, target.name, "solidity")
