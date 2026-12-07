"""Derive an executable target from a Rust tree, for the universal hunt.

Two Rust shapes already have a model: a Substrate pallet with a ``Total`` value
and a ``Balances`` map (balance accounting), and an Anchor program whose
``#[derive(Accounts)]`` structs declare account authorization. Both models are
BLACKHEART's own, deterministic derivations of the source -- not a claim about a
deployed program. This module is the single place that decides which one a tree
yields, so ``drive`` and ``hunt`` cannot disagree.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from . import detect_language

__all__ = ["DerivedModel", "ModelNotDerivable", "derive_model_target"]


class ModelNotDerivable(ValueError):
    """The source has no model BLACKHEART can certify today."""


@dataclass(frozen=True)
class DerivedModel:
    target: Any
    name: str
    kind: str  # "pallet" | "anchor"

    @property
    def language(self) -> str:
        return "rust"


def derive_model_target(path: str) -> DerivedModel:
    """Build the one model ``path`` yields, or raise :class:`ModelNotDerivable`.

    The message names what was looked for, so an operator can tell "the program
    is genuinely unmodelled" from "the model found nothing to constrain".
    """
    language = detect_language(str(path))
    if language != "rust":
        raise ModelNotDerivable(
            f"source language is {language!r}: only Rust/Anchor sources have a "
            "source-derived model today")
    from .rust import ingest_rust
    from .rust_synth import synthesize_pallet

    report = ingest_rust(str(path))
    try:
        synthesis = synthesize_pallet(report)
    except Exception as exc:  # noqa: BLE001 -- reported with its cause
        raise ModelNotDerivable(f"pallet synthesis failed: {exc}") from exc
    if synthesis.target is not None:
        return _model(synthesis.target, "pallet")

    from .anchor_target import build_solana_target

    anchor = build_solana_target(report)
    if anchor is not None:
        return _model(anchor, "anchor")
    raise ModelNotDerivable(
        "no model: a Substrate pallet needs a Total value and a Balances map, "
        "and an Anchor program needs a #[program] module with #[derive(Accounts)] "
        "structs")


def _model(target: Any, kind: str) -> DerivedModel:
    # The model is the engine's own derivation of the tree, not a third-party
    # component; declaring the repository is what lets it run under the
    # repository-bound self-test record, exactly as a TON-derived model does.
    target.repository = "blackheart"
    return DerivedModel(target, target.name, kind)
