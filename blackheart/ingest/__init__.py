"""Repository ingestion: from real source to a machine-derived attack surface.

Before this package, every mission began by hand-transcribing a target's
interface into the engine's ``Target``/``OpSpec`` model. That is the step where
a research engine stops being a research engine and becomes a text editor. This
package closes it for the first stage -- surface extraction and candidate
weakness flags -- while being explicit that the executable model is still
authored by a human (see ``blackheart.capability``).

Public surface:

* :func:`blackheart.ingest.solidity.ingest` -- scan a file or directory.
* :func:`blackheart.ingest.flags.evaluate` -- rule-match the surface.
* :func:`blackheart.ingest.report.render_markdown` / ``as_dict`` -- output.
* :func:`blackheart.ingest.rust.ingest_rust` /
  :func:`blackheart.ingest.rust_flags.evaluate_rust` -- the same for Rust /
  Substrate, because a runtime is an environment the EVM engines cannot read.
* :func:`detect_language` -- decide which scanner a tree needs, from its files,
  rather than from what the operator happened to pass.
"""

from __future__ import annotations

from .flags import RULES, CandidateFlag, Rule, evaluate
from .report import DISCLAIMER, as_dict, render_markdown, render_synthesis, synthesis_as_dict
from .runner import (
    RunOutcome,
    ToolAvailability,
    detect,
    run_foundry,
    solidity_record,
    write_harness,
)
from .rust import RustFunction, RustModule, RustSurfaceReport, ingest_rust, strip_rust_noise
from .rust_flags import RUST_RULES, RustRule, evaluate_rust
from .synthesize import SynthesisReport, SynthesizedTarget, synthesize
from .solidity import (
    ContractSurface,
    FunctionSurface,
    SurfaceReport,
    ingest,
    scan_source,
    strip_noise,
)

def detect_language(path: str) -> str:
    """Which scanner this tree needs: ``"rust"``, ``"solidity"`` or ``"unknown"``.

    A crate root is decided by its manifest, not by counting files: a Polkadot
    pallet directory may hold more markdown than Rust, and a Foundry project may
    vendor a ``.rs`` file. Ties are reported honestly as ``unknown`` rather than
    guessed, because the wrong scanner produces a confident, empty surface.
    """
    from pathlib import Path

    root = Path(path).expanduser()
    if root.is_file():
        return {"rs": "rust", "sol": "solidity"}.get(root.suffix.lstrip("."), "unknown")
    if not root.is_dir():
        return "unknown"

    skip = {"target", "vendor", "node_modules", ".git", "lib", "out", "cache"}
    rust = sol = 0
    if (root / "Cargo.toml").is_file():
        rust += 100
    for candidate in root.rglob("*"):
        if any(part in skip for part in candidate.parts):
            continue
        if candidate.suffix == ".rs":
            rust += 1
        elif candidate.suffix == ".sol":
            sol += 1
    if rust == sol == 0:
        return "unknown"
    if rust > sol:
        return "rust"
    if sol > rust:
        return "solidity"
    return "unknown"


__all__ = [
    "RULES",
    "RUST_RULES",
    "CandidateFlag",
    "ContractSurface",
    "DISCLAIMER",
    "FunctionSurface",
    "Rule",
    "RustFunction",
    "RustModule",
    "RustRule",
    "RustSurfaceReport",
    "SurfaceReport",
    "RunOutcome",
    "SynthesisReport",
    "SynthesizedTarget",
    "ToolAvailability",
    "as_dict",
    "detect",
    "detect_language",
    "evaluate",
    "evaluate_rust",
    "ingest",
    "ingest_rust",
    "render_markdown",
    "render_synthesis",
    "run_foundry",
    "scan_source",
    "solidity_record",
    "strip_noise",
    "strip_rust_noise",
    "synthesis_as_dict",
    "synthesize",
    "write_harness",
]
