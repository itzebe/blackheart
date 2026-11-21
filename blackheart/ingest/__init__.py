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
from .synthesize import SynthesisReport, SynthesizedTarget, synthesize
from .solidity import (
    ContractSurface,
    FunctionSurface,
    SurfaceReport,
    ingest,
    scan_source,
    strip_noise,
)

__all__ = [
    "RULES",
    "CandidateFlag",
    "ContractSurface",
    "DISCLAIMER",
    "FunctionSurface",
    "Rule",
    "SurfaceReport",
    "RunOutcome",
    "SynthesisReport",
    "SynthesizedTarget",
    "ToolAvailability",
    "as_dict",
    "detect",
    "evaluate",
    "ingest",
    "render_markdown",
    "render_synthesis",
    "run_foundry",
    "scan_source",
    "solidity_record",
    "strip_noise",
    "synthesis_as_dict",
    "synthesize",
    "write_harness",
]
