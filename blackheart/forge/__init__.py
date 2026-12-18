"""The local strengths of the frontier security models, composed from tested modules.

The models are good at four different things, and each has a local analogue that
adds no search engine:

- **Long-context reasoning** (Gemini 4) -> :func:`build_context`: one compact
  artifact holding every entry point, the guard in front of it, the value sink it
  reaches, the invariants the model derives, and the lines a change touched.
- **Agentic commit review** (Big Sleep) -> :func:`review`: audit a change, name
  the witness or the residual, and never call a bounded negative clean.
- **Find -> verify -> fix** (CodeMender) -> :func:`remediate`: turn a certified
  witness into a proven patch and its unified diff.
- **Signal fusion** (AI Threat Defense) -> :func:`fuse`: rank the context into a
  transparent plan. A rank is prioritisation metadata, never eligibility.

Every stage calls a tested module and returns that module's own verdict. A patch
is a *model* patch, never a finding; a review that finds nothing is "not found
within budget", never "clean".
"""

from __future__ import annotations

from .context import AttackContext, ContractContext, build_context
from .fuse import Fusion, FusionItem, fuse
from .remediate import Remediation, remediate
from .review import Review, review

FORGE_DOCTRINE = """\
FORGE — the local strengths of the frontier security models.

- context   long-context reasoning over a whole tree, packed into one artifact
- review    an agentic commit review that ends in a witness or a residual
- remediate find -> verify -> fix: a proven patch and its diff
- fuse      a transparent plan from the context; a rank is not eligibility

No stage adds a search engine. Every verdict is the verdict of the module it
calls. A model patch is not a source fix until an operator reviews it, and a
bounded negative is not a clean target.
"""

__all__ = [
    "AttackContext", "ContractContext", "build_context",
    "Fusion", "FusionItem", "fuse",
    "Remediation", "remediate",
    "Review", "review",
    "FORGE_DOCTRINE",
]
