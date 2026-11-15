"""Mission 03 corpus: independent, real third-party applications.

Unlike the Mission-02 harness apps (which BLACKHEART wrote), these are real,
unrelated applications with documented vulnerabilities, pinned by commit, deployed
locally under the operator's control. They exist to answer the adversarial
validation question the mission asks: does the engine find genuine, multi-step
flaws in code it was not written for -- and does it stay quiet on the secure build?

Public surface:

  * :class:`CorpusAppSpec` -- a real app's model + hidden ground truth;
  * :class:`CorpusHttpAdapter` -- drives it through the unchanged runtime engine;
  * :func:`run_case` / :func:`score` -- discovery, then controller-side scoring;
  * :func:`reexecute_minimal` -- independent reproduction of a claimed sequence.
"""

from .adapter import CorpusHttpAdapter
from .runner import CaseResult, CorpusTarget, corpus_scope, reexecute_minimal, run_case, score
from .spec import CorpusAppSpec, CorpusInvariant, CorpusOp, GroundTruth

__all__ = [
    "CorpusAppSpec", "CorpusInvariant", "CorpusOp", "GroundTruth",
    "CorpusHttpAdapter", "CorpusTarget",
    "run_case", "score", "reexecute_minimal", "corpus_scope", "CaseResult",
]
