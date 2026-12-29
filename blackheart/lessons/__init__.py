"""Stay on top: digest the code, formulate conjectures, and learn from what lands.

The package adds no search engine. It composes what exists:

* :mod:`.digest` -- inventory a whole tree (languages, sinks, gates, chain
  primitives) without judging it;
* :mod:`.plan` -- turn the inventory, the learned tactics and the chain matrix
  into ranked conjectures, each naming the model that can falsify it;
* :mod:`.exercise` -- run those models in an authorised self-test context;
* :mod:`.backlog` -- turn a lesson with no model into an implementation task;
* :mod:`.reach` -- say whether a conjecture's sink is reachable or gated;
* :mod:`.certify` -- certify a compound objective's model pair to a depth;
* :mod:`.scaffold` -- write the failing-first test for a backlog entry;
* :mod:`.feeds` -- add lesson sources without a code change;
* :mod:`.synth` -- ask a provider for a vulnerable/guarded pair and register it
  only after the proof (:mod:`.generated` is the proven-model store).

Nothing here is a finding. A conjecture is a question with a model; a model
firing says the model works, not that a target is vulnerable.
"""

from .backlog import ImplementationTask, backlog, name_only, render as render_backlog
from .certify import Certification, CertifyReport, certify_plan, render as render_certify
from .digest import Digest, Surface, digest, render as render_digest
from .exercise import ModelRun, exercise, render as render_exercise
from .feeds import FEEDS_PATH, FeedRefused, FeedSpec, load_feed_specs, merged_feeds
from .plan import Conjecture, Plan, formulate, render as render_plan
from .reach import Reach, ReachReport, reach, render as render_reach
from .scaffold import Scaffold, scaffold, scaffolded_tactics, render as render_scaffold

__all__ = [
    "Certification", "CertifyReport", "Conjecture", "Digest", "FEEDS_PATH",
    "FeedRefused", "FeedSpec", "ImplementationTask", "ModelRun", "Plan", "Reach",
    "ReachReport", "Scaffold", "Surface", "backlog", "certify_plan", "digest",
    "name_only", "reach", "scaffold", "scaffolded_tactics",
    "exercise", "formulate", "load_feed_specs", "merged_feeds",
    "render_backlog", "render_certify", "render_digest", "render_exercise",
    "render_plan", "render_reach", "render_scaffold",
]
