"""Stay on top: digest the code, formulate conjectures, and learn from what lands.

The package adds no search engine. It composes what exists:

* :mod:`.digest` -- inventory a whole tree (languages, sinks, gates, chain
  primitives) without judging it;
* :mod:`.plan` -- turn the inventory, the learned tactics and the chain matrix
  into ranked conjectures, each naming the model that can falsify it;
* :mod:`.exercise` -- run those models in an authorised self-test context;
* :mod:`.backlog` -- turn a lesson with no model into an implementation task;
* :mod:`.feeds` -- add lesson sources without a code change.

Nothing here is a finding. A conjecture is a question with a model; a model
firing says the model works, not that a target is vulnerable.
"""

from .backlog import ImplementationTask, backlog, name_only, render as render_backlog
from .digest import Digest, Surface, digest, render as render_digest
from .exercise import ModelRun, exercise, render as render_exercise
from .feeds import FEEDS_PATH, FeedRefused, FeedSpec, load_feed_specs, merged_feeds
from .plan import Conjecture, Plan, formulate, render as render_plan

__all__ = [
    "Conjecture", "Digest", "FEEDS_PATH", "FeedRefused", "FeedSpec",
    "ImplementationTask", "ModelRun", "Plan", "Surface", "backlog", "digest",
    "name_only",
    "exercise", "formulate", "load_feed_specs", "merged_feeds",
    "render_backlog", "render_digest", "render_exercise", "render_plan",
]
