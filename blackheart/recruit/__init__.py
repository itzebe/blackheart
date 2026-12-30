"""Program recruitment: from "no target" to a program that is ready to work.

The watchtower (:mod:`blackheart.watch`) answers "did a target I already know
about change?". The discovery layer (:mod:`blackheart.watch.discover`) answers
"which new codebases just appeared?". Neither answers the question a mission
actually starts with:

    which published program can I work on right now, and what exactly may I do?

This package answers it in three steps, each fail-closed:

* **find** -- read candidate programs from the watchlist registry, an operator
  file, or a directory feed. Every candidate keeps its own policy URLs, scope
  repositories, contracts and participation facts; nothing is shared between
  programs, because combining two programs' scope is how a researcher ends up
  working on something nobody authorized.
* **assess** -- fetch the *official* policy, normalize it, and decide. A policy
  that cannot be read is ``BLOCKED_POLICY`` ("OFFICIAL BOUNTY POLICY NOT
  VERIFIED"), a policy that forbids automated analysis of the source is
  ``BLOCKED_AUTOMATION``, and a program whose scope is a live URL only is
  ``NO_SOURCE`` -- never "probably fine".
* **register** -- :mod:`blackheart.recruit.auto` turns a short operator brief
  into a registry record once the program's own policy has been read and judged
  first-party, then works it. A third-party copy of a policy never registers, a
  path that serves a site's home page never registers, and registration is never
  an authorization.
* **work** -- materialize the in-scope repository read-only, build the
  program's known-issue corpus from its own documents, and run the existing
  mission. It adds no engine: the run is ``mission.run_mission`` and the
  determination is the bounty gate's.

Two permissions are distinguished, and only one is ever granted here:

* ``READ_ONLY_SOURCE_REVIEW`` -- cloning a public repository and reading it. It
  never touches the program's live systems.
* ``ACTIVE_TESTING`` -- interacting with a deployed target. It requires the
  registry's full participation permission (program active, AI agents allowed,
  operator authorized, platform allowed) and is *recorded*, never exercised:
  this package has no code path that sends a transaction or probes a live
  endpoint.

A recruited run therefore stops at ``POTENTIALLY PAYABLE`` at best: a source-only
witness has no bound deployment, and the doctrine says a source-level witness is
never ``PAYABLE``. That is the honest ceiling, not a defect.
"""

from __future__ import annotations

from .assess import (
    PERMISSIONS,
    STATUSES,
    PolicyFacts,
    RecruitDecision,
    assess,
    automation_restriction,
    verify_policy,
)
from .auto import (
    AUTO_STATUSES,
    AutoResult,
    Brief,
    Registration,
    auto_work,
    first_party,
    load_brief,
    register_program,
    render_auto,
)
from .materialize import MaterializedSource, clone_read_only, tree_digest
from .programs import (
    ProgramCandidate,
    candidate_from_target,
    load_candidates,
    load_file_candidates,
    load_registry_candidates,
)
from .run import RecruitResult, recruit_plan, recruit_run

__all__ = [
    "AUTO_STATUSES",
    "PERMISSIONS",
    "STATUSES",
    "AutoResult",
    "Brief",
    "MaterializedSource",
    "PolicyFacts",
    "ProgramCandidate",
    "RecruitDecision",
    "RecruitResult",
    "Registration",
    "assess",
    "auto_work",
    "automation_restriction",
    "candidate_from_target",
    "clone_read_only",
    "first_party",
    "load_brief",
    "load_candidates",
    "load_file_candidates",
    "load_registry_candidates",
    "recruit_plan",
    "recruit_run",
    "register_program",
    "render_auto",
    "tree_digest",
    "verify_policy",
]
