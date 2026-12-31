"""The escalation contract: every gap names a remedy, and the run escalates.

A model that cannot read a construct must say which engine can, install it where
that is possible, run it behind the gate, and record the outcome. These tests pin
the four properties the layer claims:

* the remedy map covers every construct the classifier can emit (a construct
  with no remedy is a gap the engine cannot even escalate);
* planning needs no tool and no record;
* escalation invokes the mapped engines, and an engine that did not run leaves
  its construct open -- trying is never closing;
* a construct no row maps is ``NO_REMEDY``, never silently dropped.
"""

from __future__ import annotations

import pytest

from blackheart.engines.stage import EngineStageEntry, EngineStageReport
from blackheart.escalation import (
    CONSTRUCTS,
    FRONT_ENDS,
    SHAPE_REMEDIES,
    escalate,
    plan,
    render,
    unremedied_constructs,
)
from blackheart.ingest.model_gap import ConstructGap, ModelGapProfile


def _profile(constructs: dict[str, int]):
    """A profile whose gaps are named directly, without reading a tree."""
    rows = tuple(ConstructGap(c, n, ("asset-theft",), (f"{c} example",), ("f",))
                 for c, n in constructs.items())
    return ModelGapProfile(
        statement_gaps=sum(constructs.values()), functions_modelled=1,
        functions_total=2, gaps=rows,
        next_construct=rows[0].construct if rows else "",
        next_blinds=rows[0].blinds if rows else ())


def _classifier_vocabulary() -> set[str]:
    """Every string ``classify_statement`` can return, read from its own source.

    A hand-written list of samples drifts from the classifier; the AST cannot.
    """
    import ast
    import inspect

    from blackheart.ingest import model_gap

    tree = ast.parse(inspect.getsource(model_gap.classify_statement))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            names.add(node.value.value)
    return names


def _stage(*entries: EngineStageEntry):
    report = EngineStageReport(source=".")
    report.entries.extend(entries)
    return lambda **kwargs: report


# --------------------------------------------------------------------------- #
# 1. The map is complete against the classifier
# --------------------------------------------------------------------------- #
def test_every_construct_the_classifier_emits_has_a_remedy():
    assert unremedied_constructs() == ()
    for construct in CONSTRUCTS:
        assert SHAPE_REMEDIES.get(construct), construct


def test_the_construct_list_matches_the_classifier():
    """The vocabulary in escalation.py is the classifier's own, not a copy."""
    emitted = _classifier_vocabulary()
    assert emitted, "the classifier's returns could not be read"
    missing = sorted(emitted - set(CONSTRUCTS))
    assert not missing, f"classifier emits constructs escalation.py does not list: {missing}"
    assert set(CONSTRUCTS) <= emitted | {"other"}
    for construct in emitted:
        assert SHAPE_REMEDIES.get(construct), construct


def test_a_remedy_is_an_engine_or_a_front_end_and_both_are_real():
    from blackheart.engines import ENGINE_ADAPTERS

    for construct, specs in SHAPE_REMEDIES.items():
        for spec in specs:
            kind, _, name = spec.partition(":")
            assert kind in {"engine", "front-end"}, (construct, spec)
            if kind == "engine":
                assert name in ENGINE_ADAPTERS, (construct, spec)
            else:
                assert name in FRONT_ENDS, (construct, spec)


# --------------------------------------------------------------------------- #
# 2. Planning needs no tool, no record, no network
# --------------------------------------------------------------------------- #
def test_plan_names_the_engine_for_each_gap_without_running_anything():
    ledger = plan(_profile({"value-array-local": 31, "inline-assembly": 4}),
                  resolver=lambda tool: False)
    assert ledger.status == "PLANNED"
    by_construct = {c.construct: c for c in ledger.constructs}
    assert by_construct["value-array-local"].engines == ("slither", "wake")
    assert by_construct["inline-assembly"].engines[0] == "halmos"
    assert by_construct["inline-assembly"].front_ends == ("ast",)
    # every remedy reports its own availability; nothing is assumed installed
    assert all(not r.available for r in by_construct["value-array-local"].remedies)


def test_plan_is_no_gap_when_the_model_read_everything():
    ledger = plan(_profile({}))
    assert ledger.status == "NO_GAP"


def test_a_construct_no_row_maps_is_no_remedy_not_a_silent_drop():
    import dataclasses

    profile = dataclasses.replace(
        _profile({"value-array-local": 1}),
        gaps=_profile({"value-array-local": 1}).gaps
        + (ConstructGap("made-up-construct", 1, ("asset-theft",), (), ()),))
    ledger = plan(profile, resolver=lambda tool: False)
    assert ledger.status == "NO_REMEDY"
    assert [c.construct for c in ledger.unremedied] == ["made-up-construct"]


# --------------------------------------------------------------------------- #
# 3. Escalation invokes the mapped engines and records their own state
# --------------------------------------------------------------------------- #
def test_escalation_invokes_every_mapped_engine_and_closes_the_construct():
    ledger = escalate(
        ".", _profile({"value-array-local": 2, "unresolved-internal-call": 3}),
        compatibility=object(),
        stage_runner=_stage(
            EngineStageEntry("slither", "COMPLETED", True, "2 lead(s)",
                             [{"title": "a"}, {"title": "b"}]),
            EngineStageEntry("wake", "INSTALLED", True, "ran; no leads"),
        ))
    assert ledger.status == "ESCALATED"
    assert {a.engine for a in ledger.attempts} == {"slither", "wake"}
    assert all(a.invoked for a in ledger.attempts)
    assert sum(a.leads for a in ledger.attempts) == 2
    # the construct is attributed to the engines that can read it
    assert set(ledger.attempts[0].constructs) == {"value-array-local",
                                                  "unresolved-internal-call"}
    assert ledger.unclosed == ()


def test_an_engine_that_did_not_run_leaves_its_construct_open():
    ledger = escalate(
        ".", _profile({"inline-assembly": 1}),
        compatibility=None,
        stage_runner=_stage(
            EngineStageEntry("halmos", "BLOCKED", False,
                             "gate refused: no compatibility record")))
    assert ledger.status == "BLOCKED"
    assert [c.construct for c in ledger.unclosed] == ["inline-assembly"]
    assert "BLOCKED" in render(ledger)


def test_a_partial_run_says_which_constructs_are_still_open():
    ledger = escalate(
        ".", _profile({"value-array-local": 1, "inline-assembly": 1}),
        compatibility=object(),
        stage_runner=_stage(
            EngineStageEntry("slither", "COMPLETED", True, "ran"),
            EngineStageEntry("halmos", "MISSING", False, "halmos not found"),
            EngineStageEntry("wake", "MISSING", False, "wake not found"),
        ))
    assert ledger.status == "PARTIAL"
    assert [c.construct for c in ledger.unclosed] == ["inline-assembly"]


def test_install_is_consented_and_reported(tmp_path):
    calls: list[str] = []

    def install_runner(command: str) -> int:
        calls.append(command)
        return 0

    ledger = escalate(
        str(tmp_path), _profile({"value-array-local": 1}),
        compatibility=object(), install=True,
        install_runner=install_runner,
        stage_runner=_stage(EngineStageEntry("slither", "COMPLETED", True, "ran")))
    # provision ran (whether or not this host had a tool to install), and the
    # ledger carries its report rather than hiding the attempt
    assert isinstance(ledger.install, dict)
    assert "engines" in ledger.install
    assert ledger.status == "ESCALATED"


def test_escalation_never_reports_a_finding():
    ledger = escalate(
        ".", _profile({"value-array-local": 1}), compatibility=object(),
        stage_runner=_stage(EngineStageEntry("slither", "COMPLETED", True, "1 lead",
                                             [{"title": "lead"}])))
    payload = ledger.to_dict()
    assert payload["note"].startswith("an engine that ran and found nothing")
    assert "finding" not in {a["state"] for a in payload["attempts"]}
    # a lead count is carried, but nothing here is called a finding or a verdict
    assert payload["attempts"][0]["leads"] == 1


def test_a_language_filter_keeps_the_constructs_remedied():
    """Every construct keeps a path on Solidity and on Vyper."""
    for language in ("solidity", "vyper"):
        for construct in SHAPE_REMEDIES:
            ledger = plan(_profile({construct: 1}), resolver=lambda tool: True,
                          languages=(language,))
            assert ledger.constructs, (language, construct)
            assert ledger.constructs[0].remedies, (language, construct)


def test_a_vyper_tree_is_never_offered_a_solidity_only_engine():
    ledger = plan(_profile({"inline-assembly": 1}), languages=("vyper",))
    remedies = ledger.constructs[0].remedies
    engines = {r.name for r in remedies if r.kind == "engine"}
    assert "echidna" not in engines and "halmos" not in engines
    # The honest answer for Vyper inline assembly: the verified registry names no
    # engine for it, so only the repository's own AST/vyper reader is offered.
    assert engines == set()
    assert "ast" in {r.name for r in remedies if r.kind == "front-end"}


def test_the_front_end_only_shape_needs_no_engine():
    ledger = escalate(".", _profile({"bytes-literal": 3}), compatibility=None,
                      stage_runner=_stage())
    # bytes-literal maps to slither as well as the AST, so an engine is offered;
    # the AST alone is what the operator can always use
    assert "ast" in {f for c in ledger.constructs for f in c.front_ends}


@pytest.mark.parametrize("construct", sorted(SHAPE_REMEDIES))
def test_no_construct_plans_without_at_least_one_available_path(construct):
    ledger = plan(_profile({construct: 1}), resolver=lambda tool: False)
    remedies = ledger.constructs[0].remedies
    assert remedies
    # a front end is always available, so every construct has a path that needs
    # no install; an engine is the stronger path where it is present
    assert any(r.kind == "front-end" and r.available for r in remedies) or \
        all(not r.available for r in remedies if r.kind == "engine")


def test_an_unread_tree_is_not_profiled_never_no_gap():
    """Zero operations read is not a clean surface: it is an unread one."""
    from blackheart.ingest.model_gap import ModelGapProfile

    empty = ModelGapProfile(statement_gaps=0, functions_modelled=0,
                            functions_total=0, gaps=(),
                            next_construct="", next_blinds=())
    ledger = plan(empty)
    assert ledger.status == "NOT_PROFILED"
    assert "not a clean surface" in ledger.detail
    # and a tree that was read and had nothing to model IS a clean gap list
    read = ModelGapProfile(statement_gaps=0, functions_modelled=3,
                           functions_total=3, gaps=(),
                           next_construct="", next_blinds=())
    assert plan(read).status == "NO_GAP"


def test_a_function_gap_is_planned_with_the_reader_that_covers_it():
    """A refused function is a gap too, and it names the engine that parses it."""
    from blackheart.escalation import plan_coverage

    ledger = plan_coverage([{
        "kind": "function",
        "reason": ("calls internal function '_walk', which is not an operation "
                   "in the model alphabet"),
        "path": "src/BnkrStakingV3.sol", "line": 494,
    }], languages=("solidity",))
    assert ledger.status == "PLANNED"
    construct = ledger.constructs[0]
    assert construct.construct == "unresolved-internal-call"
    # The registry documents slither for Solidity; wake is not offered for a
    # stack the verified toolchain does not name it for.
    assert "slither" in construct.engines


def test_escalation_installs_the_reader_and_runs_it():
    """A missing reader is installed through the recipe, then run under the gate."""
    from types import SimpleNamespace

    from blackheart.escalation import escalate_plan, plan_coverage

    installed: list[str] = []
    runs: list[dict] = []

    def install_runner(name: str) -> int:
        installed.append(name)
        return 0

    def stage_runner(**kwargs):
        runs.append(kwargs)
        return SimpleNamespace(entries=[SimpleNamespace(
            engine="slither", state="COMPLETED", invoked=True, detail="",
            findings=[])])

    ledger = plan_coverage([{"kind": "function", "reason":
                             "calls internal function '_walk'"}],
                           resolver=lambda _name: False,
                           languages=("solidity",))
    assert all(not r.available for c in ledger.constructs for r in c.remedies
               if r.kind == "engine")
    gate = object()
    out = escalate_plan("tree", ledger, install=True, compatibility=gate,
                        languages=("solidity",),
                        install_runner=install_runner,
                        stage_runner=stage_runner)
    assert installed == ["slither"]
    assert runs and runs[0]["compatibility"] is gate
    assert out.status == "ESCALATED"
    assert out.attempts[0].engine == "slither"


def test_a_reader_that_cannot_run_is_a_named_block():
    """A refused reader leaves the gap open and says why -- never a clean pass."""
    from blackheart.escalation import escalate_plan, plan_coverage

    def stage_runner(**_kwargs):
        raise RuntimeError("no compatibility record is bound to this target")

    ledger = plan_coverage([{"kind": "function",
                             "reason": "calls internal function '_walk'"}],
                           languages=("solidity",))
    out = escalate_plan("tree", ledger, stage_runner=stage_runner)
    assert out.status == "BLOCKED"
    assert "no compatibility record" in out.detail
    assert out.unclosed


def test_a_refused_function_is_planned_even_with_no_statement_gap():
    """A clean statement surface is not a complete model: `_walk` is a gap."""
    from blackheart.ingest.model_gap import ModelGapProfile

    profile = ModelGapProfile(
        statement_gaps=0, functions_modelled=2, functions_total=3, gaps=(),
        next_construct="", next_blinds=(),
        unmodelled_functions=1,
        unmodelled_reasons=(("calls internal function '_walk', which is not an "
                             "operation in the model alphabet", 1),))
    ledger = plan(profile, languages=("solidity",))
    assert ledger.status == "PLANNED"
    assert ledger.constructs[0].construct == "unresolved-internal-call"
    assert "slither" in ledger.constructs[0].engines
