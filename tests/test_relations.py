"""The relation generator: derive a class, do not match a catalogue.

The acceptance bar is that a relation nobody named in the target's own model is
derived from behaviour, broken by an unprivileged sequence, and kept only when
the reference (the guarded twin, or the majority of peers) holds it. A bounded
miss must say so, and a target with nothing to say must not read as clean.
"""

from blackheart.invariants.registry import make_target
from blackheart.relations import discover, discover_pair, generate_relations, render
from blackheart.relations.discover import discover_peers


def test_a_target_with_no_operations_generates_nothing_and_says_so():
    """An empty proposal set is a gap, never a clean target."""

    class Silent:
        name = "silent"

        def reset(self):
            return {}

        def ops(self):
            return []

        def invariants(self):
            return []

        def step(self, state, op_name, actor, params):
            return None

        def snapshot(self, state):
            return {}

    report = discover(Silent())
    assert report.generated == 0
    assert "no relation could be generated" in report.note
    assert "a bounded miss is not a clean target" in render(report)


def test_the_donation_class_is_derived_from_behaviour_not_declared():
    """The ERC-4626 donation defect, named by a relation the model did not write.

    The target declares ``no-material-attacker-profit`` and
    ``no-material-victim-loss``; neither expresses "a victim's withdraw must not
    drain the donated pool". The relation is generated from the state's own
    arithmetic and the guarded twin holds it, which is what makes it a class.
    """
    report = discover_pair("erc4626", max_depth=3, max_states=20_000)
    validated = report.validated
    assert validated, render(report)
    donation = [v for v in validated if "donation_assets" in v["relation"]["title"]]
    assert donation, render(report)
    entry = donation[0]
    assert entry["beyond_declared"] is True
    sequence = [op for op, _actor in entry["sequence"]]
    assert "donate" in sequence
    assert sequence[-1] == "withdraw"


def test_the_control_filters_a_relation_the_guarded_twin_also_breaks():
    """A relation both twins break was never a property of this target."""
    report = discover_pair("rounding-precision", max_depth=3, max_states=20_000)
    assert report.validated == [], render(report)
    assert all(v["status"] in ("CONTROL_ALSO_BREAKS", "NOT_FOUND", "VULNERABLE_ONLY")
               for v in report.verdicts)


def test_peers_make_the_minority_the_lead_without_a_control():
    """The odd implementation out is a lead, and the majority is the reference."""
    report = discover_peers("erc4626", max_depth=3, max_states=6_000)
    alone = [v for v in report.divergent() if v["breaking"] == ["vulnerable"]]
    assert alone, render(report)
    assert any("donation_assets" in v["relation"]["title"] for v in alone)
    for entry in alone:
        assert len(entry["holding"]) >= 2


def test_a_kind_with_no_peers_is_refused_rather_than_read_as_clean():
    try:
        discover_peers("no-such-kind")
    except KeyError as exc:
        assert "peer differential needs at least two implementations" in str(exc)
    else:  # pragma: no cover - the refusal is the assertion
        raise AssertionError("a singleton kind must not produce a report")


def test_the_bound_travels_with_the_verdict():
    """A truncated search is `not found within budget`, never clean."""
    report = discover(make_target("vulnerable"), max_depth=4, max_states=1)
    assert report.truncated is True
    assert "budget" in report.note
    assert "a bounded miss is not a clean target" in render(report)


def test_relations_are_generated_only_for_aggregates_as_monotone():
    """A per-actor balance is expected to move both ways; a counter is not."""
    relations, _note = generate_relations(make_target("vulnerable"))
    for relation in relations:
        if relation.kind == "monotone":
            assert "." not in relation.fields[0], relation.rel_id
