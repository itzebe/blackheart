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


# --------------------------------------------------------------------------- #
# The DoS-by-revert class (liveness) and the ledger/total class (supply)
# --------------------------------------------------------------------------- #

def test_liveness_fires_on_the_poisoned_vault_and_the_twin_holds_it():
    from blackheart.relations import discover_pair

    report = discover_pair("liveness-dos", max_depth=3)
    validated = {v["relation"]["kind"]: v for v in report.validated}
    assert "liveness" in validated
    verdict = validated["liveness"]
    assert verdict["relation"]["fields"] == ["deposit"]
    assert any(op.endswith("donate") for op, _actor in verdict["sequence"])
    assert "no continuation" in verdict["detail"]


def test_supply_fires_when_the_total_freezes_beside_the_ledger():
    from blackheart.ingest.source_model import derive_model_target
    from blackheart.relations import discover

    target = derive_model_target("tests/fixtures/natspec_vault").target
    report = discover(target, max_depth=3)
    supply = [v for v in report.verdicts if v.relation.kind == "supply"]
    assert supply, "the ledger/total relation was not generated"
    assert any(v.status == "CANDIDATE" for v in supply)
    broken = next(v for v in supply if v.status == "CANDIDATE")
    assert "totalSupply" in " ".join(broken.relation.fields)


def test_a_dead_end_is_never_read_from_an_unexpanded_frontier():
    """Every operation was available on the guarded vault, so none is dead."""
    from blackheart.invariants.registry import make_target
    from blackheart.relations import discover

    report = discover(make_target("liveness-dos-guarded"), max_depth=2)
    liveness = [v for v in report.verdicts if v.relation.kind == "liveness"]
    assert liveness and all(v.status == "HOLDS" for v in liveness)


# --------------------------------------------------------------------------- #
# The author's prose as a reference
# --------------------------------------------------------------------------- #

def test_intent_reads_a_natspec_claim_and_its_fields():
    from blackheart.relations.intent import extract_intent

    claims = extract_intent("tests/fixtures/natspec_vault")
    texts = " ".join(claim.text for claim in claims)
    assert "never decreased" in texts
    monotone = [c for c in claims if c.family == "monotone"]
    assert monotone and "totalSupply" in monotone[0].fields


def test_an_unmapped_sentence_is_reported_never_dropped():
    from blackheart.relations.intent import _claims_from

    claims = _claims_from("The keeper must be paid on Tuesdays.", "x.sol", 7)
    assert claims and claims[0].family == ""      # UNMAPPED, with its text
    assert "keeper" in claims[0].text


def test_a_claim_with_no_field_is_attached_to_the_models_own_relation():
    from blackheart.relations.intent import IntentClaim, declared_relations

    relation = type("R", (), {"rel_id": "supply:x", "kind": "supply",
                              "fields": ("a", "b")})
    claim = IntentClaim("The sum of all balances is conserved.", "v.sol", 3,
                        family="conservation")
    declared = declared_relations([claim], ["a", "b"], [relation])
    assert declared and declared[0].fields == ("a", "b")


# --------------------------------------------------------------------------- #
# The investigator: named, unnamed, unverified, blind
# --------------------------------------------------------------------------- #

def test_an_unnamed_relation_is_corroborated_by_the_control():
    from blackheart.invariants.registry import make_target
    from blackheart.relations import investigate

    report = investigate(target=make_target("vulnerable"),
                         control=make_target("safe"), depth=3)
    assert report.verdict == "UNNAMED_RELATION_BROKEN"
    assert report.unnamed, "no relation was classified UNNAMED"
    assert all(v.oracle.startswith("control:") for v in report.unnamed)


def test_the_dos_class_is_unnamed_and_the_control_holds_it():
    from blackheart.invariants.registry import make_target
    from blackheart.relations import investigate

    report = investigate(target=make_target("liveness-dos"),
                         control=make_target("liveness-dos-guarded"), depth=3)
    liveness = [v for v in report.unnamed if v.relation.kind == "liveness"]
    assert liveness, [v.status for v in report.verdicts]
    assert liveness[0].oracle == "control:control"


def test_a_peer_that_lacks_the_field_is_never_an_oracle():
    from blackheart.relations.discover import Relation
    from blackheart.relations.unnamed import _reference_from

    class _Target:
        name = "bare"

        class _Op:
            name = "deposit"
            actors = ("a",)
            param_domain = {}

        def ops(self):
            return [self._Op()]

        def reset(self):
            return {}

        def snapshot(self, _state):
            return {"unrelated": 0}

        def step(self, _state, *_args):
            return None

        def invariants(self):
            return []

    relation = Relation("invariance:a:x", "invariance", ("x",), "x holds")
    reference = _reference_from("bare", "peer:corpus", _Target(), [relation], depth=1, budget=5)
    assert reference is not None
    assert reference.status[relation.rel_id] == "MISSING"


def test_a_tree_with_no_model_is_blind_never_clean(tmp_path):
    from blackheart.relations import investigate

    (tmp_path / "notes.txt").write_text("no code here\n")
    report = investigate(path=str(tmp_path), depth=1, budget=50, provision=False)
    assert report.verdict in ("BLIND", "INCOMPLETE")
    assert not report.unnamed


def test_the_unnamed_cli_exits_nonzero_when_a_gap_remains(tmp_path):
    import subprocess
    import sys

    # A truncated search is a gap, and a gap cannot exit 0.
    completed = subprocess.run(
        [sys.executable, "-m", "blackheart", "unnamed", "--pair", "erc4626",
         "--depth", "3", "--budget", "5", "--fail-on-gap"],
        capture_output=True, text=True)
    assert completed.returncode == 2, completed.stdout + completed.stderr
    assert "unnamed:" in completed.stdout


def test_the_unnamed_cli_records_unconfirmed_leads(tmp_path):
    import subprocess
    import sys

    from blackheart.findings import FindingRepository, FindingVerdict

    completed = subprocess.run(
        [sys.executable, "-m", "blackheart", "unnamed", "--pair", "erc4626",
         "--depth", "3", "--record", str(tmp_path)],
        capture_output=True, text=True)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    records = FindingRepository(tmp_path).all()
    assert records and all(r.status == FindingVerdict.UNCONFIRMED.value
                           for r in records)


def test_a_supply_claim_carries_the_relations_parts():
    # A supply/conservation relation needs its ``parts`` to be evaluable; a claim
    # rebuilt with only ``fields`` used to crash the search (empty ``parts``).
    from blackheart.relations.discover import Relation
    from blackheart.relations.intent import IntentClaim, declared_relations

    relation = Relation("supply:x", "supply", ("a", "b"), "x",
                        parts=(("a",), ("b",)))
    claim = IntentClaim("The sum of all balances is conserved.", "v.sol", 3,
                        family="conservation")
    declared = declared_relations([claim], ["a", "b"], [relation])
    assert declared and declared[0].parts == (("a",), ("b",))


def test_natspec_vault_investigates_without_crashing():
    from blackheart.relations import investigate

    report = investigate(path="tests/fixtures/natspec_vault")
    assert report.verdict, "a fixture must yield a verdict, never an exception"


def test_an_exhausted_heap_is_a_truncation_not_a_crash():
    """A composed target's state is large; the frontier keeps one per state.

    The search must report the bound it hit, not raise out of ``discover`` --
    a crash is read as a gap, and a gap is never a clean result.
    """
    from blackheart.relations.discover import _search

    class _Heavy:
        name = "heavy"

        def reset(self):
            return {}

        def snapshot(self, state):
            return {}

        def step(self, state, op, actor, params):
            raise MemoryError("heap exhausted")

    violations, _edges, _paths, _expanded, _states, truncated = _search(
        _Heavy(), [], [("op", "attacker", {})], 2, 10)
    assert truncated
    assert violations == {}


def test_the_relation_cap_is_selectable_and_reported():
    """A capped relation set says how many candidates it left unsearched.

    The search is only as wide as the relations it was given: on Across's
    SpokePool the default 24 left 111 of 135 unsearched, and the report said so
    instead of reading as a clean sweep.
    """
    from blackheart.invariants.registry import make_target
    from blackheart.relations.discover import discover

    target = make_target("vulnerable")
    narrow = discover(target, max_depth=1, max_states=5, cap=2)
    assert narrow.generated <= 2
    assert "capped" in narrow.note
    wide = discover(target, max_depth=1, max_states=5, cap=400)
    assert wide.generated >= narrow.generated
    assert "capped" not in wide.note
