"""The historical catalogue is a claim, so it is checked like one.

Every entry names a registered target, its guarded control, an objective
category, and (when present) a manipulation primitive and a scan rule. This test
fails if any of those names does not exist, if an id is duplicated, if an
objective category has no entry, or if an entry's replay does not actually
replay: the vulnerable target must break under a fuzz run and the guarded twin
must be clean under the same run.

That is the difference between a catalogue and a wish list.
"""

from __future__ import annotations

import pytest

from blackheart.incidents import INCIDENTS, by_category, get, render_coverage, render_show
from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.registry import TARGET_SPECS, get_spec
from blackheart.manipulation.catalog import CATALOG
from blackheart.objectives import _OBJECTIVE_CATALOG
from blackheart.scan.packs import RULES

SPECS = {spec.name: spec for spec in TARGET_SPECS}
PRIMITIVES = {primitive.id for primitive in CATALOG}
def _rule_ids() -> set[str]:
    ids: set[str] = set()
    for pack in RULES.values():
        rules = pack if isinstance(pack, (list, tuple)) else (pack,)
        ids.update(rule.name for rule in rules)
    return ids


RULES_BY_ID = _rule_ids()
CATEGORIES = set(_OBJECTIVE_CATALOG)
IDS = [incident.id for incident in INCIDENTS]


def test_ids_are_unique() -> None:
    assert len(IDS) == len(set(IDS))


def test_every_entry_names_a_registered_pair() -> None:
    for incident in INCIDENTS:
        assert incident.target in SPECS, f"{incident.id}: no target {incident.target}"
        assert incident.guarded in SPECS, f"{incident.id}: no control {incident.guarded}"
        assert SPECS[incident.guarded].guarded, (
            f"{incident.id}: {incident.guarded} is not registered as a guarded control")


def test_every_entry_names_a_real_category() -> None:
    for incident in INCIDENTS:
        assert incident.category in CATEGORIES, (
            f"{incident.id}: {incident.category} is not an objective category")


def test_every_named_primitive_and_rule_exists() -> None:
    for incident in INCIDENTS:
        if incident.primitive:
            assert incident.primitive in PRIMITIVES, (
                f"{incident.id}: no manipulation primitive {incident.primitive}")
        if incident.rule:
            assert incident.rule in RULES_BY_ID, (
                f"{incident.id}: no scan rule {incident.rule}")


def test_every_entry_states_its_kind_and_its_limit() -> None:
    for incident in INCIDENTS:
        assert incident.kind in ("historical", "class"), incident.id
        assert incident.shape, incident.id
        assert incident.limit, f"{incident.id}: an entry with no stated limit overclaims"


def test_every_objective_category_carries_an_entry() -> None:
    missing = sorted(CATEGORIES - set(by_category()))
    assert not missing, f"categories with no catalogue entry: {missing}"
    assert "30/30" in render_coverage()


@pytest.mark.parametrize("incident", INCIDENTS, ids=IDS)
def test_the_entry_replays(incident) -> None:
    """The vulnerable target breaks and the guarded control stays clean."""
    config = FuzzConfig(runs=400, steps_per_run=12, seed=0)
    vulnerable = StatefulFuzzer(get_spec(incident.target).cls(), config).run()
    guarded = StatefulFuzzer(get_spec(incident.guarded).cls(), config).run()
    assert vulnerable.failures, (
        f"{incident.id}: {incident.target} did not break under the fuzz run")
    assert not guarded.failures, (
        f"{incident.id}: {incident.guarded} broke: "
        f"{[f.invariant_id for f in guarded.failures]}")


def test_show_names_the_replay_command_and_the_limit() -> None:
    text = render_show("hyusd-2025")
    assert "blackheart differential --target stake-rate-gap" in text
    assert "limit" in text
    assert get("hyusd-2025").year == 2025


def test_an_unknown_id_fails_with_the_known_ids() -> None:
    with pytest.raises(KeyError, match="known:"):
        get("no-such-incident")
