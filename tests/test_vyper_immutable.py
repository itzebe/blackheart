"""A Vyper ``immutable`` is a deployment value, not a zero.

Nothing in the source fixes an immutable, so reading one as ``0`` invents a
deployment state. ``N_COINS = 0`` makes ``assert N_COINS > 0`` false for every
actor and the function behind it unreachable -- a clean verdict over a path that
never ran. The rule is the one the Solidity front end already applies to a
constructor parameter: a value-typed deployment value is a *declared input* the
search chooses, and one the model cannot represent is a *named gap*.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.discovery.certify import certify_exhaustive
from blackheart.ingest.synthesize import synthesize
from blackheart.ingest.vyper_synth import synthesize_vyper, vyper_to_surface

FIXTURES = Path(__file__).parent / "fixtures" / "vyper_immutable"


def _source(name: str) -> str:
    return (FIXTURES / f"{name}.vy").read_text()


def test_the_surface_records_the_declaration_not_only_the_name():
    surface = vyper_to_surface(_source("VulnerablePool"), name="VulnerablePool")
    assert surface.immutables == ("N_COINS",)
    types = dict(surface.state_types)
    # ``public(immutable(uint256))`` unwraps to the declared type.
    assert types["N_COINS"] == "uint256"
    assert types["balances"] == "HashMap[address, uint256]"


def test_the_immutable_is_a_declared_input_of_the_operation_that_reads_it():
    target, report = synthesize_vyper(_source("VulnerablePool"), name="VulnerablePool")
    assert "sweep" in report.modelled_ops
    sweep = next(op for op in target.ops() if op.name == "sweep")
    assert sweep.param_domain["__deploy__N_COINS"] == [0, 1, 31536001]
    # A non-zero deployment value is in the alphabet, so the guard can pass.
    assert 1 in sweep.param_domain["__deploy__N_COINS"]


def test_the_gated_drain_is_reached_and_the_guarded_twin_holds():
    vulnerable, _ = synthesize_vyper(_source("VulnerablePool"), name="VulnerablePool")
    cert = certify(vulnerable, CertifyConfig(max_depth=3, price_findings=False))
    assert cert.broke
    assert any(v["invariant_id"] == "conservation:balances-total"
               for v in cert.violations)

    guarded, _ = synthesize_vyper(_source("GuardedPool"), name="GuardedPool")
    assert not certify_exhaustive(guarded, max_depth=3).proven


def test_without_the_input_the_path_is_unreachable_the_false_negative():
    """The counterfactual pins the rule: a zero-seeded immutable is a clean
    verdict over a path that never ran, which is the defect this closes."""
    surface = vyper_to_surface(_source("VulnerablePool"), name="VulnerablePool")
    blind, _ = synthesize(replace(surface, immutables=()))
    assert blind.immutable_inputs == ()
    assert not certify(blind, CertifyConfig(max_depth=3, price_findings=False)).broke


def test_a_word_immutable_is_a_bounded_input_so_both_branches_run():
    """A ``bytes32`` is a word: any value is holdable, so it is a declared input
    with a bounded domain rather than a zero read that closes one branch."""
    source = """
SEED: public(immutable(bytes32))
total: public(uint256)

@deploy
def __init__(seed: bytes32):
    SEED = seed

@external
def stamp(x: uint256):
    if SEED == EMPTY_BYTES32:
        self.total = x

@external
def add(x: uint256):
    self.total += x
"""
    target, report = synthesize_vyper(source, name="Seed")
    assert "stamp" in report.modelled_ops
    stamp = next(op for op in target.ops() if op.name == "stamp")
    assert "__deploy__SEED" in stamp.param_domain


def test_an_array_immutable_the_model_cannot_represent_is_a_named_gap():
    """An immutable array has no length or elements in the source. Read as an
    empty array it silently skips every loop the deployment would run, so an
    operation that reads one is a named gap instead."""
    source = """
rates: public(immutable(DynArray[uint256, 4]))
total: public(uint256)

@deploy
def __init__(r: DynArray[uint256, 4]):
    rates = r

@external
def add(x: uint256):
    self.total += x

@external
def total_rates() -> uint256:
    s: uint256 = 0
    for i in range(2):
        s += rates[i]
    return s
"""
    _, report = synthesize_vyper(source, name="Rates")
    assert "total_rates" in report.unmodelled_ops
    assert any("deployment value `rates` is not modelled" in str(statement)
               for statement in report.unmodelled_statements)


def test_an_authority_immutable_is_neither_an_input_nor_a_gap():
    """An ``address`` immutable names a third party. Seeding it would hand the
    actor a privilege, and a gap would refuse every contract that reads its
    owner, so it stays the unseeded reference the Solidity path already uses."""
    source = """
OWNER: public(immutable(address))
total: public(uint256)

@deploy
def __init__(owner: address):
    OWNER = owner

@external
def add(x: uint256):
    self.total += x

@external
def guarded():
    assert msg.sender == OWNER
    self.total = 0
"""
    target, report = synthesize_vyper(source, name="Owned")
    assert target.immutable_inputs == ()
    assert "guarded" in report.modelled_ops
    guarded = next(op for op in target.ops() if op.name == "guarded")
    assert "__deploy__OWNER" not in guarded.param_domain
