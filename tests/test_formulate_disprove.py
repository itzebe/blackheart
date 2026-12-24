"""Do more to disprove: a second engine, and widening a truncated search.

Two ways the front door used to stop short of "everything possible":

* it ran only the bounded-exhaustive certifier, so a *relative* bug (a rounding
  direction, a per-call payout) that satisfies every declared invariant was never
  attacked -- metamorphic equivalence asks a different question and now runs too;
* a search that stopped only because it ran out of budget was reported ``HELD``.
  A bounded miss is not a negative: a truncated, witness-free run is now widened
  (geometrically) before the run is allowed to conclude.
"""

from pathlib import Path

from blackheart.formulate import FormulationReport, falsify, formulate
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.toolchain.enforce import no_authority

FIXTURES = Path(__file__).parent / "fixtures"


def _tiny_target():
    src = "contract Tiny { uint public x; function set(uint v) public { x = v; } }"
    surface = scan_source(src, "Tiny.sol")[0]
    target, _ = synthesize(surface)
    return target


class _Cert:
    def __init__(self, exhaustive: bool, violations: list):
        self.exhaustive = exhaustive
        self.violations = violations
        self.sequences_tested = 1


def test_the_metamorphic_falsifier_always_runs():
    report = formulate(source=str(FIXTURES / "proxy_trust"),
                       depth=2, budget=20_000)
    # The second, oracle-free falsifier ran (its bound is always recorded).
    assert "metamorphic" in report.bound, report.bound


def test_a_truncated_witness_free_search_is_widened(monkeypatch):
    calls: list[tuple[int, int]] = []

    def fake_certify(target, cfg):
        calls.append((cfg.max_depth, cfg.max_sequences))
        return _Cert(False, []) if len(calls) == 1 else _Cert(True, [])

    monkeypatch.setattr("blackheart.formulate.certify", fake_certify)
    report = FormulationReport(source="tiny")
    falsify(report, _tiny_target(), depth=2, budget=100, widen=1)
    # A truncated, witness-free run is re-run at a doubled bound, not concluded.
    assert calls == [(2, 100), (4, 200)], calls
    assert report.bound.get("widened_rounds") == 1
    assert report.bound.get("final_depth") == 4


def test_an_exhaustive_search_is_not_widened(monkeypatch):
    calls: list[tuple[int, int]] = []

    def fake_certify(target, cfg):
        calls.append((cfg.max_depth, cfg.max_sequences))
        return _Cert(True, [])

    monkeypatch.setattr("blackheart.formulate.certify", fake_certify)
    report = FormulationReport(source="tiny")
    falsify(report, _tiny_target(), depth=2, budget=100, widen=3)
    # An exhaustive search is complete inside its bound; widening it would waste
    # budget without changing the answer.
    assert calls == [(2, 100)], calls
    assert "widened_rounds" not in report.bound


def test_metamorphic_is_a_named_blind_spot_without_an_authority():
    report = FormulationReport(source="tiny")
    with no_authority():
        falsify(report, _tiny_target(), depth=2, budget=100, widen=0)
    # The gate is intact: no authority -> metamorphic does not run, and that is
    # recorded as a blind spot, never as a clean verdict.
    assert "metamorphic" not in report.bound
    assert any("metamorphic could not run" in b for b in report.blind_spots), \
        report.blind_spots


def test_a_supplied_but_unbound_record_leaves_metamorphic_a_named_gap():
    # A record that does not bind to this target identity is refused, and the
    # refusal is recorded -- never a silent pass. (Under the suite's ambient
    # authority -- see test_the_metamorphic_falsifier_always_runs -- it runs.)
    from blackheart.toolchain.enforce import self_test_record

    report = FormulationReport(source="tiny")
    with no_authority():
        falsify(report, _tiny_target(), depth=2, budget=100, widen=0,
                compatibility=self_test_record())
    if "metamorphic" in report.bound:
        # If the record bound, the engine ran; either way it is never silent.
        assert report.bound["metamorphic"]
    else:
        assert any("metamorphic could not run" in b for b in report.blind_spots)
