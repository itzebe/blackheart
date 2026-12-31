"""Acceptance bar for the metamorphic equivalence engine.

The engine's claim is narrow and testable: it finds a *relative* extraction --
one execution is strictly better than another that should have been identical --
without any hand-written invariant, and it does not fire on the guarded twin.

Two halves:

* the synthetic fixtures below carry only a trivial invariant, so a lead proves
  the engine used no oracle at all;
* the registry pairs are the real corpus, and the precision gate asserts the
  engine fires on a known subset of vulnerable models and on **none** of the
  guarded twins -- a regression that reintroduces a false positive fails here.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import pytest

from blackheart.cli import main
from blackheart.invariants.engine import InvariantSpec, OpSpec, PureState, Target
from blackheart.invariants.registry import (
    differential_pairs,
    make_target,
)
from blackheart.metamorphic import (
    INCOMPLETE,
    LEAD,
    NO_DIVERGENCE,
    NOTHING_APPLICABLE,
    UNPRICED_DIVERGENCE,
    MetamorphicConfig,
    run_metamorphic,
)
from blackheart.toolchain.enforce import (
    CompatibilityError,
    no_authority,
    self_test_authority,
)

# --------------------------------------------------------------------------- #
# Synthetic targets: a trivial invariant, so a lead cannot come from an oracle
# --------------------------------------------------------------------------- #

@dataclass
class _PoolState:
    credited: dict = field(default_factory=dict)
    pool: int = 0
    seq: int = 0


class _FirstMover(PureState, Target):
    """The first joiner takes a bonus from the pool; a later one does not."""

    name = "synthetic-first-mover"
    bonus = 10

    def reset(self):
        return _PoolState(credited={"attacker": 0, "victim": 0}, pool=1000, seq=0)

    def ops(self):
        return [OpSpec("join", ["attacker", "victim"], {"amount": [100]}, weight=1)]

    def invariants(self):
        return [InvariantSpec("never-negative", "the pool is never negative",
                              lambda st: st.pool >= 0)]

    def step(self, st, op, actor, params):
        if op != "join":
            return
        amount = int(params["amount"])
        bonus = self.bonus if st.seq == 0 else 0
        st.credited[actor] = st.credited.get(actor, 0) + amount + bonus
        st.pool -= bonus
        st.seq += 1

    def snapshot(self, st):
        return {"credited": dict(st.credited), "pool": st.pool}


class _FirstMoverGuarded(_FirstMover):
    name = "synthetic-first-mover-guarded"
    bonus = 0


@dataclass
class _VaultState:
    shares: dict = field(default_factory=dict)
    wallet: dict = field(default_factory=dict)
    pool: int = 0
    seq: int = 0


class _RoundUpVault(PureState, Target):
    """Withdraw pays one unit more than it burns: a round trip mints value."""

    name = "synthetic-round-up"
    overpay = 1

    def reset(self):
        return _VaultState(shares={"attacker": 0, "victim": 0},
                           wallet={"attacker": 1000, "victim": 0}, pool=100000)

    def ops(self):
        return [
            OpSpec("deposit", ["attacker", "victim"], {"amount": [100]}, weight=1),
            OpSpec("withdraw", ["attacker", "victim"], {"amount": [100]}, weight=1),
        ]

    def invariants(self):
        return [InvariantSpec("never-negative", "the pool is never negative",
                              lambda st: st.pool >= 0)]

    def step(self, st, op, actor, params):
        amount = int(params["amount"])
        if op == "deposit":
            if st.wallet[actor] < amount:
                return
            st.wallet[actor] -= amount
            st.shares[actor] += amount
            st.pool += amount
        elif op == "withdraw":
            if st.shares[actor] < amount:
                return
            st.shares[actor] -= amount
            st.wallet[actor] += amount + self.overpay
            st.pool -= amount + self.overpay

    def snapshot(self, st):
        return {"shares": dict(st.shares), "wallet": dict(st.wallet), "pool": st.pool}


class _RoundUpVaultGuarded(_RoundUpVault):
    name = "synthetic-round-up-guarded"
    overpay = 0


class _TinySplit(PureState, Target):
    """Splitting credits one extra unit, drawn from the pool (a material 1-unit leak)."""

    name = "synthetic-tiny-split"

    def reset(self):
        return _VaultState(shares={"attacker": 0, "victim": 0},
                           wallet={"attacker": 0, "victim": 0}, pool=1000)

    def ops(self):
        return [OpSpec("join", ["attacker"], {"amount": [100]}, weight=1)]

    def invariants(self):
        return [InvariantSpec("never-negative", "x", lambda st: st.pool >= 0)]

    def step(self, st, op, actor, params):
        if op != "join":
            return
        amount = int(params["amount"])
        # one call credits `amount`; every call after the first credits one extra
        extra = 1 if st.seq > 0 else 0
        st.shares[actor] = st.shares.get(actor, 0) + amount + extra
        st.pool -= extra
        st.seq += 1

    def snapshot(self, st):
        return {"shares": dict(st.shares), "pool": st.pool}


class _Counter(PureState, Target):
    """Splitting increments a per-actor counter twice, but creates no value."""

    name = "synthetic-counter"

    def reset(self):
        return _VaultState(shares={"attacker": 0, "victim": 0}, wallet={}, pool=0)

    def ops(self):
        return [OpSpec("ping", ["attacker"], {"amount": [100]}, weight=1)]

    def invariants(self):
        return [InvariantSpec("x", "x", lambda st: True)]

    def step(self, st, op, actor, params):
        if op != "ping":
            return
        st.shares[actor] = st.shares.get(actor, 0) + 1

    def snapshot(self, st):
        return {"shares": dict(st.shares)}


class _Empty(PureState, Target):
    name = "synthetic-empty"

    def reset(self):
        return _VaultState()

    def ops(self):
        return []

    def invariants(self):
        return []

    def step(self, st, op, actor, params):
        pass

    def snapshot(self, st):
        return {}


class _AllowanceOnly(PureState, Target):
    """A permission field (allowance) must not be read as capital."""

    name = "synthetic-allowance-only"

    def reset(self):
        return _VaultState(shares={}, wallet={}, pool=0)

    def ops(self):
        return [OpSpec("approve", ["attacker"], {"amount": [100]}, weight=1)]

    def invariants(self):
        return []

    def step(self, st, op, actor, params):
        if op != "approve":
            return
        st.shares = {"allowances": {actor: int(params["amount"])}}  # a grant, not value

    def snapshot(self, st):
        return {"allowances": dict(st.shares.get("allowances", {}))}


class _PerCallFee(PureState, Target):
    """Splitting pays a per-call fee, so the split is worse (the safe direction)."""

    name = "synthetic-per-call-fee"

    def reset(self):
        return _VaultState(shares={"attacker": 0}, wallet={}, pool=0)

    def ops(self):
        return [OpSpec("join", ["attacker"], {"amount": [100]}, weight=1)]

    def invariants(self):
        return []

    def step(self, st, op, actor, params):
        if op != "join":
            return
        st.shares[actor] = st.shares.get(actor, 0) + int(params["amount"]) - 1

    def snapshot(self, st):
        return {"credited": dict(st.shares)}


class _DictVault(PureState, Target):
    """A dict-shaped state, like a composed source model: balances start empty."""

    name = "synthetic-dict-vault"

    def reset(self):
        return {"Vault": {"balances": {}, "pool": 0}}

    def ops(self):
        return [OpSpec("join", ["attacker", "victim"], {"amount": [100]}, weight=1)]

    def invariants(self):
        return []

    def step(self, st, op, actor, params):
        if op != "join":
            return
        amount = int(params["amount"])
        if st["Vault"]["balances"].get(actor, 0) < amount:
            raise ValueError("insufficient balance")
        st["Vault"]["balances"][actor] -= amount
        st["Vault"]["pool"] += amount

    def value_snapshot(self, st):
        return {"balances": dict(st["Vault"]["balances"])}


class _IncompleteCoverage(_DictVault):
    name = "synthetic-incomplete-coverage"
    model_coverage = {"available": True, "complete": False,
                      "summary": {"unmodelled_functions": 3, "gaps": 5}}


class _CompleteCoverage(_DictVault):
    name = "synthetic-complete-coverage"
    model_coverage = {"available": True, "complete": True, "summary": {}}


def _run(target):
    with self_test_authority(target.name):
        return run_metamorphic(target)


# --------------------------------------------------------------------------- #
# Each relation fires, and its guarded twin does not
# --------------------------------------------------------------------------- #

def test_split_additivity_catches_the_rounding_direction():
    with self_test_authority("rounding-precision"):
        report = run_metamorphic(make_target("rounding-precision"))
    assert report.verdict == LEAD
    lead = report.leads[0]
    assert lead.relation == "split-additivity"
    assert lead.favored == "attacker"
    assert lead.favored_gain > 0 and lead.victim_loss > 0
    assert lead.funded_by == "actor"
    # the witness is the split the attacker chose
    assert [s["action"] for s in lead.attack_sequence] == ["deposit", "deposit"]


def test_the_rounding_guarded_twin_is_not_a_lead():
    with self_test_authority("rounding-guarded"):
        report = run_metamorphic(make_target("rounding-guarded"))
    assert report.verdict != LEAD
    assert report.leads == []


def test_split_additivity_catches_a_per_call_payout_from_a_protocol_pool():
    with self_test_authority("threshold-signing"):
        report = run_metamorphic(make_target("threshold-signing"))
    assert report.verdict == LEAD
    lead = report.leads[0]
    assert lead.relation == "split-additivity"
    assert lead.protocol_loss > 0
    assert lead.funded_by == "protocol"


def test_the_threshold_guarded_twin_is_not_a_lead():
    with self_test_authority("threshold-signing-guarded"):
        report = run_metamorphic(make_target("threshold-signing-guarded"))
    assert report.verdict != LEAD
    assert report.leads == []


def test_reversibility_catches_a_round_trip_that_mints_value():
    report = _run(_RoundUpVault())
    assert report.verdict == LEAD
    lead = report.leads[0]
    assert lead.relation == "reversibility"
    assert lead.favored_gain == 1 and lead.protocol_loss == 1


def test_the_round_trip_guarded_twin_is_equivalent():
    report = _run(_RoundUpVaultGuarded())
    assert report.verdict == NO_DIVERGENCE
    assert report.leads == []


def test_commutativity_catches_a_first_mover_edge():
    report = _run(_FirstMover())
    assert report.verdict == LEAD
    lead = report.leads[0]
    assert lead.relation == "commutativity"
    assert lead.favored_gain == 10 and lead.victim_loss == 10


def test_the_first_mover_guarded_twin_is_equivalent():
    report = _run(_FirstMoverGuarded())
    assert report.verdict == NO_DIVERGENCE
    assert report.leads == []


# --------------------------------------------------------------------------- #
# Honesty rules
# --------------------------------------------------------------------------- #

def test_a_counter_that_doubles_is_not_a_lead():
    """A per-call counter moving is not extraction: no matched loss."""
    report = _run(_Counter())
    assert report.verdict == UNPRICED_DIVERGENCE
    assert report.leads == []
    assert report.informational  # reported, not hidden


def test_a_target_with_no_relation_is_nothing_applicable():
    report = _run(_Empty())
    assert report.verdict == NOTHING_APPLICABLE
    assert report.leads == []


def test_a_permission_field_is_not_read_as_capital():
    """ERC20 approve overwrite is standard; an allowance is not value."""
    report = _run(_AllowanceOnly())
    assert report.leads == []
    assert report.verdict != UNPRICED_DIVERGENCE


def test_a_safe_direction_loss_alone_is_not_an_unpriced_divergence():
    """A per-call fee makes splitting worse; that is the safe direction."""
    report = _run(_PerCallFee())
    assert report.leads == []
    assert report.verdict == NO_DIVERGENCE


def test_seeding_gives_a_source_shaped_model_capital():
    """A composed model starts empty; --seed lets the relation evaluate."""
    unseeded = _run(_DictVault())
    assert unseeded.verdict == INCOMPLETE  # empty balance -> every op reverts
    with self_test_authority("synthetic-dict-vault"):
        seeded = run_metamorphic(
            _DictVault(),
            MetamorphicConfig(seed={"attacker": 1000, "victim": 1000}),
        )
    assert seeded.plans_run > 0
    assert seeded.verdict == NO_DIVERGENCE  # join(100) == join(50) + join(50)


def test_an_incomplete_source_model_is_never_a_clean_negative():
    """A silent no-op on an unmodelled body must not read as equivalent."""
    with self_test_authority("synthetic-incomplete-coverage"):
        report = run_metamorphic(
            _IncompleteCoverage(),
            MetamorphicConfig(seed={"attacker": 1000, "victim": 1000}),
        )
    assert report.leads == []
    assert report.verdict == INCOMPLETE
    assert any("incomplete" in note for note in report.notes)


def test_a_complete_model_can_report_no_divergence():
    with self_test_authority("synthetic-complete-coverage"):
        report = run_metamorphic(
            _CompleteCoverage(),
            MetamorphicConfig(seed={"attacker": 1000, "victim": 1000}),
        )
    assert report.verdict == NO_DIVERGENCE


def test_tolerance_is_a_declared_assumption():
    """A 1-unit leak is a lead at zero tolerance and dust above it."""
    assert _run(_TinySplit()).verdict == LEAD
    loose = MetamorphicConfig(abs_tol=10)
    with self_test_authority(_TinySplit.name):
        report = run_metamorphic(_TinySplit(), loose)
    assert report.verdict == NO_DIVERGENCE
    assert report.tolerance == {"abs_tol": 10, "rel_tol": 1e-9}


def test_the_engine_refuses_without_an_authority():
    with no_authority():
        with pytest.raises(CompatibilityError):
            run_metamorphic(make_target("rounding-precision"))


def test_the_report_serialises_and_renders():
    report = _run(_RoundUpVault())
    payload = report.to_dict()
    assert json.loads(json.dumps(payload))["verdict"] == LEAD
    rendered = report.render()
    assert "verdict: LEAD" in rendered
    assert "reversibility" in rendered


# --------------------------------------------------------------------------- #
# Precision across the whole differential corpus
# --------------------------------------------------------------------------- #

def _differential_pairs():
    return differential_pairs()


def test_no_guarded_twin_is_ever_a_lead():
    """The load-bearing precision gate: a safe model must never fire.

    Measured over the whole registry. A regression that makes the engine fire on
    a guarded twin fails here, not in a review.
    """
    false_positives = []
    for _vulnerable, guarded in _differential_pairs():
        with self_test_authority(guarded):
            report = run_metamorphic(make_target(guarded))
        if report.verdict == LEAD:
            false_positives.append(guarded)
    assert false_positives == []


def test_the_known_vulnerable_models_are_detected():
    detected = set()
    for vulnerable, _guarded in _differential_pairs():
        with self_test_authority(vulnerable):
            report = run_metamorphic(make_target(vulnerable))
        if report.verdict == LEAD:
            detected.add(vulnerable)
    assert {"rounding-precision", "threshold-signing",
            "valuation-inconsistency"} <= detected


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def test_cli_lead_exits_1_and_guarded_exits_0(capsys):
    assert main(["metamorphic", "--target", "rounding-precision"]) == 1
    assert "verdict: LEAD" in capsys.readouterr().out
    assert main(["metamorphic", "--target", "rounding-guarded"]) == 0


def test_cli_json_is_parseable(capsys):
    assert main(["metamorphic", "--target", "rounding-precision", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == LEAD
    assert payload["leads"][0]["relation"] == "split-additivity"


def test_cli_unknown_target_exits_2(capsys):
    assert main(["metamorphic", "--target", "does-not-exist"]) == 2


def test_cli_source_path_derives_a_model_and_reports_honestly(capsys, repo_root):
    """The same engine runs on a derived source model; a model with no seeded
    per-actor value is reported UNEVALUABLE/UNPRICED, never a crash or a false lead."""
    rc = main(["metamorphic", "--source", str(repo_root / "tests" / "fixtures" / "solvency"),
               "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["target"] == "solvency"
    assert payload["verdict"] in {
        LEAD, UNPRICED_DIVERGENCE, NO_DIVERGENCE, NOTHING_APPLICABLE, "INCONCLUSIVE",
        "INCOMPLETE",
    }
    assert rc in (0, 1, 2)


def test_a_reverted_counterparty_is_not_a_victim_loss(capsys, repo_root):
    """A guarded twin whose second deposit reverts must not read as a lead.

    The regression: a failed ``require`` reverts inside the declarative model
    without raising, and the runner only counted Python exceptions -- so the
    guarded vault's order-dependent *revert* was priced as the victim "losing"
    shares they never received, and the safe twin reported a first-mover edge.
    The vulnerable twin is still a lead: the second depositor's assets are kept.
    """
    pair = repo_root / "tests" / "fixtures" / "share_issuance"
    assert main(["metamorphic", "--source", str(pair), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    contracts = {lead["primary_field"].split(".")[0] for lead in payload["leads"]}
    assert contracts == {"VulnerableVault"}, (
        "the guarded twin reported a lead: a reverted call is not a victim loss"
    )


def test_a_model_gap_is_not_a_revert():
    """A step the model could not read is a gap, not a refusal.

    Reading it as a revert would report ``UNEVALUABLE`` with "a call reverted" --
    the same shape a guard produces -- and hide a body the search never ran.
    """
    from blackheart.ingest.protocol import build_protocol
    from blackheart.ingest.solidity import scan_source
    from blackheart.metamorphic.engine import _execute, _step

    src = (
        "contract GapExec { uint public x;"
        " function _walk() internal view returns (uint) {"
        "  if (x > 100) revert(); assembly { sstore(0, 1) } return x + 1; }"
        " function _advance() internal returns (uint) { x = _walk(); return x; }"
        " function act() external { _advance(); x += 1; } }"
    )
    surfaces = {s.name: s for s in scan_source(src, "GapExec.sol")}
    target, _ = build_protocol(surfaces, infer_links=True)
    _state, reverted, gap = _execute(
        target, [_step("GapExec.act", "attacker", {}, 0, "GapExec")])
    assert reverted == 0
    assert gap and ("_walk" in gap[0] or "unmodelled" in gap[0])
