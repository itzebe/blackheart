"""Two recent incidents, replayed as executable classes.

The hyUSD / Hylo burn and the ApeChain unbacked mint are not prose in this
repository: each has a vulnerable/guarded model pair, a manipulation primitive,
a source scan rule and a skill. These tests keep every layer honest:

* the vulnerable model breaks with an *attacker-reachable* violation and the
  guarded control holds -- at the depth the certifier explores, not only under
  random fuzzing;
* the contrast is one method, so the difference isolates the defect;
* the coverage ledger names the new models under their categories without
  weakening the primary mapping;
* the scan rule and the primitive fire on the vulnerable shape and stay quiet on
  the guarded twin -- a lead, never a finding.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import (
    CATEGORY_EXTRA_KINDS,
    Coverage,
    coverage_report,
    coverage_summary,
)
from blackheart.invariants.incident_targets import (
    BridgeRemoteCredit,
    GuardedBridgeRemoteCredit,
    GuardedNativeYieldMint,
    GuardedStakeRateGap,
    NativeYieldMint,
    StakeRateGap,
)
from blackheart.invariants.registry import (
    DIFFERENTIAL_PAIRS,
    TARGET_SPECS,
    make_target,
)
from blackheart.manipulation.match import LEAD, match_contract
from blackheart.scan.engine import _scan_with_rules
from blackheart.scan.packs import RULES

ROOT = Path(__file__).resolve().parent.parent

# (vulnerable, guarded, invariant that must break)
INCIDENT_CLASSES = [
    (StakeRateGap, GuardedStakeRateGap, "claim-credited-near-live-rate"),
    (NativeYieldMint, GuardedNativeYieldMint, "supply-never-exceeds-backing"),
    (BridgeRemoteCredit, GuardedBridgeRemoteCredit, "aggregate-supply-backed"),
]


def _run(cls, runs=400, steps=12):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


# --------------------------------------------------------------------------- #
# The contrast
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("vuln,guard,inv_id", INCIDENT_CLASSES,
                         ids=[c[0].__name__ for c in INCIDENT_CLASSES])
def test_the_incident_breaks_when_vulnerable_and_holds_when_guarded(vuln, guard, inv_id):
    v = _run(vuln)
    g = _run(guard)
    assert v.failures, f"{vuln.__name__}: the modelled attack must be findable"
    assert all(f.reachable_by_attacker for f in v.failures), \
        f"{vuln.__name__}: a violation was not attacker-reachable"
    assert any(f.inv_id == inv_id for f in v.failures), \
        f"{vuln.__name__}: expected {inv_id!r} to break"
    assert g.failures == [], f"{guard.__name__}: the guarded control must hold"


@pytest.mark.parametrize("vuln,guard,inv_id", INCIDENT_CLASSES,
                         ids=[c[0].__name__ for c in INCIDENT_CLASSES])
def test_the_certifier_finds_the_incident_at_a_bounded_depth(vuln, guard, inv_id):
    """A random negative is not a proof; the exhaustive bound must agree."""
    v = certify(make_target(vuln.name), CertifyConfig(max_depth=4))
    g = certify(make_target(guard.name), CertifyConfig(max_depth=4))
    assert v.broke, f"{vuln.name}: the certifier must find the counterexample"
    assert any(x.get("invariant_id") == inv_id for x in v.violations), \
        f"{vuln.name}: expected {inv_id!r} among {v.violations}"
    assert not g.broke, f"{guard.name}: the guarded control must survive the bound"


def test_each_pair_differs_in_exactly_one_control():
    """The contrast must isolate the defect, not be a redesign."""
    assert GuardedStakeRateGap._credit_rate is not StakeRateGap._credit_rate
    assert GuardedStakeRateGap._apply is StakeRateGap._apply
    assert GuardedNativeYieldMint._backed is not NativeYieldMint._backed
    assert GuardedNativeYieldMint.step is NativeYieldMint.step
    assert GuardedBridgeRemoteCredit._backed is not BridgeRemoteCredit._backed
    assert GuardedBridgeRemoteCredit._lock_backed is not BridgeRemoteCredit._lock_backed
    assert GuardedBridgeRemoteCredit.step is BridgeRemoteCredit.step


def test_both_pairs_are_registered_and_in_the_differential_catalogue():
    names = {s.name for s in TARGET_SPECS}
    for vuln, guard, _ in INCIDENT_CLASSES:
        assert vuln.name in names and guard.name in names
    pairs = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for vuln, guard, _ in INCIDENT_CLASSES:
        assert (vuln.name, guard.name) in pairs


# --------------------------------------------------------------------------- #
# The coverage ledger names the models without weakening the primary mapping
# --------------------------------------------------------------------------- #

def test_the_coverage_ledger_names_the_incident_models():
    report = {c.category: c for c in coverage_report()}
    for category, kind in (("oracle-manipulation", "stake-rate-gap"),
                           ("accounting-manipulation", "stake-rate-gap"),
                           ("unbacked-debt", "native-yield-mint"),
                           ("asset-theft", "native-yield-mint"),
                           ("cross-chain-replay", "bridge-remote-credit")):
        cov = report[category]
        assert cov.coverage is Coverage.MODELLED
        assert kind in CATEGORY_EXTRA_KINDS[category]
        assert any(t.startswith(kind) for t in cov.targets), \
            f"{category} does not name the {kind} model"
        incident = {"stake-rate-gap": "hyUSD / Hylo",
                    "native-yield-mint": "ApeChain",
                    "bridge-remote-credit": "ApeChain"}[kind]
        assert incident in cov.representative
    # The extra kinds are additive: every category is still modelled, none lost.
    summary = coverage_summary()
    assert summary["unmodelled"] == 0
    assert summary["modelled"] == summary["categories"]


# --------------------------------------------------------------------------- #
# The source layer: a scan rule and a primitive, each with a guarded twin
# --------------------------------------------------------------------------- #

STORED_RATE_VULN = textwrap.dedent('''
    pragma solidity ^0.8.20;
    contract EarnPool {
        uint256 public storedPrice;
        function deposit(uint256 amount) external {
            uint256 credited = amount * 1e18 / storedPrice;
        }
        function syncRate() external { storedPrice = livePrice(); }
        function livePrice() public view returns (uint256) { return 1e18; }
    }
''')

STORED_RATE_GUARDED = textwrap.dedent('''
    pragma solidity ^0.8.20;
    contract EarnPoolGuarded {
        function deposit(uint256 amount) external {
            uint256 credited = amount * 1e18 / livePrice();
        }
        function livePrice() public view returns (uint256) { return 1e18; }
    }
''')

NATIVE_MINT_VULN = textwrap.dedent('''
    pragma solidity ^0.8.20;
    contract NativeYield {
        uint256 public totalSupply;
        uint256 public backing;
        function accrueYield(uint256 amount) external {
            totalSupply += amount;
        }
        function bridgeOut(uint256 amount) external {
            totalSupply -= amount;
        }
    }
''')

NATIVE_MINT_GUARDED = textwrap.dedent('''
    pragma solidity ^0.8.20;
    contract NativeYieldGuarded {
        uint256 public totalSupply;
        uint256 public backing;
        function accrueYield(uint256 amount) external {
            require(backing - totalSupply >= amount, "unbacked");
            totalSupply += amount;
        }
    }
''')


@pytest.mark.parametrize("source,rule,fires", [
    (STORED_RATE_VULN, "sol-stored-rate-settlement", True),
    (STORED_RATE_GUARDED, "sol-stored-rate-settlement", False),
    (NATIVE_MINT_VULN, "sol-native-yield-mint", True),
    (NATIVE_MINT_GUARDED, "sol-native-yield-mint", False),
])
def test_the_scan_rule_fires_on_the_shape_and_not_on_the_control(source, rule, fires):
    rules = tuple(r for r in RULES["Solidity"] if r.name == rule)
    flags, suppressed = _scan_with_rules(source, "case.sol", rules)
    assert bool(flags) is fires, f"{rule}: flags={[f.rule for f in flags]}"
    if not fires and suppressed:
        assert suppressed[0].rule == rule  # the control is a *suppressed* lead


#: A mint that is backed by construction: no reserve accounting to be unbacked
#: against, so the primitive has no distinctive signal to match.
NATIVE_MINT_BACKED = textwrap.dedent('''
    pragma solidity ^0.8.20;
    contract DepositedToken {
        uint256 public totalSupply;
        function deposit(uint256 amount) external {
            totalSupply += amount;
        }
    }
''')


@pytest.mark.parametrize("source,primitive,is_lead", [
    (STORED_RATE_VULN, "flash-loan-rate-gap", True),
    (STORED_RATE_GUARDED, "flash-loan-rate-gap", False),
    (NATIVE_MINT_VULN, "unbacked-native-mint", True),
    (NATIVE_MINT_BACKED, "unbacked-native-mint", False),
])
def test_the_primitive_is_a_lead_only_on_the_vulnerable_shape(source, primitive, is_lead):
    surface = scan_source(source, "case.sol")[0]
    report = match_contract(surface)
    found = {c.primitive.id: c.status for c in report.candidates}
    assert (found.get(primitive) == LEAD) is is_lead, f"{primitive}: {found.get(primitive)}"


# --------------------------------------------------------------------------- #
# The skill carries the recipe to every agent
# --------------------------------------------------------------------------- #

def test_the_incident_skill_is_discoverable_and_names_its_probes():
    skill = ROOT / "skills" / "incident-replay-rate-and-mint" / "SKILL.md"
    text = skill.read_text(encoding="utf-8")
    assert text.startswith("---")
    frontmatter = text.split("---", 2)[1]
    assert "name: incident-replay-rate-and-mint" in frontmatter
    assert "description:" in frontmatter
    for needle in ("stake-rate-gap", "native-yield-mint", "flash-loan-rate-gap",
                   "unbacked-native-mint", "sol-stored-rate-settlement",
                   "sol-native-yield-mint", "POTENTIALLY PAYABLE"):
        assert needle in text, f"the skill does not name {needle}"
