"""The four DeFi/cross-chain pairs break on the vulnerable side and hold on the
guarded one under both certifiers, and the default-visibility rule is precise.

Each pair differs in exactly one method, so the guarded twin is a real control,
not a copy. The bounded-exhaustive certifier is the second opinion: the adaptive
search finding a witness and the exhaustive search refuting the guarded twin are
two different arguments for the same claim.
"""

from __future__ import annotations

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.assurance.mutation import certify_exhaustive
from blackheart.invariants import registry

PAIRS = [
    ("wrapped-native-backing", "wrapped-native-backing-guarded"),
    ("merkle-claim", "merkle-claim-guarded"),
    ("spending-limit", "spending-limit-guarded"),
    ("l2-withdraw-before-finality", "l2-withdraw-before-finality-guarded"),
]


def test_the_four_pairs_are_registered_as_differential_pairs() -> None:
    pairs = set(registry.differential_pairs())
    for vuln, guarded in PAIRS:
        assert (vuln, guarded) in pairs


@pytest.mark.parametrize("vuln,guarded", PAIRS)
def test_the_vulnerable_model_breaks_for_the_attacker(vuln: str, guarded: str) -> None:
    cert = certify(registry.make_target(vuln), CertifyConfig(max_depth=3))
    assert cert.violations
    assert all(v["reachable_by_attacker"] for v in cert.violations)


@pytest.mark.parametrize("vuln,guarded", PAIRS)
def test_the_guarded_model_holds_under_both_certifiers(vuln: str, guarded: str) -> None:
    target = registry.make_target(guarded)
    assert certify(target, CertifyConfig(max_depth=3)).violations == []
    assert certify_exhaustive(target, max_depth=3).proven is False


@pytest.mark.parametrize("vuln,guarded", PAIRS)
def test_the_bounded_exhaustive_certifier_also_breaks_the_vulnerable(vuln: str,
                                                                   guarded: str) -> None:
    assert certify_exhaustive(registry.make_target(vuln), max_depth=3).proven is True


def test_the_default_visibility_rule_fires_only_without_a_keyword() -> None:
    from blackheart.scan.engine import scan_text

    unmarked = "pragma solidity ^0.4.24;\ncontract C {\n  function settle() {\n    x = 1;\n  }\n}\n"
    marked = "pragma solidity ^0.4.24;\ncontract C {\n  function settle() internal {\n    x = 1;\n  }\n}\n"
    assert any(f.rule == "sol-default-visibility"
               for f in scan_text(unmarked, "C.sol", "Solidity"))
    assert not any(f.rule == "sol-default-visibility"
                   for f in scan_text(marked, "C.sol", "Solidity"))
