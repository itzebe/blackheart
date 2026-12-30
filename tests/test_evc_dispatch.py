"""The EVC's identity and forwarding helpers are semantics, read from their bodies.

A vault behind ``callThroughEVC`` was unmodellable: the modifier calls
``_callThroughEVC()``, whose body re-enters the EVC through assembly, so every
guarded operation was an unmodelled call -- on the live Twyne tree, 20 of 337
functions. Both helpers state what they do, and both are read:

* ``_msgSender()`` returns the account on whose behalf the call is made --
  ``msg.sender``, or the EVC's ``onBehalfOfAccount`` when the caller is the EVC.
  An unprivileged caller acts for itself (acting for another account needs an
  operator authorization the attacker does not have), so it is ``msg.sender``.
* ``_callThroughEVC()`` does not reject: it re-enters through
  ``EVC.call(address(this), caller(), msg.value, msg.data)``, so the same call
  runs with ``onBehalfOfAccount = caller()``. It forwards; it does not gate.

A contract with neither body is untouched, so the rule cannot fire on code that
does not have the semantics.
"""

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source, tree_registry
from blackheart.ingest.synthesize import (
    _resolve_inheritance,
    normalise_evc_semantics,
    synthesize,
)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "evc_vault"


def _surfaces() -> dict:
    text = (FIXTURE / "EvcVault.sol").read_text(encoding="utf-8")
    return tree_registry(scan_source(text, "EvcVault.sol"))


def test_a_virtual_modifier_body_is_captured():
    """`modifier m() virtual {` is the OZ/EVC spelling; requiring the brace
    immediately after the parameters dropped every one of them."""
    surface = _surfaces()["EVCUtil"]
    assert "callThroughEVC" in surface.modifiers_defined
    assert "callThroughEVC" in dict(surface.modifier_bodies)


def test_the_identity_and_forwarding_helpers_are_read_as_semantics():
    registry = _surfaces()
    merged = _resolve_inheritance(registry["VulnerableEvcVault"], registry)
    surface, notes = normalise_evc_semantics(merged)
    bodies = {func.name: (func.body or "") for func in surface.functions}
    assert "_msgSender()" not in bodies["deposit"]
    assert "_callThroughEVC()" not in dict(surface.modifier_bodies)["callThroughEVC"]
    assert any("EVC identity" in note for note in notes)
    assert any("EVC forwarding" in note for note in notes)


def test_a_contract_without_the_helpers_is_untouched():
    text = "contract Plain { function f() external { } }"
    surface = scan_source(text, "Plain.sol")[0]
    same, notes = normalise_evc_semantics(surface)
    assert same is surface and notes == ()


def test_an_operation_behind_call_through_evc_is_modelled():
    registry = _surfaces()
    _, report = synthesize(registry["VulnerableEvcVault"], registry=registry)
    assert "deposit" in report.modelled_ops
    assert "skim" in report.modelled_ops


def _certify(root: str):
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=(root,))
    return target, certify(target, CertifyConfig(
        max_depth=3, max_sequences=200_000, max_states=20_000,
        price_findings=False))


def test_an_unbacked_payout_behind_the_evc_is_a_witness():
    _, cert = _certify("VulnerableEvcVault")
    assert cert.broke, cert.to_dict()


def test_the_guarded_twin_holds():
    _, cert = _certify("SafeEvcVault")
    assert not cert.broke, cert.to_dict()
