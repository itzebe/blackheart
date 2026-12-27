"""An inherited empty-bodied initialiser is a no-op, and a tie is not a tie.

OZ 5.4's upgradeable initialisers are ``__X_init() internal onlyInitializing {}``.
Two defects kept the four ``initialize`` operations of the live Ethos tree
unmodelled, each for a reason unrelated to their code:

* the call was a bare statement the parser could not bind, because the helper is
  inherited from a vendored base rather than declared in the contract -- so the
  whole operation was refused and the model never saw the contract in its
  deployed state. An empty body moves no state, so it is the same assumption a
  declared hook already carries: modelled as a no-op and named in the notes.
* OZ ships ``UUPSUpgradeable`` twice (``contracts`` and ``contracts-upgradeable``)
  and the two copies tie on ``implementation_score`` -- the upgradeable copy's
  extra members are its *empty* initialisers -- so the plain copy won on file
  order and the initialiser did not exist at all.

Measured on ``EthosVouchV2 --protocol`` (ethos/Base): unmodelled statements
**4 -> 0** and unmodelled functions **4 -> 0**, with every reachable function of
the composition (467/467) modelled.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.ingest.solidity import scan_source, tree_registry
from blackheart.ingest.source_model import _declared_surfaces, derive_model_target
from blackheart.ingest.synthesize import synthesize

FIXTURE = Path(__file__).parent / "fixtures" / "inherited_hook"
DEPS = FIXTURE / "dependencies"


def _raw(name: str):
    path = FIXTURE / "src" / f"{name}.sol"
    return next(s for s in scan_source(path.read_text(), str(path))
                if s.name == name)


def test_the_richer_copy_of_one_name_wins():
    declared = _declared_surfaces(str(DEPS))
    assert declared["Hook"].path.endswith("oz/src/Hook.sol")
    names = {f.name for f in declared["Hook"].functions}
    assert "__Hook_init" in names


def test_an_inherited_empty_body_helper_is_a_modelled_no_op():
    target, report = synthesize(_raw("Thing"), constants=_declared_surfaces(str(DEPS)))
    assert "__Hook_init" in target._hooks
    boot = next(o for o in target.op_models() if o.name == "boot")
    assert boot.modelled is True, boot.unmodelled
    assert [(e.kind, e.target) for e in boot.effects] == [("assign", "total")]
    assert any("__Hook_init" in note and "assumed to have no effect" in note
               for note in report.notes), report.notes


def test_a_helper_with_a_body_is_still_refused_not_assumed():
    target, _report = synthesize(
        _raw("Refuses"), constants=_declared_surfaces(str(DEPS)))
    assert "__HookWithBody_init" not in target._hooks
    boot = next(o for o in target.op_models() if o.name == "boot")
    assert boot.modelled is False
    assert boot.unmodelled == ("__HookWithBody_init()",)


def test_the_composition_models_the_derived_operation():
    target = derive_model_target(str(FIXTURE / "src"), contract="Thing").target
    assert target.model_coverage["complete"] is True, target.model_coverage["gaps"]
    # The base's body is composed here, so the same helper is modelled on both.
    refusals = derive_model_target(
        str(FIXTURE / "src"), contract="Refuses").target
    assert refusals.model_coverage["complete"] is True
